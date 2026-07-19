#!/usr/bin/env python3
"""Migrate Claude Code sessions from a local Langfuse container to Langfuse Cloud.

Extract:  GET /api/public/traces (+ per-trace detail) from the local container.
Inject:   POST /api/public/ingestion on Langfuse Cloud, preserving trace /
          observation / session IDs so parent links and session grouping survive.
Share:    after import, traces can be shared from the cloud UI; --public marks
          them public at ingest time so the share links work immediately.

Only sessions whose traces ran in this workspace (metadata.cwd) are migrated.

Credentials:
  local  — base URL from $LANGFUSE_BASE_URL / $LANGFUSE_HOST (fallback: plugin
           settings), keys from the Claude Code Langfuse plugin config
           (~/.claude/settings.json + ~/.claude/.credentials.json).
  cloud  — read exclusively from the lf-env file (never mixed with local).

Stdlib only; safe to re-run (deterministic event IDs make ingestion idempotent).
"""

import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import Counter
from datetime import datetime, timezone

import audit_secrets

WORKSPACE_DEFAULT = os.getcwd()
LF_ENV_DEFAULT = os.environ.get("LANGFUSE_CLOUD_ENV_FILE",
                                os.path.join(os.getcwd(), "lf-env"))


def default_export_dir():
    """Project-local exports dir if the project has one, else a home-dir
    location that can never be committed to a repo by accident."""
    local = os.path.join(os.getcwd(), "langfuse-migration", "exports")
    if os.path.isdir(os.path.dirname(local)):
        return local
    return os.path.expanduser("~/.claude/langfuse-exports")
SETTINGS_JSON = os.path.expanduser("~/.claude/settings.json")
CREDENTIALS_JSON = os.path.expanduser("~/.claude/.credentials.json")
PLUGIN_KEY = "langfuse-observability@langfuse-observability"

MAX_BATCH_BYTES = 3_000_000  # cloud ingestion cap is ~3.5MB; stay under it
MAX_BATCH_EVENTS = 150

TRACE_FIELDS = ["id", "timestamp", "name", "userId", "input", "output", "sessionId",
                "release", "version", "metadata", "tags", "environment", "public"]
OBS_FIELDS = ["id", "traceId", "type", "name", "startTime", "endTime",
              "completionStartTime", "metadata", "input", "output", "level",
              "statusMessage", "parentObservationId", "version", "model",
              "modelParameters", "usage", "usageDetails", "costDetails",
              "promptName", "promptVersion", "environment"]
SCORE_FIELDS = ["id", "traceId", "observationId", "name", "value", "comment",
                "dataType", "environment"]


def parse_env_file(path):
    conf = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            conf[k.strip()] = v.strip().strip('"').strip("'")
    return conf


def load_local_config():
    url = os.environ.get("LANGFUSE_BASE_URL") or os.environ.get("LANGFUSE_HOST")
    pk = sk = None
    try:
        with open(SETTINGS_JSON) as f:
            opts = json.load(f)["pluginConfigs"][PLUGIN_KEY]["options"]
        pk = opts.get("LANGFUSE_PUBLIC_KEY")
        url = url or opts.get("LANGFUSE_BASE_URL")
    except (OSError, KeyError, json.JSONDecodeError):
        pass
    try:
        with open(CREDENTIALS_JSON) as f:
            sk = json.load(f)["pluginSecrets"][PLUGIN_KEY]["LANGFUSE_SECRET_KEY"]
    except (OSError, KeyError, json.JSONDecodeError):
        pass
    pk = os.environ.get("LOCAL_LANGFUSE_PUBLIC_KEY", pk)
    sk = os.environ.get("LOCAL_LANGFUSE_SECRET_KEY", sk)
    if not (url and pk and sk):
        sys.exit("error: could not resolve local Langfuse url/public key/secret key")
    return {"url": url.rstrip("/"), "pk": pk, "sk": sk}


def load_cloud_config(lf_env_path):
    conf = parse_env_file(lf_env_path)
    url, pk, sk = (conf.get("LANGFUSE_BASE_URL"), conf.get("LANGFUSE_PUBLIC_KEY"),
                   conf.get("LANGFUSE_SECRET_KEY"))
    if not (url and pk and sk):
        sys.exit(f"error: {lf_env_path} must define LANGFUSE_BASE_URL/PUBLIC_KEY/SECRET_KEY")
    return {"url": url.rstrip("/"), "pk": pk, "sk": sk}


def api(cfg, method, path, params=None, body=None, retries=5):
    url = cfg["url"] + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    auth = base64.b64encode(f"{cfg['pk']}:{cfg['sk']}".encode()).decode()
    data = json.dumps(body).encode() if body is not None else None
    last_err = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Basic " + auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            payload = e.read().decode(errors="replace")
            if e.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                wait = 2 ** attempt
                print(f"    HTTP {e.code} from {path}, retrying in {wait}s ...")
                time.sleep(wait)
                last_err = f"HTTP {e.code}: {payload[:300]}"
                continue
            raise RuntimeError(f"{method} {url} -> HTTP {e.code}: {payload[:500]}") from e
        except urllib.error.URLError as e:
            if attempt < retries - 1:
                time.sleep(2 ** attempt)
                last_err = str(e)
                continue
            raise RuntimeError(f"{method} {url} failed: {e}") from e
    raise RuntimeError(f"{method} {url} exhausted retries: {last_err}")


# ---------------------------------------------------------------- extract

def fetch_workspace_traces(local, cwd):
    """Return (full_traces, sessions_skipped) for traces whose metadata.cwd matches."""
    summaries, page = [], 1
    while True:
        _, resp = api(local, "GET", "/api/public/traces",
                      {"page": page, "limit": 50, "orderBy": "timestamp.asc"})
        summaries.extend(resp.get("data", []))
        if page >= resp.get("meta", {}).get("totalPages", 1):
            break
        page += 1
    print(f"  local instance has {len(summaries)} traces total")

    def trace_cwd(t):
        md = t.get("metadata") or {}
        return md.get("cwd") if isinstance(md, dict) else None

    matched_sessions = {t.get("sessionId") for t in summaries
                        if trace_cwd(t) == cwd and t.get("sessionId")}
    keep, skipped_sessions = [], {}
    for t in summaries:
        if trace_cwd(t) == cwd or t.get("sessionId") in matched_sessions:
            keep.append(t)
        else:
            skipped_sessions.setdefault(t.get("sessionId") or "(no session)",
                                        trace_cwd(t) or "(no cwd)")
    full = []
    for i, t in enumerate(keep, 1):
        _, detail = api(local, "GET", f"/api/public/traces/{t['id']}")
        full.append(detail)
        print(f"  fetched {i}/{len(keep)}: {detail.get('name')} "
              f"({len(detail.get('observations', []))} observations)")
    return full, skipped_sessions


# ---------------------------------------------------------------- redact

# Public keys are inert without their secret half and the OTel exporter stamps
# one into every observation; masking them would just churn existing traces.
REDACT_SKIP_PATTERNS = ("langfuse public key",)


def build_redactor():
    """Masks every known-secret value and secret-shaped pattern in a string."""
    known = [(v, label) for v, label in audit_secrets.load_known_secrets().items()
             if re.search(r"(?i)secret|token|key", label)
             and not re.search(r"(?i)public_key|base_url", label)]
    pats = [(label, re.compile(p)) for label, p in audit_secrets.PATTERNS
            if label not in REDACT_SKIP_PATTERNS]

    def redact_str(s, hits):
        for secret, label in known:
            if secret in s:
                hits[label] += s.count(secret)
                s = s.replace(secret, f"[REDACTED:{label}]")
        for label, rx in pats:
            s, n = rx.subn(f"[REDACTED:{label}]", s)
            if n:
                hits[label] += n
        return s

    return redact_str


def redact_traces(traces):
    redact_str = build_redactor()
    hits = Counter()

    def walk(node):
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        if isinstance(node, str) and len(node) >= 12:
            return redact_str(node, hits)
        return node

    traces = walk(traces)
    if hits:
        for label, n in hits.most_common():
            print(f"  REDACTED {n}x: {label}")
    else:
        print("  no secrets found to redact")
    return traces


# ---------------------------------------------------------------- transform

def _clean(src, fields):
    return {k: src[k] for k in fields if src.get(k) is not None}


def event_id(kind, body_id):
    """Deterministic per-object event id -> re-runs dedupe server-side."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"langfuse-migrate:{kind}:{body_id}"))


def build_events(traces, make_public):
    now = datetime.now(timezone.utc).isoformat()
    events = []
    for t in traces:
        body = _clean(t, TRACE_FIELDS)
        if make_public:
            body["public"] = True
        events.append({"id": event_id("trace", t["id"]), "type": "trace-create",
                       "timestamp": now, "body": body})
        obs = sorted(t.get("observations", []), key=lambda o: o.get("startTime") or "")
        for o in obs:
            body = _clean(o, OBS_FIELDS)
            # cloud ingestion only accepts these; local v3 also emits TOOL/AGENT/...
            if body.get("type") not in ("SPAN", "GENERATION", "EVENT"):
                md = dict(body.get("metadata") or {})
                md["original_observation_type"] = body.get("type")
                body["type"], body["metadata"] = "SPAN", md
            events.append({"id": event_id("obs", o["id"]), "type": "observation-create",
                           "timestamp": now, "body": body})
        for s in t.get("scores", []):
            body = _clean(s, SCORE_FIELDS)
            body.setdefault("traceId", t["id"])
            events.append({"id": event_id("score", s["id"]), "type": "score-create",
                           "timestamp": now, "body": body})
    return events


# ---------------------------------------------------------------- inject

def post_batches(cloud, events):
    """Ship events in size-capped batches; returns list of per-event errors."""
    errors, batch, batch_bytes = [], [], 0
    batches = []
    for ev in events:
        sz = len(json.dumps(ev))
        if batch and (batch_bytes + sz > MAX_BATCH_BYTES or len(batch) >= MAX_BATCH_EVENTS):
            batches.append(batch)
            batch, batch_bytes = [], 0
        batch.append(ev)
        batch_bytes += sz
    if batch:
        batches.append(batch)

    for i, b in enumerate(batches, 1):
        status, resp = api(cloud, "POST", "/api/public/ingestion", body={"batch": b})
        errs = resp.get("errors", [])
        print(f"  batch {i}/{len(batches)}: {len(b)} events -> HTTP {status}, "
              f"{len(resp.get('successes', []))} ok, {len(errs)} errors")
        for err in errs:
            ev = next((e for e in b if e["id"] == err.get("id")), None)
            errors.append((ev, err))
    return errors


def retry_tool_as_span(cloud, errors):
    """Belt-and-suspenders: resend any observation rejected over its type as SPAN."""
    retry, retried_ids = [], set()
    for ev, err in errors:
        if ev and ev["type"] == "observation-create" and ev["body"].get("type") not in (
                "SPAN", "GENERATION", "EVENT"):
            body = dict(ev["body"])
            md = dict(body.get("metadata") or {})
            md["original_observation_type"] = body["type"]
            body["type"], body["metadata"] = "SPAN", md
            retried_ids.add(ev["id"])
            retry.append({"id": event_id("obs-span", body["id"]),
                          "type": "observation-create",
                          "timestamp": datetime.now(timezone.utc).isoformat(),
                          "body": body})
    if not retry:
        return errors
    print(f"  retrying {len(retry)} rejected observation(s) as SPAN ...")
    remaining = post_batches(cloud, retry)
    return [e for e in errors if not (e[0] and e[0]["id"] in retried_ids)] + remaining


# ---------------------------------------------------------------- verify

def verify(cloud, traces, timeout_s=90):
    """Ingestion is async on cloud; poll until every trace id is queryable."""
    expected = {t["id"]: len(t.get("observations", [])) for t in traces}
    deadline = time.time() + timeout_s
    pending = set(expected)
    while pending and time.time() < deadline:
        for tid in sorted(pending):
            try:
                _, detail = api(cloud, "GET", f"/api/public/traces/{tid}", retries=3)
                if len(detail.get("observations", [])) >= expected[tid]:
                    pending.discard(tid)
            except RuntimeError:
                pass
            time.sleep(2)  # cloud read API rate limit is tight on the Hobby tier
        if pending:
            print(f"  waiting on {len(pending)} trace(s) to appear in cloud ...")
            time.sleep(5)
    return pending


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cwd", default=WORKSPACE_DEFAULT,
                    help="workspace path used to select sessions (metadata.cwd)")
    ap.add_argument("--lf-env", default=os.path.normpath(LF_ENV_DEFAULT),
                    help="path to the cloud credentials env file")
    ap.add_argument("--public", action="store_true",
                    help="mark imported traces public (share links work immediately)")
    ap.add_argument("--export-dir", default=default_export_dir(),
                    help="where raw (redacted) export snapshots are written")
    ap.add_argument("--dry-run", action="store_true",
                    help="export + transform + save to disk, but do not push to cloud")
    args = ap.parse_args()

    local = load_local_config()
    cloud = load_cloud_config(args.lf_env)
    if local["url"] == cloud["url"]:
        sys.exit("error: local and cloud base URLs are identical — refusing to run")
    print(f"local : {local['url']}  (key {local['pk'][:12]}...)")
    print(f"cloud : {cloud['url']}  (key {cloud['pk'][:12]}...)")

    print("\n[1/4] extracting traces from local container ...")
    traces, skipped = fetch_workspace_traces(local, args.cwd)
    if skipped:
        print("  skipped sessions from other workspaces:")
        for sid, c in skipped.items():
            print(f"    {sid}  cwd={c}")
    if not traces:
        sys.exit(f"no traces found for cwd={args.cwd}")
    sessions = sorted({t.get("sessionId") for t in traces if t.get("sessionId")})
    print(f"  selected {len(traces)} traces across {len(sessions)} sessions")

    print("\n[1b/4] scrubbing secrets before anything touches disk or cloud ...")
    traces = redact_traces(traces)

    os.makedirs(args.export_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    export_path = os.path.join(args.export_dir, f"export-{stamp}.json")
    with open(export_path, "w") as f:
        json.dump(traces, f)
    print(f"  raw export saved: {export_path} ({os.path.getsize(export_path):,} bytes)")

    print("\n[2/4] transforming to ingestion events ...")
    events = build_events(traces, args.public)
    print(f"  {len(events)} events "
          f"({sum(1 for e in events if e['type'] == 'trace-create')} traces, "
          f"{sum(1 for e in events if e['type'] == 'observation-create')} observations, "
          f"{sum(1 for e in events if e['type'] == 'score-create')} scores)")

    if args.dry_run:
        print("\n--dry-run: stopping before cloud ingestion.")
        return

    print("\n[3/4] injecting into Langfuse Cloud ...")
    errors = post_batches(cloud, events)
    if errors:
        errors = retry_tool_as_span(cloud, errors)
    for ev, err in errors:
        print(f"  UNRESOLVED: {err.get('status')} {err.get('message')} "
              f"(event {err.get('id')}): {str(err.get('error'))[:200]}")

    print("\n[4/4] verifying cloud ingestion ...")
    missing = verify(cloud, traces)
    _, projects = api(cloud, "GET", "/api/public/projects")
    pid = projects["data"][0]["id"]
    if missing:
        print(f"  WARNING: {len(missing)} trace(s) not fully visible yet: {sorted(missing)}")
    else:
        print(f"  all {len(traces)} traces verified in cloud with full observation counts")
    print("\nsessions imported:")
    for sid in sessions:
        print(f"  {cloud['url']}/project/{pid}/sessions/{sid}")
    print("\nTo share: open a trace in the cloud UI and use 'Share' -> public link"
          + (" (already marked public)." if args.public else "."))


if __name__ == "__main__":
    main()
