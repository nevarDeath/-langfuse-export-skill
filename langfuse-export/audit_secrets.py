#!/usr/bin/env python3
"""Security audit of an exported Langfuse trace dump before/after cloud upload.

Pass 1 — exact match: every real credential resolvable on this machine
         (Langfuse local+cloud key pairs, claude.ai OAuth tokens).
Pass 2 — patterns: known token formats (sk-*, ghp_*, AKIA*, JWTs, private key
         blocks, Authorization headers, connection-string userinfo, etc.).
Pass 3 — context + entropy: long high-entropy strings within 40 chars of a
         secret-ish keyword (key/token/secret/password/credential/bearer).

Usage: audit_secrets.py [export.json ...]   (default: newest exports/export-*.json)
Prints findings with trace/observation location and a REDACTED snippet.
"""

import glob
import json
import math
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

PATTERNS = [
    ("langfuse secret key", r"sk-lf-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"),
    ("langfuse public key", r"pk-lf-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"),
    ("anthropic key/token", r"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("openai-style key", r"sk-(?!lf-|ant-)[A-Za-z0-9_-]{20,}"),
    ("github token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}"),
    ("gitlab token", r"glpat-[A-Za-z0-9_-]{20,}"),
    ("aws access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("slack token", r"xox[bpoas]-[A-Za-z0-9-]{10,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("huggingface token", r"\bhf_[A-Za-z0-9]{30,}\b"),
    ("private key block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"),
    ("authorization header", r"(?i)authorization['\"]?\s*[:=]\s*['\"]?(?:bearer|basic|token)\s+[A-Za-z0-9+/=._-]{16,}"),
    ("url with credentials", r"[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:[^@\s'\"]{4,}@[^\s'\"]+"),
]
CONTEXT_WORDS = r"(?i)(api[_-]?key|secret|token|passwd|password|credential|bearer|private[_-]?key)"
ENTROPY_CANDIDATE = r"[A-Za-z0-9+/_=-]{24,}"

FALSE_POSITIVE_HINTS = (
    "pk-lf-...", "sk-lf-...", "sk-ant-...", "REDACTED", "redacted", "<your-",
    "xxxx", "____",
)


def shannon(s):
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum(n / len(s) * math.log2(n / len(s)) for n in freq.values())


def load_known_secrets():
    """Exact credential values present on this machine (value -> label)."""
    known = {}

    def add(label, val):
        if isinstance(val, str) and len(val) >= 12:
            known[val] = label

    lf_env_candidates = [os.environ.get("LANGFUSE_CLOUD_ENV_FILE"),
                         os.path.join(os.getcwd(), "lf-env"),
                         os.path.join(HERE, "..", "lf-env")]
    for path in lf_env_candidates:
        if not path or not os.path.isfile(path):
            continue
        for line in open(path):
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                add(f"cloud {k.strip()} (lf-env)", v.strip().strip('"').strip("'"))
        break
    try:
        d = json.load(open(os.path.expanduser("~/.claude/.credentials.json")))

        def walk(o, path=""):
            if isinstance(o, dict):
                for k, v in o.items():
                    walk(v, f"{path}/{k}")
            elif isinstance(o, str):
                add(f"credential {path}", o)
        walk(d)
    except OSError:
        pass
    try:
        opts = json.load(open(os.path.expanduser("~/.claude/settings.json")))[
            "pluginConfigs"]["langfuse-observability@langfuse-observability"]["options"]
        add("local LANGFUSE_PUBLIC_KEY", opts.get("LANGFUSE_PUBLIC_KEY"))
    except (OSError, KeyError):
        pass
    return known


def redact(s):
    return s[:10] + "..." + s[-4:] if len(s) > 18 else s[:6] + "..."


def iter_strings(node, path):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from iter_strings(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from iter_strings(v, f"{path}[{i}]")
    elif isinstance(node, str):
        yield path, node


def locate(trace, path):
    """Human-readable location: which trace/observation/field."""
    m = re.match(r"\.observations\[(\d+)\]\.(\w+)", path)
    if m:
        o = trace["observations"][int(m.group(1))]
        return f"obs {o['id']} ({o.get('type')} '{o.get('name')}') field {m.group(2)}"
    return f"trace field {path.lstrip('.')}"


def scan_export(export_path):
    traces = json.load(open(export_path))
    known = load_known_secrets()
    findings = []
    for t in traces:
        tname, tid = t.get("name"), t["id"]
        for path, s in iter_strings(t, ""):
            for secret, label in known.items():
                if secret in s:
                    findings.append(("EXACT", label, redact(secret), tid, tname,
                                     locate(t, path)))
            for label, pat in PATTERNS:
                for m in re.finditer(pat, s):
                    v = m.group(0)
                    if any(h in v for h in FALSE_POSITIVE_HINTS):
                        continue
                    findings.append(("PATTERN", label, redact(v), tid, tname,
                                     locate(t, path)))
            for m in re.finditer(CONTEXT_WORDS, s):
                window = s[m.end():m.end() + 60]
                for c in re.finditer(ENTROPY_CANDIDATE, window):
                    v = c.group(0)
                    if shannon(v) >= 3.8 and not any(h in v for h in FALSE_POSITIVE_HINTS):
                        findings.append(("ENTROPY", f"high-entropy near '{m.group(0)}'",
                                         redact(v), tid, tname, locate(t, path)))
    return traces, findings


def main():
    paths = sys.argv[1:]
    if not paths:
        candidates = (glob.glob(os.path.join(os.getcwd(), "langfuse-migration", "exports", "export-*.json"))
                      + glob.glob(os.path.expanduser("~/.claude/langfuse-exports/export-*.json"))
                      + glob.glob(os.path.join(HERE, "exports", "export-*.json")))
        if not candidates:
            sys.exit("no export files found; pass a path explicitly")
        paths = [max(candidates, key=os.path.getmtime)]
    for p in paths:
        traces, findings = scan_export(p)
        print(f"=== {os.path.basename(p)}: {len(traces)} traces scanned, "
              f"{len(findings)} raw hits ===")
        seen = set()
        for kind, label, snippet, tid, tname, loc in findings:
            key = (kind, label, snippet, tid, loc)
            if key in seen:
                continue
            seen.add(key)
            print(f"[{kind}] {label}: {snippet}\n    in {tname} ({tid})\n    at {loc}")
        if not findings:
            print("clean — no exact, pattern, or entropy hits")


if __name__ == "__main__":
    main()
