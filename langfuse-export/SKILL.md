---
name: langfuse-export
description: Export Claude Code sessions from the local Langfuse container to Langfuse Cloud, with a mandatory security audit and secret-redaction pass. Use when asked to sync/migrate/upload Langfuse traces or sessions to the cloud, audit trace exports for secrets, or ingest a trace batch file produced by another Claude Code instance.
---

# Langfuse export: local container → Langfuse Cloud

Langfuse has no native export; this skill does it via the REST API:
extract (`GET /api/public/traces` + per-trace detail) → **redact** → inject
(`POST /api/public/ingestion`) → verify (poll observation counts). Both scripts
live in this skill directory and are stdlib-only (no pip installs).

## Credentials — never mix the two sides

| Side  | Base URL | Keys |
|-------|----------|------|
| local | `$LANGFUSE_BASE_URL` / `$LANGFUSE_HOST` (fallback: plugin options in `~/.claude/settings.json`) | pk from `settings.json` → `pluginConfigs["langfuse-observability@langfuse-observability"].options`; sk from `~/.claude/.credentials.json` → `pluginSecrets` |
| cloud | `lf-env` file in the project root (override path: `$LANGFUSE_CLOUD_ENV_FILE` or `--lf-env`) | `LANGFUSE_PUBLIC_KEY` / `LANGFUSE_SECRET_KEY` in that file |

**NEVER `cat`/`echo` lf-env or any credential file** — the tool output lands in
the session transcript, which the observability plugin traces into Langfuse
(this exact mistake once put the cloud secret key into a local trace). Parse
fields programmatically. The migrate script's redaction pass is the safety net,
not a license.

## Commands

```bash
# golden path: always dry-run first, from the project root
python3 <skill-dir>/migrate_sessions.py --dry-run
python3 <skill-dir>/migrate_sessions.py            # real run
#   --cwd DIR         which workspace's sessions to select (default: $PWD;
#                     matches trace metadata.cwd stamped by the plugin)
#   --public          mark traces public so share links work immediately
#   --export-dir DIR  where redacted export snapshots go (default:
#                     ./langfuse-migration/exports if present, else
#                     ~/.claude/langfuse-exports)

# standalone audit of any export/batch file (also runs newest export if no arg)
python3 <skill-dir>/audit_secrets.py [file.json ...]
```

`<skill-dir>` is the directory containing this SKILL.md (e.g.
`~/.claude/skills/langfuse-export` or a project's
`.claude/skills/langfuse-export`).

The migrate script is idempotent: deterministic event IDs dedupe server-side,
so re-running syncs new sessions without duplicating old ones.

## Procedure

1. **Dry-run.** Review the `[1b/4] scrubbing` lines (what got redacted) and the
   skipped-sessions list (other workspaces' cwd values). Redaction masks known
   secret values and token patterns; public keys and base URLs are left alone
   deliberately.
2. **Audit the export** with `audit_secrets.py`. Aggregate hits by unique value
   before reporting — the OTel exporter stamps the local *public* key into every
   observation's metadata (inert, high count, ignore). Entropy hits near the
   word "token" are usually Anthropic usage-stat field names
   (`ephemeral_5m_input_tokens`); always pull surrounding context before
   calling something a finding. Report findings and let the user decide
   handling (leave / scrub+reupload / delete / rotate).
3. **Real run.** It verifies observation counts per trace at the end; ingestion
   is async, so counts can lag ~1–2 min.
4. **Session names:** Langfuse sessions have no name field. Claude Code session
   names live in transcript `custom-title` entries
   (`~/.claude/projects/<proj>/<session>.jsonl`); unnamed short sessions have
   none. Record names in the project's `langfuse-migration/sessions.json`
   (sorted oldest→newest: name, sessionId, createdAt, traceCount, cloudUrl).

## Ingesting a ready-made batch file (e.g. from Cloud Claude Code)

Files shaped `{"batch": [...], "metadata": {...}}` are already ingestion
events. Audit first (normalize: group observation bodies under their traces so
the scanner's locator works), run the redaction pass from
`migrate_sessions.build_redactor()`, then POST in chunks. Rules learned the
hard way:

- **Envelope `timestamp` must be a non-null string** on every event. A 400 with
  `path: ["timestamp"]` means the ENVELOPE field, not the body — read per-event
  errors carefully before theorizing. Backfill a missing trace-create timestamp
  from the earliest child observation startTime.
- **Never remap trace IDs.** Arbitrary strings (`uuid`, `agent-...`) are
  accepted. A needless remap once created a duplicate trace; deleting that
  duplicate tombstoned the observations that shared IDs with it (observations
  upsert by ID project-wide). Resurrection = re-ingest with **fresh envelope
  IDs** and current envelope timestamps.
- **Bundle each trace-create WITH its observations in the same batch** (repeat
  the trace-create at the head of every chunk). The cloud's newer
  events-table backend stamps `session_id` onto rows at ingest; separated
  trace/observation arrival can leave a session invisible in the Sessions LIST
  even though every trace URL works. (Sessions list may also lag processing;
  individual trace/session URLs are the ground truth.)
- Retries of failed/edited events need fresh envelope IDs, or server-side
  dedup silently ignores them.

## API quirks (cloud, us.cloud.langfuse.com)

- `observation-create` accepts only `SPAN`/`GENERATION`/`EVENT`; local v3 emits
  `TOOL` → convert to SPAN with `original_observation_type` in metadata
  (migrate script does this automatically).
- Ingestion request cap ~3.5MB; scripts chunk at 3MB / 150 events.
- Read API rate-limits hard on the Hobby tier: pace GETs ~2s apart, honor
  `Retry-After` on 429; per-trace verification of N traces takes ~2N seconds.
- Sessions UI list filters by session start time within the selected window;
  detail pages query by ID with no time filter — "URL works but list is empty"
  is usually the filter or list-backend lag, not data loss. Check
  `GET /api/public/sessions` and the Metrics API
  (`GET /api/public/metrics?query={"view":"traces","dimensions":[{"field":"sessionId"}],...}`)
  before assuming loss.
- Trace deletion: `DELETE /api/public/traces/{id}` (see tombstone warning
  above before using it).
- Reconstructed-from-transcript exports have `generation.input = null` — Claude
  Code never persists per-call LLM request bodies. Upstream limitation, not a
  transit bug; the plugin-captured local traces approximate input with the
  turn's user message instead.

## Verification standard

Done means: every trace's cloud observation count ≥ the export's count, session
linkage (`sessionId`) and names spot-checked, and any traces touched by
retries/deletes re-verified individually. Poll with backoff; never declare
success from a 207 alone — 207s can hide per-event errors, and even fully-OK
batches can be dropped downstream (tombstones). Trust only read-back counts.
