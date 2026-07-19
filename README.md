<p align="center">
  <img src="assets/banner.png" alt="langfuse-export — a Claude Code skill: local Langfuse → Langfuse Cloud, audited & redacted" width="100%">
</p>

# langfuse-export — a Claude Code skill

Export your Claude Code sessions from a **self-hosted / local Langfuse** into
**Langfuse Cloud**, with a mandatory security audit and secret-redaction pass —
so you can share your agent sessions via Langfuse's public trace links without
leaking anything.

Langfuse has no native export/import. This skill does it the only way there is:
`GET /api/public/traces` on the local instance → redact → `POST
/api/public/ingestion` on the cloud → verify by reading counts back. Trace,
observation, and session IDs are preserved, so session grouping and
parent/child links survive. Everything is plain-stdlib Python — no pip
installs.

Built for (and battle-tested with) sessions captured by the official
[Langfuse Claude Code plugin](https://github.com/langfuse/Claude-Observability-Plugin);
also ingests ready-made ingestion-batch JSON files exported from other Claude
Code environments.

## What's in the box

- **`langfuse-export/SKILL.md`** — the procedure Claude follows, including a
  catalog of ingestion-API landmines learned the hard way (null envelope
  timestamps, observation-ID tombstones, TOOL→SPAN type mapping, Hobby-tier
  rate limits, sessions-list visibility quirks).
- **`migrate_sessions.py`** — extract → redact → inject → verify. Idempotent:
  deterministic event IDs make re-runs sync-only. Selects sessions by workspace
  (`metadata.cwd`), so multi-project local instances migrate cleanly.
- **`audit_secrets.py`** — standalone scanner: exact-match against credentials
  found on your machine, ~14 token-format patterns, and entropy-near-keyword
  detection. Run it on any export before sharing traces publicly.

## Install

Any one of:

```bash
# skills CLI
npx skills add nevarDeath/-langfuse-export-skill --skill "langfuse-export"

# or manually (user-level)
git clone https://github.com/nevarDeath/-langfuse-export-skill
cp -r ./-langfuse-export-skill/langfuse-export ~/.claude/skills/

# or per-project
cp -r ./-langfuse-export-skill/langfuse-export <your-project>/.claude/skills/
```

Then in a new Claude Code session: `/langfuse-export` (or just ask Claude to
"sync my sessions to Langfuse cloud").

## Setup

1. **Local side** — your local Langfuse base URL is read from
   `$LANGFUSE_BASE_URL` / `$LANGFUSE_HOST`, and API keys are auto-discovered
   from the official Langfuse plugin's config (`~/.claude/settings.json` +
   `~/.claude/.credentials.json`). Override with
   `LOCAL_LANGFUSE_PUBLIC_KEY` / `LOCAL_LANGFUSE_SECRET_KEY` if you're not
   using the plugin.
2. **Cloud side** — put your Langfuse Cloud keys in an `lf-env` file in your
   project root (or point `$LANGFUSE_CLOUD_ENV_FILE` anywhere):

   ```
   LANGFUSE_BASE_URL="https://us.cloud.langfuse.com"
   LANGFUSE_PUBLIC_KEY="pk-lf-..."
   LANGFUSE_SECRET_KEY="sk-lf-..."
   ```

   **Git-ignore this file.** The skill refuses to run if local and cloud URLs
   match, and never mixes the two credential sets.

## Security posture

- A redaction pass runs **before anything touches disk or the cloud**: known
  credential values from your machine plus token-shaped patterns
  (`sk-*`, `ghp_*`, AWS, JWTs, private-key blocks, Authorization headers,
  credentialed URLs) are masked as `[REDACTED:label]`. Public keys and base
  URLs are deliberately left intact.
- The audit script gives you an independent pre-share check with
  trace/observation-level locations for every hit.
- Nothing here can prevent you from pasting secrets into a conversation that
  then gets traced — the SKILL.md teaches Claude to never print credential
  files into tool output for exactly that reason.

## Known limitations

- Traces reconstructed from Claude Code transcripts have
  `generation.input = null`: Claude Code does not persist per-call LLM request
  bodies, so no exporter can recover them. Messages, thinking, tool calls, and
  token usage are complete.
- Langfuse sessions have no name field; the skill records session names (from
  Claude Code's `custom-title` transcript entries) in a `sessions.json` index
  next to your exports.
- The cloud Sessions *list* can lag freshly ingested historical sessions;
  individual trace/session URLs are the ground truth.

## License

MIT
