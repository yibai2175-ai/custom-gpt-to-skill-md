# AGENTS.md — custom-gpt-to-skill-md

Zero-dependency Node 22 ESM CLI and library converting Custom GPT JSON exports, Markdown prompts, and Gemini Gems into portable agent configs.

## 1. Architecture & Key Paths
- `lib/converter.mjs` — deterministic parser, lock-in auditor, credential masker, and emitter for `SKILL.md`, `CLAUDE.md`, `.mdc`, and `.mcp.json`.
- `bin/gpt-to-skill.mjs` — CLI entrypoint (`--self-test`, `--json`, `--markdown`).
- `test/selftest.mjs` — unit and golden-output integration tests.
- `examples/` & `examples/expected/` — sample inputs (`stripe-custom-gpt.json`, `support-ops-gpt.json`, `gemini-gem-research-sop.md`) and expected outputs.
- `.github/workflows/ci.yml` — Node 22 CI workflow.

## 2. Verification Commands
- `npm run check` — syntax-checks `lib/converter.mjs`, `bin/gpt-to-skill.mjs`, and `test/selftest.mjs`.
- `npm test` — runs `node test/selftest.mjs`.
- `npm run self-test` — runs `node bin/gpt-to-skill.mjs --self-test`.
- Offline smoke: `node bin/gpt-to-skill.mjs examples/stripe-custom-gpt.json --json` and `--markdown`.

## 3. Non-Negotiable Invariants
- **Zero dependencies & offline-only**: use Node 22 built-ins only; zero network calls, zero telemetry, zero runtime packages.
- **Determinism & secret masking**: preserve reproducible outputs matching `examples/expected/` and keep static credential redaction intact.
- **No retired subscription copy**: never introduce retired monthly subscription wording in docs, templates, or fixtures.
- **Public OPSEC hygiene**: never commit internal Drive IDs, private emails/drafts, local filesystem paths, real keys, or personal identifying info.
