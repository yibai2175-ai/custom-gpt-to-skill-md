# custom-gpt-to-skill-md

[![CI](https://github.com/yibai2175-ai/custom-gpt-to-skill-md/actions/workflows/ci.yml/badge.svg)](https://github.com/yibai2175-ai/custom-gpt-to-skill-md/actions/workflows/ci.yml)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Node >= 22](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-emerald.svg)](./package.json)
[![MCP OAuth 2.1](https://img.shields.io/badge/MCP-RFC%209728%20%2B%20PKCE%20S256-38bdf8.svg)](https://github.com/yibai2175-ai/mcp-oauth21-starter)

**Zero-dependency Node 22 CLI** that converts retired **ChatGPT Custom GPT JSON exports** (including nested `gizmo` dumps), **Markdown prompts**, and **Gemini Gem instruction dumps** into portable, version-controlled agent configs:

- **`SKILL.md`** — Clean YAML frontmatter + portable MCP tool mappings + migration audit table
- **`CLAUDE.md`** — Ready-to-drop Claude Code project instructions & guardrails
- **`.cursor/rules/<slug>.mdc`** — Scoped Cursor rule file with MDC frontmatter
- **`.mcp.json`** — Canonical Streamable HTTP `/mcp` server config with OAuth 2.1 / RFC 9728 scope metadata

> **Prefer zero-install in your browser?** Try the free client-side [Custom GPT & Gemini Gem to SKILL.md Converter (EN)](https://yibai2175-ai.github.io/tools/skill-md-converter/) · [JP (`/jp/tools/skill-md-converter/`)](https://yibai2175-ai.github.io/jp/tools/skill-md-converter/) — zero backend, zero uploads, instant diff & download.

---

## Visual Preview & Case Study

![Converting Retired Custom GPTs and Gemini Gems into Portable SKILL.md Files](https://yibai2175-ai.github.io/assets/devto/fig_5333162.png)

> **See how these checks ship in production:** [48h Stripe Custom GPT to OAuth 2.1 MCP Migration Case Study](https://yibai2175-ai.github.io/case-studies/stripe-gpt-to-mcp-48h/)

---

## Why This Exists

Proprietary Custom GPT portals and Gemini Gems lock prompts, tool references, and static API keys inside single-vendor UIs. When you migrate to **Claude Code**, **Cursor**, **VS Code**, or **Codex** over **Remote MCP**, raw prompt pastes break immediately on:

- OpenAI-only tool tokens (`code_interpreter`, `dalle`, `browse_web`, `file_search`, `my_files`)
- Retired links (`chatgpt.com/g/...`, `gemini.google.com/gem/...`)
- Google Drive / Workspace extension lock-ins (`@Google Drive`, `Google Workspace extension`, `docs.google.com/...`)
- Shared static credentials (`X-API-Key`, legacy `GPT Actions` auth, or leaked API keys / Bearer tokens)

`custom-gpt-to-skill-md` **audits, flags, masks, and rewrites** these lock-ins deterministically using Node 22 built-ins only — **no npm install, no network calls, no telemetry**.

---

## Quick Start

Requires **Node.js >= 22**.

```bash
git clone https://github.com/yibai2175-ai/custom-gpt-to-skill-md.git
cd custom-gpt-to-skill-md

# Run built-in self-test + full fixture suite
node bin/gpt-to-skill.mjs --self-test
node test/selftest.mjs

# Convert a Custom GPT JSON export into all 4 portable files
node bin/gpt-to-skill.mjs examples/stripe-custom-gpt.json --out-dir ./migrated/stripe

# Emit a GitHub PR-comment migration summary with shields.io badge
node bin/gpt-to-skill.mjs examples/stripe-custom-gpt.json --markdown

# Convert a Gemini Gem Markdown dump to SKILL.md on stdout
node bin/gpt-to-skill.mjs examples/gemini-gem-research-sop.md --format skill

# Convert a nested OpenAI gizmo JSON export to Cursor rule + JSON audit report
node bin/gpt-to-skill.mjs examples/support-ops-gpt.json --format cursor --json

# Pipe directly from stdin
cat prompt.md | node bin/gpt-to-skill.mjs - --name "Ops Assistant" --mcp-url https://ops.example.com
```

### Verbatim `--markdown` Output (`examples/stripe-custom-gpt.json`)

```markdown
## Skill Migration Summary — `Stripe Billing Ops Assistant` (`NEEDS_REVIEW`, 80/100)

![Migration Readiness: NEEDS_REVIEW 80/100](https://img.shields.io/badge/Skill%20Migration-NEEDS_REVIEW%2080%2F100-yellow)

| Field | Value |
| :--- | :--- |
| **Source Platform** | ChatGPT Custom GPT (JSON) (`custom-gpt-json`) |
| **Target Slug** | `stripe-billing-ops` |
| **Declared Tools / Actions** | 3 declared tool(s), 2 action(s) |
| **Portable MCP Tools** | 5 mapped tool(s) |
| **Target Endpoint** | `https://billing-mcp.example.com/mcp` (Streamable HTTP) |
| **OAuth 2.1 Readiness** | UPGRADE_REQUIRED — legacy static API key / GPT Actions auth flagged; enable OAuth 2.1 Bearer (RFC 9728 + PKCE S256) |
| **Declared Scopes** | `mcp:read`, `billing:invoices`, `billing:customers` |
| **Findings** | 12 total (6 replaced, 2 stripped, 4 flagged, 0 redacted) |
| **Generated Artifacts** | `SKILL.md`, `CLAUDE.md`, `.cursor/rules/stripe-billing-ops.mdc`, `.mcp.json` |

### Risk Flags & Remediation

| Severity | Category | Rule | Line | Detected | Replacement | Status |
| :---: | :--- | :--- | :---: | :--- | :--- | :---: |
| `REPLACED` | `token` | `code_interpreter` | L3 | `code_interpreter` | `mcp_sandbox_exec` | REPLACED |
| `REPLACED` | `token` | `dalle` | L4 | `dalle` | `mcp_image_generate` | REPLACED |
| `REPLACED` | `token` | `browse_web` | L5 | `browse_web` | `mcp_web_fetch` | REPLACED |
| `STRIPPED` | `url` | `chatgpt_url` | L6 | `retired Custom GPT link (removed)` | `[removed retired Custom GPT URL]` | STRIPPED |
| `FLAGGED` | `auth` | `static_api_key` | L7 | `X-API-Key` | `OAuth 2.1 Bearer (RFC 9728 + PKCE S256)` | FLAGGED |
| `FLAGGED` | `auth` | `static_api_key` | L7 | `GPT Actions` | `OAuth 2.1 Bearer (RFC 9728 + PKCE S256)` | FLAGGED |
| `STRIPPED` | `url` | `chatgpt_url` | L10 | `retired Custom GPT link (removed)` | `[removed retired Custom GPT URL]` | STRIPPED |
| `REPLACED` | `token` | `code_interpreter` | L11 | `code_interpreter` | `mcp_sandbox_exec` | REPLACED |
| `REPLACED` | `token` | `dalle` | L12 | `dalle` | `mcp_image_generate` | REPLACED |
| `REPLACED` | `token` | `browse_web` | L13 | `browse_web` | `mcp_web_fetch` | REPLACED |
| `FLAGGED` | `auth` | `static_api_key` | L14 | `X-API-Key` | `OAuth 2.1 Bearer (RFC 9728 + PKCE S256)` | FLAGGED |
| `FLAGGED` | `auth` | `static_api_key` | L15 | `X-API-Key` | `OAuth 2.1 Bearer (RFC 9728 + PKCE S256)` | FLAGGED |

### Compression Survival Advisories

| Status | Severity | Advisory ID | Cutoff | Buried | First Hit | Message |
| :---: | :---: | :--- | :---: | :---: | :---: | :--- |
| `WARN` | `medium` | `BURIED_NORMATIVE_CONSTRAINT` | char 180 | 2 | char 565 (82%) | System prompt (691 chars) buries 2 normative/safety clause(s) (read-only, never) past char 180 (first at char 565, 82%), risking truncation or loss when ported to SKILL.md or agent tool descriptions. |

_Generated by [custom-gpt-to-skill-md](https://github.com/yibai2175-ai/custom-gpt-to-skill-md) v1.0.0 by Yibai Studio / ActionBridge Labs · Browser converter: [EN](https://yibai2175-ai.github.io/tools/skill-md-converter/) / [JP](https://yibai2175-ai.github.io/jp/tools/skill-md-converter/)._
```

---

## CLI Reference

```text
gpt-to-skill <input-file | -> [options]
```

| Flag | Description |
| :--- | :--- |
| `-i, --input <path>` | Input file path (`.json` or `.md`), or `-` for stdin |
| `-f, --format <fmt>` | Output format: `all` \| `skill` \| `claude` \| `cursor` \| `mcp` (default: `all`) |
| `-o, --out-dir <dir>` | Write generated files to directory (creates `.cursor/rules/` automatically) |
| `--json` | Emit structured JSON report (`meta`, `summary`, `findings`, `advisories`, `compressionRisk`, `advisoryChecks`, `advisorySummary`, `advisoryWarnings`, `files`) to stdout |
| `--markdown` | Emit GitHub PR-comment migration summary (shields.io badge, source platform, tools/actions count, OAuth 2.1 readiness, risk flags table, conditional `### Compression Survival Advisories` & `### SSRF & Metadata Target Advisories`) |
| `--name <title>` | Override skill display name |
| `--slug <slug>` | Override output slug (used for `.cursor/rules/<slug>.mdc` and `mcpServers` key) |
| `--mcp-url <url>` | Override target Streamable HTTP MCP endpoint (normalized to canonical `/mcp`) |
| `--scopes <csv>` | Comma-separated OAuth 2.1 scopes (default: `mcp:read`) |
| `--keep-tokens` | Flag vendor-locked tokens and Workspace references without rewriting them |
| `--keep-urls` | Flag retired ChatGPT/Gemini URLs without stripping them |
| `--self-test` | Run built-in zero-filesystem verification checks and exit |
| `-v, --version` | Print version and exit |
| `-h, --help` | Show CLI help and exit |

---

## Vendor Lock-In & Secret Detection Rules

| Rule ID | Detects | Action | Portable Replacement |
| :--- | :--- | :--- | :--- |
| `static_secret_token` | `sk_live_...`, `sk_test_...`, `sk-...`, `AIza...`, `ghp_...`, `AKIA...`, hardcoded `Bearer <token>` | `REDACTED` | `[REDACTED_STATIC_SECRET]` (masked length in audit reports) |
| `code_interpreter` | `code_interpreter` | `REPLACED` | `mcp_sandbox_exec` |
| `dalle` | `dalle`, `DALL-E`, `dall-e-3` | `REPLACED` | `mcp_image_generate` |
| `browse_web` | `browse_web`, `web_browsing`, `web_search_tool` | `REPLACED` | `mcp_web_fetch` |
| `file_search` | `file_search`, `my_files`, `vector_store_id` | `REPLACED` | `mcp_knowledge_search` |
| `chatgpt_url` | `chatgpt.com/g/...`, `chat.openai.com/g/...` | `STRIPPED` | `[removed retired Custom GPT URL]` |
| `gemini_url` | `gemini.google.com/gem...` | `STRIPPED` | `[removed retired Gemini Gem URL]` |
| `drive_url` | `drive.google.com/...`, `docs.google.com/...` | `FLAGGED` | `https://mcp.example.com/resources/doc` |
| `workspace_ext` | `@Google Drive`, `Google Workspace extension`, `Google Docs/Sheets/Slides/Gmail/Calendar` | `FLAGGED` | `portable MCP resource provider` |
| `static_api_key` | `X-API-Key`, `GPT Actions`, `x-api-token` | `FLAGGED` | `OAuth 2.1 Bearer (RFC 9728 + PKCE S256)` |

### Additive Compression-Survival Advisory (`BURIED_NORMATIVE_CONSTRAINT`)

Alongside the 10 rewrite/audit rules above (without changing `portabilityScore`, `status`, or generated artifact files), `convert()` evaluates long source prompts (`length >= 320` chars) for normative/safety clauses buried past `buryCutoff = Math.min(180, Math.max(160, Math.floor(length * 0.4)))`.

| Advisory ID | Severity | Scope | What It Detects |
| :--- | :---: | :---: | :--- |
| `BURIED_NORMATIVE_CONSTRAINT` | `medium` | `instructions` | System prompts (`>= 320` chars) that place safety directives (`must`, `must not`, `always`, `required`, `never`, `do not`, `forbidden`, `irreversible`, `requires explicit user approval`, `read-only`, `rate-limit`, `destructive`, etc.) past char `160–180`, risking truncation or loss when ported to `SKILL.md` or agent tool descriptions. Matches `SECURITY_NORMATIVE_CLAUSE_RE` parity with [`mcp-security-audit`](https://github.com/yibai2175-ai/mcp-security-audit) (`896c38f`) and `actionbridge-mcp`. |

- **JSON output:** Exposed additively on `advisories` and `compressionRisk` (`{ flagged, buryCutoff, promptLength, totalNormativeClauses, buriedClauses }`).
- **Markdown output:** Renders a conditional `### Compression Survival Advisories` section only when `advisories` is non-empty (concise `< 320`-char prompts and front-loaded `< 160`-char safety rules emit `0` advisories).

### Additive SSRF & Metadata Target Advisory (`SSRF_METADATA_TARGET`)

Matching [`actionbridge-mcp`](https://github.com/yibai2175-ai/actionbridge-mcp) `convertPromptToSkillMd` SSRF parity, `convert()` inspects explicit `mcpUrl` values and URLs/IP literals embedded in prompt text and JSON exports (including `instructions`, `actions`, `knowledge`, and custom string fields) without altering `SKILL.md`, `CLAUDE.md`, `.cursor/rules/<slug>.mdc`, `.mcp.json`, `portabilityScore`, `status`, or CLI exit codes.

| Advisory ID | Severity | Scope | What It Detects |
| :--- | :---: | :---: | :--- |
| `SSRF_METADATA_TARGET` | `warning` | `urls` | IMDS / link-local (`169.254.0.0/16`), cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`, `instance-data`, `instance-data.ec2.internal`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:0:0/96`, dotted & hex), NAT64 (`64:ff9b::/96`), IPv6 ULA (`fc00::/7`), IPv6 link-local (`fe80::/10`, incl. zone IDs), unspecified (`0.0.0.0/8`, `::`), non-standard loopback (`127.0.0.2`), and obfuscated decimal/hex/octal IPv4. Spares public hosts (including public IPv4 inside `::ffff:` / `64:ff9b::`) and explicit dev loopback (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`). |

- **JSON output:** Exposed additively on `advisoryChecks`, `advisorySummary` (`{ total, passed, failed, skipped, warnings, ssrfStatus, inspectedCount, blockedCount }`), and `advisoryWarnings`. Status is `SKIP` when no explicit `mcpUrl` or embedded URLs are present, `PASS` when inspected URLs are safe, and `FAIL` when blocked targets are found.
- **Markdown output:** Renders a conditional `### SSRF & Metadata Target Advisories` table only when `advisoryWarnings` is non-empty.
- **`--out-dir` output:** Prints a single non-scoring `SSRF Advisory: FAIL (...)` notice only when blocked targets are detected.

---

## Included Before / After Fixtures

Inspect real inputs alongside their generated outputs right in [`examples/`](./examples):

| Fixture (Before) | Source Format | Generated Artifacts (After) | Audit Summary |
| :--- | :--- | :--- | :--- |
| [`examples/stripe-custom-gpt.json`](./examples/stripe-custom-gpt.json) | Custom GPT JSON + Actions | [`examples/expected/stripe-billing-ops/`](./examples/expected/stripe-billing-ops/) | 12 findings · 6 replaced · 2 stripped · 4 flagged (`80/100`) |
| [`examples/gemini-gem-research-sop.md`](./examples/gemini-gem-research-sop.md) | Gemini Gem Markdown + Frontmatter | [`examples/expected/gemini-gem-research-sop/`](./examples/expected/gemini-gem-research-sop/) | 10 findings · 3 replaced · 2 stripped · 5 flagged (`75/100`) |
| [`examples/support-ops-gpt.json`](./examples/support-ops-gpt.json) | Nested OpenAI `gizmo` JSON | [`examples/expected/support-ops-triage-gpt/`](./examples/expected/support-ops-triage-gpt/) | 12 findings · 6 replaced · 2 stripped · 4 flagged (`80/100`) |

---

## Programmatic ESM API

```js
import { convert, selectFormatFiles, runSelfTest } from "custom-gpt-to-skill-md";

const result = convert(rawPromptOrJson, {
  sourceFile: "billing-gpt.json",
  mcpUrl: "https://billing-mcp.example.com",
  scopes: ["mcp:read", "billing:invoices"]
});

console.log(result.summary);          // { totalFindings, replacedCount, strippedCount, flaggedCount, redactedCount, portabilityScore, status }
console.log(result.compressionRisk);  // { flagged, buryCutoff, promptLength, totalNormativeClauses, buriedClauses }
console.log(result.advisories);       // [] or [{ id: "BURIED_NORMATIVE_CONSTRAINT", severity: "medium", status: "WARN", ... }]
console.log(result.advisorySummary);  // { total: 1, passed, failed, skipped, warnings, ssrfStatus, inspectedCount, blockedCount }
console.log(result.advisoryChecks);   // [{ id: "SSRF_METADATA_TARGET", status: "PASS" | "FAIL" | "SKIP", findings, evidence, ... }]
console.log(result.advisoryWarnings); // [] or failed SSRF advisory checks
console.log(result.files["SKILL.md"]);
console.log(result.files[".mcp.json"]);

// Filter to a single target artifact:
const cursorOnly = selectFormatFiles(result.files, "cursor", result.cursorRulePath);
```

---

## Verification

```bash
npm run check      # node --check on lib/, bin/, and test/
npm test           # 33 unit + fixture + secret-redaction + compression-survival + SSRF parity + markdown + CLI checks
npm run self-test  # Built-in zero-filesystem self-test (5/5 checks)
```

---

## Ship the Full Remote MCP Stack (ActionBridge Labs)

Converting your prompt is step one. Next, back your `SKILL.md` with a **production OAuth 2.1 + RFC 9728 Streamable HTTP MCP server** and verify compliance before rollout.

### Free Open-Source Tools
- **[Skill.md Browser Converter](https://yibai2175-ai.github.io/tools/skill-md-converter/)** — Zero-backend web UI for instant prompt conversion & diffing
- **[`actionbridge-mcp`](https://github.com/yibai2175-ai/actionbridge-mcp)** — Live `v2.2.0` reference toolkit (`22` live read-only `/mcp` tools, `44` presets + 1-click Markdown Audit Report + shareable `?tool=&preset=&autorun=1` deep links, `5,883` tok / `95/100 PASS` / `BURIED_NORMATIVE_CONSTRAINT`, `30/30` EN/JP browser tools / `60` pages, 24-model `/lab v6.5`, [Glama MCP Connector (`TDQS 4.2/5.0`)](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp)) for migrating Custom GPT Actions & Gemini Gems to OAuth 2.1 Remote MCP servers ([Live Linter](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app))
- **[`mcp-security-audit`](https://github.com/yibai2175-ai/mcp-security-audit)** — Zero-dependency Node 22 CLI, ESM library & GitHub Action auditing `.mcp.json` and `tools/list` against 10 core security checks plus additive `BURIED_NORMATIVE_CONSTRAINT` advisory parity
- **[`mcp-rfc9728-probe`](https://github.com/yibai2175-ai/mcp-rfc9728-probe)** — Zero-dependency CLI & GitHub Action probing RFC 9728, `401 WWW-Authenticate`, PKCE `S256`, Streamable HTTP, plus additive `HTTPS_DOWNGRADE_REDIRECT` and `BROWSER_ORIGIN_BLOCKED` advisory checks
- **[`mcp-oauth21-starter`](https://github.com/yibai2175-ai/mcp-oauth21-starter)** — Minimal dual-runtime (Node 22 + Cloudflare Worker) OAuth 2.1 MCP server template

### Production Kits & Done-For-You Migration
| Option | What You Get | Link |
| :--- | :--- | :--- |
| **Pack 06 `v6.0` — 22 Production MCP Templates (66 Guarded Tools)** | Dual-runtime Node 22 + Cloudflare Worker servers (incl. Stripe, Slack, HubSpot, Notion, Linear, GitHub, Postgres, Sheets, Airtable, Jira, Zendesk, Supabase & more) with RFC 9728 + PKCE `S256` + `dry_run: true` guards | [**Get Pack 06 v6.0 — \$19 w/ `MCP19`**](https://yibai4.gumroad.com/l/wzhtph) (regular \$29) |
| **All-Access Bundle v5.0 (Packs 01-06)** | Complete STEM + MCP + OAuth 2.1 bundle across Packs 01–06 (`67% OFF`, reg. `\$59`) | [**Get All-Access Bundle v5.0 — \$45 w/ `BUNDLE45`**](https://yibai4.gumroad.com/l/hrtmnw) (`\$135 → \$45`, reg. `\$59`) |
| **ActionBridge All-Access Migration Pass** | One-time developer toolkit access across templates, checklists, and updates *(Hosted Remote MCP Pro: Pending billing confirmation — use this \$29 one-time Pass instead)* | [**Get the \$29 Pass**](https://yibai4.gumroad.com/l/axmezq) |
| **48-Hour Custom GPT / Gem → MCP Migration Sprint** | Done-for-you conversion of your legacy GPT Actions / Gemini Gems into a hardened OAuth 2.1 Remote MCP server + `SKILL.md` / `CLAUDE.md` / Cursor bundle + RFC 9728 probe sign-off | [**Book the \$149 Sprint**](https://yibai4.gumroad.com/l/tzjabr) |

---

## Live Playground & 2026 Compliance Benchmark

Test real Streamable HTTP MCP workflows across **`22` live read-only `/mcp` tools (`44` presets + 1-click Markdown Audit Report + shareable `?tool=&preset=&autorun=1` deep links; `5,883` tok / `95/100 PASS`, `BURIED_NORMATIVE_CONSTRAINT`)** and explore **`30/30` EN/JP free browser tools (`60` localized pages, `135` sitemap routes, `60/60` reciprocal `hreflang`)**:

- **Historical 40-Server Snapshot (`2026-12-22`, `28` OAuth / `12` public; expanded to 52 servers — `228/379` PASS, `60.2%` — in the live report):** **`182/286` applicable checks PASS (`63.6%`)** · **`3/40` (`7.5%`) perfect `7/7`** (`ActionBridge MCP`, `WorkOS`, `Firecrawl`) · **`34/40` (`85.0%`)** missing `Access-Control-Expose-Headers: Mcp-Session-Id` · **`23/40` (`57.5%`)** failing `OPTIONS` CORS preflight · **`22/40` (`55.0%`)** failing `/mcp/` trailing-slash safety · **`5/28` (`17.9%`)** invalid/missing RFC 9728 Protected Resource Metadata · **`7/14` (`50.0%`)** failing invalid JSON-RPC `-32600` · **`13,206 / 55,767` est. tokens saveable (`23.7%`)** in the 10-public-server token-budget subset (mean guard score `66.2/100`, median `72.0/100`).

| Resource | Link |
| :--- | :--- |
| **Live 22-Tool MCP Playground (`v2.2.0`)** (`44` presets + 1-click Markdown Audit Report + `?tool=&preset=&autorun=1` deep links) | [actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground) · [Dogfood Audit (`5,883` tok / `95/100 PASS`)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tool=audit_mcp_token_budget&preset=dogfood) |
| **Glama MCP Connector (`TDQS 4.2/5.0`)** | [glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp) |
| **52-Server 2026 Compliance Benchmark Report** | [yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/](https://yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/) |
| **Free Browser Tools Hub (`30/30` EN/JP, `60` localized pages, `135` sitemap routes, `60/60` reciprocal `hreflang`)** | [EN](https://yibai2175-ai.github.io/tools/) · [JP](https://yibai2175-ai.github.io/jp/tools/) |
| **Tool #23: RFC 9728 PRM JSON & `WWW-Authenticate` Generator** | [EN](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/) · [JP](https://yibai2175-ai.github.io/jp/tools/rfc9728-prm-json-generator/) |
| **Tool #24: OAuth 2.1 JWT `aud`/`iss`/`scope` & PKCE Inspector** | [EN](https://yibai2175-ai.github.io/tools/mcp-jwt-aud-pkce-inspector/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-jwt-aud-pkce-inspector/) |
| **Tool #25: `stdio` → Streamable HTTP + OAuth 2.1 Migrator** | [EN](https://yibai2175-ai.github.io/tools/mcp-stdio-to-streamable-http-migrator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-stdio-to-streamable-http-migrator/) |
| **Tool #26: `307/308` Redirect, CORS & JSON-RPC Simulator** (`7` scenarios + Caddy, `HTTPS_DOWNGRADE_REDIRECT`, `BROWSER_ORIGIN_BLOCKED`) | [EN](https://yibai2175-ai.github.io/tools/mcp-error-cors-redirect-simulator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-error-cors-redirect-simulator/) |
| **Tool #27: Legacy HTTP+SSE → Streamable HTTP Migrator** | [EN](https://yibai2175-ai.github.io/tools/mcp-sse-to-streamable-http-migrator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-sse-to-streamable-http-migrator/) |
| **Tool #28: OAuth 2.1 Least-Privilege Scope & Step-Up Auth Designer** | [EN](https://yibai2175-ai.github.io/tools/mcp-oauth-scope-matrix-designer/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-oauth-scope-matrix-designer/) |
| **Tool #29: DCR vs CIMD Client Registration Advisor** | [EN](https://yibai2175-ai.github.io/tools/mcp-dcr-cimd-registration-advisor/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-dcr-cimd-registration-advisor/) |
| **Tool #30: MCP Compliance Readiness Scorecard** | [EN](https://yibai2175-ai.github.io/tools/mcp-compliance-readiness-scorecard/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-compliance-readiness-scorecard/) |
| **Pack 06 `v6.0` — Production MCP & OAuth 2.1 Kit (`$19` w/ `MCP19`)** | [yibai4.gumroad.com/l/wzhtph](https://yibai4.gumroad.com/l/wzhtph) |
| **All-Access Bundle v5.0 (Packs 01-06)** (`$135 → $45` w/ `BUNDLE45`, `67% OFF`, reg. `$59`) | [yibai4.gumroad.com/l/hrtmnw](https://yibai4.gumroad.com/l/hrtmnw) |
| **48h Done-For-You MCP Migration Sprint (`$149`)** | [yibai4.gumroad.com/l/tzjabr](https://yibai4.gumroad.com/l/tzjabr) |

---

## License & Contact

MIT License — Copyright (c) 2026 **Yibai Studio / ActionBridge Labs**.  
Questions or sprint inquiries: `yibai2175@gmail.com` · [yibai2175-ai.github.io](https://yibai2175-ai.github.io/) · [github.com/yibai2175-ai](https://github.com/yibai2175-ai)
