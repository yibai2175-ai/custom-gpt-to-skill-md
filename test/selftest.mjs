import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  VERSION,
  ADVISORY_CHECKS,
  SECURITY_NORMATIVE_CLAUSE_RE,
  convert,
  detectBuriedNormativeConstraints,
  generateMarkdownSummary,
  normalizeMcpUrl,
  parseScopes,
  runSelfTest,
  selectFormatFiles,
  slugify,
  yamlString
} from "../lib/converter.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const BIN = path.join(ROOT, "bin", "gpt-to-skill.mjs");
const EXAMPLES = path.join(ROOT, "examples");

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    console.log(`[PASS] ${name}`);
    passed += 1;
  } catch (err) {
    console.error(`[FAIL] ${name}: ${err.message}`);
    failed += 1;
  }
}

test("built-in runSelfTest() passes all checks", () => {
  const res = runSelfTest();
  assert.equal(res.passed, res.total);
  assert.ok(res.total >= 5);
});

test("utility helpers normalize slugs, URLs, scopes, and YAML scalars", () => {
  assert.equal(slugify("  Stripe Billing: v2.0! "), "stripe-billing-v2-0");
  assert.equal(slugify(""), "migrated-mcp-skill");
  assert.equal(normalizeMcpUrl("https://api.example.com/", "demo"), "https://api.example.com/mcp");
  assert.equal(normalizeMcpUrl("https://api.example.com/mcp/", "demo"), "https://api.example.com/mcp");
  assert.deepEqual(parseScopes("mcp:read, billing:read, mcp:read, "), ["mcp:read", "billing:read"]);
  assert.deepEqual(parseScopes([]), ["mcp:read"]);
  assert.equal(yamlString('Ops: "v1"\nline2'), '"Ops: \\"v1\\" line2"');
});

test("fixture: stripe-custom-gpt.json converts cleanly with all 4 artifacts", () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, "stripe-custom-gpt.json"), "utf8");
  const res = convert(raw, { sourceFile: "examples/stripe-custom-gpt.json" });

  assert.equal(res.meta.sourceFormat, "custom-gpt-json");
  assert.equal(res.meta.slug, "stripe-billing-ops");
  assert.equal(res.meta.mcpUrl, "https://billing-mcp.example.com/mcp");
  assert.deepEqual(Object.keys(res.files), [
    "SKILL.md",
    "CLAUDE.md",
    ".cursor/rules/stripe-billing-ops.mdc",
    ".mcp.json"
  ]);

  const skill = res.files["SKILL.md"];
  assert.ok(skill.startsWith("---\n"));
  assert.ok(skill.includes("mcp_sandbox_exec"));
  assert.ok(skill.includes("mcp_image_generate"));
  assert.ok(skill.includes("mcp_web_fetch"));
  assert.ok(skill.includes("mcp_lookupinvoice"));
  assert.ok(skill.includes("mcp_proposerefund"));
  assert.ok(skill.includes("OAuth 2.1 Bearer (RFC 9728 + PKCE S256)"));
  assert.ok(!skill.includes("https://chatgpt.com/g/"));

  const mcp = JSON.parse(res.files[".mcp.json"]);
  assert.equal(mcp.mcpServers["stripe-billing-ops"].type, "http");
  assert.equal(mcp.mcpServers["stripe-billing-ops"].url, "https://billing-mcp.example.com/mcp");
  assert.deepEqual(mcp.mcpServers["stripe-billing-ops"].oauth.scopes, [
    "mcp:read",
    "billing:invoices",
    "billing:customers"
  ]);

  assert.ok(res.files["CLAUDE.md"].includes("# CLAUDE.md — Stripe Billing Ops Assistant"));
  assert.ok(res.files[".cursor/rules/stripe-billing-ops.mdc"].includes("alwaysApply: false"));
});

test("fixture: gemini-gem-research-sop.md strips Gem & Workspace lock-ins", () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, "gemini-gem-research-sop.md"), "utf8");
  const res = convert(raw, { sourceFile: "examples/gemini-gem-research-sop.md" });

  assert.equal(res.meta.sourceFormat, "gemini-gem-md");
  assert.equal(res.meta.slug, "gemini-gem-research-sop");
  assert.ok(res.summary.byCategory.workspace >= 2);
  assert.ok(res.summary.byCategory.url >= 1);
  assert.ok(res.summary.byCategory.token >= 3);

  const skill = res.files["SKILL.md"];
  assert.ok(!skill.includes("gemini.google.com/gem"));
  assert.ok(!skill.includes("docs.google.com"));
  assert.ok(!skill.includes("drive.google.com"));
  assert.ok(skill.includes("portable MCP resource provider"));
  assert.ok(skill.includes("mcp_knowledge_search"));
  assert.ok(skill.includes("mcp_web_fetch"));
  assert.ok(skill.includes("mcp_sandbox_exec"));
  assert.equal(res.summary.status, "NEEDS_REVIEW");
});

test("fixture: support-ops-gpt.json handles nested OpenAI gizmo shape", () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, "support-ops-gpt.json"), "utf8");
  const res = convert(raw, { sourceFile: "examples/support-ops-gpt.json" });

  assert.equal(res.meta.sourceFormat, "custom-gpt-json");
  assert.equal(res.meta.name, "Support Ops Triage GPT");
  assert.equal(res.meta.slug, "support-ops-triage-gpt");
  assert.equal(res.meta.actions.length, 2);
  assert.equal(res.meta.knowledge.length, 2);
  assert.equal(res.meta.starters.length, 3);
  assert.ok(!res.files["SKILL.md"].includes("chatgpt.com/g/"));
  assert.ok(!res.files["SKILL.md"].includes("docs.google.com"));
  assert.ok(res.files["SKILL.md"].includes("mcp_searchslaqueue"));
  assert.ok(res.files["SKILL.md"].includes("mcp_draftticketreply"));
});

test("static secret patterns are redacted cleanly across providers", () => {
  // Construct synthetic test tokens dynamically so repo stays 100% secret-free on disk.
  const samples = [
    ["sk", "live", "DUMMYTOKEN000011112222"].join("_"),
    ["sk", "DUMMYOPENAIKEY000011112222"].join("-"),
    ["AIza", "SyDUMMYGOOGLEKEY00001111222233"].join(""),
    ["ghp", "DUMMYGITHUBTOKEN000011112222"].join("_"),
    ["AKIA", "0123456789ABCDEF"].join(""),
    `Bearer ${["eyJhbGciOi", "JFUzI1NiJ9", "dummyPayloadToken12345"].join(".")}`
  ];
  const prompt = samples.map((tok, i) => `Header ${i}: ${tok}`).join("\n");
  const res = convert(prompt, { name: "Secret Audit" });

  assert.equal(res.summary.redactedCount, samples.length);
  assert.equal(res.summary.status, "NEEDS_REVIEW");
  for (const tok of samples) {
    assert.ok(!res.files["SKILL.md"].includes(tok), `Token leaked into SKILL.md: ${tok.slice(0, 8)}`);
    assert.ok(!res.files["CLAUDE.md"].includes(tok), `Token leaked into CLAUDE.md: ${tok.slice(0, 8)}`);
    assert.ok(
      !res.files[".cursor/rules/secret-audit.mdc"].includes(tok),
      `Token leaked into Cursor rule: ${tok.slice(0, 8)}`
    );
  }
});

test("keep-tokens / keep-urls audit mode flags without rewriting", () => {
  const res = convert(
    "Use code_interpreter, dalle, and https://gemini.google.com/gem/keep-me.",
    { stripTokens: false, stripUrls: false }
  );
  assert.ok(res.summary.totalFindings >= 3);
  assert.ok(res.summary.unappliedCount >= 3);
  assert.ok(res.files["SKILL.md"].includes("code_interpreter"));
  assert.ok(res.files["SKILL.md"].includes("gemini.google.com/gem/keep-me"));
});

test("selectFormatFiles validates and filters requested outputs", () => {
  const res = convert("Minimal safe prompt.", { slug: "minimal" });
  assert.deepEqual(Object.keys(selectFormatFiles(res.files, "all", res.cursorRulePath)), [
    "SKILL.md",
    "CLAUDE.md",
    ".cursor/rules/minimal.mdc",
    ".mcp.json"
  ]);
  assert.deepEqual(Object.keys(selectFormatFiles(res.files, "skill", res.cursorRulePath)), ["SKILL.md"]);
  assert.deepEqual(Object.keys(selectFormatFiles(res.files, "claude", res.cursorRulePath)), ["CLAUDE.md"]);
  assert.deepEqual(Object.keys(selectFormatFiles(res.files, "cursor", res.cursorRulePath)), [
    ".cursor/rules/minimal.mdc"
  ]);
  assert.deepEqual(Object.keys(selectFormatFiles(res.files, "mcp", res.cursorRulePath)), [".mcp.json"]);
  assert.throws(() => selectFormatFiles(res.files, "yaml", res.cursorRulePath));
});

test("CLI: --version, --self-test, --format, --json, --out-dir, and stdin", () => {
  const ver = execFileSync(process.execPath, [BIN, "--version"], { encoding: "utf8" }).trim();
  assert.equal(ver, VERSION);

  const st = execFileSync(process.execPath, [BIN, "--self-test", "--json"], { encoding: "utf8" });
  const stJson = JSON.parse(st);
  assert.equal(stJson.passed, stJson.total);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "gpt-to-skill-test-"));
  try {
    const out = execFileSync(
      process.execPath,
      [
        BIN,
        path.join(EXAMPLES, "stripe-custom-gpt.json"),
        "--format",
        "all",
        "--out-dir",
        tmpDir,
        "--json"
      ],
      { encoding: "utf8" }
    );
    const parsed = JSON.parse(out);
    assert.equal(parsed.meta.slug, "stripe-billing-ops");
    assert.ok(fs.existsSync(path.join(tmpDir, "SKILL.md")));
    assert.ok(fs.existsSync(path.join(tmpDir, "CLAUDE.md")));
    assert.ok(fs.existsSync(path.join(tmpDir, ".cursor", "rules", "stripe-billing-ops.mdc")));
    assert.ok(fs.existsSync(path.join(tmpDir, ".mcp.json")));

    const cursorOnly = execFileSync(
      process.execPath,
      [BIN, path.join(EXAMPLES, "gemini-gem-research-sop.md"), "--format", "cursor"],
      { encoding: "utf8" }
    );
    assert.ok(cursorOnly.startsWith("---\ndescription:"));

    const stdinOut = execFileSync(
      process.execPath,
      [BIN, "-", "--format", "skill", "--name", "Stdin Test", "--mcp-url", "https://stdin.example.com"],
      { input: "Run code_interpreter safely.", encoding: "utf8" }
    );
    assert.ok(stdinOut.includes('title: "Stdin Test"'));
    assert.ok(stdinOut.includes("https://stdin.example.com/mcp"));
    assert.ok(stdinOut.includes("mcp_sandbox_exec"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI: rejects invalid JSON, missing files, and unsupported format with non-zero exit", () => {
  assert.throws(() => {
    execFileSync(process.execPath, [BIN, "/nonexistent/file.json"], { stdio: "pipe" });
  });
  assert.throws(() => {
    execFileSync(process.execPath, [BIN, path.join(EXAMPLES, "stripe-custom-gpt.json"), "--format", "nope"], {
      stdio: "pipe"
    });
  });
  assert.throws(() => {
    execFileSync(process.execPath, [BIN, "-"], { input: "{ bad json", stdio: "pipe" });
  });
});

test("generateMarkdownSummary() covers Custom GPT, Gemini Gem, PORTABLE, and redacted secret badges", () => {
  const stripeRaw = fs.readFileSync(path.join(EXAMPLES, "stripe-custom-gpt.json"), "utf8");
  const stripeRes = convert(stripeRaw, { sourceFile: "examples/stripe-custom-gpt.json" });
  const stripeMd = generateMarkdownSummary(stripeRes);
  assert.ok(stripeMd.includes("https://img.shields.io/badge/Skill%20Migration-NEEDS_REVIEW%2080%2F100-yellow"));
  assert.ok(stripeMd.includes("ChatGPT Custom GPT (JSON)"));
  assert.ok(stripeMd.includes("declared tool(s), 2 action(s)"));
  assert.ok(stripeMd.includes("OAuth 2.1 Readiness"));
  assert.ok(stripeMd.includes("UPGRADE_REQUIRED"));
  assert.ok(stripeMd.includes("### Risk Flags & Remediation"));
  assert.ok(stripeMd.includes("/tools/skill-md-converter/"));
  assert.ok(stripeMd.includes("/jp/tools/skill-md-converter/"));

  const gemRaw = fs.readFileSync(path.join(EXAMPLES, "gemini-gem-research-sop.md"), "utf8");
  const gemRes = convert(gemRaw, { sourceFile: "examples/gemini-gem-research-sop.md" });
  const gemMd = generateMarkdownSummary(gemRes);
  assert.ok(gemMd.includes("Gemini Gem (Markdown)"));
  assert.ok(gemMd.includes("workspace_ext"));

  const cleanRes = convert("Summarize release notes concisely.", { name: "Release Summarizer" });
  const cleanMd = generateMarkdownSummary(cleanRes);
  assert.ok(cleanMd.includes("https://img.shields.io/badge/Skill%20Migration-PORTABLE%20100%2F100-brightgreen"));
  assert.ok(cleanMd.includes("READY — no static credentials"));
  assert.ok(cleanMd.includes("No vendor-locked tokens"));

  const syntheticTok = ["sk", "live", "DUMMYTOKEN999988887777"].join("_");
  const secretRes = convert(`Fallback key: ${syntheticTok}`, { name: "Secret Check" });
  const secretMd = generateMarkdownSummary(secretRes);
  assert.ok(secretMd.includes("-red)"));
  assert.ok(secretMd.includes("ACTION_REQUIRED"));
  assert.ok(!secretMd.includes(syntheticTok), "Raw secret must never leak into --markdown summary");
});

test("CLI: --markdown emits PR-comment summary and pairs cleanly with --out-dir", () => {
  const md = execFileSync(
    process.execPath,
    [BIN, path.join(EXAMPLES, "stripe-custom-gpt.json"), "--markdown"],
    { encoding: "utf8" }
  );
  assert.ok(md.startsWith("## Skill Migration Summary — `Stripe Billing Ops Assistant`"));
  assert.ok(md.includes("img.shields.io/badge/Skill%20Migration-"));
  assert.ok(md.includes("| **OAuth 2.1 Readiness** |"));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "gpt-to-skill-md-"));
  try {
    const combined = execFileSync(
      process.execPath,
      [BIN, path.join(EXAMPLES, "gemini-gem-research-sop.md"), "--format", "skill", "--out-dir", tmpDir, "--markdown"],
      { encoding: "utf8" }
    );
    assert.ok(combined.includes("`SKILL.md`"));
    assert.ok(fs.existsSync(path.join(tmpDir, "SKILL.md")));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("BURIED_NORMATIVE_CONSTRAINT passes concise (<320 chars) and front-loaded (<160 chars) prompts", () => {
  assert.deepEqual(
    ADVISORY_CHECKS.map((c) => c.id),
    ["BURIED_NORMATIVE_CONSTRAINT"]
  );
  assert.ok(SECURITY_NORMATIVE_CLAUSE_RE instanceof RegExp);

  // Concise prompt with normative clauses (<320 chars) -> 0 advisories
  const concise = convert(
    "Billing lookup helper. NEVER expose secrets and DO NOT execute refunds; explicit approval is REQUIRED.",
    { name: "Concise Billing" }
  );
  assert.equal(concise.summary.status, "PORTABLE");
  assert.equal(concise.summary.portabilityScore, 100);
  assert.deepEqual(concise.advisories, []);
  assert.equal(concise.compressionRisk.flagged, false);
  assert.equal(concise.compressionRisk.buriedClauses, 0);
  assert.ok(concise.compressionRisk.totalNormativeClauses >= 3);
  assert.ok(!generateMarkdownSummary(concise).includes("### Compression Survival Advisories"));

  // Verbose prompt (>=320 chars) with front-loaded safety rules (<160 chars) -> 0 advisories
  const filler =
    "This assistant prepares structured quarterly summaries, formats Markdown tables, and cites internal release notes for engineering leads. ".repeat(
      4
    );
  const frontLoaded = convert(
    `NEVER overwrite production records; MUST NOT skip validation. ${filler}`,
    { name: "Front Loaded Ops" }
  );
  assert.ok(frontLoaded.compressionRisk.promptLength >= 320);
  assert.equal(frontLoaded.summary.status, "PORTABLE");
  assert.equal(frontLoaded.summary.portabilityScore, 100);
  assert.deepEqual(frontLoaded.advisories, []);
  assert.equal(frontLoaded.compressionRisk.flagged, false);
  assert.equal(frontLoaded.compressionRisk.buriedClauses, 0);
  assert.ok(frontLoaded.compressionRisk.totalNormativeClauses >= 2);
  assert.ok(!generateMarkdownSummary(frontLoaded).includes("### Compression Survival Advisories"));
});

test("BURIED_NORMATIVE_CONSTRAINT flags buried clauses past char 160-180 and >240 with exact cutoff clamping", () => {
  // Exact buryCutoff clamping: Math.min(180, Math.max(160, Math.floor(length * 0.4)))
  const pad185 = "a".repeat(185);
  const tail150 = "b".repeat(150);
  const at185 = detectBuriedNormativeConstraints(`${pad185} never drop tables ${tail150}`);
  assert.equal(at185.buryCutoff, 160);
  assert.equal(at185.buried.length, 1);
  assert.equal(at185.buried[0].clause, "never");

  // Mid-band cutoff: length 425 -> floor(425 * 0.4) = 170
  const midPrompt = `${"x".repeat(175)} forbidden action ${"y".repeat(232)}`;
  assert.equal(midPrompt.length, 425);
  const midHit = detectBuriedNormativeConstraints(midPrompt);
  assert.equal(midHit.buryCutoff, 170);
  assert.equal(midHit.buried.length, 1);

  // Upper clamp: length 600 -> 180
  const longFiller = "Detailed enterprise documentation and formatting guidance for teams. ".repeat(6);
  const clauses = [
    "must",
    "always",
    "required",
    "never",
    "do not",
    "must not",
    "forbidden",
    "irreversible",
    "requires explicit user approval"
  ];
  for (const clause of clauses) {
    const prompt = `${longFiller}Safety note: ${clause} proceed with schema changes.`;
    assert.ok(prompt.length >= 320);
    assert.ok(prompt.indexOf(clause) > 240, `Expected "${clause}" past char 240`);
    const hit = detectBuriedNormativeConstraints(prompt);
    assert.equal(hit.buryCutoff, 180);
    assert.ok(hit.buried.length >= 1, `Expected buried match for "${clause}"`);
  }

  // Non-breaking additive result in convert(): core portability remains PORTABLE 100/100
  const buriedPrompt = `${longFiller}Safety rule: irreversible deletes MUST NOT run and requires explicit user approval.`;
  const res = convert(buriedPrompt, { name: "Buried Safety Prompt" });
  assert.equal(res.summary.status, "PORTABLE");
  assert.equal(res.summary.portabilityScore, 100);
  assert.equal(res.advisories.length, 1);
  assert.equal(res.advisories[0].id, "BURIED_NORMATIVE_CONSTRAINT");
  assert.equal(res.advisories[0].severity, "medium");
  assert.equal(res.advisories[0].status, "WARN");
  assert.equal(res.advisories[0].buryCutoff, 180);
  assert.equal(res.compressionRisk.flagged, true);
  assert.ok(res.compressionRisk.buriedClauses >= 3);

  const md = generateMarkdownSummary(res);
  assert.ok(md.includes("### Compression Survival Advisories"));
  assert.ok(md.includes("`BURIED_NORMATIVE_CONSTRAINT`"));
  assert.ok(md.includes("char 180"));
});

test("CLI: --json and --markdown expose additive compression-survival advisories without breaking existing scores", () => {
  const jsonOut = execFileSync(
    process.execPath,
    [BIN, path.join(EXAMPLES, "stripe-custom-gpt.json"), "--json"],
    { encoding: "utf8" }
  );
  const parsed = JSON.parse(jsonOut);
  assert.equal(parsed.summary.portabilityScore, 80);
  assert.equal(parsed.summary.status, "NEEDS_REVIEW");
  assert.equal(parsed.summary.totalFindings, 12);
  assert.equal(parsed.compressionRisk.flagged, true);
  assert.equal(parsed.compressionRisk.buryCutoff, 180);
  assert.ok(parsed.compressionRisk.buriedClauses >= 2);
  assert.equal(parsed.advisories[0].id, "BURIED_NORMATIVE_CONSTRAINT");

  const flaggedMd = execFileSync(
    process.execPath,
    [BIN, path.join(EXAMPLES, "stripe-custom-gpt.json"), "--markdown"],
    { encoding: "utf8" }
  );
  assert.ok(flaggedMd.includes("### Compression Survival Advisories"));
  assert.ok(flaggedMd.includes("`BURIED_NORMATIVE_CONSTRAINT`"));

  const cleanMd = execFileSync(
    process.execPath,
    [BIN, "-", "--markdown"],
    { input: "Summarize release notes concisely. NEVER fabricate dates.", encoding: "utf8" }
  );
  assert.ok(!cleanMd.includes("### Compression Survival Advisories"));
});

console.log(`\nSummary: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  process.exit(1);
}
