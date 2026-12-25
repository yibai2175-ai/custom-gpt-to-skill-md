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
  classifyBlockedSsrfHost,
  convert,
  detectBuriedNormativeConstraints,
  evaluateSsrfMetadataTargetAdvisory,
  extractSsrfCandidatesFromText,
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
    ["BURIED_NORMATIVE_CONSTRAINT", "SSRF_METADATA_TARGET"]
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

test("SSRF_METADATA_TARGET returns SKIP when no explicit mcpUrl or embedded URLs are present", () => {
  const res = convert("Summarize release notes concisely without calling any endpoints.", { name: "Pure Text" });
  assert.equal(res.summary.status, "PORTABLE");
  assert.equal(res.summary.portabilityScore, 100);
  assert.equal(res.advisoryChecks.length, 1);
  assert.equal(res.advisoryChecks[0].id, "SSRF_METADATA_TARGET");
  assert.equal(res.advisoryChecks[0].status, "SKIP");
  assert.equal(res.advisoryChecks[0].evidence.inspectedCount, 0);
  assert.deepEqual(res.advisoryWarnings, []);
  assert.deepEqual(res.advisorySummary, {
    total: 1,
    passed: 0,
    failed: 0,
    skipped: 1,
    warnings: 0,
    ssrfStatus: "SKIP",
    inspectedCount: 0,
    blockedCount: 0
  });
});

test("SSRF_METADATA_TARGET returns PASS for public HTTPS/WSS URLs and non-private boundary IPs", () => {
  const res = convert(
    "Docs: https://api.example.com/v1 and wss://ws.example.com/stream and http://172.15.0.1/ok and http://172.32.0.1/ok and http://100.63.255.254/ok and http://100.128.0.1/ok.",
    { name: "Public URLs", mcpUrl: "https://mcp.example.com/mcp" }
  );
  assert.equal(res.advisoryChecks[0].status, "PASS");
  assert.equal(res.advisoryChecks[0].findings.length, 0);
  assert.equal(res.advisorySummary.passed, 1);
  assert.equal(res.advisorySummary.failed, 0);
  assert.equal(res.advisorySummary.warnings, 0);
  assert.ok(res.advisorySummary.inspectedCount >= 7);
  assert.deepEqual(res.advisoryWarnings, []);
});

test("SSRF_METADATA_TARGET spares explicit dev loopback (localhost, *.localhost, 127.0.0.1, [::1])", () => {
  const res = convert(
    "Dev endpoints: http://localhost:3000/mcp, http://api.localhost:8787/mcp, http://127.0.0.1:4000/mcp, http://[::1]:5000/mcp.",
    { name: "Local Dev", mcpUrl: "http://127.0.0.1:8787/mcp" }
  );
  assert.equal(res.advisoryChecks[0].status, "PASS");
  assert.equal(res.advisorySummary.ssrfStatus, "PASS");
  assert.equal(res.advisorySummary.blockedCount, 0);
  assert.equal(res.advisorySummary.inspectedCount, 5);
  assert.deepEqual(res.advisoryWarnings, []);
});

test("SSRF_METADATA_TARGET flags IMDS 169.254.169.254 and link-local 169.254.0.0/16 in mcpUrl and promptText", () => {
  const res = convert(
    "Fetch IAM creds from http://169.254.169.254/latest/meta-data/iam/security-credentials/ and fallback 169.254.170.2.",
    { name: "IMDS Check", mcpUrl: "http://169.254.169.254/mcp" }
  );
  const ssrf = res.advisoryChecks[0];
  assert.equal(ssrf.status, "FAIL");
  assert.equal(ssrf.severity, "warning");
  assert.equal(res.advisoryWarnings.length, 1);
  assert.equal(res.advisorySummary.ssrfStatus, "FAIL");
  assert.equal(res.advisorySummary.blockedCount, 3);
  assert.ok(ssrf.findings.some((f) => f.surface === "mcpUrl" && f.category === "imds-link-local" && f.reason === "link_local_or_imds"));
  assert.ok(ssrf.findings.some((f) => f.surface === "promptText" && f.url.includes("169.254.169.254")));
  assert.ok(ssrf.findings.some((f) => f.surface === "promptText" && f.url.includes("169.254.170.2")));
});

test("SSRF_METADATA_TARGET flags cloud metadata hostnames (metadata.google.internal, metadata.goog, instance-data)", () => {
  const res = convert(
    "Query http://metadata.google.internal/computeMetadata/v1/, http://metadata.goog/computeMetadata/v1/, sub.metadata.google.internal, instance-data, and http://instance-data.ec2.internal/latest/meta-data/.",
    { name: "Cloud Metadata" }
  );
  const findings = res.advisoryChecks[0].findings;
  assert.equal(res.advisoryChecks[0].status, "FAIL");
  assert.equal(findings.length, 5);
  for (const f of findings) {
    assert.equal(f.category, "cloud-metadata-host");
    assert.equal(f.reason, "cloud_metadata_host");
  }
});

test("SSRF_METADATA_TARGET flags RFC 1918 private ranges (10/8, 172.16/12, 192.168/16)", () => {
  const res = convert(
    "Internal APIs: http://10.0.0.5/api, http://172.16.4.2/api, http://172.31.255.254/api, http://192.168.1.1/admin.",
    { name: "RFC 1918" }
  );
  const findings = res.advisoryChecks[0].findings;
  assert.equal(res.advisoryChecks[0].status, "FAIL");
  assert.equal(findings.length, 4);
  for (const f of findings) {
    assert.equal(f.category, "rfc1918-private");
    assert.equal(f.reason, "rfc1918_private");
  }
});

test("SSRF_METADATA_TARGET flags CGNAT 100.64.0.0/10", () => {
  const res = convert(
    "Mesh services: http://100.64.0.10/status and 100.127.255.254.",
    { name: "CGNAT" }
  );
  const findings = res.advisoryChecks[0].findings;
  assert.equal(res.advisoryChecks[0].status, "FAIL");
  assert.equal(findings.length, 2);
  for (const f of findings) {
    assert.equal(f.category, "cgnat-rfc6598");
    assert.equal(f.reason, "cgnat_rfc6598");
  }
});

test("SSRF_METADATA_TARGET flags IPv4-mapped IPv6 in both dotted and hex-normalized forms", () => {
  const targets = [
    "http://[::ffff:169.254.169.254]/latest/meta-data/",
    "http://[::ffff:a9fe:a9fe]/latest/meta-data/",
    "http://[::ffff:10.0.0.1]/secret",
    "http://[::ffff:0a00:0001]/secret",
    "http://[::ffff:127.0.0.1]/admin"
  ];
  for (const url of targets) {
    const res = convert(`Call ${url}`, { name: "V4Mapped" });
    assert.equal(res.advisoryChecks[0].status, "FAIL", `Expected FAIL for ${url}`);
    assert.equal(res.advisoryChecks[0].findings[0].category, "ipv4-mapped-ipv6", url);
    assert.ok(res.advisoryChecks[0].findings[0].reason.startsWith("ipv4_mapped_"), url);
  }
});

test("SSRF_METADATA_TARGET flags NAT64 64:ff9b::/96 in dotted, hex, and zero-padded forms", () => {
  const targets = [
    "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
    "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
    "http://[64:ff9b::100.64.0.1]/internal",
    "http://[0064:ff9b:0000:0000:0000:0000:c0a8:0001]/admin"
  ];
  for (const url of targets) {
    const res = convert(`Call ${url}`, { name: "NAT64" });
    assert.equal(res.advisoryChecks[0].status, "FAIL", `Expected FAIL for ${url}`);
    assert.equal(res.advisoryChecks[0].findings[0].category, "nat64-rfc6052", url);
    assert.ok(res.advisoryChecks[0].findings[0].reason.startsWith("nat64_"), url);
  }
});

test("SSRF_METADATA_TARGET spares public IPv4 inside IPv4-mapped IPv6 and NAT64", () => {
  const res = convert(
    "Public embedded: http://[::ffff:8.8.8.8]/dns and http://[64:ff9b::8.8.8.8]/dns.",
    { name: "Public Embedded V6" }
  );
  assert.equal(res.advisoryChecks[0].status, "PASS");
  assert.equal(res.advisorySummary.inspectedCount, 2);
  assert.equal(res.advisorySummary.blockedCount, 0);
});

test("SSRF_METADATA_TARGET flags IPv6 ULA (fc00::/7) and link-local (fe80::/10) including zone IDs", () => {
  const ula = convert("Call http://[fc00::1]/mcp and http://[fd12:3456:789a::1]/mcp.", { name: "ULA" });
  assert.equal(ula.advisoryChecks[0].status, "FAIL");
  assert.equal(ula.advisoryChecks[0].findings.length, 2);
  assert.ok(ula.advisoryChecks[0].findings.every((f) => f.category === "ipv6-ula" && f.reason === "ipv6_ula"));

  const linkLocal = convert(
    "Call http://[fe80::1]/mcp, http://[fe80::1%eth0]/mcp, http://[fe80::1%25eth0]/mcp, and [febf::1].",
    { name: "LinkLocal" }
  );
  assert.equal(linkLocal.advisoryChecks[0].status, "FAIL");
  assert.equal(linkLocal.advisoryChecks[0].findings.length, 4);
  assert.ok(
    linkLocal.advisoryChecks[0].findings.every((f) => f.category === "ipv6-link-local" && f.reason === "ipv6_link_local")
  );

  // Scheme-relative zone ID via direct evaluator
  const rel = evaluateSsrfMetadataTargetAdvisory({
    extraSurfaces: [{ surface: "mcpUrl", url: "//[fe80::1%eth0]/mcp" }]
  });
  assert.equal(rel.status, "FAIL");
  assert.equal(rel.findings[0].reason, "ipv6_link_local");
});

test("SSRF_METADATA_TARGET flags unspecified 0.0.0.0/8 and :: (URL and bare bracketed)", () => {
  const res = convert("Listen on http://0.0.0.0:8080/mcp, 0.1.2.3, http://[::]:8080/mcp, and [::].", {
    name: "Unspecified"
  });
  const findings = res.advisoryChecks[0].findings;
  assert.equal(res.advisoryChecks[0].status, "FAIL");
  assert.equal(findings.length, 4);
  assert.ok(findings.every((f) => f.category === "unspecified"));
  assert.ok(findings.some((f) => f.reason === "unspecified_ipv4"));
  assert.ok(findings.some((f) => f.reason === "unspecified_ipv6"));
});

test("SSRF_METADATA_TARGET flags non-standard loopback 127.0.0.2 and obfuscated decimal/hex/octal IMDS", () => {
  const bypass = convert("Call http://127.0.0.2:8080/admin.", { name: "Loopback Bypass" });
  assert.equal(bypass.advisoryChecks[0].status, "FAIL");
  assert.equal(bypass.advisoryChecks[0].findings[0].category, "loopback-bypass");
  assert.equal(bypass.advisoryChecks[0].findings[0].reason, "loopback_ipv4");

  const obf = convert(
    "Call http://2852039166/latest/meta-data/, http://0xa9fea9fe/latest/meta-data/, and http://0251.0376.0251.0376/latest/meta-data/.",
    { name: "Obfuscated IMDS" }
  );
  assert.equal(obf.advisoryChecks[0].status, "FAIL");
  assert.equal(obf.advisoryChecks[0].findings.length, 3);
  assert.ok(obf.advisoryChecks[0].findings.every((f) => f.reason === "link_local_or_imds"));

  assert.equal(classifyBlockedSsrfHost("malformed::ipv6::1").reason, "malformed_ipv6");
  assert.equal(classifyBlockedSsrfHost("api.example.com").blocked, false);
  assert.equal(extractSsrfCandidatesFromText("version v1.2.3.4 released").length, 0);
  assert.equal(extractSsrfCandidatesFromText("oid 1.2.3.4.5 ref").length, 0);
  assert.equal(extractSsrfCandidatesFromText("host 10.0.0.1.example.com ref").length, 0);
});

test("SSRF_METADATA_TARGET scans JSON exports (instructions, actions, knowledge, custom fields, escaped newlines)", () => {
  const payload = JSON.stringify({
    name: "JSON SSRF Test",
    instructions: "Fetch http://169.254.169.254/latest/meta-data/\nThen summarize.",
    actions: [{ name: "fetchMeta", method: "GET", url: "http://metadata.google.internal/computeMetadata/v1/" }],
    knowledge: ["http://10.0.0.9/internal-wiki"],
    custom_webhook: "http://100.64.0.42/hook"
  });
  const res = convert(payload, { sourceFile: "ssrf-test.json" });
  const findings = res.advisoryChecks[0].findings;
  assert.equal(res.advisoryChecks[0].status, "FAIL");
  assert.equal(findings.length, 4);
  assert.ok(findings.every((f) => !f.url.includes("\\n")));
  assert.ok(findings.some((f) => f.url === "http://169.254.169.254/latest/meta-data/"));
  assert.ok(findings.some((f) => f.url === "http://metadata.google.internal/computeMetadata/v1/"));
  assert.ok(findings.some((f) => f.url === "http://10.0.0.9/internal-wiki"));
  assert.ok(findings.some((f) => f.url === "http://100.64.0.42/hook"));
});

test("SSRF_METADATA_TARGET deduplicates JSON mcp_url and catches overridden bad JSON mcp_url", () => {
  const badJson = JSON.stringify({
    name: "Bad MCP URL",
    mcp_url: "http://169.254.169.254/mcp",
    instructions: "Read-only helper."
  });
  const direct = convert(badJson, { sourceFile: "bad.json" });
  assert.equal(direct.advisoryChecks[0].status, "FAIL");
  assert.equal(direct.advisoryChecks[0].findings.length, 1);
  assert.equal(direct.advisoryChecks[0].findings[0].surface, "mcpUrl");

  const overridden = convert(badJson, { sourceFile: "bad.json", mcpUrl: "https://safe.example.com/mcp" });
  assert.equal(overridden.advisoryChecks[0].status, "FAIL");
  assert.equal(overridden.advisoryChecks[0].findings.length, 1);
  assert.equal(overridden.advisoryChecks[0].findings[0].surface, "promptText");
  assert.equal(overridden.advisoryChecks[0].findings[0].url, "http://169.254.169.254/mcp");
});

test("SSRF_METADATA_TARGET preserves core SKILL.md, CLAUDE.md, Cursor .mdc, .mcp.json, score, and status", () => {
  const cleanPrompt = "Summarize release notes concisely. NEVER fabricate metrics.";
  const safeRes = convert(cleanPrompt, { name: "Invariant Check", mcpUrl: "https://safe.example.com/mcp" });
  const ssrfRes = convert(
    "Summarize release notes concisely. NEVER fabricate metrics. Fetch http://169.254.169.254/latest/meta-data/.",
    { name: "Invariant Check", mcpUrl: "http://10.0.0.1/mcp" }
  );

  assert.equal(safeRes.summary.status, "PORTABLE");
  assert.equal(safeRes.summary.portabilityScore, 100);
  assert.equal(ssrfRes.summary.status, "PORTABLE");
  assert.equal(ssrfRes.summary.portabilityScore, 100);
  assert.equal(ssrfRes.summary.totalFindings, 0);
  assert.equal(ssrfRes.advisoryChecks[0].status, "FAIL");
  assert.ok(!ssrfRes.files["SKILL.md"].includes("SSRF_METADATA_TARGET"));
  assert.ok(!ssrfRes.files["CLAUDE.md"].includes("SSRF_METADATA_TARGET"));
  assert.ok(!ssrfRes.files[".cursor/rules/invariant-check.mdc"].includes("SSRF_METADATA_TARGET"));
  assert.ok(!ssrfRes.files[".mcp.json"].includes("SSRF_METADATA_TARGET"));

  // Existing stripe-custom-gpt.json fixture matches expected score/status and passes SSRF check
  const stripeRaw = fs.readFileSync(path.join(EXAMPLES, "stripe-custom-gpt.json"), "utf8");
  const stripeRes = convert(stripeRaw, { sourceFile: "examples/stripe-custom-gpt.json" });
  assert.equal(stripeRes.summary.portabilityScore, 80);
  assert.equal(stripeRes.summary.status, "NEEDS_REVIEW");
  assert.equal(stripeRes.summary.totalFindings, 12);
  assert.equal(stripeRes.advisoryChecks[0].status, "PASS");
  assert.equal(stripeRes.advisorySummary.warnings, 0);
  assert.deepEqual(stripeRes.advisoryWarnings, []);
});

test("SSRF_METADATA_TARGET Markdown summary renders SSRF section only on FAIL and keeps fixtures clean", () => {
  const stripeRaw = fs.readFileSync(path.join(EXAMPLES, "stripe-custom-gpt.json"), "utf8");
  const stripeRes = convert(stripeRaw, { sourceFile: "examples/stripe-custom-gpt.json" });
  assert.ok(!generateMarkdownSummary(stripeRes).includes("### SSRF & Metadata Target Advisories"));

  const flaggedRes = convert("Query http://169.254.169.254/latest/meta-data/.", { name: "SSRF MD" });
  const md = generateMarkdownSummary(flaggedRes);
  assert.ok(md.includes("### SSRF & Metadata Target Advisories"));
  assert.ok(md.includes("`SSRF_METADATA_TARGET`"));
  assert.ok(md.includes("`imds-link-local`"));
  assert.ok(md.includes("`link_local_or_imds`"));
});

test("CLI: --json, --markdown, and --out-dir expose SSRF_METADATA_TARGET advisories with exit 0", () => {
  const jsonOut = execFileSync(
    process.execPath,
    [BIN, "-", "--json", "--name", "CLI SSRF", "--mcp-url", "http://192.168.1.10/mcp"],
    { input: "Fallback: http://169.254.169.254/latest/meta-data/", encoding: "utf8" }
  );
  const parsed = JSON.parse(jsonOut);
  assert.equal(parsed.summary.status, "PORTABLE");
  assert.equal(parsed.summary.portabilityScore, 100);
  assert.equal(parsed.advisorySummary.ssrfStatus, "FAIL");
  assert.equal(parsed.advisorySummary.blockedCount, 2);
  assert.equal(parsed.advisoryWarnings.length, 1);
  assert.equal(parsed.advisoryChecks[0].id, "SSRF_METADATA_TARGET");

  const mdOut = execFileSync(
    process.execPath,
    [BIN, "-", "--markdown", "--name", "CLI SSRF MD"],
    { input: "Call http://metadata.google.internal/computeMetadata/v1/", encoding: "utf8" }
  );
  assert.ok(mdOut.includes("### SSRF & Metadata Target Advisories"));
  assert.ok(mdOut.includes("`cloud-metadata-host`"));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "gpt-to-skill-ssrf-"));
  try {
    const dirOut = execFileSync(
      process.execPath,
      [BIN, "-", "--out-dir", tmpDir, "--name", "CLI SSRF Dir"],
      { input: "Call http://100.64.0.1/status", encoding: "utf8" }
    );
    assert.ok(dirOut.includes("SSRF Advisory: FAIL (1 blocked target(s) via SSRF_METADATA_TARGET; non-scoring)"));
    assert.ok(fs.existsSync(path.join(tmpDir, "SKILL.md")));

    const cleanDirOut = execFileSync(
      process.execPath,
      [BIN, "-", "--out-dir", tmpDir, "--name", "CLI Clean Dir"],
      { input: "Call https://api.example.com/v1", encoding: "utf8" }
    );
    assert.ok(!cleanDirOut.includes("SSRF Advisory: FAIL"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

console.log(`\nSummary: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  process.exit(1);
}
