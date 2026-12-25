#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  VERSION,
  VALID_FORMATS,
  convert,
  generateMarkdownSummary,
  selectFormatFiles,
  runSelfTest
} from "../lib/converter.mjs";

function printHelp() {
  const text = `
custom-gpt-to-skill-md v${VERSION}
Convert ChatGPT Custom GPT JSON exports, Markdown prompts & Gemini Gems
into portable SKILL.md, CLAUDE.md, .cursor/rules/<slug>.mdc & .mcp.json.

USAGE
  gpt-to-skill <input-file | -> [options]
  node bin/gpt-to-skill.mjs <input-file | -> [options]

OPTIONS
  -i, --input <path>      Input file path (or "-" for stdin)
  -f, --format <fmt>      Output format: ${VALID_FORMATS.join(" | ")} (default: all)
  -o, --out-dir <dir>     Write generated files to directory (creates subdirs)
      --json              Emit structured JSON report + advisories + SSRF advisoryChecks/advisorySummary/advisoryWarnings + files
      --markdown          Emit GitHub PR-comment migration summary with shields.io badge
      --name <title>      Override skill display name
      --slug <slug>       Override output slug (used for .cursor/rules/<slug>.mdc)
      --mcp-url <url>     Override target Streamable HTTP MCP URL (normalized to /mcp)
      --scopes <csv>      Comma-separated OAuth 2.1 scopes (default: mcp:read)
      --keep-tokens       Flag vendor-locked tokens without rewriting them
      --keep-urls         Flag retired ChatGPT/Gemini URLs without stripping them
      --self-test         Run built-in verification checks and exit
  -v, --version           Print version and exit
  -h, --help              Show this help text and exit

EXAMPLES
  gpt-to-skill examples/stripe-custom-gpt.json --out-dir ./migrated/stripe
  gpt-to-skill examples/stripe-custom-gpt.json --markdown
  gpt-to-skill examples/gemini-gem-research-sop.md --format skill
  gpt-to-skill examples/support-ops-gpt.json --format cursor --json
  cat prompt.md | gpt-to-skill - --name "Ops Helper" --mcp-url https://ops.example.com

LINKS
  Web Converter:  https://yibai2175-ai.github.io/tools/skill-md-converter/
  JP Converter:   https://yibai2175-ai.github.io/jp/tools/skill-md-converter/
  Source / Docs:  https://github.com/yibai2175-ai/custom-gpt-to-skill-md
`.trimStart();
  process.stdout.write(text);
}

function parseArgs(argv) {
  const opts = {
    input: null,
    format: "all",
    outDir: null,
    json: false,
    markdown: false,
    name: undefined,
    slug: undefined,
    mcpUrl: undefined,
    scopes: undefined,
    stripTokens: true,
    stripUrls: true,
    selfTest: false,
    help: false,
    version: false
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for flag ${arg}.`);
      }
      return argv[++i];
    };

    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "-v" || arg === "--version") {
      opts.version = true;
    } else if (arg === "--self-test") {
      opts.selfTest = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--markdown") {
      opts.markdown = true;
    } else if (arg === "--keep-tokens") {
      opts.stripTokens = false;
    } else if (arg === "--keep-urls") {
      opts.stripUrls = false;
    } else if (arg === "-i" || arg === "--input") {
      opts.input = next();
    } else if (arg === "-f" || arg === "--format") {
      opts.format = next();
    } else if (arg === "-o" || arg === "--out-dir") {
      opts.outDir = next();
    } else if (arg === "--name") {
      opts.name = next();
    } else if (arg === "--slug") {
      opts.slug = next();
    } else if (arg === "--mcp-url") {
      opts.mcpUrl = next();
    } else if (arg === "--scopes") {
      opts.scopes = next();
    } else if (arg.startsWith("--") && arg.includes("=")) {
      const eq = arg.indexOf("=");
      const flag = arg.slice(0, eq);
      const val = arg.slice(eq + 1);
      if (flag === "--input") opts.input = val;
      else if (flag === "--format") opts.format = val;
      else if (flag === "--out-dir") opts.outDir = val;
      else if (flag === "--name") opts.name = val;
      else if (flag === "--slug") opts.slug = val;
      else if (flag === "--mcp-url") opts.mcpUrl = val;
      else if (flag === "--scopes") opts.scopes = val;
      else throw new Error(`Unknown flag: ${flag}`);
    } else if (arg === "-" || !arg.startsWith("-")) {
      if (opts.input !== null) {
        throw new Error(`Unexpected extra positional argument: ${arg}`);
      }
      opts.input = arg;
    } else {
      throw new Error(`Unknown flag: ${arg}`);
    }
  }
  return opts;
}

function readInput(inputSpec) {
  if (inputSpec === "-") {
    return { raw: fs.readFileSync(0, "utf8"), sourceFile: "stdin.md" };
  }
  const abs = path.resolve(inputSpec);
  if (!fs.existsSync(abs)) {
    throw new Error(`Input file not found: ${inputSpec}`);
  }
  return { raw: fs.readFileSync(abs, "utf8"), sourceFile: inputSpec };
}

function writeFiles(outDir, files) {
  const absOut = path.resolve(outDir);
  const written = [];
  for (const [relPath, content] of Object.entries(files)) {
    const dest = path.join(absOut, relPath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, content, "utf8");
    written.push(dest);
  }
  return written;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    printHelp();
    return;
  }
  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  if (opts.selfTest) {
    const report = runSelfTest();
    if (opts.json) {
      process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    } else {
      for (const c of report.checks) {
        process.stdout.write(`[${c.status}] ${c.name}\n`);
      }
      process.stdout.write(`Self-test: ${report.passed}/${report.total} PASS\n`);
    }
    return;
  }
  if (!opts.input) {
    throw new Error("No input provided. Pass a file path, '-', or --self-test (try --help).");
  }
  if (!VALID_FORMATS.includes(String(opts.format).toLowerCase())) {
    throw new Error(`Unsupported --format "${opts.format}". Expected one of: ${VALID_FORMATS.join(", ")}.`);
  }

  const { raw, sourceFile } = readInput(opts.input);
  const result = convert(raw, {
    sourceFile,
    name: opts.name,
    slug: opts.slug,
    mcpUrl: opts.mcpUrl,
    scopes: opts.scopes,
    stripTokens: opts.stripTokens,
    stripUrls: opts.stripUrls
  });

  const selectedFiles = selectFormatFiles(result.files, opts.format, result.cursorRulePath);
  const writtenPaths = opts.outDir ? writeFiles(opts.outDir, selectedFiles) : [];

  if (opts.json) {
    const payload = {
      version: result.version,
      meta: result.meta,
      summary: result.summary,
      findings: result.findings,
      advisories: result.advisories,
      compressionRisk: result.compressionRisk,
      advisoryChecks: result.advisoryChecks,
      advisorySummary: result.advisorySummary,
      advisoryWarnings: result.advisoryWarnings,
      writtenFiles: writtenPaths,
      files: selectedFiles
    };
    process.stdout.write(JSON.stringify(payload, null, 2) + "\n");
    return;
  }

  if (opts.markdown) {
    process.stdout.write(generateMarkdownSummary(result, selectedFiles));
    return;
  }

  if (opts.outDir) {
    process.stdout.write(
      `Converted ${result.meta.sourceFormat} -> ${Object.keys(selectedFiles).length} file(s) in ${path.resolve(opts.outDir)}\n`
    );
    for (const rel of Object.keys(selectedFiles)) {
      process.stdout.write(`  + ${rel}\n`);
    }
    process.stdout.write(
      `Audit: ${result.summary.totalFindings} finding(s) | ` +
        `replaced=${result.summary.replacedCount} stripped=${result.summary.strippedCount} ` +
        `flagged=${result.summary.flaggedCount} redacted=${result.summary.redactedCount} | ` +
        `score=${result.summary.portabilityScore}/100 (${result.summary.status})\n`
    );
    if (result.advisorySummary?.blockedCount > 0) {
      process.stdout.write(
        `SSRF Advisory: FAIL (${result.advisorySummary.blockedCount} blocked target(s) via SSRF_METADATA_TARGET; non-scoring)\n`
      );
    }
    return;
  }

  const entries = Object.entries(selectedFiles);
  if (entries.length === 1) {
    process.stdout.write(entries[0][1]);
    return;
  }
  for (const [rel, content] of entries) {
    process.stdout.write(`===== FILE: ${rel} =====\n${content}\n`);
  }
}

try {
  main();
} catch (err) {
  process.stderr.write(`Error: ${err.message}\n`);
  process.exit(1);
}
