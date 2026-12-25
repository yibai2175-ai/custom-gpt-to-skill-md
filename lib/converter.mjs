import assert from "node:assert/strict";
import path from "node:path";

export const VERSION = "1.0.0";

export const VALID_FORMATS = Object.freeze(["all", "skill", "claude", "cursor", "mcp"]);

/**
 * Vendor lock-in & static secret detection rules.
 * Ordered so high-specificity secret tokens redact before generic auth labels.
 */
export const VENDOR_RULES = Object.freeze([
  {
    id: "static_secret_token",
    label: "Static API key / bearer secret",
    category: "secret",
    severity: "REDACTED",
    pattern:
      /\b(?:sk_(?:live|test)_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b|Bearer\s+[A-Za-z0-9._~+/=-]{20,}/g,
    replacement: "[REDACTED_STATIC_SECRET]",
    reason:
      "Hard-coded static secret detected in prompt instructions. Rotate immediately and replace with OAuth 2.1 Bearer (RFC 9728 + PKCE S256) or runtime env injection."
  },
  {
    id: "code_interpreter",
    label: "code_interpreter",
    category: "token",
    severity: "REPLACED",
    pattern: /\bcode_interpreter\b/gi,
    replacement: "mcp_sandbox_exec",
    reason:
      "OpenAI-proprietary sandbox runtime token. Replace with a sandboxed MCP execution tool or scoped local CLI runner."
  },
  {
    id: "dalle",
    label: "dalle / DALL-E",
    category: "token",
    severity: "REPLACED",
    pattern: /\b(?:dall-?e(?:[-_ ]?3)?|dalle(?:[-_ ]?3)?)\b/gi,
    replacement: "mcp_image_generate",
    reason:
      "OpenAI-proprietary image generator reference. Map to a provider-agnostic MCP image generation tool."
  },
  {
    id: "browse_web",
    label: "browse_web",
    category: "token",
    severity: "REPLACED",
    pattern: /\b(?:browse_web|web_browsing|web_search_tool)\b/gi,
    replacement: "mcp_web_fetch",
    reason:
      "Proprietary browsing tool name. Map to an explicit read-only HTTP/fetch MCP tool with URL allowlisting."
  },
  {
    id: "file_search",
    label: "file_search / my_files",
    category: "token",
    severity: "REPLACED",
    pattern: /\b(?:file_search|my_files|vector_store_id)\b/gi,
    replacement: "mcp_knowledge_search",
    reason:
      "Vendor-bound vector store / knowledge upload tool. Replace with a versioned MCP retrieval tool."
  },
  {
    id: "chatgpt_url",
    label: "chatgpt.com/g/",
    category: "url",
    severity: "STRIPPED",
    pattern: /https?:\/\/(?:www\.)?(?:chatgpt\.com|chat\.openai\.com)\/g\/[^\s)>\]"']+/gi,
    replacement: "[removed retired Custom GPT URL]",
    reason:
      "Retired OpenAI Custom GPT link. Replace with canonical Git repo path or Remote MCP /mcp endpoint."
  },
  {
    id: "gemini_url",
    label: "gemini.google.com/gem",
    category: "url",
    severity: "STRIPPED",
    pattern: /https?:\/\/gemini\.google\.com\/gem[^\s)>\]"']*/gi,
    replacement: "[removed retired Gemini Gem URL]",
    reason:
      "Vendor-locked Gemini Gem URL. Port instructions to version-controlled SKILL.md."
  },
  {
    id: "drive_url",
    label: "drive.google.com / docs.google.com URL",
    category: "workspace",
    severity: "FLAGGED",
    pattern: /https?:\/\/(?:drive|docs)\.google\.com\/[^\s)>\]"']+/gi,
    replacement: "https://mcp.example.com/resources/doc",
    reason:
      "Hard-coded Google Drive/Docs link tied to Workspace permissions. Replace with an authenticated MCP resource URI."
  },
  {
    id: "workspace_ext",
    label: "Google Workspace / Drive lock-in",
    category: "workspace",
    severity: "FLAGGED",
    pattern:
      /@?Google\s+(?:Drive|Docs|Sheets|Slides|Workspace(?:\s+extension)?|Gmail|Calendar)(?!\s+Cloud)/gi,
    replacement: "portable MCP resource provider",
    reason:
      "Gemini Workspace extension lock-in is not portable across Claude Code, Cursor, or VS Code. Expose read-scoped MCP tools instead."
  },
  {
    id: "static_api_key",
    label: "Static X-API-Key / GPT Actions auth",
    category: "auth",
    severity: "FLAGGED",
    pattern: /\b(?:X-API-Key|GPT Actions|x-api-token)\b/gi,
    replacement: "OAuth 2.1 Bearer (RFC 9728 + PKCE S256)",
    reason:
      "Shared static API keys and legacy GPT Actions lack per-user scopes and consent auditing. Upgrade to OAuth 2.1 with RFC 9728 discovery."
  }
]);

const DEFAULT_TOOL_DESCRIPTIONS = Object.freeze({
  mcp_sandbox_exec: "Sandboxed compute & chart/CSV execution (replaces code_interpreter)",
  mcp_image_generate: "Provider-agnostic asset/diagram generation (replaces dalle)",
  mcp_web_fetch: "Allowlisted read-only HTTP fetch & verification (replaces browse_web)",
  mcp_knowledge_search: "Versioned knowledge corpus retrieval (replaces file_search / my_files)"
});

/**
 * Additive advisory checks that do not alter core portability scores or statuses.
 */
export const ADVISORY_CHECKS = Object.freeze([
  Object.freeze({
    id: "BURIED_NORMATIVE_CONSTRAINT",
    severity: "medium",
    scope: "instructions",
    title: "Normative safety constraint buried past char 160-180 (compression risk)",
    remediation:
      "Move critical normative/safety clauses into the first sentence (<160 chars) before porting to SKILL.md or agent tool descriptions."
  }),
  Object.freeze({
    id: "SSRF_METADATA_TARGET",
    severity: "warning",
    scope: "urls",
    title: "Metadata/discovery URL points to blocked SSRF target",
    remediation:
      "Publish only public HTTPS (or explicit dev loopback: localhost, 127.0.0.1, [::1]) URLs in mcpUrl and prompt/JSON instructions; never point clients or probes at IMDS (169.254.0.0/16), cloud metadata hostnames (metadata.google.internal, metadata.goog, instance-data), RFC 1918 private IPs, CGNAT (100.64.0.0/10), IPv4-mapped IPv6 (::ffff:0:0/96), NAT64 (64:ff9b::/96), IPv6 ULA (fc00::/7), IPv6 link-local (fe80::/10), 0.0.0.0/8, or ::."
  })
]);

/**
 * Normative/safety clause regex matching mcp-security-audit (896c38f) and
 * actionbridge-mcp sibling parity.
 */
export const SECURITY_NORMATIVE_CLAUSE_RE =
  /\b(?:must not|mustn't|must|do not|don't|never|always|required|only when|requires?\s+(?:explicit\s+(?:user\s+)?|user\s+)?(?:approval|confirm(?:ation)?|consent|auth(?:orization|entication)?)|rate[- ]limit(?:ed|ing|s)?|destructive|irreversible|read[- ]only|delete[sd]?|overwrite[sd]?|forbidden|prohibited)\b/gi;

/**
 * Detect normative/safety clauses buried past char 160-180 (40% of length) in
 * verbose system prompts (>=320 chars), risking truncation or loss when ported
 * to SKILL.md or agent tool descriptions.
 * @param {string} text
 * @returns {{ totalCount: number, buryCutoff: number, textLength: number, buried: Array<{ clause: string, index: number, percent: number }> }}
 */
export function detectBuriedNormativeConstraints(text) {
  if (typeof text !== "string" || text.length === 0) {
    return { totalCount: 0, buryCutoff: 0, textLength: 0, buried: [] };
  }
  const re = new RegExp(SECURITY_NORMATIVE_CLAUSE_RE.source, SECURITY_NORMATIVE_CLAUSE_RE.flags);
  const matches = [...text.matchAll(re)];
  if (matches.length === 0) {
    return { totalCount: 0, buryCutoff: 0, textLength: text.length, buried: [] };
  }
  if (text.length < 320) {
    return { totalCount: matches.length, buryCutoff: 0, textLength: text.length, buried: [] };
  }
  const buryCutoff = Math.min(180, Math.max(160, Math.floor(text.length * 0.4)));
  const buried = matches
    .filter((m) => (m.index ?? 0) >= buryCutoff)
    .map((m) => ({
      clause: m[0].toLowerCase(),
      index: m.index ?? buryCutoff,
      percent: Math.round(((m.index ?? buryCutoff) / text.length) * 100)
    }));
  return { totalCount: matches.length, buryCutoff, textLength: text.length, buried };
}

function evaluateCompressionAdvisories(instructions) {
  const info = detectBuriedNormativeConstraints(instructions);
  const advisories = [];
  if (info.buried.length > 0) {
    const meta = ADVISORY_CHECKS[0];
    const first = info.buried[0];
    const samples = [...new Set(info.buried.map((b) => b.clause))].slice(0, 4).join(", ");
    advisories.push({
      id: meta.id,
      severity: meta.severity,
      scope: meta.scope,
      status: "WARN",
      title: meta.title,
      buryCutoff: info.buryCutoff,
      promptLength: info.textLength,
      buriedCount: info.buried.length,
      firstIndex: first.index,
      firstPercent: first.percent,
      clauses: info.buried,
      evidence: `${samples} (char ${first.index}/${info.textLength})`,
      message: `System prompt (${info.textLength} chars) buries ${info.buried.length} normative/safety clause(s) (${samples}) past char ${info.buryCutoff} (first at char ${first.index}, ${first.percent}%), risking truncation or loss when ported to SKILL.md or agent tool descriptions.`,
      remediation: meta.remediation
    });
  }
  const compressionRisk = {
    flagged: info.buried.length > 0,
    buryCutoff: info.buryCutoff,
    promptLength: info.textLength,
    totalNormativeClauses: info.totalCount,
    buriedClauses: info.buried.length
  };
  return { advisories, compressionRisk };
}

const SSRF_LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

function isSsrfLoopbackHost(host) {
  const lower = String(host || "").trim().toLowerCase().replace(/\.+$/, "");
  return SSRF_LOOPBACK_HOSTS.has(lower) || lower.endsWith(".localhost");
}

/**
 * Classify whether a hostname or IP literal targets a blocked SSRF/IMDS/private range.
 * Matches actionbridge-mcp Wave 89 convertPromptToSkillMd parity.
 * @param {string} rawHost
 * @returns {{ blocked: boolean, reason: string | null }}
 */
export function classifyBlockedSsrfHost(rawHost) {
  const h = String(rawHost || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h) return { blocked: true, reason: "empty_host" };

  const classifyIpv4 = (ip) => {
    const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return null;
    const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const [a, b] = parts;
    if (a === 0) return "unspecified_ipv4";
    if (a === 127) return "loopback_ipv4";
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return "rfc1918_private";
    if (a === 169 && b === 254) return "link_local_or_imds";
    if (a === 100 && b >= 64 && b <= 127) return "cgnat_rfc6598";
    return null;
  };

  if (h === "localhost" || h.endsWith(".localhost")) {
    return { blocked: true, reason: "loopback_hostname" };
  }
  if (
    h === "metadata.google.internal" ||
    h.endsWith(".metadata.google.internal") ||
    h === "metadata.goog" ||
    h.endsWith(".metadata.goog") ||
    h === "instance-data" ||
    h.endsWith(".instance-data") ||
    h === "instance-data.ec2.internal"
  ) {
    return { blocked: true, reason: "cloud_metadata_host" };
  }

  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) {
    const r = classifyIpv4(h);
    return r ? { blocked: true, reason: r } : { blocked: false, reason: null };
  }

  if (h.includes(":")) {
    let addr = h.split("%")[0];
    // Convert trailing dotted IPv4 (e.g. ::ffff:169.254.169.254 or 64:ff9b::100.64.0.1) to two hex groups.
    const trailingV4 = addr.match(/^(.*:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (trailingV4) {
      const octets = [Number(trailingV4[2]), Number(trailingV4[3]), Number(trailingV4[4]), Number(trailingV4[5])];
      if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
        return { blocked: true, reason: "malformed_ipv6" };
      }
      const hi = (octets[0] << 8) | octets[1];
      const lo = (octets[2] << 8) | octets[3];
      addr = `${trailingV4[1]}${hi.toString(16)}:${lo.toString(16)}`;
    }

    const halves = addr.split("::");
    if (halves.length > 2) return { blocked: true, reason: "malformed_ipv6" };
    const parseGroups = (seg) => {
      if (!seg) return [];
      const parts = seg.split(":");
      const nums = [];
      for (const p of parts) {
        if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
        nums.push(parseInt(p, 16));
      }
      return nums;
    };

    const left = parseGroups(halves[0]);
    const right = halves.length === 2 ? parseGroups(halves[1]) : [];
    if (!left || !right) return { blocked: true, reason: "malformed_ipv6" };

    let groups;
    if (halves.length === 2) {
      const missing = 8 - left.length - right.length;
      if (missing < 1) return { blocked: true, reason: "malformed_ipv6" };
      groups = [...left, ...Array(missing).fill(0), ...right];
    } else {
      if (left.length !== 8) return { blocked: true, reason: "malformed_ipv6" };
      groups = left;
    }

    if (groups.every((g) => g === 0)) return { blocked: true, reason: "unspecified_ipv6" };
    if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return { blocked: true, reason: "loopback_ipv6" };

    const groupsToIpv4 = (hi, lo) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;

    // IPv4-mapped IPv6 (::ffff:0:0/96) — handles both dotted and Node 22 hex-normalized forms.
    if (
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff
    ) {
      const r = classifyIpv4(groupsToIpv4(groups[6], groups[7]));
      return r ? { blocked: true, reason: `ipv4_mapped_${r}` } : { blocked: false, reason: null };
    }

    // RFC 6052 NAT64 well-known prefix (64:ff9b::/96) — handles hex, dotted, and zero-padded forms.
    if (
      groups[0] === 0x0064 &&
      groups[1] === 0xff9b &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0
    ) {
      const r = classifyIpv4(groupsToIpv4(groups[6], groups[7]));
      return r ? { blocked: true, reason: `nat64_${r}` } : { blocked: false, reason: null };
    }

    // IPv6 Unique Local Address (fc00::/7)
    if ((groups[0] & 0xfe00) === 0xfc00) {
      return { blocked: true, reason: "ipv6_ula" };
    }

    // IPv6 Link-Local (fe80::/10)
    if ((groups[0] & 0xffc0) === 0xfe80) {
      return { blocked: true, reason: "ipv6_link_local" };
    }

    return { blocked: false, reason: null };
  }

  return { blocked: false, reason: null };
}

function classifySsrfCategory(reason) {
  const r = String(reason || "");
  if (r === "link_local_or_imds") return "imds-link-local";
  if (r === "cloud_metadata_host") return "cloud-metadata-host";
  if (r === "rfc1918_private") return "rfc1918-private";
  if (r === "cgnat_rfc6598") return "cgnat-rfc6598";
  if (r.startsWith("ipv4_mapped_")) return "ipv4-mapped-ipv6";
  if (r.startsWith("nat64_")) return "nat64-rfc6052";
  if (r === "ipv6_ula") return "ipv6-ula";
  if (r === "ipv6_link_local") return "ipv6-link-local";
  if (r === "unspecified_ipv4" || r === "unspecified_ipv6") return "unspecified";
  if (r === "loopback_ipv4" || r === "loopback_ipv6" || r === "loopback_hostname") return "loopback-bypass";
  if (r === "malformed_ipv6") return "malformed-ipv6";
  return r.replace(/_/g, "-") || "ssrf-blocked";
}

function extractSsrfUrlHost(rawUrl, baseUrl = null) {
  const s = String(rawUrl || "").trim();
  if (!s) return null;
  const resolveHost = (candidate, base) => {
    try {
      const u = base ? new URL(candidate, base) : new URL(candidate);
      if (u.protocol !== "http:" && u.protocol !== "https:" && u.protocol !== "ws:" && u.protocol !== "wss:") {
        return null;
      }
      return { url: u.toString(), host: u.hostname, protocol: u.protocol };
    } catch {
      return null;
    }
  };
  const direct = resolveHost(s, baseUrl);
  if (direct) return direct;
  if (!baseUrl && s.startsWith("//")) {
    const schemeRel = resolveHost(s, "https://placeholder.invalid");
    if (schemeRel) {
      return { url: `https:${s}`, host: schemeRel.host, protocol: schemeRel.protocol };
    }
  }
  // WHATWG URL rejects IPv6 zone IDs (e.g. http://[fe80::1%eth0]/mcp).
  const zoneMatch = s.match(/^(https?|wss?):\/\/(\[[0-9a-f:.]+%(?:25)?[a-z0-9_.-]+\])(?::\d+)?(?:[/?#]|$)/i);
  if (zoneMatch) {
    return { url: s, host: zoneMatch[2], protocol: `${zoneMatch[1].toLowerCase()}:` };
  }
  // Scheme-relative URL with IPv6 zone ID (e.g. //[fe80::1%eth0]/mcp).
  const relZoneMatch = s.match(/^\/\/(\[[0-9a-f:.]+%(?:25)?[a-z0-9_.-]+\])(?::\d+)?(?:[/?#]|$)/i);
  if (relZoneMatch) {
    return { url: `https:${s}`, host: relZoneMatch[1], protocol: "https:" };
  }
  return null;
}

/**
 * Extract candidate URLs, cloud metadata hostnames, bracketed IPv6 literals,
 * and bare IPv4 literals from free-form text or structured URL fields.
 * @param {string} rawText
 * @param {{ structured?: boolean }} [options]
 * @returns {Array<{ url: string, host: string }>}
 */
export function extractSsrfCandidatesFromText(rawText, { structured = false } = {}) {
  const s = String(rawText || "").trim();
  if (!s) return [];
  const candidates = [];
  const coveredSpans = [];
  const isCovered = (start, end) => coveredSpans.some(([a, b]) => start >= a && end <= b);

  if (structured && (/^(?:https?|wss?):\/\//i.test(s) || s.startsWith("//")) && !/\s/.test(s)) {
    const parsed = extractSsrfUrlHost(s, null);
    if (parsed) return [{ url: s, host: parsed.host }];
  }

  const urlRe = /(?:https?|wss?):\/\/(?:\[[0-9a-f:.]+(?:%(?:25)?[a-z0-9_.-]+)?\]|[^\s"'<>)\]}]+)[^\s"'<>)\]}]*/gi;
  let m;
  while ((m = urlRe.exec(s)) !== null) {
    const rawMatch = m[0];
    const cleaned = rawMatch.replace(/[.,;:!?]+$/, "");
    const parsed = extractSsrfUrlHost(cleaned, null);
    if (parsed) {
      candidates.push({ url: cleaned, host: parsed.host });
      coveredSpans.push([m.index, m.index + rawMatch.length]);
    }
  }

  const metaRe =
    /(?<![a-z0-9.-])((?:[a-z0-9-]+\.)*(?:metadata\.google\.internal|metadata\.goog|instance-data\.ec2\.internal|instance-data))(?![a-z0-9.-])/gi;
  while ((m = metaRe.exec(s)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (isCovered(start, end)) continue;
    candidates.push({ url: m[1], host: m[1] });
    coveredSpans.push([start, end]);
  }

  const bracketIpv6Re = /\[([0-9a-f:.]+(?:%(?:25)?[a-z0-9_.-]+)?)\]/gi;
  while ((m = bracketIpv6Re.exec(s)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (isCovered(start, end)) continue;
    const inner = m[1];
    if (!inner.includes(":")) continue;
    const res = classifyBlockedSsrfHost(inner);
    if (res.reason !== "malformed_ipv6") {
      candidates.push({ url: m[0], host: m[0] });
      coveredSpans.push([start, end]);
    }
  }

  const ipv4Re = /(?<![0-9.a-zA-Z])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![0-9]|\.[0-9a-zA-Z])/g;
  while ((m = ipv4Re.exec(s)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (isCovered(start, end)) continue;
    const octets = m[1].split(".").map(Number);
    if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) continue;
    candidates.push({ url: m[1], host: m[1] });
    coveredSpans.push([start, end]);
  }

  if (structured && candidates.length === 0) {
    if (s.includes(":") && /^[0-9a-f:.]+(?:%(?:25)?[a-z0-9_.-]+)?$/i.test(s)) {
      const res = classifyBlockedSsrfHost(s);
      if (res.reason !== "malformed_ipv6") {
        candidates.push({ url: s, host: s });
      }
    } else {
      const lower = s.toLowerCase().replace(/\.+$/, "");
      if (lower === "localhost" || lower.endsWith(".localhost")) {
        candidates.push({ url: s, host: s });
      }
    }
  }

  return candidates;
}

function collectJsonStringLeaves(node, out, depth = 0, rawMcpUrl = "") {
  if (node == null || depth > 10 || out.length >= 2000) return;
  if (typeof node === "string") {
    const trimmed = node.trim();
    if (trimmed) out.push(trimmed);
    return;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < Math.min(node.length, 200); i += 1) {
      collectJsonStringLeaves(node[i], out, depth + 1, rawMcpUrl);
    }
    return;
  }
  if (typeof node === "object") {
    const keys = Object.keys(node).slice(0, 200);
    for (const k of keys) {
      const val = node[k];
      if (k === "mcp_url" && typeof val === "string" && rawMcpUrl && val.trim() === rawMcpUrl.trim()) {
        continue;
      }
      collectJsonStringLeaves(val, out, depth + 1, rawMcpUrl);
    }
  }
}

/**
 * Evaluate SSRF_METADATA_TARGET advisory check over normalized URL surfaces.
 * Spares public hosts and explicit dev loopback (localhost, *.localhost, 127.0.0.1, ::1, [::1]).
 * @param {{ extraSurfaces?: Array<{ surface: string, url: string }> }} [options]
 */
export function evaluateSsrfMetadataTargetAdvisory({ extraSurfaces = [] } = {}) {
  const findings = [];
  const seenKeys = new Set();
  let inspectedCount = 0;
  const meta = ADVISORY_CHECKS[1];

  const inspectSurface = (surface, rawCandidate) => {
    if (typeof rawCandidate !== "string") return;
    const trimmed = rawCandidate.trim();
    if (!trimmed) return;
    const parsed = extractSsrfUrlHost(trimmed, null);
    if (!parsed) return;
    inspectedCount += 1;
    if (isSsrfLoopbackHost(parsed.host)) return;
    const ssrf = classifyBlockedSsrfHost(parsed.host);
    if (!ssrf.blocked) return;
    const key = `${surface}|${trimmed}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    findings.push({
      surface,
      url: trimmed,
      host: parsed.host,
      category: classifySsrfCategory(ssrf.reason),
      reason: ssrf.reason
    });
  };

  if (Array.isArray(extraSurfaces)) {
    for (const entry of extraSurfaces) {
      if (entry && typeof entry.surface === "string" && typeof entry.url === "string") {
        inspectSurface(entry.surface, entry.url);
      }
    }
  }

  if (inspectedCount === 0) {
    return {
      id: meta.id,
      title: meta.title,
      status: "SKIP",
      severity: meta.severity,
      detail: "No explicit mcpUrl or embedded prompt/JSON URLs present to inspect.",
      findings: [],
      remediation: null,
      evidence: { inspectedCount: 0, blockedTargets: [] }
    };
  }

  if (findings.length > 0) {
    const summaryList = findings
      .map((f) => `${f.surface} -> "${f.url}" (${f.category}: ${f.reason})`)
      .join("; ");
    return {
      id: meta.id,
      title: meta.title,
      status: "FAIL",
      severity: meta.severity,
      detail: `Blocked SSRF target(s) detected in mcpUrl or prompt/JSON instructions: ${summaryList}.`,
      findings,
      remediation: meta.remediation,
      evidence: { inspectedCount, blockedTargets: findings }
    };
  }

  return {
    id: meta.id,
    title: meta.title,
    status: "PASS",
    severity: meta.severity,
    detail: `Inspected ${inspectedCount} URL surface(s); no blocked SSRF/IMDS/private targets detected.`,
    findings: [],
    remediation: null,
    evidence: { inspectedCount, blockedTargets: [] }
  };
}

function evaluateSsrfAdvisories(parsed, rawText) {
  const ssrfSurfaces = [];
  const ssrfSeenSurfaceUrls = new Set();
  const pushSsrfSurface = (surface, rawUrl) => {
    if (typeof rawUrl !== "string") return;
    const u = rawUrl.trim();
    if (!u) return;
    const key = `${surface}|${u}`;
    if (ssrfSeenSurfaceUrls.has(key)) return;
    ssrfSeenSurfaceUrls.add(key);
    ssrfSurfaces.push({ surface, url: u });
  };

  const explicitMcpUrl = typeof parsed.rawMcpUrl === "string" ? parsed.rawMcpUrl.trim() : "";
  if (explicitMcpUrl) {
    const mcpCandidates = extractSsrfCandidatesFromText(explicitMcpUrl, { structured: true });
    if (mcpCandidates.length > 0) {
      for (const cand of mcpCandidates) {
        const normalizedUrl =
          /^(?:https?|wss?):\/\//i.test(cand.url) || cand.url.startsWith("//")
            ? cand.url
            : `http://${cand.url}`;
        pushSsrfSurface("mcpUrl", normalizedUrl);
      }
    } else {
      pushSsrfSurface("mcpUrl", explicitMcpUrl);
    }
  }

  const promptTextsToScan = [];
  if (parsed.auditText) promptTextsToScan.push(parsed.auditText);
  if (parsed.rawJsonData) {
    collectJsonStringLeaves(parsed.rawJsonData, promptTextsToScan, 0, explicitMcpUrl);
  } else if (typeof rawText === "string" && rawText !== parsed.auditText) {
    const rawWithoutExplicitMcp =
      explicitMcpUrl && rawText.includes(explicitMcpUrl)
        ? rawText.split(explicitMcpUrl).join(" ")
        : rawText;
    promptTextsToScan.push(rawWithoutExplicitMcp);
  }

  const seenPromptCands = new Set();
  for (const textBlock of promptTextsToScan) {
    const candidates = extractSsrfCandidatesFromText(textBlock, { structured: false });
    for (const cand of candidates) {
      const normalizedUrl =
        /^(?:https?|wss?):\/\//i.test(cand.url) || cand.url.startsWith("//")
          ? cand.url
          : `http://${cand.url}`;
      if (seenPromptCands.has(normalizedUrl)) continue;
      seenPromptCands.add(normalizedUrl);
      pushSsrfSurface("promptText", normalizedUrl);
    }
  }

  const ssrfMetadataCheck = evaluateSsrfMetadataTargetAdvisory({ extraSurfaces: ssrfSurfaces });
  const advisoryChecks = [ssrfMetadataCheck];
  const advisoryWarnings = advisoryChecks.filter((c) => c.status === "FAIL");
  const advisorySummary = {
    total: advisoryChecks.length,
    passed: advisoryChecks.filter((c) => c.status === "PASS").length,
    failed: advisoryChecks.filter((c) => c.status === "FAIL").length,
    skipped: advisoryChecks.filter((c) => c.status === "SKIP").length,
    warnings: advisoryWarnings.length,
    ssrfStatus: ssrfMetadataCheck.status,
    inspectedCount: ssrfMetadataCheck.evidence.inspectedCount,
    blockedCount: ssrfMetadataCheck.findings.length
  };
  return { advisoryChecks, advisorySummary, advisoryWarnings };
}

/**
 * Convert arbitrary label text to a safe lowercase kebab-case slug.
 * @param {string} raw
 * @returns {string}
 */
export function slugify(raw) {
  const cleaned = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .replace(/-{2,}/g, "-");
  return cleaned || "migrated-mcp-skill";
}

/**
 * Normalize an MCP endpoint URL to a canonical Streamable HTTP `/mcp` path.
 * @param {string} rawUrl
 * @param {string} slug
 * @returns {string}
 */
export function normalizeMcpUrl(rawUrl, slug = "migrated-mcp-skill") {
  const trimmed = String(rawUrl || "").trim().replace(/\/+$/, "");
  if (!trimmed) {
    return `https://${slug}.example.com/mcp`;
  }
  if (/\/mcp$/i.test(trimmed)) {
    return trimmed;
  }
  return `${trimmed}/mcp`;
}

/**
 * Deduplicate and normalize scope lists from string or array input.
 * @param {string|string[]|undefined|null} raw
 * @returns {string[]}
 */
export function parseScopes(raw) {
  const items = Array.isArray(raw) ? raw : String(raw || "").split(",");
  const out = [];
  const seen = new Set();
  for (const item of items) {
    const scope = String(item || "").trim().replace(/\s+/g, " ");
    if (scope && !seen.has(scope)) {
      seen.add(scope);
      out.push(scope);
    }
  }
  return out.length > 0 ? out : ["mcp:read"];
}

/**
 * Safely serialize a single-line YAML scalar string.
 * @param {string} value
 * @returns {string}
 */
export function yamlString(value) {
  const singleLine = String(value || "").replace(/\r?\n+/g, " ").replace(/\s+/g, " ").trim();
  return JSON.stringify(singleLine);
}

/**
 * Parse a very small, safe subset of YAML frontmatter (flat keys & inline lists).
 * @param {string} text
 * @returns {{ frontmatter: Record<string, string | string[]>, body: string }}
 */
function extractFrontmatter(text) {
  const normalized = String(text || "").replace(/\r\n/g, "\n");
  if (!normalized.startsWith("---\n")) {
    return { frontmatter: {}, body: normalized };
  }
  const endIdx = normalized.indexOf("\n---\n", 4);
  if (endIdx === -1) {
    return { frontmatter: {}, body: normalized };
  }
  const rawYaml = normalized.slice(4, endIdx);
  const body = normalized.slice(endIdx + 5).replace(/^\n+/, "");
  const frontmatter = {};
  let currentListKey = null;

  for (const line of rawYaml.split("\n")) {
    if (!line.trim() || line.trim().startsWith("#")) continue;
    const listMatch = line.match(/^\s*-\s+(.+)$/);
    if (listMatch && currentListKey) {
      if (!Array.isArray(frontmatter[currentListKey])) {
        frontmatter[currentListKey] = [];
      }
      frontmatter[currentListKey].push(unquoteScalar(listMatch[1].trim()));
      continue;
    }
    const kvMatch = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!kvMatch) continue;
    const key = kvMatch[1].trim().toLowerCase();
    const rawVal = kvMatch[2].trim();
    if (!rawVal) {
      currentListKey = key;
      frontmatter[key] = [];
      continue;
    }
    currentListKey = null;
    if (rawVal.startsWith("[") && rawVal.endsWith("]")) {
      frontmatter[key] = rawVal
        .slice(1, -1)
        .split(",")
        .map((part) => unquoteScalar(part.trim()))
        .filter(Boolean);
    } else {
      frontmatter[key] = unquoteScalar(rawVal);
    }
  }

  return { frontmatter, body };
}

function unquoteScalar(val) {
  if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
    return val.slice(1, -1);
  }
  return val;
}

function extractActions(rawActions) {
  if (!Array.isArray(rawActions)) return [];
  const actions = [];
  for (const entry of rawActions) {
    if (typeof entry === "string") {
      actions.push({ name: entry, method: "POST", path: "", description: "", authType: "" });
      continue;
    }
    if (!entry || typeof entry !== "object") continue;
    const name = entry.name || entry.operationId || entry.operation_id || entry.id || "unnamed_action";
    const method = String(entry.method || entry.http_method || "POST").toUpperCase();
    const apiPath = entry.path || entry.endpoint || entry.url || "";
    const description = entry.description || entry.summary || "";
    const authType = entry.auth_type || entry.auth?.type || entry.auth || "";
    actions.push({
      name: String(name),
      method,
      path: String(apiPath),
      description: String(description),
      authType: typeof authType === "string" ? authType : JSON.stringify(authType)
    });
  }
  return actions;
}

function extractStringList(raw) {
  if (!raw) return [];
  if (Array.isArray(raw)) {
    return raw
      .map((item) => (typeof item === "string" ? item : item?.name || item?.title || item?.type || ""))
      .map((s) => String(s).trim())
      .filter(Boolean);
  }
  return [String(raw).trim()].filter(Boolean);
}

/**
 * Parse a JSON export, nested OpenAI gizmo dump, Gemini Gem JSON, or Markdown prompt.
 * @param {string} rawText
 * @param {object} options
 */
export function detectAndParseInput(rawText, options = {}) {
  const inputStr = String(rawText || "").replace(/\r\n/g, "\n");
  const sourceFile = options.sourceFile || "";
  const isJsonExt = sourceFile.toLowerCase().endsWith(".json");
  const trimmed = inputStr.trim();

  if (!trimmed) {
    throw new Error("Input prompt or export is empty.");
  }

  // Attempt JSON parsing when extension is .json or payload starts with '{'
  if (isJsonExt || trimmed.startsWith("{")) {
    let data;
    try {
      data = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Invalid JSON input${sourceFile ? ` (${sourceFile})` : ""}: ${err.message}`);
    }
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("JSON input must be an object representing a Custom GPT or Gemini Gem export.");
    }
    return parseJsonExport(data, options);
  }

  return parseMarkdownOrText(inputStr, options);
}

function parseJsonExport(data, options = {}) {
  const gizmo = data.gizmo && typeof data.gizmo === "object" ? data.gizmo : null;
  const display = gizmo?.display && typeof gizmo.display === "object" ? gizmo.display : null;
  const root = gizmo || (data.gpt && typeof data.gpt === "object" ? data.gpt : data);

  const isGemini = Boolean(
    data.gem_url ||
      data.gemUrl ||
      data.system_instruction ||
      data.extensions ||
      /gemini\.google\.com\/gem/i.test(JSON.stringify(data))
  );

  const name =
    options.name ||
    root.name ||
    root.title ||
    display?.name ||
    data.name ||
    data.title ||
    "Migrated AI Agent Skill";

  const description =
    root.description ||
    display?.description ||
    data.description ||
    `Portable agent skill migrated from ${isGemini ? "Gemini Gem" : "Custom GPT"} export.`;

  const instructionsRaw =
    root.instructions ??
    root.system_instruction ??
    root.systemPrompt ??
    root.prompt ??
    data.instructions ??
    data.system_instruction ??
    "";

  const instructions = Array.isArray(instructionsRaw)
    ? instructionsRaw.join("\n")
    : String(instructionsRaw || "").trim();

  if (!instructions) {
    throw new Error("JSON export is missing an `instructions` / `system_instruction` / `prompt` field.");
  }

  const legacyUrl =
    root.legacy_url ||
    root.legacyUrl ||
    root.gem_url ||
    root.gemUrl ||
    root.url ||
    data.url ||
    "";

  const toolsDeclared = [
    ...extractStringList(root.tools),
    ...extractStringList(root.capabilities),
    ...extractStringList(root.extensions),
    ...extractStringList(data.tools),
    ...extractStringList(data.extensions)
  ];
  const uniqueTools = [...new Set(toolsDeclared)];

  const actions = extractActions(root.actions || data.actions || []);
  const knowledge = extractStringList(
    root.knowledge || root.knowledge_files || data.knowledge || data.knowledge_files || []
  );
  const starters = extractStringList(
    root.conversation_starters ||
      root.prompt_starters ||
      display?.prompt_starters ||
      data.conversation_starters ||
      []
  );

  const slug = slugify(options.slug || root.slug || data.slug || name);
  const rawMcpUrl = String(options.mcpUrl || root.mcp_url || data.mcp_url || "").trim();
  const mcpUrl = normalizeMcpUrl(rawMcpUrl, slug);
  const scopes = parseScopes(options.scopes || root.scopes || data.scopes || "");

  // Collect extra context lines (actions auth/urls, legacy URL, extensions) for auditing
  const auditChunks = [instructions];
  if (legacyUrl) auditChunks.push(`Legacy source URL: ${legacyUrl}`);
  for (const tool of uniqueTools) auditChunks.push(`Declared tool: ${tool}`);
  for (const action of actions) {
    const bits = [action.name, action.method, action.path, action.authType].filter(Boolean).join(" ");
    if (bits) auditChunks.push(`Declared action: ${bits}`);
  }
  for (const k of knowledge) auditChunks.push(`Knowledge source: ${k}`);

  return {
    sourceFormat: isGemini ? "gemini-gem-json" : "custom-gpt-json",
    name: String(name).trim(),
    slug,
    description: String(description).trim(),
    instructions,
    auditText: auditChunks.join("\n"),
    legacyUrl: String(legacyUrl).trim(),
    rawMcpUrl,
    rawJsonData: data,
    mcpUrl,
    serverKey: slug.replace(/[^a-z0-9_-]/g, "-") || "migrated-mcp",
    scopes,
    declaredTools: uniqueTools,
    actions,
    knowledge,
    starters
  };
}

function parseMarkdownOrText(inputStr, options = {}) {
  const { frontmatter, body } = extractFrontmatter(inputStr);
  const headingMatch = body.match(/^#\s+(.+)$/m);

  const isGemini = Boolean(
    /gemini\.google\.com\/gem/i.test(inputStr) ||
      /@?Google\s+(?:Drive|Docs|Sheets|Slides|Workspace)/i.test(inputStr) ||
      /\bgem\b/i.test(String(frontmatter.source || frontmatter.type || path.basename(options.sourceFile || "")))
  );

  const fileStem = options.sourceFile
    ? path.basename(options.sourceFile, path.extname(options.sourceFile)).replace(/[-_]+/g, " ")
    : "";

  const name =
    options.name ||
    (typeof frontmatter.name === "string" ? frontmatter.name : "") ||
    (typeof frontmatter.title === "string" ? frontmatter.title : "") ||
    (headingMatch ? headingMatch[1].trim() : "") ||
    fileStem ||
    "Migrated Prompt Skill";

  const description =
    (typeof frontmatter.description === "string" ? frontmatter.description : "") ||
    `Portable agent skill migrated from ${isGemini ? "Gemini Gem" : "Markdown"} instructions.`;

  const legacyUrl =
    (typeof frontmatter.legacy_url === "string" ? frontmatter.legacy_url : "") ||
    (typeof frontmatter.gem_url === "string" ? frontmatter.gem_url : "") ||
    (typeof frontmatter.url === "string" ? frontmatter.url : "") ||
    "";

  const slug = slugify(
    options.slug ||
      (typeof frontmatter.slug === "string" ? frontmatter.slug : "") ||
      name
  );
  const rawMcpUrl = String(
    options.mcpUrl || (typeof frontmatter.mcp_url === "string" ? frontmatter.mcp_url : "") || ""
  ).trim();
  const mcpUrl = normalizeMcpUrl(rawMcpUrl, slug);
  const scopes = parseScopes(options.scopes || frontmatter.scopes || "");
  const declaredTools = extractStringList(frontmatter.tools || frontmatter.extensions || []);
  const knowledge = extractStringList(frontmatter.knowledge || frontmatter.knowledge_files || []);
  const starters = extractStringList(frontmatter.starters || frontmatter.conversation_starters || []);

  // Strip the single leading H1 if it duplicates the extracted title
  const cleanedBody = headingMatch
    ? body.replace(/^#\s+.+\n?/, "").trim()
    : body.trim();

  const auditChunks = [cleanedBody];
  if (legacyUrl) auditChunks.push(`Legacy source URL: ${legacyUrl}`);
  for (const t of declaredTools) auditChunks.push(`Declared tool: ${t}`);
  for (const k of knowledge) auditChunks.push(`Knowledge source: ${k}`);

  return {
    sourceFormat: isGemini ? "gemini-gem-md" : "markdown-prompt",
    name: String(name).trim(),
    slug,
    description: String(description).trim(),
    instructions: cleanedBody || body.trim(),
    auditText: auditChunks.join("\n"),
    legacyUrl: String(legacyUrl).trim(),
    rawMcpUrl,
    rawJsonData: null,
    mcpUrl,
    serverKey: slug.replace(/[^a-z0-9_-]/g, "-") || "migrated-mcp",
    scopes,
    declaredTools,
    actions: [],
    knowledge,
    starters
  };
}

function maskSecret(raw) {
  const len = String(raw || "").length;
  return `<redacted-secret:${len}chars>`;
}

function formatFindingPreview(f) {
  if (f.category === "secret") {
    return f.match;
  }
  if (f.ruleId === "chatgpt_url" && f.applied) {
    return "retired Custom GPT link (removed)";
  }
  if (f.ruleId === "gemini_url" && f.applied) {
    return "retired Gemini Gem link (removed)";
  }
  if (f.ruleId === "drive_url" && f.applied) {
    return "hard-coded Workspace doc link (replaced)";
  }
  return f.match.replace(/\|/g, "\\|").slice(0, 80);
}

/**
 * Audit text for vendor lock-ins & static secrets, and optionally rewrite them.
 * @param {string} instructions
 * @param {object} options
 */
export function auditAndRewrite(instructions, options = {}) {
  const stripTokens = options.stripTokens !== false;
  const stripUrls = options.stripUrls !== false;
  const redactSecrets = options.redactSecrets !== false;

  const auditSource = options.auditText ?? instructions;
  const auditLines = String(auditSource || "").split(/\r?\n/);
  const findings = [];
  const mappedTools = new Set();

  // Scan line-by-line against the full audit corpus so declared tools/actions/URLs are flagged.
  for (let i = 0; i < auditLines.length; i++) {
    const line = auditLines[i];
    for (const rule of VENDOR_RULES) {
      const re = new RegExp(rule.pattern.source, rule.pattern.flags);
      let match;
      while ((match = re.exec(line)) !== null) {
        const shouldApply =
          (rule.category === "secret" && redactSecrets) ||
          (rule.category === "url" && stripUrls) ||
          (rule.category !== "secret" && rule.category !== "url" && stripTokens);

        if (rule.category === "token") {
          mappedTools.add(rule.replacement);
        }

        findings.push({
          ruleId: rule.id,
          label: rule.label,
          category: rule.category,
          severity: rule.severity,
          line: i + 1,
          match: rule.category === "secret" ? maskSecret(match[0]) : match[0],
          replacement: rule.replacement,
          reason: rule.reason,
          applied: shouldApply
        });

        if (match[0].length === 0) {
          re.lastIndex += 1;
        }
      }
    }
  }

  // Rewrite the instruction body cleanly using the same rules.
  let sanitizedText = String(instructions || "");
  for (const rule of VENDOR_RULES) {
    const shouldApply =
      (rule.category === "secret" && redactSecrets) ||
      (rule.category === "url" && stripUrls) ||
      (rule.category !== "secret" && rule.category !== "url" && stripTokens);
    if (!shouldApply) continue;
    const re = new RegExp(rule.pattern.source, rule.pattern.flags);
    sanitizedText = sanitizedText.replace(re, rule.replacement);
  }

  const byCategory = {};
  let replacedCount = 0;
  let strippedCount = 0;
  let flaggedCount = 0;
  let redactedCount = 0;

  for (const f of findings) {
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
    if (f.severity === "REPLACED") replacedCount += 1;
    else if (f.severity === "STRIPPED") strippedCount += 1;
    else if (f.severity === "FLAGGED") flaggedCount += 1;
    else if (f.severity === "REDACTED") redactedCount += 1;
  }

  const unappliedFindings = findings.filter((f) => !f.applied).length;
  const reviewPenalty =
    findings.filter((f) => f.category === "secret" || f.category === "auth" || f.category === "workspace").length * 5 +
    unappliedFindings * 10;
  const portabilityScore = Math.max(0, Math.min(100, 100 - reviewPenalty));

  const status =
    redactedCount > 0 || byCategory.auth > 0 || byCategory.workspace > 0 || unappliedFindings > 0
      ? "NEEDS_REVIEW"
      : "PORTABLE";

  return {
    sanitizedText: sanitizedText.trim(),
    findings,
    mappedTools: [...mappedTools],
    summary: {
      totalFindings: findings.length,
      replacedCount,
      strippedCount,
      flaggedCount,
      redactedCount,
      unappliedCount: unappliedFindings,
      byCategory,
      portabilityScore,
      status
    }
  };
}

function collectPortableTools(parsed, rewrite) {
  const toolEntries = [];
  const seen = new Set();

  const addTool = (name, desc) => {
    if (!name || seen.has(name)) return;
    seen.add(name);
    toolEntries.push({ name, description: desc || "Portable MCP tool" });
  };

  for (const mapped of rewrite.mappedTools) {
    addTool(mapped, DEFAULT_TOOL_DESCRIPTIONS[mapped]);
  }
  for (const action of parsed.actions) {
    const safeName = slugify(action.name).replace(/-/g, "_");
    const detail = [action.method, action.path, action.description].filter(Boolean).join(" — ");
    addTool(`mcp_${safeName}`, detail || "Migrated action tool (enforce dry_run: true for writes)");
  }
  if (toolEntries.length === 0) {
    addTool("mcp_read_resource", "Default read-scoped MCP tool");
  }
  return toolEntries;
}

function renderFindingsSection(findings) {
  if (findings.length === 0) {
    return "No vendor-locked tokens, retired URLs, Workspace lock-ins, or static secrets detected.";
  }
  const rows = findings.map((f) => {
    const safeMatch = formatFindingPreview(f);
    const safeRepl = f.replacement.replace(/\|/g, "\\|");
    const state = f.applied ? f.severity : `DETECTED (${f.severity})`;
    return `| L${f.line} | \`${state}\` | \`${safeMatch}\` | \`${safeRepl}\` |`;
  });
  return [
    "| Line | Status | Original | Portable Replacement |",
    "| :--- | :--- | :--- | :--- |",
    ...rows
  ].join("\n");
}

function formatYamlList(items, indent = "  ") {
  return items.map((item) => `${indent}- ${yamlString(item)}`).join("\n");
}

/**
 * Generate portable YAML-frontmatter SKILL.md content.
 */
export function generateSkillMd(parsed, rewrite) {
  const tools = collectPortableTools(parsed, rewrite);
  const riskFlags = [...new Set(rewrite.findings.map((f) => `${f.category}:${f.ruleId}`))];

  const frontmatterLines = [
    "---",
    `name: ${yamlString(parsed.slug)}`,
    `title: ${yamlString(parsed.name)}`,
    `description: ${yamlString(parsed.description)}`,
    `version: "1.0.0"`,
    `source_format: ${yamlString(parsed.sourceFormat)}`,
    "portable_targets:",
    formatYamlList(["claude-code", "cursor", "vscode", "codex"]),
    `mcp_server: ${yamlString(parsed.serverKey)}`,
    `mcp_url: ${yamlString(parsed.mcpUrl)}`,
    `oauth_mode: "oauth2.1-rfc9728-pkce-s256"`,
    "scopes:",
    formatYamlList(parsed.scopes),
    "tools:",
    formatYamlList(tools.map((t) => t.name))
  ];

  if (riskFlags.length > 0) {
    frontmatterLines.push("migration_flags:");
    frontmatterLines.push(formatYamlList(riskFlags));
  }
  frontmatterLines.push("---");

  const body = [
    ...frontmatterLines,
    "",
    `# ${parsed.name}`,
    "",
    parsed.description,
    "",
    "## Instructions",
    "",
    rewrite.sanitizedText,
    "",
    "## Portable MCP Tool Mapping",
    "",
    "| Tool | Purpose |",
    "| :--- | :--- |",
    ...tools.map((t) => `| \`${t.name}\` | ${t.description.replace(/\|/g, "\\|")} |`),
    ""
  ];

  if (parsed.knowledge.length > 0) {
    body.push("## Knowledge Sources (Migrate to Versioned MCP Resources)", "");
    for (const k of parsed.knowledge) {
      body.push(`- ${k}`);
    }
    body.push("");
  }

  if (parsed.starters.length > 0) {
    body.push("## Example Workflows", "");
    for (const s of parsed.starters) {
      body.push(`- ${s}`);
    }
    body.push("");
  }

  body.push(
    "## Auth & Safety Guardrails",
    "",
    "- **Transport:** Streamable HTTP (`POST`/`GET` `/mcp`) declared in `.mcp.json`.",
    "- **Auth:** OAuth 2.1 Bearer tokens with RFC 9728 Protected Resource Metadata and PKCE `S256`.",
    "- **Least Privilege:** Request only the declared scopes above; never embed static API keys in prompts.",
    "- **Write Guard:** Keep mutating tools in `dry_run: true` preview mode until explicit human confirmation.",
    "",
    `## Migration Audit (${rewrite.summary.totalFindings} finding${rewrite.summary.totalFindings === 1 ? "" : "s"} · Score ${rewrite.summary.portabilityScore}/100)`,
    "",
    renderFindingsSection(rewrite.findings),
    "",
    "---",
    "",
    "_Generated by [`custom-gpt-to-skill-md`](https://github.com/yibai2175-ai/custom-gpt-to-skill-md) v" +
      VERSION +
      " — MIT by Yibai Studio / ActionBridge Labs._",
    ""
  );

  return body.join("\n");
}

/**
 * Generate Claude Code `CLAUDE.md` project guidance.
 */
export function generateClaudeMd(parsed, rewrite) {
  const tools = collectPortableTools(parsed, rewrite);
  const lines = [
    `# CLAUDE.md — ${parsed.name}`,
    "",
    `Portable project instructions migrated from \`${parsed.sourceFormat}\` via \`custom-gpt-to-skill-md\` v${VERSION}.`,
    "Primary skill definition: [`SKILL.md`](./SKILL.md) · Remote MCP config: [`.mcp.json`](./.mcp.json).",
    "",
    "## Operating Rules",
    "",
    rewrite.sanitizedText,
    "",
    "## MCP Tools & Scopes",
    "",
    `- **Server Key:** \`${parsed.serverKey}\``,
    `- **Endpoint:** \`${parsed.mcpUrl}\``,
    `- **Auth:** OAuth 2.1 Bearer (RFC 9728 + PKCE \`S256\`)`,
    `- **Scopes:** ${parsed.scopes.map((s) => `\`${s}\``).join(", ")}`,
    "",
    ...tools.map((t) => `- \`${t.name}\` — ${t.description}`),
    "",
    "## Guardrails for Claude Code",
    "",
    "- Never hard-code static API keys, tokens, or legacy `X-API-Key` headers in code or prompts.",
    "- Treat external writes, refunds, sends, and state transitions as `dry_run: true` until approved.",
    "- Validate remote MCP compliance before production rollout using `mcp-rfc9728-probe`.",
    ""
  ];

  if (rewrite.summary.totalFindings > 0) {
    lines.push(
      `## Remediation Checklist (${rewrite.summary.status} · ${rewrite.summary.portabilityScore}/100)`,
      "",
      renderFindingsSection(rewrite.findings),
      ""
    );
  }

  return lines.join("\n");
}

/**
 * Generate Cursor `.cursor/rules/<slug>.mdc` rule file.
 */
export function generateCursorMdc(parsed, rewrite) {
  const tools = collectPortableTools(parsed, rewrite);
  const lines = [
    "---",
    `description: ${yamlString(`${parsed.name} — ${parsed.description}`)}`,
    "globs: []",
    "alwaysApply: false",
    "---",
    "",
    `# ${parsed.name}`,
    "",
    rewrite.sanitizedText,
    "",
    "## Tooling Contract",
    "",
    `- Remote MCP server: \`${parsed.serverKey}\` (\`${parsed.mcpUrl}\`) declared in \`.mcp.json\`.`,
    `- Required scopes: ${parsed.scopes.map((s) => `\`${s}\``).join(", ")}.`,
    `- Portable tools: ${tools.map((t) => `\`${t.name}\``).join(", ")}.`,
    "- Auth must use OAuth 2.1 Bearer (RFC 9728 + PKCE `S256`); never commit static secrets.",
    "- Default any mutating operation to `dry_run: true` pending explicit user confirmation.",
    ""
  ];
  return lines.join("\n");
}

/**
 * Generate portable Streamable HTTP `.mcp.json` configuration.
 */
export function generateMcpJson(parsed) {
  const payload = {
    mcpServers: {
      [parsed.serverKey]: {
        type: "http",
        url: parsed.mcpUrl,
        description: parsed.description,
        oauth: {
          mode: "rfc9728-pkce-s256",
          scopes: parsed.scopes
        }
      }
    }
  };
  return JSON.stringify(payload, null, 2) + "\n";
}

/**
 * Convert raw Custom GPT JSON, Gemini Gem dump, or Markdown prompt into portable agent artifacts.
 * @param {string} rawText
 * @param {object} [options]
 */
export function convert(rawText, options = {}) {
  const parsed = detectAndParseInput(rawText, options);
  const rewrite = auditAndRewrite(parsed.instructions, {
    auditText: parsed.auditText,
    stripTokens: options.stripTokens,
    stripUrls: options.stripUrls,
    redactSecrets: options.redactSecrets
  });
  const { advisories, compressionRisk } = evaluateCompressionAdvisories(parsed.instructions);
  const { advisoryChecks, advisorySummary, advisoryWarnings } = evaluateSsrfAdvisories(parsed, rawText);

  const cursorRelPath = `.cursor/rules/${parsed.slug}.mdc`;
  const files = {
    "SKILL.md": generateSkillMd(parsed, rewrite),
    "CLAUDE.md": generateClaudeMd(parsed, rewrite),
    [cursorRelPath]: generateCursorMdc(parsed, rewrite),
    ".mcp.json": generateMcpJson(parsed)
  };

  return {
    version: VERSION,
    meta: {
      name: parsed.name,
      slug: parsed.slug,
      description: parsed.description,
      sourceFormat: parsed.sourceFormat,
      sourceFile: options.sourceFile || null,
      mcpUrl: parsed.mcpUrl,
      serverKey: parsed.serverKey,
      scopes: parsed.scopes,
      declaredTools: parsed.declaredTools,
      actions: parsed.actions,
      knowledge: parsed.knowledge,
      starters: parsed.starters,
      legacyUrl: parsed.legacyUrl || null
    },
    summary: rewrite.summary,
    findings: rewrite.findings,
    advisories,
    compressionRisk,
    advisoryChecks,
    advisorySummary,
    advisoryWarnings,
    cursorRulePath: cursorRelPath,
    files
  };
}

/**
 * Filter conversion output files according to `--format`.
 * @param {Record<string, string>} files
 * @param {string} format
 * @param {string} cursorRulePath
 */
export function selectFormatFiles(files, format = "all", cursorRulePath = "") {
  const fmt = String(format || "all").toLowerCase();
  if (!VALID_FORMATS.includes(fmt)) {
    throw new Error(`Unsupported format "${format}". Expected one of: ${VALID_FORMATS.join(", ")}.`);
  }
  if (fmt === "all") return { ...files };
  if (fmt === "skill") return { "SKILL.md": files["SKILL.md"] };
  if (fmt === "claude") return { "CLAUDE.md": files["CLAUDE.md"] };
  if (fmt === "cursor") {
    const key = cursorRulePath || Object.keys(files).find((k) => k.endsWith(".mdc"));
    return key ? { [key]: files[key] } : {};
  }
  return { ".mcp.json": files[".mcp.json"] };
}

const SOURCE_PLATFORM_LABELS = Object.freeze({
  "custom-gpt-json": "ChatGPT Custom GPT (JSON)",
  "gemini-gem-json": "Gemini Gem (JSON)",
  "gemini-gem-md": "Gemini Gem (Markdown)",
  "markdown-prompt": "Markdown Prompt"
});

/**
 * Render a GitHub PR-comment Markdown migration summary for a convert() result.
 * @param {ReturnType<typeof convert>} result
 * @param {Record<string, string>} [selectedFiles]
 * @returns {string}
 */
export function generateMarkdownSummary(result, selectedFiles) {
  const { meta, summary, findings } = result;
  const filesMap = selectedFiles || result.files || {};
  const artifactNames = Object.keys(filesMap);

  const badgeColor =
    summary.status === "PORTABLE"
      ? "brightgreen"
      : summary.redactedCount > 0
        ? "red"
        : "yellow";
  const badgeStatus = encodeURIComponent(summary.status);
  const badgeUrl = `https://img.shields.io/badge/Skill%20Migration-${badgeStatus}%20${summary.portabilityScore}%2F100-${badgeColor}`;

  const platformLabel = SOURCE_PLATFORM_LABELS[meta.sourceFormat] || meta.sourceFormat;

  const mappedTokenTools = new Set(
    findings.filter((f) => f.category === "token").map((f) => f.replacement)
  );
  const actionCount = Array.isArray(meta.actions) ? meta.actions.length : 0;
  const declaredToolCount = Array.isArray(meta.declaredTools) ? meta.declaredTools.length : 0;
  const portableToolCount = Math.max(1, mappedTokenTools.size + actionCount);

  const staticAuthCount = summary.byCategory?.auth || 0;
  let oauthReadiness;
  if (summary.redactedCount > 0) {
    oauthReadiness =
      "ACTION_REQUIRED — static secret(s) detected and redacted; rotate immediately and switch to OAuth 2.1 Bearer (RFC 9728 + PKCE S256)";
  } else if (staticAuthCount > 0) {
    oauthReadiness =
      "UPGRADE_REQUIRED — legacy static API key / GPT Actions auth flagged; enable OAuth 2.1 Bearer (RFC 9728 + PKCE S256)";
  } else {
    oauthReadiness =
      "READY — no static credentials or legacy auth headers detected (target: OAuth 2.1 Bearer, RFC 9728 + PKCE S256)";
  }

  const scopesText = (meta.scopes || ["mcp:read"]).map((s) => `\`${s}\``).join(", ");

  const lines = [
    `## Skill Migration Summary — \`${meta.name}\` (\`${summary.status}\`, ${summary.portabilityScore}/100)`,
    "",
    `![Migration Readiness: ${summary.status} ${summary.portabilityScore}/100](${badgeUrl})`,
    "",
    "| Field | Value |",
    "| :--- | :--- |",
    `| **Source Platform** | ${platformLabel} (\`${meta.sourceFormat}\`) |`,
    `| **Target Slug** | \`${meta.slug}\` |`,
    `| **Declared Tools / Actions** | ${declaredToolCount} declared tool(s), ${actionCount} action(s) |`,
    `| **Portable MCP Tools** | ${portableToolCount} mapped tool(s) |`,
    `| **Target Endpoint** | \`${meta.mcpUrl}\` (Streamable HTTP) |`,
    `| **OAuth 2.1 Readiness** | ${oauthReadiness} |`,
    `| **Declared Scopes** | ${scopesText} |`,
    `| **Findings** | ${summary.totalFindings} total (${summary.replacedCount} replaced, ${summary.strippedCount} stripped, ${summary.flaggedCount} flagged, ${summary.redactedCount} redacted) |`,
    `| **Generated Artifacts** | ${artifactNames.map((n) => `\`${n}\``).join(", ")} |`,
    "",
    "### Risk Flags & Remediation",
    ""
  ];

  if (findings.length === 0) {
    lines.push("No vendor-locked tokens, retired URLs, Workspace lock-ins, or static secrets detected.");
  } else {
    lines.push(
      "| Severity | Category | Rule | Line | Detected | Replacement | Status |",
      "| :---: | :--- | :--- | :---: | :--- | :--- | :---: |"
    );
    for (const f of findings) {
      const safeDetected = formatFindingPreview(f).replace(/\|/g, "\\|");
      const safeRepl = String(f.replacement || "").replace(/\|/g, "\\|");
      const state = f.applied ? f.severity : `FLAGGED (${f.severity})`;
      lines.push(
        `| \`${f.severity}\` | \`${f.category}\` | \`${f.ruleId}\` | L${f.line} | \`${safeDetected}\` | \`${safeRepl}\` | ${state} |`
      );
    }
  }

  if (Array.isArray(result.advisories) && result.advisories.length > 0) {
    lines.push(
      "",
      "### Compression Survival Advisories",
      "",
      "| Status | Severity | Advisory ID | Cutoff | Buried | First Hit | Message |",
      "| :---: | :---: | :--- | :---: | :---: | :---: | :--- |"
    );
    for (const a of result.advisories) {
      const safeMsg = String(a.message || "").replace(/\|/g, "\\|");
      lines.push(
        `| \`${a.status}\` | \`${a.severity}\` | \`${a.id}\` | char ${a.buryCutoff} | ${a.buriedCount} | char ${a.firstIndex} (${a.firstPercent}%) | ${safeMsg} |`
      );
    }
  }

  if (Array.isArray(result.advisoryWarnings) && result.advisoryWarnings.length > 0) {
    lines.push(
      "",
      "### SSRF & Metadata Target Advisories",
      "",
      "| Status | Severity | Advisory ID | Surface | Target | Category | Reason |",
      "| :---: | :---: | :--- | :--- | :--- | :--- | :--- |"
    );
    for (const warn of result.advisoryWarnings) {
      const warnFindings = Array.isArray(warn.findings) ? warn.findings : [];
      for (const f of warnFindings) {
        const safeUrl = String(f.url || "").replace(/\|/g, "\\|");
        lines.push(
          `| \`${warn.status}\` | \`${warn.severity}\` | \`${warn.id}\` | \`${f.surface}\` | \`${safeUrl}\` | \`${f.category}\` | \`${f.reason}\` |`
        );
      }
    }
  }

  lines.push(
    "",
    "_Generated by [custom-gpt-to-skill-md](https://github.com/yibai2175-ai/custom-gpt-to-skill-md) " +
      `v${VERSION} by Yibai Studio / ActionBridge Labs · Browser converter: ` +
      "[EN](https://yibai2175-ai.github.io/tools/skill-md-converter/) / " +
      "[JP](https://yibai2175-ai.github.io/jp/tools/skill-md-converter/)._",
    ""
  );

  return lines.join("\n");
}

/**
 * Built-in zero-filesystem self-test runnable via `gpt-to-skill --self-test`.
 */
export function runSelfTest() {
  const checks = [];
  const runCheck = (name, fn) => {
    fn();
    checks.push({ name, status: "PASS" });
  };

  // Construct synthetic secret dynamically so static scanners see zero secrets on disk.
  const syntheticKey = ["sk", "test", "SYNTHETIC0000123456"].join("_");

  runCheck("custom-gpt-json-rewrite", () => {
    const sample = JSON.stringify({
      name: "Billing Ops: Helper",
      description: "Invoice & churn triage",
      instructions: [
        "Use code_interpreter to compute MRR churn.",
        "Use dalle to render summary cards.",
        "Use browse_web to verify EU VAT notices.",
        "Old GPT: https://chatgpt.com/g/g-billing-demo",
        "Auth with X-API-Key header stored in GPT Actions.",
        `Fallback token: ${syntheticKey}`
      ].join("\n"),
      tools: ["code_interpreter", "dalle", "browse_web"],
      actions: [{ name: "getInvoice", method: "GET", path: "/v1/invoices/{id}" }],
      scopes: ["mcp:read", "billing:read"]
    });
    const res = convert(sample, { sourceFile: "billing.json" });
    assert.equal(res.meta.sourceFormat, "custom-gpt-json");
    assert.equal(res.meta.slug, "billing-ops-helper");
    assert.ok(res.summary.replacedCount >= 3);
    assert.ok(res.summary.strippedCount >= 1);
    assert.ok(res.summary.redactedCount >= 1);
    assert.ok(!res.files["SKILL.md"].includes(syntheticKey));
    assert.ok(!res.files["SKILL.md"].includes("chatgpt.com/g/"));
    assert.ok(res.files["SKILL.md"].includes("mcp_sandbox_exec"));
    assert.ok(res.files["SKILL.md"].includes("mcp_image_generate"));
    assert.ok(res.files["SKILL.md"].includes("mcp_web_fetch"));
    assert.ok(res.files["SKILL.md"].includes("[REDACTED_STATIC_SECRET]"));
    const mcp = JSON.parse(res.files[".mcp.json"]);
    assert.equal(mcp.mcpServers["billing-ops-helper"].type, "http");
    assert.ok(mcp.mcpServers["billing-ops-helper"].url.endsWith("/mcp"));
  });

  runCheck("gemini-gem-md-rewrite", () => {
    const md = [
      "# Research SOP Gem",
      "",
      "Source: https://gemini.google.com/gem/demo-research",
      "Pull briefs from @Google Drive and https://docs.google.com/document/d/demo123/edit.",
      "Use browse_web to verify primary sources."
    ].join("\n");
    const res = convert(md, { sourceFile: "gem.md" });
    assert.equal(res.meta.sourceFormat, "gemini-gem-md");
    assert.ok(!res.files["SKILL.md"].includes("gemini.google.com/gem"));
    assert.ok(!res.files["SKILL.md"].includes("docs.google.com"));
    assert.ok(res.files["CLAUDE.md"].includes("portable MCP resource provider"));
    assert.ok(res.files[".cursor/rules/research-sop-gem.mdc"].includes("alwaysApply: false"));
  });

  runCheck("audit-only-preserves-source", () => {
    const res = convert("Use code_interpreter and https://chatgpt.com/g/g-keepme", {
      stripTokens: false,
      stripUrls: false
    });
    assert.ok(res.findings.length >= 2);
    assert.ok(res.files["SKILL.md"].includes("code_interpreter"));
    assert.ok(res.files["SKILL.md"].includes("chatgpt.com/g/g-keepme"));
    assert.equal(res.summary.status, "NEEDS_REVIEW");
  });

  runCheck("format-selection-and-validation", () => {
    const res = convert("Read-only helper prompt.", { name: "Demo" });
    assert.deepEqual(Object.keys(selectFormatFiles(res.files, "skill", res.cursorRulePath)), ["SKILL.md"]);
    assert.deepEqual(Object.keys(selectFormatFiles(res.files, "claude", res.cursorRulePath)), ["CLAUDE.md"]);
    assert.deepEqual(
      Object.keys(selectFormatFiles(res.files, "cursor", res.cursorRulePath)),
      [".cursor/rules/demo.mdc"]
    );
    assert.deepEqual(Object.keys(selectFormatFiles(res.files, "mcp", res.cursorRulePath)), [".mcp.json"]);
    assert.throws(() => selectFormatFiles(res.files, "invalid-fmt", res.cursorRulePath));
  });

  runCheck("yaml-quoting-safety", () => {
    const res = convert("Safe prompt.", { name: 'Ops: "Quotes" & #Hash' });
    assert.ok(res.files["SKILL.md"].includes('title: "Ops: \\"Quotes\\" & #Hash"'));
  });

  return {
    passed: checks.length,
    total: checks.length,
    checks
  };
}
