// Verification (RFC 9421 section 3.2) and the checks on what each signature
// covers. Findings carry a stable code (HSnnn) and a severity; README.md has
// the full table.

import {
  canonicalAlgorithm,
  describeKind,
  impliedAlgorithm,
  isHttpAlgorithm,
  isKnownAlgorithm,
  keyMismatch,
  verify as cryptoVerify,
} from "./algorithms.ts";
import { readSignatureFields, signatureBase, BaseError, type SignatureEntry } from "./base.ts";
import { ComponentError, targetOf, type Context } from "./components.ts";
import { checkDigests, type DigestResult } from "./digest.ts";
import type { Key } from "./keys.ts";
import { lines, type Message, type Request } from "./message.ts";
import { parseDictionary, serializeDictionary, serializeParams, SfError, type BareItem, type Item } from "./sf.ts";

export type Severity = "info" | "low" | "medium" | "high";
export const SEVERITIES: Severity[] = ["info", "low", "medium", "high"];

export interface Finding {
  code: string;
  severity: Severity;
  label?: string; // the signature it is about, if any
  message: string;
}

export type Status = "valid" | "invalid" | "unverified" | "error" | "skipped";

export interface SignatureReport {
  label: string;
  status: Status;
  reason?: string;
  keyid?: string;
  key?: string; // which key verified it, and where it came from
  algorithm?: string;
  algorithmSource?: string;
  created?: number;
  expires?: number;
  nonce?: string;
  tag?: string;
  covered: string[];
  base?: string;
}

export interface Report {
  kind: Message["kind"];
  summary: string; // "POST /foo" or "200 OK"
  signatures: SignatureReport[];
  digests: DigestResult[];
  findings: Finding[];
}

export interface Keyring {
  keys: Key[];
  // Web Bot Auth: keys published by each Signature-Agent URL.
  directories?: Map<string, Key[]>;
}

export interface Options {
  now?: number; // UNIX seconds; defaults to the current time
  skew?: number; // allowed clock difference, seconds (default 60)
  maxAge?: number; // reject signatures created longer ago than this
  algorithm?: string; // the algorithm every key uses, if known out of band
  allow?: string[]; // algorithms the application accepts (default: all known)
  tag?: string; // only verify signatures with this tag
  require?: string[]; // component identifiers every signature must cover
  webBotAuth?: boolean; // apply the Web Bot Auth rules to every signature, not only tag="web-bot-auth"
}

const TARGET_COMPONENTS = ["@method", "@target-uri", "@request-target", "@authority", "@path", "@query", "@query-param", "@scheme", "host"];
const WBA_TAG = "web-bot-auth";

export function verifyMessage(ctx: Context, keyring: Keyring, opt: Options = {}): Report {
  const msg = ctx.message;
  const now = opt.now ?? Math.floor(Date.now() / 1000);
  const skew = opt.skew ?? 60;
  const findings: Finding[] = [];
  const add = (code: string, severity: Severity, message: string, label?: string): void => {
    findings.push(label === undefined ? { code, severity, message } : { code, severity, label, message });
  };

  const summary = msg.kind === "request" ? `${msg.method} ${msg.target}` : `${msg.status}${msg.reason ? " " + msg.reason : ""}`;
  for (const n of msg.notes) add("HS060", n.includes("both Transfer-Encoding") ? "high" : "medium", n);

  const fields = readSignatureFields(msg);
  for (const e of fields.errors) add("HS003", "high", e);
  for (const d of fields.duplicateLabels) {
    add(
      "HS004",
      "high",
      `label "${d.label}" appears more than once in ${d.field}; a Dictionary keeps the last one, a reader that keeps the first sees a different signature (RFC 9421 section 4.1 requires unique labels)`,
      d.label,
    );
  }
  for (const f of fields.inTrailers) add("HS006", "low", `${f} is sent as a trailer, which intermediaries may drop (section 4.1)`);
  if (fields.rawInput && fields.errors.length === 0) {
    try {
      const strict = serializeDictionary(parseDictionary(fields.rawInput));
      if (strict !== fields.rawInput) {
        add(
          "HS005",
          "info",
          "Signature-Input is not in strict serialization; the signature base uses the strict form, so a verifier that copies the raw text into @signature-params builds a different base",
        );
      }
    } catch {
      // already reported as HS003
    }
  }

  const digests = checkDigests(msg, ctx.request);
  if (fields.entries.length === 0 && fields.errors.length === 0) add("HS007", "info", "the message has no signature");

  const reports: SignatureReport[] = [];
  for (const entry of fields.entries) {
    reports.push(checkSignature(entry, ctx, keyring, opt, now, skew, digests, add));
  }

  const checked = reports.filter((r) => r.status !== "skipped");
  const statuses = new Set(checked.map((r) => r.status));
  if (checked.length > 1 && statuses.has("valid") && statuses.size > 1) {
    add(
      "HS050",
      "medium",
      "some signatures are valid and some are not; the application has to choose by label, tag or key, not by whichever it finds first (section 7.2.6)",
    );
  }
  if (opt.tag !== undefined && fields.entries.length > 0 && checked.length === 0) {
    add("HS051", "high", `no signature has tag="${opt.tag}"`);
  }

  // Digest results that no signature covers are still worth saying.
  for (const d of digests) {
    if (d.status === "mismatch" && !findings.some((f) => f.code === "HS027" && f.message.includes(d.field))) {
      add("HS027", "medium", `${d.field} ${d.algorithm} does not match the content (not covered by a valid signature): ${d.detail}`);
    }
    if (d.status === "malformed") add("HS028", "medium", `${d.field}${d.algorithm ? " " + d.algorithm : ""} is malformed: ${d.detail}`);
  }

  if (msg.kind === "request") hostChecks(msg, add);

  findings.sort((a, b) => SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity));
  return { kind: msg.kind, summary, signatures: reports, digests, findings };
}

function hostChecks(req: Request, add: (c: string, s: Severity, m: string, l?: string) => void): void {
  const hosts = lines(req.headers, "host");
  if (hosts.length > 1) add("HS061", "high", `the request has ${hosts.length} Host fields; a verifier and the application can read different authorities`);
  if (hosts.length === 0 && req.target.startsWith("/")) add("HS061", "medium", "the request has no Host field, so @authority is not defined");
  const abs = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)/.exec(req.target);
  if (abs && hosts.length === 1) {
    const a = (abs[1] ?? "").toLowerCase();
    const h = (hosts[0]?.value ?? "").toLowerCase();
    if (a !== h) {
      add(
        "HS061",
        "medium",
        `the request-target names ${abs[1]} but Host is ${hosts[0]?.value}; @authority follows the request-target, an application that reads Host sees another authority`,
      );
    }
  }
}

function param(params: Map<string, BareItem>, name: string): BareItem | undefined {
  return params.get(name);
}

function checkSignature(
  entry: SignatureEntry,
  ctx: Context,
  keyring: Keyring,
  opt: Options,
  now: number,
  skew: number,
  digests: DigestResult[],
  add: (c: string, s: Severity, m: string, l?: string) => void,
): SignatureReport {
  const label = entry.label;
  const report: SignatureReport = { label, status: "error", covered: [] };
  const finding = (code: string, sev: Severity, m: string): void => add(code, sev, m, label);

  if (entry.problems.length > 0 || !entry.input) {
    report.reason = entry.problems.join("; ") || "no Signature-Input member";
    finding("HS003", "high", `signature "${label}" cannot be verified: ${report.reason}`);
    return report;
  }
  const input = entry.input;
  report.covered = input.items.map((i) => (i.value.type === "string" ? i.value.value : String(i.value.value)) + serializeParamsSafe(i));

  // Signature parameters (section 2.3) and their types.
  const p = input.params;
  const typeProblems: string[] = [];
  const intParam = (n: string): number | undefined => {
    const v = param(p, n);
    if (v === undefined) return undefined;
    if (v.type !== "integer") {
      typeProblems.push(`${n} is not an Integer`);
      return undefined;
    }
    return v.value;
  };
  const strParam = (n: string): string | undefined => {
    const v = param(p, n);
    if (v === undefined) return undefined;
    if (v.type !== "string") {
      typeProblems.push(`${n} is not a String`);
      return undefined;
    }
    return v.value;
  };
  const created = intParam("created");
  const expires = intParam("expires");
  const alg = strParam("alg");
  const keyid = strParam("keyid");
  const nonce = strParam("nonce");
  const tag = strParam("tag");
  if (created !== undefined) report.created = created;
  if (expires !== undefined) report.expires = expires;
  if (keyid !== undefined) report.keyid = keyid;
  if (nonce !== undefined) report.nonce = nonce;
  if (tag !== undefined) report.tag = tag;
  const unknown = [...p.keys()].filter((k) => !["created", "expires", "nonce", "alg", "keyid", "tag"].includes(k));
  if (unknown.length > 0) finding("HS046", "info", `signature parameter(s) ${unknown.join(", ")} are not in the RFC 9421 registry and were not checked`);
  if (typeProblems.length > 0) finding("HS045", "high", `signature parameters are malformed: ${typeProblems.join("; ")}`);

  if (opt.tag !== undefined && tag !== opt.tag) {
    report.status = "skipped";
    report.reason = `tag is ${tag === undefined ? "absent" : `"${tag}"`}, not "${opt.tag}"`;
    return report;
  }

  // The signature base.
  let base: string;
  try {
    base = signatureBase(input, ctx).text;
    report.base = base;
  } catch (e) {
    if (!(e instanceof BaseError)) throw e;
    report.reason = `no signature base: ${e.message}`;
    finding("HS002", "high", `the signature base cannot be created: ${e.message}`);
    coverageChecks(report, ctx, digests, opt, finding);
    return report;
  }

  // Key and algorithm (section 3.2 steps 5 and 6).
  const verdict = resolveAndVerify(report, keyid, alg, keyring, opt, base, entry.value ?? new Uint8Array(), finding);
  report.status = verdict.status;
  if (verdict.reason !== undefined) report.reason = verdict.reason;

  timeChecks(report, now, skew, opt, finding);
  coverageChecks(report, ctx, digests, opt, finding);
  if (opt.webBotAuth || tag === WBA_TAG) webBotAuthChecks(report, ctx, keyring, verdict.key, finding);
  return report;
}

function serializeParamsSafe(i: Item): string {
  try {
    return serializeParams(i.params);
  } catch {
    return [...i.params.keys()].map((k) => `;${k}`).join("");
  }
}

function resolveAndVerify(
  report: SignatureReport,
  keyid: string | undefined,
  alg: string | undefined,
  keyring: Keyring,
  opt: Options,
  base: string,
  sig: Uint8Array,
  finding: (c: string, s: Severity, m: string) => void,
): { status: Status; reason?: string; key?: Key } {
  let candidates: Key[];
  if (keyid === undefined) {
    candidates = keyring.keys.length === 1 ? keyring.keys : [];
    if (candidates.length === 0) {
      finding("HS010", "medium", "the signature has no keyid, and no single key was given to verify it with");
      return { status: "unverified", reason: "no keyid and no single configured key" };
    }
  } else {
    candidates = keyring.keys.filter((k) => k.id === keyid || k.thumbprint === keyid);
    if (candidates.length === 0) {
      finding("HS010", "medium", `no key is known for keyid "${keyid}"`);
      return { status: "unverified", reason: `no key for keyid "${keyid}"` };
    }
  }

  if (alg !== undefined && !isHttpAlgorithm(alg)) {
    const why = isKnownAlgorithm(alg)
      ? `alg="${alg}" is a JWS algorithm name; JWS algorithms are not signalled with the alg parameter (section 3.3.7)`
      : `alg="${alg}" is not in the HTTP Signature Algorithms registry`;
    finding("HS013", "high", why);
    return { status: "invalid", reason: why };
  }

  let last: { status: Status; reason?: string; crypto?: boolean } = { status: "invalid", reason: "no key verified it" };
  for (const key of candidates) {
    // Each place the algorithm can come from must agree (step 6.5).
    const sources: { from: string; alg: string }[] = [];
    if (key.alg !== undefined) sources.push({ from: "configuration for this key", alg: key.alg });
    else if (opt.algorithm !== undefined) sources.push({ from: "configuration", alg: opt.algorithm });
    if (key.jwkAlg !== undefined) sources.push({ from: "the key's JWK", alg: key.jwkAlg });
    if (alg !== undefined) sources.push({ from: "the alg parameter", alg });
    const distinct = [...new Set(sources.map((s) => canonicalAlgorithm(s.alg)))];
    if (distinct.length > 1) {
      const why = `the algorithm is given differently by ${sources.map((s) => `${s.from} (${s.alg})`).join(" and ")}; section 3.2 step 6.5 says verification must fail`;
      finding("HS011", "high", why);
      last = { status: "invalid", reason: why };
      continue;
    }
    let resolved = distinct[0];
    let from = sources[0]?.from;
    if (resolved === undefined) {
      const implied = impliedAlgorithm(key);
      if (implied === null) {
        const why = `the algorithm for ${key.id} (${describeKind(key)}) cannot be determined: there is no alg parameter and none was configured`;
        finding("HS015", "medium", why);
        last = { status: "unverified", reason: why };
        continue;
      }
      resolved = implied;
      from = "the key type";
    }
    if (opt.allow && !opt.allow.map(canonicalAlgorithm).includes(canonicalAlgorithm(resolved))) {
      const why = `${resolved} is not an allowed algorithm`;
      finding("HS013", "high", why);
      last = { status: "invalid", reason: why };
      continue;
    }
    const mismatch = keyMismatch(resolved, key);
    if (mismatch) {
      const why =
        from === "the alg parameter"
          ? `the alg parameter asks for ${resolved} but the key for this keyid is ${describeKind(key)}; trusting alg over the key is algorithm confusion: ${mismatch}`
          : mismatch;
      finding("HS012", "high", why);
      last = { status: "invalid", reason: why };
      continue;
    }
    if ((key.kind === "rsa" || key.kind === "rsa-pss") && (key.bits ?? 0) < 2048) {
      finding("HS014", "medium", `${key.id} is a ${key.bits}-bit RSA key; 2048 bits is the usual minimum`);
    }
    if (key.kind === "secret" && (key.bits ?? 0) < 256) {
      finding("HS014", "medium", `the shared secret ${key.id} is ${key.bits} bits; hmac-sha256 wants at least 256`);
    }
    report.algorithm = resolved;
    if (from !== undefined) report.algorithmSource = from;
    const out = cryptoVerify(resolved, key, Buffer.from(base, "ascii"), sig);
    if (out.ok) {
      report.key = `${key.id} (${describeKind(key)}, ${key.source})`;
      return { status: "valid", key };
    }
    last = { status: "invalid", reason: out.reason, crypto: true };
  }
  if (last.crypto) finding("HS001", "high", `the signature is not valid: ${last.reason ?? ""}`);
  return last.reason === undefined ? { status: last.status } : { status: last.status, reason: last.reason };
}

function timeChecks(r: SignatureReport, now: number, skew: number, opt: Options, finding: (c: string, s: Severity, m: string) => void): void {
  const iso = (t: number): string => new Date(t * 1000).toISOString().replace(".000", "");
  if (r.created === undefined) {
    finding("HS040", "medium", "there is no created parameter, so the signature's age cannot be checked (section 7.2.2)");
  } else if (r.created > now + skew) {
    finding("HS042", "medium", `created is ${iso(r.created)}, in the future`);
  } else if (opt.maxAge !== undefined && now - r.created > opt.maxAge) {
    finding("HS043", "medium", `created is ${iso(r.created)}, more than ${opt.maxAge} seconds ago`);
  }
  if (r.expires !== undefined) {
    if (r.created !== undefined && r.expires <= r.created) finding("HS045", "high", "expires is not after created");
    if (r.expires < now - skew) finding("HS041", "high", `the signature expired at ${iso(r.expires)}`);
  }
  if (r.expires === undefined && r.nonce === undefined && opt.maxAge === undefined) {
    finding("HS044", "low", "no expires, no nonce and no maximum age: nothing limits how long the signature can be replayed");
  }
}

function coverageChecks(
  r: SignatureReport,
  ctx: Context,
  digests: DigestResult[],
  opt: Options,
  finding: (c: string, s: Severity, m: string) => void,
): void {
  const msg = ctx.message;
  // Components of the target message: those without ;req.
  const own = new Set(r.covered.filter((c) => !/;req(;|$)/.test(c)).map((c) => c.replace(/;.*$/, "")));
  const ownFull = r.covered.filter((c) => !/;req(;|$)/.test(c));
  const has = (n: string): boolean => own.has(n);

  for (const want of opt.require ?? []) {
    if (!r.covered.includes(want) && !own.has(want)) finding("HS020", "high", `the application requires ${want} to be covered and it is not`);
  }
  if (r.covered.length === 0) {
    finding("HS020", "high", "the signature covers no components; it can be attached to any message (section 7.2.1)");
    return;
  }

  if (msg.kind === "request") {
    if (!TARGET_COMPONENTS.some(has)) {
      finding("HS021", "high", "the signature covers nothing about the request's method or target; it is valid on a request to any URL");
    } else {
      let absolute = false;
      try {
        absolute = targetOf(msg, ctx.scheme).form === "absolute";
      } catch (e) {
        if (!(e instanceof ComponentError)) throw e;
      }
      if (!has("@authority") && !has("@target-uri") && !has("host") && !(has("@request-target") && absolute)) {
        finding("HS022", "medium", "the authority is not covered (@authority or @target-uri); the request can be sent to another host that trusts the same key");
      }
      if (!has("@method")) finding("HS023", "medium", "@method is not covered; the method can be changed");
      if (!has("@path") && !has("@target-uri") && !has("@request-target")) {
        finding("HS024", "medium", "the path is not covered (@path, @target-uri or @request-target); the request can be pointed at another resource");
      }
      if (!has("@query") && !has("@target-uri") && !has("@request-target")) {
        finding(
          "HS025",
          "low",
          has("@query-param")
            ? "only some query parameters are covered; parameters can be added, and uncovered ones changed"
            : "the query is not covered; parameters can be added or changed",
        );
      }
    }
  } else {
    if (!has("@status")) finding("HS036", "low", "@status is not covered; the status code can be changed");
    if (!r.covered.some((c) => /;req(;|$)/.test(c))) {
      finding("HS037", "low", "no component of the request is covered (;req); the response can be replayed as the answer to another request");
    }
  }

  const coversDigest = has("content-digest") || has("repr-digest");
  const hasContent = msg.content.length > 0 || lines(msg.headers, "transfer-encoding").length > 0;
  if (hasContent && !coversDigest) {
    finding(
      "HS026",
      "high",
      `the message has ${msg.content.length} bytes of content and the signature covers no Content-Digest or Repr-Digest; the content can be replaced`,
    );
  }
  for (const d of digests) {
    if (!has(d.field)) continue;
    if (d.status === "mismatch") finding("HS027", "high", `the covered ${d.field} (${d.algorithm}) does not match the content: ${d.detail}`);
    if (d.status === "insecure" || d.status === "unknown") {
      const strong = digests.some((x) => x.field === d.field && (x.status === "match" || x.status === "mismatch"));
      if (!strong) finding("HS028", "medium", `the covered ${d.field} uses only ${d.algorithm}, which ${d.detail}`);
    }
  }
  if (coversDigest && hasContent && lines(msg.headers, "content-type").length > 0 && !has("content-type")) {
    finding("HS029", "low", "the content is covered but Content-Type is not; the same bytes can be presented as another media type");
  }
  if (msg.kind === "request" && lines(msg.headers, "authorization").length > 0 && !has("authorization")) {
    finding("HS030", "low", "Authorization is present but not covered; the credential can be swapped under the signature");
  }
  if (has("host") && !has("@authority")) finding("HS031", "low", "covers the Host field instead of @authority (section 7.2.4)");

  for (const c of ownFull) {
    const name = c.replace(/;.*$/, "");
    if (name.startsWith("@")) continue;
    const section = /;tr(;|$)/.test(c) ? msg.trailers : msg.headers;
    const found = lines(section, name);
    if (found.length > 1 && !/;(bs|sf|key)(;|=|$)/.test(c)) {
      finding(
        "HS032",
        "low",
        `${name} is covered and sent on ${found.length} lines; the combined value cannot tell "a, b" on one line from "a" and "b" on two (section 7.5.6; ;bs avoids it)`,
      );
    }
    if (found.some((f) => f.folded)) finding("HS033", "low", `${name} uses obsolete line folding; the base unfolds it, the application may not`);
  }
  if (has("@request-target")) finding("HS034", "info", "@request-target is reliable only for HTTP/1.1 (section 2.2.5)");
  for (const c of ownFull) {
    if (/^signature(-input)?(;|$)/.test(c)) {
      finding("HS035", "low", `covers ${c}; signing a signature value does not cover what that signature covered (section 7.3.7)`);
    }
  }
}

// draft-ietf-webbotauth-httpsig-protocol-01, sections 5.2 to 5.5.
function webBotAuthChecks(
  r: SignatureReport,
  ctx: Context,
  keyring: Keyring,
  key: Key | undefined,
  finding: (c: string, s: Severity, m: string) => void,
): void {
  const msg = ctx.message;
  const covered = new Set(r.covered);
  if (!covered.has("@authority") && !covered.has("@target-uri")) {
    finding("HS070", "high", "Web Bot Auth: the signature must cover @authority or @target-uri");
  }
  if (r.created === undefined || r.expires === undefined) {
    finding("HS071", "medium", "Web Bot Auth: created and expires are both required");
  } else if (r.expires - r.created > 86400) {
    finding("HS071", "low", `Web Bot Auth: expires is ${Math.round((r.expires - r.created) / 3600)} hours after created; the draft recommends at most 24`);
  }
  if (r.tag !== WBA_TAG) finding("HS071", "medium", `Web Bot Auth: tag must be "${WBA_TAG}"`);
  if (key && r.keyid !== undefined && key.thumbprint !== undefined && r.keyid !== key.thumbprint) {
    finding("HS072", "medium", `Web Bot Auth: keyid must be the key's JWK SHA-256 thumbprint (${key.thumbprint})`);
  } else if (r.keyid !== undefined && !/^[A-Za-z0-9_-]{43}$/.test(r.keyid)) {
    finding("HS072", "medium", "Web Bot Auth: keyid is not a base64url SHA-256 thumbprint");
  }

  // Signature-Agent (section 5.2.1).
  const agentLines = lines(msg.headers, "signature-agent");
  let url: string | undefined;
  if (agentLines.length === 0) {
    finding("HS073", "high", "Web Bot Auth: the request has no Signature-Agent field");
  } else {
    const raw = agentLines.map((l) => l.value).join(", ");
    if (raw.trimStart().startsWith('"')) {
      finding("HS073", "low", "Web Bot Auth: Signature-Agent is in the legacy String form; signers must send the Dictionary form");
      if (!covered.has("signature-agent")) finding("HS073", "high", "Web Bot Auth: Signature-Agent is not covered");
      url = raw.trim().replace(/^"|"$/g, "");
    } else {
      try {
        const dict = parseDictionary(raw);
        const m = dict.get(r.label);
        if (!m) {
          finding("HS073", "high", `Web Bot Auth: Signature-Agent has no member for label "${r.label}"`);
        } else {
          if (!covered.has(`signature-agent;key=${JSON.stringify(r.label)}`)) {
            finding("HS073", "high", `Web Bot Auth: the signature must cover "signature-agent";key="${r.label}"`);
          }
          if (m.kind !== "item" || m.value.type !== "string") {
            finding("HS073", "medium", "Web Bot Auth: the Signature-Agent member is not a String");
          } else if (m.params.size > 0) {
            finding("HS073", "medium", "Web Bot Auth: the Signature-Agent member carries parameters; verifiers must ignore it");
          } else {
            url = m.value.value;
          }
        }
      } catch (e) {
        if (!(e instanceof SfError)) throw e;
        finding("HS073", "high", `Web Bot Auth: Signature-Agent is not a valid Dictionary: ${e.message}`);
      }
    }
    if (url !== undefined && !/^https:\/\/[^/?#\s]+/.test(url)) {
      finding("HS073", "medium", `Web Bot Auth: the Signature-Agent URL ${JSON.stringify(url)} is not an absolute https URI`);
    }
  }

  // Keys are looked up by (URL, key), not by keyid alone (section 5.4).
  if (keyring.directories && keyring.directories.size > 0 && r.keyid !== undefined) {
    const inDir = (u: string): boolean => (keyring.directories?.get(u) ?? []).some((k) => k.id === r.keyid || k.thumbprint === r.keyid);
    const owners = [...keyring.directories.keys()].filter(inDir);
    if (url !== undefined && !inDir(url) && owners.length > 0) {
      finding(
        "HS074",
        "high",
        `Web Bot Auth: keyid ${r.keyid} is published by ${owners.join(", ")}, not by ${url}, which the request claims; a verifier that looks keys up by keyid alone attributes this request to ${url}`,
      );
    }
  }

  // Covering another signature (section 5.2.2).
  for (const c of r.covered) {
    const m = /^signature;key="([^"]*)"$/.exec(c);
    if (!m) continue;
    const other = m[1] ?? "";
    if (!covered.has(`signature-input;key="${other}"`)) {
      finding("HS075", "medium", `Web Bot Auth: covers signature "${other}" without "signature-input";key="${other}"`);
    }
  }
}
