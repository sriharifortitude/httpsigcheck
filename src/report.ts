// Text output for a report. JSON output is the Report itself.

import type { Report, Severity } from "./verify.ts";

const iso = (t: number): string => new Date(t * 1000).toISOString().replace(".000", "");

export function formatReport(name: string, r: Report, showBase: boolean): string {
  const out: string[] = [];
  const n = r.signatures.length;
  out.push(`${name}: ${r.kind} ${r.summary}, ${n} signature${n === 1 ? "" : "s"}`);
  const line = (sev: Severity, code: string, msg: string): string => `  ${sev.padEnd(6)} ${code} ${msg}`;

  for (const s of r.signatures) {
    out.push("");
    out.push(`signature ${s.label}`);
    out.push(`  result     ${s.status}${s.reason !== undefined && s.status !== "valid" ? `: ${s.reason}` : ""}`);
    if (s.status === "skipped") continue;
    if (s.key !== undefined) out.push(`  key        ${s.key}`);
    else if (s.keyid !== undefined) out.push(`  keyid      ${s.keyid}`);
    if (s.algorithm !== undefined) out.push(`  algorithm  ${s.algorithm}${s.algorithmSource ? ` (from ${s.algorithmSource})` : ""}`);
    out.push(`  created    ${s.created === undefined ? "not given" : iso(s.created)}`);
    out.push(`  expires    ${s.expires === undefined ? "not given" : iso(s.expires)}`);
    if (s.nonce !== undefined) out.push(`  nonce      ${s.nonce}`);
    if (s.tag !== undefined) out.push(`  tag        ${s.tag}`);
    out.push(`  covers     ${s.covered.length === 0 ? "nothing" : s.covered.join(" ")}`);
    for (const f of r.findings.filter((x) => x.label === s.label)) out.push(line(f.severity, f.code, f.message));
    if (showBase && s.base !== undefined) {
      out.push("  base");
      for (const l of s.base.split("\n")) out.push(`    ${l}`);
    }
  }

  if (r.digests.length > 0) {
    out.push("");
    for (const d of r.digests) out.push(`${d.field} ${d.algorithm}: ${d.status} (${d.detail})`);
  }
  const rest = r.findings.filter((f) => f.label === undefined || !r.signatures.some((s) => s.label === f.label));
  if (rest.length > 0) {
    out.push("");
    out.push("message");
    for (const f of rest) out.push(line(f.severity, f.code, f.message));
  }
  return out.map(visible).join("\n") + "\n";
}

// Field values can carry escape sequences (ESC is allowed in a field value),
// and some findings quote them. Control characters are written as \xNN so a
// hostile capture cannot drive the terminal of whoever reads the report.
export function visible(s: string): string {
  return s.replace(/[\x00-\x08\x0a-\x1f\x7f-\x9f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`);
}
