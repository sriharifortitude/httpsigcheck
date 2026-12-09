// Mutation testing: each mutant removes or bends one check, and the tests
// must notice.
//
//   node scripts/mutate.ts [--only N]
//
// Applies each mutant to the source in turn, runs the test suite, restores
// the file (also on Ctrl-C) and lists the mutants no test killed. A mutant
// whose search text is not in the file exactly once is an error, so the list
// cannot drift away from the code unnoticed.

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, "..");
const V = "src/verify.ts";
const C = "src/components.ts";
const B = "src/base.ts";
const D = "src/digest.ts";
const M = "src/message.ts";
const A = "src/algorithms.ts";
const R = String.raw;

const MUTANTS: [file: string, from: string, to: string][] = [
  // Reading the signature fields.
  [V, "for (const n of msg.notes) add(", "for (const n of [] as string[]) add("],
  [V, "if (strict !== fields.rawInput) {", "if (false) {"],
  [B, "if (inputs && !e.input && e.problems.length === 0) e.problems.push", "if (false) e.problems.push"],
  [B, "if (seen.has(key)) throw", "if (false) throw"],
  [B, 'if (id.value.value === "@signature-params") {', "if (false) {"],
  // Not mutated: the newline check in signatureBase. Every value that
  // componentValue returns is already free of control characters, so no
  // input reaches it; it stays as a guard against a later change there.
  // Keys and algorithms.
  [V, 'if (last.crypto) finding("HS001"', 'if (false) finding("HS001"'],
  [V, "if (distinct.length > 1) {", "if (false) {"],
  [V, "if (opt.allow && !opt.allow.map(canonicalAlgorithm).includes(canonicalAlgorithm(resolved))) {", "if (false) {"],
  [V, "if (mismatch) {", "if (false) {"],
  [V, '(key.kind === "rsa" || key.kind === "rsa-pss") && (key.bits ?? 0) < 2048', '(key.kind === "rsa" || key.kind === "rsa-pss") && (key.bits ?? 0) < 1024'],
  [V, 'if (key.kind === "secret" && (key.bits ?? 0) < 256) {', "if (false) {"],
  [A, 'if (key.kind === "rsa-pss") return', "if (false) return"],
  [A, 'return key.kind === "ec" && key.curve === spec.curve ? null', 'return key.kind === "ec" ? null'],
  [A, "saltLength: spec.salt }, signature)", "saltLength: constants.RSA_PSS_SALTLEN_AUTO }, signature)"],
  [A, "if (signature.length !== spec.size * 2) {", "if (false) {"],
  // Coverage.
  [V, "if (r.covered.length === 0) {", "if (false) {"],
  [V, "if (!TARGET_COMPONENTS.some(has)) {", "if (false) {"],
  [V, 'if (!has("@authority") && !has("@target-uri") && !has("host") && !(has("@request-target") && absolute)) {', "if (false) {"],
  [V, 'if (!has("@method")) finding("HS023"', 'if (false) finding("HS023"'],
  [V, 'if (!has("@path") && !has("@target-uri") && !has("@request-target")) {', "if (false) {"],
  [V, 'if (!has("@query") && !has("@target-uri") && !has("@request-target")) {', "if (false) {"],
  [V, "if (hasContent && !coversDigest) {", "if (false) {"],
  [V, 'if (d.status === "mismatch") finding("HS027", "high"', 'if (false) finding("HS027", "high"'],
  [V, 'if (!strong) finding("HS028"', 'if (false) finding("HS028"'],
  [V, 'if (coversDigest && hasContent && lines(msg.headers, "content-type").length > 0 && !has("content-type")) {', "if (false) {"],
  [V, 'if (msg.kind === "request" && lines(msg.headers, "authorization").length > 0 && !has("authorization")) {', "if (false) {"],
  [V, 'if (has("host") && !has("@authority")) finding(', "if (false) finding("],
  [V, R`if (found.length > 1 && !/;(bs|sf|key)(;|=|$)/.test(c)) {`, "if (false) {"],
  [V, "if (found.some((f) => f.folded)) finding(", "if (false) finding("],
  [V, R`if (/^signature(-input)?(;|$)/.test(c)) {`, "if (false) {"],
  [V, 'if (!has("@status")) finding(', "if (false) finding("],
  [V, R`if (!r.covered.some((c) => /;req(;|$)/.test(c))) {`, "if (false) {"],
  [V, 'if (!r.covered.includes(want) && !own.has(want)) finding("HS020"', 'if (false) finding("HS020"'],
  // Time.
  [V, "} else if (r.created > now + skew) {", "} else if (r.created > now + skew + 86400) {"],
  [V, "if (r.expires < now - skew) finding(", "if (r.expires < now - skew - 86400) finding("],
  [V, "} else if (opt.maxAge !== undefined && now - r.created > opt.maxAge) {", "} else if (false) {"],
  [V, "if (r.created !== undefined && r.expires <= r.created) finding(", "if (false) finding("],
  [V, "if (r.expires === undefined && r.nonce === undefined && opt.maxAge === undefined) {", "if (false) {"],
  [V, 'if (r.created === undefined) {\n    finding("HS040"', 'if (false) {\n    finding("HS040"'],
  // Several signatures, tags, Host.
  [V, 'if (checked.length > 1 && statuses.has("valid") && statuses.size > 1) {', "if (false) {"],
  [V, "if (opt.tag !== undefined && tag !== opt.tag) {", "if (false) {"],
  [V, 'if (hosts.length > 1) add("HS061"', 'if (false) add("HS061"'],
  [V, "if (a !== h) {", "if (false) {"],
  // Web Bot Auth.
  [V, 'if (!covered.has("@authority") && !covered.has("@target-uri")) {', "if (false) {"],
  [V, "} else if (r.expires - r.created > 86400) {", "} else if (false) {"],
  [V, "if (r.tag !== WBA_TAG) finding(", "if (false) finding("],
  [V, "if (key && r.keyid !== undefined && key.thumbprint !== undefined && r.keyid !== key.thumbprint) {", "if (false) {"],
  [V, "if (agentLines.length === 0) {", "if (false) {"],
  [V, "if (!covered.has(`signature-agent;key=${JSON.stringify(r.label)}`)) {", "if (false) {"],
  [V, "if (url !== undefined && !inDir(url) && owners.length > 0) {", "if (false) {"],
  [V, 'if (!covered.has(`signature-input;key="${other}"`)) {', "if (false) {"],
  // Component values.
  [C, '(dflt !== undefined && Number(port) === Number(dflt))) return hostPart;', "false) return hostPart;"],
  [C, "Number(port) === Number(dflt)", "port === dflt"],
  [C, 'const hostPart = (m[1] ?? "").toLowerCase();', 'const hostPart = m[1] ?? "";'],
  [C, 'if (authority.includes("@")) throw', "if (false) throw"],
  [C, 'if (ctx.message.kind === "request") throw', "if (false) throw"],
  [C, "if (bs && (sf || key)) throw", "if (false) throw"],
  [C, R`if (/[^\x20-\x7e\t]/.test(combined)) {`, "if (false) {"],
  [C, "if (all.length > 1) {", "if (false) {"],
  [C, "if (hosts.length !== 1) {", "if (hosts.length === 0) {"],
  [C, "if (!FIELD_NAME.test(name)) {", "if (false) {"],
  [C, 'if (msg.kind !== "request") {\n    throw new ComponentError(label, `${name} is defined for requests', 'if (false) {\n    throw new ComponentError(label, `${name} is defined for requests'],
  ["src/query.ts", "if (b === 0x25 && i + 2 < src.length", "if (b === 0x25 && i + 3 < src.length"],
  // Digests.
  [D, 'if (msg.status === 206 || lines(msg.headers, "content-range").length > 0) {', "if (false) {"],
  [D, "if (member.value.value.length !== spec.size) {", "if (false) {"],
  // Framing.
  [M, "if (te.length > 0 && cl.length > 0) {", "if (false) {"],
  [M, "if (distinct.size !== 1) throw", "if (false) throw"],
  [M, "if (!blank) notes.push(", "if (false) notes.push("],
  [M, R`if (/[\0\r]/.test(value)) throw`, "if (false) throw"],
  [M, 'if (pos + n > input.length) throw new MessageError("chunk runs past', 'if (false) throw new MessageError("chunk runs past'],
  // Keys and structured fields.
  ["src/keys.ts", 'thumbprintOf({ crv: "Ed25519", kty: "OKP", x: jwk.x })', 'thumbprintOf({ kty: "OKP", crv: "Ed25519", x: jwk.x })'],
  ["src/sf.ts", R`if (!/^[a-z*][a-z0-9_\-.*]*$/.test(key)) throw`, "if (false) throw"],
];

function runTests(): boolean {
  const r = spawnSync(process.execPath, ["--test", "--test-reporter=dot", "test/*.test.ts"], {
    cwd: ROOT,
    env: { ...process.env, FUZZ_ITERATIONS: "300" },
    encoding: "utf8",
    shell: false,
  });
  return r.status === 0;
}

function main(): number {
  const args = process.argv.slice(2);
  const onlyAt = args.indexOf("--only");
  const only = onlyAt >= 0 ? Number(args[onlyAt + 1]) : undefined;

  let current: { path: string; original: string } | undefined;
  const restore = (): void => {
    if (current) writeFileSync(current.path, current.original);
    current = undefined;
  };
  process.on("SIGINT", () => {
    restore();
    process.exit(130);
  });

  if (!runTests()) {
    console.error("the tests fail without any mutant; fix that first");
    return 2;
  }
  const survivors: string[] = [];
  let ran = 0;
  for (const [i, [file, from, to]] of MUTANTS.entries()) {
    if (only !== undefined && i !== only) continue;
    const path = join(ROOT, file);
    const original = readFileSync(path, "utf8");
    const count = original.split(from).length - 1;
    if (count !== 1) {
      console.error(`mutant ${i}: ${JSON.stringify(from)} occurs ${count} times in ${file}`);
      return 2;
    }
    current = { path, original };
    try {
      writeFileSync(path, original.replace(from, () => to));
      const killed = !runTests();
      ran++;
      console.log(`${killed ? "killed  " : "SURVIVED"} ${String(i).padStart(2)} ${file}: ${from.split("\n")[0]}`);
      if (!killed) survivors.push(`${i} ${file}: ${from}`);
    } finally {
      restore();
    }
  }
  console.log(`\n${ran - survivors.length} of ${ran} mutants killed`);
  for (const s of survivors) console.log(`survived: ${s}`);
  return survivors.length === 0 ? 0 : 1;
}

process.exitCode = main();
