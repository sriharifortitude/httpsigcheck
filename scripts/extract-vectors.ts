// Extracts the signed examples from RFC 9421 and from
// draft-ietf-webbotauth-httpsig-protocol-01 into testdata/vectors.json.
//
//   node scripts/extract-vectors.ts rfc9421.txt draft-ietf-webbotauth-httpsig-protocol-01.txt
//
// Both documents are fetched by scripts/fetch-specs.sh, which checks their
// SHA-256. The examples are cut out by line range, so a different copy of a
// document would give different output; CI runs this and diffs the result
// against the committed file. Wrapped lines are joined as RFC 8792 section 7
// describes ("\" at the end of a line, leading whitespace on the next removed).

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [rfcPath, wbaPath] = process.argv.slice(2);
if (!rfcPath || !wbaPath) {
  console.error("usage: extract-vectors.ts RFC9421.txt WEBBOTAUTH-DRAFT.txt");
  process.exit(2);
}

// The RFC as published has no page breaks; the draft does. Page headers,
// footers and form feeds are removed, then runs of empty lines are squeezed
// to one, so line numbers below refer to the result.
function clean(text: string, pageLines: RegExp[]): string[] {
  const out: string[] = [];
  // A leading byte order mark counts as a line of its own: it is replaced by
  // a space rather than removed, so that it is not squeezed away.
  for (const raw of text.replace(new RegExp("^" + String.fromCharCode(0xfeff)), " ").split(/\r?\n/)) {
    if (pageLines.some((re) => re.test(raw))) continue;
    if (raw === "" && out.at(-1) === "") continue;
    out.push(raw);
  }
  return out;
}

const rfc = clean(readFileSync(rfcPath, "utf8"), []);
const wba = clean(readFileSync(wbaPath, "utf8"), [/^\f$/, /^Meunier & Major/, /^Internet-Draft {2}/]);

// Lines from..to (1-based, inclusive), indentation removed, wrapping undone.
function cut(doc: string[], from: number, to: number, indent: number): string[] {
  const raw = doc.slice(from - 1, to).map((l) => l.slice(Math.min(indent, l.length - l.trimStart().length)));
  const out: string[] = [];
  let carry: string | null = null;
  for (const l of raw) {
    const line: string = carry === null ? l : carry + l.trimStart();
    if (line.endsWith("\\")) {
      carry = line.slice(0, -1);
      continue;
    }
    carry = null;
    out.push(line);
  }
  if (carry !== null) throw new Error(`lines ${from}-${to} end with a continuation`);
  return out;
}

// A message: header lines, an empty line, then the content as written.
function message(doc: string[], from: number, to: number, indent = 3): string {
  const ls = cut(doc, from, to, indent);
  const blank = ls.indexOf("");
  if (blank < 0) return ls.join("\r\n") + "\r\n\r\n";
  return ls.slice(0, blank).join("\r\n") + "\r\n\r\n" + ls.slice(blank + 1).join("\n");
}

function base(doc: string[], from: number, to: number, indent = 3): string {
  return cut(doc, from, to, indent).join("\n");
}

// Adds header lines (already unwrapped) after the existing ones.
function withFields(msg: string, fields: string[]): string {
  const at = msg.indexOf("\r\n\r\n");
  return msg.slice(0, at) + "\r\n" + fields.join("\r\n") + msg.slice(at);
}

interface Vector {
  name: string;
  message: string;
  request?: string;
  label: string;
  key: string;
  alg?: string;
  base: string;
  valid: boolean;
  deterministic?: string; // the signature, for algorithms where signing again must reproduce it
}

const testRequest = message(rfc, 4627, 4635);
const testResponse = message(rfc, 4641, 4648);
const v: Vector[] = [];

// Section 2.4: responses that cover parts of the request.
v.push({
  name: "RFC 9421 2.4 response covering request components",
  request: message(rfc, 1557, 1565),
  message: message(rfc, 1614, 1626),
  label: "reqres",
  key: "test-key-ecc-p256",
  base: base(rfc, 1597, 1608),
  valid: true,
});
v.push({
  name: "RFC 9421 2.4 response to a signed request",
  request: message(rfc, 1652, 1669),
  message: message(rfc, 1697, 1710),
  label: "reqres",
  key: "test-key-ecc-p256",
  base: base(rfc, 1676, 1691),
  valid: true,
});
// Section 3.2: the example of Figure 1, verified.
v.push({
  name: "RFC 9421 3.2 verifying a signature",
  message: message(rfc, 2151, 2168),
  label: "sig1",
  key: "test-key-rsa-pss",
  alg: "rsa-pss-sha512",
  base: base(rfc, 1924, 1933),
  valid: true,
});
// Section 4.3: a client signature, then a proxy's signature over the
// changed message.
v.push({
  name: "RFC 9421 4.3 client signature",
  message: message(rfc, 2561, 2574),
  label: "sig1",
  key: "test-key-ecc-p256",
  base: "",
  valid: true,
});
v.push({
  name: "RFC 9421 4.3 proxy signature",
  message: message(rfc, 2650, 2674),
  label: "proxy_sig",
  key: "test-key-rsa",
  base: base(rfc, 2616, 2627),
  valid: true,
});
v.push({
  name: "RFC 9421 4.3 client signature after the proxy changed the authority",
  message: message(rfc, 2650, 2674),
  label: "sig1",
  key: "test-key-ecc-p256",
  base: "",
  valid: false,
});

const b2 = (name: string, label: string, key: string, alg: string | undefined, baseFrom: number, baseTo: number, fieldsFrom: number, fieldsTo: number, msg = testRequest, deterministic = false): void => {
  const fields = cut(rfc, fieldsFrom, fieldsTo, 3);
  const sig = fields.find((f) => f.startsWith("Signature:"))?.replace(/^Signature: [^=]+=:|:$/g, "");
  const vec: Vector = { name, message: withFields(msg, fields), label, key, base: base(rfc, baseFrom, baseTo), valid: true };
  if (alg !== undefined) vec.alg = alg;
  if (deterministic && sig !== undefined) vec.deterministic = sig;
  v.push(vec);
};
b2("RFC 9421 B.2.1 minimal signature", "sig-b21", "test-key-rsa-pss", "rsa-pss-sha512", 4661, 4662, 4669, 4676);
b2("RFC 9421 B.2.2 selective covered components", "sig-b22", "test-key-rsa-pss", "rsa-pss-sha512", 4705, 4712, 4719, 4727);
b2("RFC 9421 B.2.3 full coverage", "sig-b23", "test-key-rsa-pss", "rsa-pss-sha512", 4747, 4758, 4765, 4773);
b2("RFC 9421 B.2.4 signing a response", "sig-b24", "test-key-ecc-p256", undefined, 4799, 4805, 4812, 4816, testResponse);
b2("RFC 9421 B.2.5 hmac-sha256", "sig-b25", "test-shared-secret", undefined, 4834, 4838, 4845, 4847, testRequest, true);
b2("RFC 9421 B.2.6 ed25519", "sig-b26", "test-key-ed25519", undefined, 4861, 4869, 4876, 4880, testRequest, true);

v.push({
  name: "RFC 9421 B.3 TLS-terminating proxy",
  message: message(rfc, 4967, 4986),
  label: "ttrp",
  key: "test-key-ecc-p256",
  base: base(rfc, 4939, 4953),
  valid: true,
});

const b4: [number, number, boolean, string][] = [
  [5004, 5012, true, "signed message"],
  [5030, 5039, true, "header and query parameter added"],
  [5051, 5058, true, "Date removed, Referer added, Accept collapsed"],
  [5066, 5074, true, "fields reordered"],
  [5083, 5091, false, "method and authority changed"],
  [5101, 5109, false, "Accept lines swapped"],
];
for (const [from, to, valid, what] of b4) {
  v.push({
    name: `RFC 9421 B.4 transformations: ${what}`,
    message: message(rfc, from, to),
    label: "transform",
    key: "test-key-ed25519",
    base: valid && from === 5004 ? base(rfc, 5016, 5021) : "",
    valid,
    ...(valid ? { deterministic: "ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA==" } : {}),
  });
}

// draft-ietf-webbotauth-httpsig-protocol-01, appendix E: the signed fields
// are added to test-request from RFC 9421. These lines are not indented.
const wbaVec = (name: string, key: string, baseFrom: number, baseTo: number, fieldsFrom: number, fieldsTo: number, deterministic: boolean): void => {
  const fields = cut(wba, fieldsFrom, fieldsTo, 0);
  const sig = fields.find((f) => f.startsWith("Signature:"))?.replace(/^Signature: [^=]+=:|:$/g, "");
  const vec: Vector = { name, message: withFields(testRequest, fields), label: "sig2", key, base: base(wba, baseFrom, baseTo, 0), valid: true };
  if (deterministic && sig !== undefined) vec.deterministic = sig;
  v.push(vec);
};
const find = (doc: string[], heading: string): number => {
  const i = doc.findIndex((l) => l.startsWith(heading));
  if (i < 0) throw new Error(`heading ${heading} not found`);
  return i + 1;
};
// Within each subsection: the base follows the first "NOTE:" line, the
// fields follow the second.
const sub = (heading: string): { base: [number, number]; fields: [number, number] } => {
  const at = find(wba, heading);
  const notes: number[] = [];
  for (let i = at; notes.length < 2 && i < wba.length; i++) if (wba[i]?.startsWith("NOTE: '\\'")) notes.push(i + 1);
  const block = (start: number): [number, number] => {
    let s = start + 1;
    while (wba[s - 1] === "") s++;
    let e = s;
    while (wba[e] !== "" && wba[e] !== undefined) e++;
    return [s, e];
  };
  return { base: block(notes[0] ?? 0), fields: block(notes[1] ?? 0) };
};
for (const [heading, name, key, det] of [
  ["E.1.1.", "Web Bot Auth E.1.1 rsa-pss-sha512", "test-key-rsa-pss", false],
  ["E.1.2.", "Web Bot Auth E.1.2 rsa-pss-sha512, legacy Signature-Agent", "test-key-rsa-pss", false],
  ["E.2.1.", "Web Bot Auth E.2.1 ed25519", "test-key-ed25519", true],
  ["E.2.2.", "Web Bot Auth E.2.2 ed25519, legacy Signature-Agent", "test-key-ed25519", true],
] as const) {
  const s = sub(heading);
  wbaVec(name, key, s.base[0], s.base[1], s.fields[0], s.fields[1], det);
}

const out = join(import.meta.dirname, "..", "testdata", "vectors.json");
writeFileSync(out, JSON.stringify(v, null, 2) + "\n");
console.log(`${v.length} vectors written to ${out}`);
