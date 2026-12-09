// Each test signs a message properly, then does to it what an attacker or a
// careless signer would, and checks what is reported. The point of most of
// them is that the signature still verifies: the finding is what tells.

import { test } from "node:test";
import assert from "node:assert/strict";
import { constants, createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { keyFromPrivateKey, keyFromSecret, keysFromText, type Key } from "../src/keys.ts";
import { parseMessage, type Message, type Request } from "../src/message.ts";
import { readSignatureFields } from "../src/base.ts";
import { addSignatureFields, signMessage, type SignOptions } from "../src/sign.ts";
import { verifyMessage, type Keyring, type Options, type Report } from "../src/verify.ts";
import { rfcKey, root } from "./helpers.ts";

const NOW = 1_800_000_000;
const ed = rfcKey("test-key-ed25519", { priv: true });
const edPub = rfcKey("test-key-ed25519");

const raw = (head: string[], content = ""): Uint8Array => Buffer.from(head.join("\r\n") + "\r\n\r\n" + content, "latin1");

const POST = (content = '{"amount": 10}'): string[] => [
  "POST /payments?account=42 HTTP/1.1",
  "Host: api.example",
  "Content-Type: application/json",
  `Content-Length: ${Buffer.byteLength(content)}`,
  `Content-Digest: sha-256=:${hashB64(content)}:`,
];

const BODY = '{"amount": 10}';
const postRaw = (): Uint8Array => raw(POST(BODY), BODY);

function hashB64(s: string): string {
  return createHash("sha256").update(s).digest("base64");
}

// Signs raw with opts (and the Ed25519 key unless one is given), returning the
// signed bytes.
function signRaw(bytes: Uint8Array, opts: Partial<SignOptions> & { components: string[] }, request?: Request): Uint8Array {
  const message = parseMessage(bytes);
  const ctx = request ? { message, request } : { message };
  const s = signMessage(ctx, { label: "sig1", key: ed, alg: "ed25519", created: NOW - 10, ...opts });
  return addSignatureFields(bytes, s);
}

function check(bytes: Uint8Array | Message, keys: Key[] = [edPub], opts: Options = {}, request?: Request): Report {
  const message = bytes instanceof Uint8Array ? parseMessage(bytes) : bytes;
  const ctx = request ? { message, request } : { message };
  return verifyMessage(ctx, { keys }, { now: NOW, ...opts });
}

const codes = (r: Report): string[] => [...new Set(r.findings.map((f) => f.code))].sort();
const status = (r: Report, label = "sig1"): string => r.signatures.find((s) => s.label === label)?.status ?? "none";

// Replaces the first occurrence of from in the message bytes.
const tamper = (b: Uint8Array, from: string, to: string): Uint8Array => {
  const t = Buffer.from(b).toString("latin1");
  assert.ok(t.includes(from), `message has no ${from}`);
  return Buffer.from(t.replace(from, to), "latin1");
};

const FULL = ["@method", "@authority", "@path", "@query", "content-type", "content-digest"];

test("a well-covered request has nothing above low", () => {
  const r = check(signRaw(postRaw(), { components: FULL, expires: NOW + 60 }));
  assert.equal(status(r), "valid");
  assert.deepEqual(
    r.findings.filter((f) => f.severity !== "info" && f.severity !== "low"),
    [],
  );
});

test("content not covered: the body can be swapped and the signature still verifies", () => {
  const signed = signRaw(postRaw(), { components: ["@method", "@authority", "@path", "@query"] });
  const swapped = tamper(signed, '{"amount": 10}', '{"amount": 99}');
  const r = check(swapped);
  assert.equal(status(r), "valid");
  assert.ok(codes(r).includes("HS026"));
  // The uncovered digest now disagrees too, and is reported on its own.
  assert.ok(r.findings.some((f) => f.code === "HS027" && f.severity === "medium"));
});

test("covered Content-Digest that does not match the swapped content", () => {
  const signed = signRaw(postRaw(), { components: FULL });
  const swapped = tamper(signed, '{"amount": 10}', '{"amount": 99}');
  const r = check(swapped);
  assert.equal(status(r), "valid");
  const f = r.findings.find((x) => x.code === "HS027");
  assert.equal(f?.severity, "high");
  assert.equal(f?.label, "sig1");
});

test("alg confusion: alg=hmac-sha256 with the public key as the HMAC secret", () => {
  // The attacker knows the server's public key and computes an HMAC with its
  // bytes as the secret, then claims alg="hmac-sha256".
  const pem = readFileSync(join(root, "testdata", "rfc9421", "test-key-ed25519.pub.pem"), "utf8");
  const forged = keyFromSecretBytes("test-key-ed25519", Buffer.from(pem));
  const bytes = postRaw();
  const s = signMessage({ message: parseMessage(bytes) }, { label: "sig1", key: forged, alg: "hmac-sha256", components: FULL, created: NOW, includeAlg: true });
  const r = check(addSignatureFields(bytes, s));
  assert.equal(status(r), "invalid");
  assert.ok(codes(r).includes("HS012"));
  assert.match(r.signatures[0]?.reason ?? "", /algorithm confusion/);
});

function keyFromSecretBytes(id: string, b: Uint8Array): Key {
  return keyFromSecret(id, b, "attacker");
}

test("alg parameter disagreeing with the configured algorithm fails (step 6.5)", () => {
  const rsa = rfcKey("test-key-rsa", { priv: true });
  const bytes = postRaw();
  const s = signMessage({ message: parseMessage(bytes) }, { label: "sig1", key: rsa, alg: "rsa-v1_5-sha256", components: FULL, created: NOW, includeAlg: true });
  const r = check(addSignatureFields(bytes, s), [rfcKey("test-key-rsa", { alg: "rsa-pss-sha512" })]);
  assert.equal(status(r), "invalid");
  assert.deepEqual(codes(r).filter((c) => c.startsWith("HS01")), ["HS011"]);
});

test("a JWS algorithm name in alg is rejected", () => {
  const signed = signRaw(postRaw(), { components: FULL });
  const r = check(tamper(signed, 'keyid="test-key-ed25519"', 'keyid="test-key-ed25519";alg="EdDSA"'));
  assert.equal(status(r), "invalid");
  assert.ok(codes(r).includes("HS013"));
});

test("a key's JWK alg and the alg parameter that compute the same thing agree", () => {
  const jwk = { ...edPub.publicKey!.export({ format: "jwk" }), kid: "k1", alg: "EdDSA" };
  const key = keysFromText(JSON.stringify(jwk), undefined, "jwk")[0]!;
  const signed = signRaw(postRaw(), { components: FULL, keyid: "k1", includeAlg: true });
  assert.equal(status(check(signed, [key])), "valid");
});

test("RSA without alg and without configuration cannot be verified", () => {
  const rsa = rfcKey("test-key-rsa", { priv: true });
  const bytes = postRaw();
  const s = signMessage({ message: parseMessage(bytes) }, { label: "sig1", key: rsa, alg: "rsa-v1_5-sha256", components: FULL, created: NOW });
  const r = check(addSignatureFields(bytes, s), [rfcKey("test-key-rsa")]);
  assert.equal(status(r), "unverified");
  assert.ok(codes(r).includes("HS015"));
  assert.equal(status(check(addSignatureFields(bytes, s), [rfcKey("test-key-rsa")], { algorithm: "rsa-v1_5-sha256" })), "valid");
});

test("allowed algorithms", () => {
  const signed = signRaw(postRaw(), { components: FULL });
  const r = check(signed, [edPub], { allow: ["ecdsa-p256-sha256"] });
  assert.equal(status(r), "invalid");
  assert.ok(codes(r).includes("HS013"));
});

test("weak keys are reported, and still verified", () => {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 1024 });
  const k = keyFromPrivateKey("small", privateKey, "generated");
  const bytes = postRaw();
  const s = signMessage({ message: parseMessage(bytes) }, { label: "sig1", key: k, alg: "rsa-v1_5-sha256", components: FULL, created: NOW, includeAlg: true });
  const r = check(addSignatureFields(bytes, s), [k]);
  assert.equal(status(r), "valid");
  assert.ok(codes(r).includes("HS014"));
  const short = keyFromSecret("s", Buffer.alloc(16, 1), "short");
  const s2 = signMessage({ message: parseMessage(bytes) }, { label: "sig1", key: short, alg: "hmac-sha256", components: FULL, created: NOW });
  assert.ok(codes(check(addSignatureFields(bytes, s2), [short])).includes("HS014"));
});

test("ECDSA signatures in DER are named as such", () => {
  const p256 = rfcKey("test-key-ecc-p256", { priv: true });
  const bytes = postRaw();
  const s = signMessage({ message: parseMessage(bytes) }, { label: "sig1", key: p256, alg: "ecdsa-p256-sha256", components: FULL, created: NOW });
  // Re-encode r||s as DER, as some signers wrongly do.
  const rs = Buffer.from(s.signature.replace(/^sig1=:|:$/g, ""), "base64");
  const int = (b: Buffer): Buffer => {
    let x = b;
    while (x.length > 1 && x[0] === 0) x = x.subarray(1);
    if ((x[0] ?? 0) & 0x80) x = Buffer.concat([Buffer.from([0]), x]);
    return Buffer.concat([Buffer.from([2, x.length]), x]);
  };
  const body = Buffer.concat([int(rs.subarray(0, 32)), int(rs.subarray(32))]);
  const der = Buffer.concat([Buffer.from([0x30, body.length]), body]);
  const r = check(addSignatureFields(bytes, { ...s, signature: `sig1=:${der.toString("base64")}:` }), [rfcKey("test-key-ecc-p256")]);
  assert.equal(status(r), "invalid");
  assert.match(r.signatures[0]?.reason ?? "", /DER-encoded/);
});

test("a tampered signature fails", () => {
  const signed = signRaw(postRaw(), { components: FULL });
  const r = check(tamper(signed, "POST /payments", "PUT /payments"));
  assert.equal(status(r), "invalid");
  assert.ok(codes(r).includes("HS001"));
});

test("no keyid and several keys; unknown keyid", () => {
  const signed = signRaw(postRaw(), { components: FULL, keyid: null });
  assert.equal(status(check(signed)), "valid"); // one configured key
  const r = check(signed, [edPub, rfcKey("test-key-ecc-p256")]);
  assert.equal(status(r), "unverified");
  assert.ok(codes(r).includes("HS010"));
  const other = signRaw(postRaw(), { components: FULL, keyid: "nobody" });
  assert.ok(codes(check(other)).includes("HS010"));
});

test("a keyid can be the key's thumbprint", () => {
  const signed = signRaw(postRaw(), { components: FULL, keyid: "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U" });
  assert.equal(status(check(signed)), "valid");
});

test("duplicate labels across Signature-Input lines", () => {
  // The attacker appends a second Signature-Input line reusing the label. A
  // Dictionary keeps the last member; a verifier that reads the first header
  // line sees the original.
  const signed = Buffer.from(signRaw(postRaw(), { components: FULL })).toString("latin1");
  const extra = signed.replace("\r\n\r\n", '\r\nSignature-Input: sig1=("@authority");created=1800000000;keyid="test-key-ed25519"\r\n\r\n');
  const r = check(Buffer.from(extra, "latin1"));
  assert.ok(codes(r).includes("HS004"));
  assert.equal(status(r), "invalid");
});

test("labels missing from one of the two fields", () => {
  const signed = Buffer.from(signRaw(postRaw(), { components: FULL })).toString("latin1");
  const noSig = signed.replace(/\r\nSignature: [^\r]*/, "");
  const r = check(Buffer.from(noSig, "latin1"));
  assert.equal(status(r), "error");
  assert.match(r.signatures[0]?.reason ?? "", /no Signature field/);
  const extra = signed.replace("\r\nSignature: ", "\r\nSignature: other=:AAAA:, ");
  const r2 = check(Buffer.from(extra, "latin1"));
  assert.match(r2.signatures.find((s) => s.label === "other")?.reason ?? "", /no Signature-Input member/);
  const notDict = signed.replace(/Signature-Input: sig1=/, "Signature-Input: sig1=(");
  assert.ok(codes(check(Buffer.from(notDict, "latin1"))).includes("HS003"));
});

test("covering nothing, or nothing about the target", () => {
  const none = signRaw(postRaw(), { components: [] });
  const r = check(none);
  assert.equal(status(r), "valid");
  assert.ok(codes(r).includes("HS020"));
  const digestOnly = signRaw(postRaw(), { components: ["content-digest"] });
  assert.ok(codes(check(digestOnly)).includes("HS021"));
});

test("partial target coverage", () => {
  const r = check(signRaw(postRaw(), { components: ["@path", "content-digest"] }));
  const c = codes(r);
  for (const want of ["HS022", "HS023", "HS025"]) assert.ok(c.includes(want), want);
  assert.ok(!c.includes("HS024"));
  // The authority, method and path changed; the signature does not notice.
  const moved = signRaw(postRaw(), { components: ["@path", "content-digest"] });
  const t = tamper(tamper(moved, "Host: api.example", "Host: evil.example"), "POST /payments", "PUT /payments");
  assert.equal(status(check(t)), "valid");
  // @query-param covers some parameters only.
  const qp = check(signRaw(postRaw(), { components: ["@method", "@authority", "@path", '"@query-param";name="account"', "content-digest"] }));
  assert.match(qp.findings.find((f) => f.code === "HS025")?.message ?? "", /only some query parameters/);
});

test("a query parameter that occurs twice cannot be covered", () => {
  const bytes = raw(["GET /p?account=42 HTTP/1.1", "Host: api.example"]);
  const signed = signRaw(bytes, { components: ["@method", "@authority", "@path", '"@query-param";name="account"'] });
  // The attacker adds a second account parameter; which one the application
  // reads depends on its query parser.
  const r = check(tamper(signed, "?account=42", "?account=42&account=7"));
  assert.equal(status(r), "error");
  assert.ok(codes(r).includes("HS002"));
});

test("covered field on two lines, and folded", () => {
  const bytes = raw(["GET / HTTP/1.1", "Host: api.example", "X-Roles: reader", "X-Roles: admin"]);
  const r = check(signRaw(bytes, { components: ["@method", "@authority", "@path", "@query", "x-roles"] }));
  assert.ok(codes(r).includes("HS032"));
  const bs = check(signRaw(bytes, { components: ["@method", "@authority", "@path", "@query", '"x-roles";bs'] }));
  assert.ok(!codes(bs).includes("HS032"));
  // Folding one line into two keeps the combined value, so the signature
  // still verifies, though "reader, admin" was one line and is now "reader," + "admin".
  const one = raw(["GET / HTTP/1.1", "Host: api.example", "X-Roles: reader, admin"]);
  const signedOne = signRaw(one, { components: ["@method", "@authority", "@path", "@query", "x-roles"] });
  const split = check(tamper(signedOne, "X-Roles: reader, admin", "X-Roles: reader\r\nX-Roles: admin"));
  assert.equal(status(split), "valid");
  const folded = raw(["GET / HTTP/1.1", "Host: api.example", "X-Note: one", " two"]);
  assert.ok(codes(check(signRaw(folded, { components: ["@method", "@authority", "@path", "@query", "x-note"] }))).includes("HS033"));
});

test("time: missing created, future, expired, too old, nothing bounding replay", () => {
  const p = postRaw();
  assert.ok(codes(check(signRaw(p, { components: FULL, created: null }))).includes("HS040"));
  assert.ok(codes(check(signRaw(p, { components: FULL, created: NOW + 3600 }))).includes("HS042"));
  assert.ok(codes(check(signRaw(p, { components: FULL, expires: NOW - 3600, created: NOW - 7200 }))).includes("HS041"));
  assert.ok(codes(check(signRaw(p, { components: FULL, created: NOW - 600 }), [edPub], { maxAge: 300 })).includes("HS043"));
  assert.ok(codes(check(signRaw(p, { components: FULL }))).includes("HS044"));
  assert.ok(!codes(check(signRaw(p, { components: FULL, nonce: "n1" }))).includes("HS044"));
  assert.ok(codes(check(signRaw(p, { components: FULL, created: NOW, expires: NOW }))).includes("HS045"));
  // Within the allowed skew, the future is fine.
  assert.ok(!codes(check(signRaw(p, { components: FULL, created: NOW + 30 }))).includes("HS042"));
});

test("malformed and unknown signature parameters", () => {
  const signed = signRaw(postRaw(), { components: FULL });
  const r = check(tamper(signed, `created=${NOW - 10}`, `created="${NOW - 10}";foo=1`));
  const c = codes(r);
  assert.ok(c.includes("HS045"));
  assert.ok(c.includes("HS046"));
});

test("required components", () => {
  const r = check(signRaw(postRaw(), { components: FULL }), [edPub], { require: ["authorization", "@method"] });
  const f = r.findings.filter((x) => x.code === "HS020");
  assert.equal(f.length, 1);
  assert.match(f[0]?.message ?? "", /authorization/);
});

test("Content-Type and Authorization left out", () => {
  const head = [...POST(), "Authorization: Bearer abc"];
  const r = check(signRaw(raw(head, BODY), { components: ["@method", "@authority", "@path", "@query", "content-digest"] }));
  assert.ok(codes(r).includes("HS029"));
  assert.ok(codes(r).includes("HS030"));
});

test("Host instead of @authority, @request-target, signing signatures", () => {
  const bytes = raw(["GET /a HTTP/1.1", "Host: api.example", "Signature-Input: x=()", "Signature: x=:AAAA:"]);
  const r = check(signRaw(bytes, { components: ["@method", "host", "@request-target", "signature"] }));
  const c = codes(r);
  for (const want of ["HS031", "HS034", "HS035"]) assert.ok(c.includes(want), want);
});

test("responses: @status and request binding", () => {
  const request = parseMessage(raw(["GET /a HTTP/1.1", "Host: api.example"])) as Request;
  const resp = raw(["HTTP/1.1 200 OK", "Content-Type: text/plain", "Content-Length: 2", "Content-Digest: sha-256=:" + hashB64("ok") + ":"], "ok");
  const bare = check(signRaw(resp, { components: ["content-digest"] }));
  assert.ok(codes(bare).includes("HS036"));
  assert.ok(codes(bare).includes("HS037"));
  const bound = check(signRaw(resp, { components: ["@status", "content-digest", "@method;req", "@path;req"].map((c) => (c.includes(";") ? `"${c.split(";")[0]}";req` : c)) }, request), [edPub], {}, request);
  assert.equal(status(bound), "valid");
  assert.ok(!codes(bound).includes("HS036"));
  assert.ok(!codes(bound).includes("HS037"));
  // Without the request, the ;req components cannot be resolved.
  const r = check(signRaw(resp, { components: ['"@method";req'] }, request));
  assert.equal(status(r), "error");
});

test("Host problems", () => {
  const two = raw(["GET / HTTP/1.1", "Host: a.example", "Host: b.example"]);
  assert.ok(check(two).findings.some((f) => f.code === "HS061" && f.severity === "high"));
  const abs = raw(["GET https://a.example/ HTTP/1.1", "Host: b.example"]);
  assert.ok(codes(check(abs)).includes("HS061"));
});

test("message framing: Content-Length with Transfer-Encoding, trailing bytes", () => {
  const both = Buffer.from("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "latin1");
  assert.ok(check(both).findings.some((f) => f.code === "HS060" && f.severity === "high"));
  const extra = Buffer.from("GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /admin HTTP/1.1\r\n", "latin1");
  assert.ok(check(extra).findings.some((f) => f.code === "HS060" && f.severity === "medium"));
});

test("mixed results and tag selection", () => {
  const once = signRaw(postRaw(), { components: FULL });
  const s2 = signMessage({ message: parseMessage(postRaw()) }, { label: "sig2", key: ed, alg: "ed25519", components: ["@method"], created: NOW, tag: "other" });
  const both = Buffer.from(
    Buffer.from(once)
      .toString("latin1")
      .replace("\r\nSignature-Input: ", `\r\nSignature-Input: ${s2.signatureInput}, `)
      .replace("\r\nSignature: ", `\r\nSignature: ${s2.signature.replace(/=:.{8}/, "=:AAAAAAAA")}, `),
    "latin1",
  );
  const r = check(both);
  assert.ok(codes(r).includes("HS050"));
  const tagged = check(both, [edPub], { tag: "other" });
  assert.equal(status(tagged, "sig1"), "skipped");
  assert.equal(status(tagged, "sig2"), "invalid");
  assert.ok(codes(check(both, [edPub], { tag: "nope" })).includes("HS051"));
});

test("Signature-Input not in strict form", () => {
  const signed = signRaw(postRaw(), { components: ["@method", "@authority"] });
  const loose = tamper(signed, 'sig1=("@method" "@authority")', 'sig1=( "@method"  "@authority" )');
  const r = check(loose);
  assert.equal(status(r), "valid");
  assert.ok(codes(r).includes("HS005"));
});

test("trailers: signature fields and covered fields", () => {
  const head = ["POST / HTTP/1.1", "Host: a", "Transfer-Encoding: chunked"];
  const body = "2\r\nhi\r\n0\r\nX-Sum: 1\r\n\r\n";
  const bytes = raw(head, body);
  const message = parseMessage(bytes);
  const s = signMessage({ message }, { label: "sig1", key: ed, alg: "ed25519", components: ["@method", '"x-sum";tr'], created: NOW });
  const withTrailer = Buffer.from(Buffer.from(bytes).toString("latin1").replace("X-Sum: 1\r\n", `X-Sum: 1\r\nSignature-Input: ${s.signatureInput}\r\nSignature: ${s.signature}\r\n`), "latin1");
  const r = check(withTrailer);
  assert.equal(status(r), "valid");
  assert.ok(codes(r).includes("HS006"));
  assert.ok(codes(r).includes("HS026"));
});

test("no signature at all", () => {
  assert.deepEqual(codes(check(raw(["GET / HTTP/1.1", "Host: a"]))), ["HS007"]);
});

// ---- Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol-01) ----

const THUMB = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";
const botRequest = (agent = 'sig1="https://bot.example/.well-known/http-message-signatures-directory"'): Uint8Array =>
  raw(["GET /page HTTP/1.1", "Host: shop.example", `Signature-Agent: ${agent}`]);
const botSign = (bytes: Uint8Array, over: Partial<SignOptions> = {}): Uint8Array =>
  signRaw(bytes, {
    components: ["@authority", '"signature-agent";key="sig1"'],
    keyid: THUMB,
    created: NOW - 10,
    expires: NOW + 300,
    tag: "web-bot-auth",
    ...over,
  });
const wbaCodes = (r: Report): string[] => codes(r).filter((c) => c >= "HS070" && c < "HS080");

test("Web Bot Auth: a conforming signature", () => {
  const r = check(botSign(botRequest()));
  assert.equal(status(r), "valid");
  assert.deepEqual(wbaCodes(r), []);
});

test("Web Bot Auth: rules of section 5.2", () => {
  assert.ok(wbaCodes(check(botSign(botRequest(), { components: ['"signature-agent";key="sig1"'] }))).includes("HS070"));
  assert.ok(wbaCodes(check(botSign(botRequest(), { expires: NOW + 7 * 86400 }))).includes("HS071"));
  assert.ok(wbaCodes(check(botSign(botRequest(), { keyid: "test-key-ed25519" }))).includes("HS072"));
  assert.ok(wbaCodes(check(botSign(botRequest(), { components: ["@authority"] }))).includes("HS073"));
  assert.ok(wbaCodes(check(botSign(botRequest('sig1="http://bot.example/keys"')))).includes("HS073"));
  assert.ok(wbaCodes(check(botSign(botRequest('sig1="https://bot.example/k";x=1')))).includes("HS073"));
  // The legacy String form is reported as such, and verifies.
  const legacy = check(botSign(botRequest('"https://bot.example/keys"'), { components: ["@authority", "signature-agent"] }));
  assert.equal(status(legacy), "valid");
  assert.match(legacy.findings.find((f) => f.code === "HS073")?.message ?? "", /legacy String form/);
  // Applied to every signature when asked, whatever the tag.
  const untagged = botSign(botRequest(), { tag: "other" });
  assert.deepEqual(wbaCodes(check(untagged)), []);
  assert.ok(wbaCodes(check(untagged, [edPub], { webBotAuth: true })).includes("HS071"));
});

test("Web Bot Auth: keys are looked up by URL and key, not keyid alone", () => {
  // The request claims bot.example, but the key is published by
  // attacker.example. A verifier with both directories cached that looks up
  // by keyid alone would verify it and attribute it to bot.example.
  const signed = botSign(botRequest());
  const keyring: Keyring = {
    keys: [edPub],
    directories: new Map([
      ["https://attacker.example/.well-known/http-message-signatures-directory", [edPub]],
      ["https://bot.example/.well-known/http-message-signatures-directory", [rfcKey("test-key-ecc-p256")]],
    ]),
  };
  const r = verifyMessage({ message: parseMessage(signed) }, keyring, { now: NOW });
  assert.ok(r.findings.some((f) => f.code === "HS074" && f.severity === "high"));
});

test("Web Bot Auth: covering another signature needs its Signature-Input too", () => {
  const bytes = botRequest();
  const inner = signRaw(bytes, { components: ["@authority"], label: "inner", keyid: THUMB, created: NOW, expires: NOW + 60 });
  const outer = botSign(inner, { components: ["@authority", '"signature-agent";key="sig1"', '"signature";key="inner"'] });
  assert.ok(codes(check(outer)).includes("HS075"));
});

// ---- Algorithm and key checks whose reason matters ----

test("an RSASSA-PSS-only key is not used for PKCS#1 v1.5, and the reason says so", () => {
  const { privateKey } = generateKeyPairSync("rsa-pss", { modulusLength: 2048 });
  const pss = keyFromPrivateKey("pss", privateKey, "generated");
  assert.equal(pss.kind, "rsa-pss");
  const signed = signRaw(postRaw(), { components: FULL, key: rfcKey("test-key-rsa", { priv: true }), alg: "rsa-v1_5-sha256", keyid: "pss", includeAlg: true });
  const r = check(signed, [pss]);
  assert.equal(status(r), "invalid");
  assert.match(r.findings.find((f) => f.code === "HS012")?.message ?? "", /restricted to RSASSA-PSS/);
});

test("an ECDSA algorithm for the other curve is algorithm confusion, not a bad signature", () => {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-384" });
  const p384 = keyFromPrivateKey("p384", privateKey, "generated");
  const signed = signRaw(postRaw(), { components: FULL, key: p384, alg: "ecdsa-p384-sha384", keyid: "p256", includeAlg: true });
  const r = check(signed, [rfcKey("test-key-ecc-p256", { id: "p256" })]);
  assert.equal(status(r), "invalid");
  assert.ok(codes(r).includes("HS012"));
  assert.ok(!codes(r).includes("HS001"));
});

test("rsa-pss-sha512 means a 64-byte salt; a signature with another salt length fails", () => {
  const key = rfcKey("test-key-rsa-pss", { priv: true });
  const bytes = postRaw();
  const s = signMessage({ message: parseMessage(bytes) }, { label: "sig1", key, alg: "rsa-pss-sha512", components: FULL, created: NOW - 10 });
  const pub = [rfcKey("test-key-rsa-pss", { alg: "rsa-pss-sha512" })];
  assert.equal(status(check(addSignatureFields(bytes, s), pub)), "valid");
  const salt32 = cryptoSign("sha512", Buffer.from(s.base, "ascii"), { key: key.privateKey as KeyObject, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
  const other = addSignatureFields(bytes, { ...s, signature: `sig1=:${salt32.toString("base64")}:` });
  const r = check(other, pub);
  assert.equal(status(r), "invalid");
  assert.ok(codes(r).includes("HS001"));
});

test("the path left out while method, authority and query are covered", () => {
  const r = check(signRaw(postRaw(), { components: ["@method", "@authority", "@query", "content-type", "content-digest"] }));
  assert.equal(status(r), "valid");
  assert.ok(codes(r).includes("HS024"));
});

test("a covered Content-Digest with only a deprecated algorithm", () => {
  const md5 = createHash("md5").update(BODY).digest("base64");
  const head = POST(BODY).map((l) => (l.startsWith("Content-Digest:") ? `Content-Digest: md5=:${md5}:` : l));
  const r = check(signRaw(raw(head, BODY), { components: FULL }));
  assert.equal(status(r), "valid");
  assert.match(r.findings.find((f) => f.code === "HS028")?.message ?? "", /uses only md5/);
  // With sha-256 next to it, md5 is ignored.
  const both = POST(BODY).map((l) => (l.startsWith("Content-Digest:") ? `${l}, md5=:${md5}:` : l));
  assert.ok(!codes(check(signRaw(raw(both, BODY), { components: FULL }))).includes("HS028"));
});

test("Web Bot Auth: the keyid must be the thumbprint of the key that verified", () => {
  // A well-formed thumbprint, of another key: the draft's own section 5.5.1
  // example does this.
  const other = "NFcWBst6DXG-N35nHdzMrioWntdzNZghQSkjHNMMSjw";
  const r = check(botSign(botRequest(), { keyid: other }), [rfcKey("test-key-ed25519", { id: other })]);
  assert.equal(status(r), "valid");
  assert.match(r.findings.find((f) => f.code === "HS072")?.message ?? "", new RegExp(THUMB));
});

test("Web Bot Auth: no Signature-Agent field", () => {
  const r = check(botSign(raw(["GET /page HTTP/1.1", "Host: shop.example"]), { components: ["@authority"] }));
  assert.equal(status(r), "valid");
  assert.match(r.findings.find((f) => f.code === "HS073")?.message ?? "", /no Signature-Agent field/);
});

test("a Signature member without a Signature-Input member is named as such by the reader", () => {
  const signed = Buffer.from(signRaw(postRaw(), { components: FULL })).toString("latin1");
  const extra = signed.replace("\r\nSignature: ", "\r\nSignature: other=:AAAA:, ");
  const fields = readSignatureFields(parseMessage(Buffer.from(extra, "latin1")));
  assert.deepEqual(fields.entries.find((e) => e.label === "other")?.problems, ["it has a Signature member but no Signature-Input member"]);
});
