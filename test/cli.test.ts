import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { run, version } from "../src/cli.ts";
import { root } from "./helpers.ts";

const rfc = join(root, "testdata", "rfc9421");
const vectors = JSON.parse(readFileSync(join(root, "testdata", "vectors.json"), "utf8")) as { name: string; message: string; request?: string }[];
const vec = (prefix: string): { message: string; request?: string } => {
  const v = vectors.find((x) => x.name.startsWith(prefix));
  if (!v) throw new Error(prefix);
  return v;
};

// Runs the CLI with in-memory files.
function cli(args: string[], files: Record<string, string | Uint8Array> = {}): { code: number; out: string; err: string } {
  let out = "";
  let err = "";
  const code = run(args, {
    stdout: (s) => (out += s),
    stderr: (s) => (err += s),
    readFile: (p) => {
      const f = files[p];
      if (f !== undefined) return typeof f === "string" ? Buffer.from(f, "latin1") : f;
      return readFileSync(p);
    },
  });
  return { code, out, err };
}

const b26 = vec("RFC 9421 B.2.6").message;
const edPub = `test-key-ed25519=${join(rfc, "test-key-ed25519.pub.pem")}`;

test("version", () => {
  const r = cli(["version"]);
  assert.equal(r.code, 0);
  assert.equal(r.out, `httpsigcheck ${version()}\n`);
  assert.match(version(), /^\d+\.\d+\.\d+$/);
});

test("verify: exit status follows --fail-on", () => {
  // B.2.6 covers no Content-Digest although the request has content: a high
  // finding.
  const high = cli(["--key", edPub, "--now", "1618884480", "m.http"], { "m.http": b26 });
  assert.equal(high.code, 1);
  assert.match(high.out, /result {5}valid/);
  assert.match(high.out, /high {3}HS026/);
  // B.2.4 is a response with only low findings at most.
  const resp = vec("RFC 9421 B.2.4").message;
  const p256 = `test-key-ecc-p256=${join(rfc, "test-key-ecc-p256.pub.pem")}`;
  assert.equal(cli(["--key", p256, "--now", "1618884480", "r.http"], { "r.http": resp }).code, 0);
  assert.equal(cli(["--key", p256, "--now", "1618884480", "--fail-on", "low", "r.http"], { "r.http": resp }).code, 1);
});

test("verify: JSON report", () => {
  const r = cli(["--key", edPub, "--now", "1618884480", "--json", "m.http"], { "m.http": b26 });
  const report = JSON.parse(r.out) as { signatures: { label: string; status: string; base: string }[]; findings: { code: string }[] };
  assert.equal(report.signatures[0]?.status, "valid");
  assert.equal(report.signatures[0]?.label, "sig-b26");
  assert.ok(report.findings.some((f) => f.code === "HS026"));
});

test("verify: a response with --request", () => {
  const v = vec("RFC 9421 2.4 response covering");
  const p256 = `test-key-ecc-p256=${join(rfc, "test-key-ecc-p256.pub.pem")}`;
  const without = cli(["--key", p256, "--now", "1618884480", "r.http"], { "r.http": v.message });
  assert.match(without.out, /result {5}error: no signature base: "@authority";req: covers a component of the request/);
  const withReq = cli(["--key", p256, "--now", "1618884480", "--request", "q.http", "r.http"], { "r.http": v.message, "q.http": v.request ?? "" });
  assert.match(withReq.out, /result {5}valid/);
});

test("verify: --secret, --alg, --allow, --tag, --require, --max-age", () => {
  const b25 = vec("RFC 9421 B.2.5").message;
  const secret = readFileSync(join(rfc, "test-shared-secret.b64"), "utf8").trim();
  const ok = cli(["--secret", `test-shared-secret=${secret}`, "--now", "1618884480", "m.http"], { "m.http": b25 });
  assert.match(ok.out, /result {5}valid/);
  const pss = vec("RFC 9421 B.2.2").message;
  const pssKey = `test-key-rsa-pss=${join(rfc, "test-key-rsa-pss.pub.pem")}`;
  assert.match(cli(["--key", pssKey, "--now", "1618884480", "m.http"], { "m.http": pss }).out, /result {5}unverified/);
  assert.match(cli(["--key", pssKey, "--alg", "rsa-pss-sha512", "--now", "1618884480", "m.http"], { "m.http": pss }).out, /result {5}valid/);
  assert.match(cli(["--key", pssKey, "--alg", "rsa-pss-sha512", "--allow", "ed25519", "--now", "1618884480", "m.http"], { "m.http": pss }).out, /HS013/);
  assert.match(cli(["--key", pssKey, "--alg", "rsa-pss-sha512", "--tag", "nope", "m.http"], { "m.http": pss }).out, /result {5}skipped/);
  assert.match(cli(["--key", edPub, "--require", "authorization", "--now", "1618884480", "m.http"], { "m.http": b26 }).out, /HS020 the application requires authorization/);
  assert.match(cli(["--key", edPub, "--max-age", "60", "--now", "2021-04-21T00:00:00Z", "m.http"], { "m.http": b26 }).out, /HS043/);
});

test("verify: --jwks, --sf-type, --web-bot-auth, --directory", () => {
  const jwk = JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519", kid: "k", x: "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs" }] });
  const wba = vec("Web Bot Auth E.2.1").message;
  const r = cli(["--jwks", "keys.json", "--now", "1735689700", "m.http"], { "m.http": wba, "keys.json": jwk });
  assert.match(r.out, /result {5}valid/);
  const elsewhere = cli(["--directory", "https://other.example/keys=keys.json", "--now", "1735689700", "m.http"], { "m.http": wba, "keys.json": jwk });
  assert.match(elsewhere.out, /HS074/);
  const forced = cli(["--key", edPub, "--web-bot-auth", "--now", "1618884480", "m.http"], { "m.http": b26 });
  assert.match(forced.out, /HS071 Web Bot Auth: tag must be/);
  const dict = "GET / HTTP/1.1\r\nHost: a\r\nX-D: a=1\r\nSignature-Input: s=(\"x-d\";sf);created=1\r\nSignature: s=:AAAA:\r\n\r\n";
  assert.match(cli(["base", "m.http"], { "m.http": dict }).err, /structured type of this field is not known/);
  assert.equal(cli(["base", "--sf-type", "x-d=dictionary", "m.http"], { "m.http": dict }).out, '"x-d";sf: a=1\n"@signature-params": ("x-d";sf);created=1\n');
});

test("base", () => {
  const r = cli(["base", "m.http"], { "m.http": b26 });
  assert.equal(r.code, 0);
  assert.equal(r.out.trimEnd(), (vectors.find((x) => x.name.startsWith("RFC 9421 B.2.6")) as unknown as { base: string }).base);
  assert.equal(cli(["base", "m.http"], { "m.http": "GET / HTTP/1.1\r\nHost: a\r\n\r\n" }).code, 1);
});

test("sign then verify, with a digest", () => {
  const plain = "POST /pay HTTP/1.1\r\nHost: api.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
  const edPriv = `test-key-ed25519=${join(rfc, "test-key-ed25519.pem")}`;
  const s = cli(
    ["sign", "--key", edPriv, "--digest", "sha-256", "--components", "@method,@authority,@path,@query,content-type,content-digest", "--created", "1800000000", "--expires", "60", "--nonce", "n", "--tag", "t", "--include-alg", "m.http"],
    { "m.http": plain },
  );
  assert.equal(s.code, 0, s.err);
  assert.match(s.out, /Content-Digest: sha-256=:RBNvo1WzZ4oRRq0W9\+hknpT7T8If536DEMBg9hyq\/4o=:/);
  assert.match(s.out, /;created=1800000000;expires=1800000060;nonce="n";alg="ed25519";keyid="test-key-ed25519";tag="t"/);
  const v = cli(["--key", edPub, "--now", "1800000010", "--fail-on", "low", "s.http"], { "s.http": s.out });
  assert.equal(v.code, 0, v.out);
  assert.match(v.out, /content-digest sha-256: match/);
  // A secret, default components, no keyid, no created.
  const h = cli(["sign", "--secret", "k=" + Buffer.alloc(32, 7).toString("base64"), "--keyid", "none", "--created", "none", "m.http"], { "m.http": plain });
  assert.match(h.out, /Signature-Input: sig1=\("@method" "@authority" "@path" "@query"\)\r\n/);
});

test("usage errors exit 2", () => {
  for (const args of [
    [],
    ["a", "b"],
    ["--bogus", "m"],
    ["--key", "nokeyfile", "m.http"],
    ["--fail-on", "severe", "m.http"],
    ["--alg", "rsa-sha1", "m.http"],
    ["--now", "yesterday", "m.http"],
    ["--skew", "-1", "m.http"],
    ["--scheme", "1x", "m.http"],
    ["--sf-type", "x=map", "m.http"],
    ["--secret", "k=not base64!", "m.http"],
    ["sign", "m.http"],
    ["sign", "--key", edPub, "m.http"],
    ["sign", "--secret", "k=AAAA", "--alg", "PS256", "m.http"],
    ["sign", "--secret", "k=AAAA", "--digest", "md5", "m.http"],
  ]) {
    const r = cli(args, { "m.http": b26 });
    assert.equal(r.code, 2, `${args.join(" ")}: ${r.out}${r.err}`);
  }
  assert.equal(cli(["--help"]).code, 0);
});

test("unreadable inputs exit 2", () => {
  assert.equal(cli(["m.http"], { "m.http": "not http" }).code, 2);
  assert.equal(cli(["--key", "k=k.pem", "m.http"], { "m.http": b26, "k.pem": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n" }).code, 2);
  assert.equal(cli(["--key", "k=k.json", "m.http"], { "m.http": b26, "k.json": "{nope" }).code, 2);
  assert.equal(cli(["--request", "r.http", "m.http"], { "m.http": b26, "r.http": "HTTP/1.1 200 OK\r\n\r\n" }).code, 2);
});
