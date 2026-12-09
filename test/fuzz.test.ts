// Seeded mutation fuzzing. The same inputs on every run; set FUZZ_ITERATIONS
// for a longer run (CI uses the default, a local soak can use 200000).
//
// What is checked:
//  - the message reader and the structured field parser fail only with their
//    own error types, never with a TypeError or a RangeError;
//  - verifyMessage never throws, whatever the message;
//  - structured fields that parse serialise to a canonical form that parses
//    to the same value and serialises to itself again;
//  - when a signature that covers Content-Digest verifies, the digest
//    matches and the reader raised no framing finding, the content the
//    reader returns is byte for byte the content that was signed. This is
//    the property an application relies on: the body it acts on is the body
//    the signer meant.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { MessageError, parseMessage, type Message } from "../src/message.ts";
import { parse, serializeDictionary, serializeItem, serializeList, SfError, type FieldType } from "../src/sf.ts";
import { addSignatureFields, signMessage } from "../src/sign.ts";
import { verifyMessage } from "../src/verify.ts";
import { rfcKey } from "./helpers.ts";

const ITERATIONS = Number(process.env["FUZZ_ITERATIONS"] ?? 3000);

function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const BODY = '{"amount": 100, "to": "alice"}';
const digest = `sha-256=:${createHash("sha256").update(BODY).digest("base64")}:`;

function signed(framing: "length" | "chunked"): { raw: Buffer; body: string } {
  const head = ["POST /pay?id=1 HTTP/1.1", "Host: bank.example", "Content-Type: application/json", `Content-Digest: ${digest}`];
  const wire =
    framing === "length"
      ? [...head, `Content-Length: ${BODY.length}`].join("\r\n") + "\r\n\r\n" + BODY
      : [...head, "Transfer-Encoding: chunked"].join("\r\n") + "\r\n\r\n" + `a\r\n${BODY.slice(0, 10)}\r\n${(BODY.length - 10).toString(16)}\r\n${BODY.slice(10)}\r\n0\r\n\r\n`;
  const raw = Buffer.from(wire, "latin1");
  const message = parseMessage(raw);
  const s = signMessage(
    { message },
    {
      label: "sig1",
      components: ["@method", "@authority", "@path", "@query", "content-type", "content-digest"],
      key: rfcKey("test-key-ed25519", { priv: true }),
      alg: "ed25519",
      created: 1700000000,
      keyid: "test-key-ed25519",
    },
  );
  return { raw: Buffer.from(addSignatureFields(raw, s)), body: BODY };
}

const PIECES = ["\r\n", "\n", "\r", " ", "\t", ":", ",", ";", "=", "0", "1", "f", "chunked", "Content-Length: 5", "Transfer-Encoding: chunked", "Content-Digest: sha-256=:AAAA:", "\r\n\r\n", "0\r\n\r\n", "\x00", "\xff"];

function mutate(r: () => number, input: Buffer): Buffer {
  let b = Buffer.from(input);
  const n = 1 + Math.floor(r() * 3);
  for (let i = 0; i < n; i++) {
    const at = Math.floor(r() * (b.length + 1));
    switch (Math.floor(r() * 6)) {
      case 0: // flip a byte
        if (b.length > 0) b[Math.min(at, b.length - 1)] = Math.floor(r() * 256);
        break;
      case 1: // delete a run
        b = Buffer.concat([b.subarray(0, at), b.subarray(Math.min(b.length, at + 1 + Math.floor(r() * 8)))]);
        break;
      case 2: // insert a meaningful piece
        b = Buffer.concat([b.subarray(0, at), Buffer.from(PIECES[Math.floor(r() * PIECES.length)] ?? "", "latin1"), b.subarray(at)]);
        break;
      case 3: {
        // duplicate a line
        const text = b.toString("latin1").split("\r\n");
        const k = Math.floor(r() * text.length);
        text.splice(k, 0, text[k] ?? "");
        b = Buffer.from(text.join("\r\n"), "latin1");
        break;
      }
      case 4: // truncate
        b = b.subarray(0, at);
        break;
      default: {
        // change the case of a byte
        const c = b[Math.min(at, b.length - 1)];
        if (c !== undefined) b[Math.min(at, b.length - 1)] = c ^ 0x20;
      }
    }
  }
  return b;
}

for (const framing of ["length", "chunked"] as const) {
  test(`mutated ${framing}-framed signed requests: no crash, and a passing verdict means the signed body`, () => {
    const { raw, body } = signed(framing);
    const keys = { keys: [rfcKey("test-key-ed25519")] };
    const now = 1700000010;
    // The unmutated message verifies, or the property below would be vacuous.
    const clean = verifyMessage({ message: parseMessage(raw) }, keys, { now });
    assert.equal(clean.signatures[0]?.status, "valid");

    const r = rng(framing === "length" ? 1 : 2);
    let parsed = 0;
    let stillValid = 0;
    for (let i = 0; i < ITERATIONS; i++) {
      const input = mutate(r, raw);
      let message: Message;
      try {
        message = parseMessage(input);
      } catch (e) {
        assert.ok(e instanceof MessageError, `parseMessage threw ${String(e)} on ${JSON.stringify(input.toString("latin1"))}`);
        continue;
      }
      parsed++;
      const report = verifyMessage({ message }, keys, { now });
      const valid = report.signatures.some((s) => s.status === "valid");
      const digestOk = report.digests.some((d) => d.field === "content-digest" && d.status === "match");
      const framingFinding = report.findings.some((f) => f.code === "HS060" || f.code === "HS027" || f.code === "HS028");
      if (valid && digestOk && !framingFinding) {
        stillValid++;
        assert.equal(Buffer.from(message.content).toString("latin1"), body, `accepted a different body: ${JSON.stringify(input.toString("latin1"))}`);
      }
    }
    // Most mutations break the message; enough must parse to test anything.
    assert.ok(parsed > ITERATIONS / 4, `only ${parsed} of ${ITERATIONS} mutated messages parsed`);
    assert.ok(stillValid > 0, "no mutated message still verified; the property was never exercised");
  });
}

const SF_ALPHABET = ['a', 'b', 'z', 'A', '*', '0', '1', '9', '-', '.', ':', '=', '?', '@', '"', '\\', ' ', '\t', ',', ';', '(', ')', '%', 'é', '+', '/', '_', 'd', 'x', 'y'];
const SF_SEEDS = ['a=1, b=?0;x="s"', '(1 2.5 "x");p=:AAAA:, @1659578233, %"caf%c3%a9"', 'u=3, i', '1.125;a, tok/en, *t:1', '?1;a=(b)'];

test("structured fields: errors are SfError, and parsed values reach a canonical fixed point", () => {
  const r = rng(9651);
  const types: FieldType[] = ["item", "list", "dictionary"];
  const ser = (t: FieldType, v: ReturnType<typeof parse>): string =>
    t === "item" ? serializeItem(v as Parameters<typeof serializeItem>[0]) : t === "list" ? serializeList(v as Parameters<typeof serializeList>[0]) : serializeDictionary(v as Parameters<typeof serializeDictionary>[0]);
  let ok = 0;
  for (let i = 0; i < ITERATIONS * 3; i++) {
    let s = SF_SEEDS[Math.floor(r() * SF_SEEDS.length)] ?? "";
    const edits = Math.floor(r() * 4);
    for (let j = 0; j < edits; j++) {
      const at = Math.floor(r() * (s.length + 1));
      const ch = SF_ALPHABET[Math.floor(r() * SF_ALPHABET.length)] ?? "";
      s = r() < 0.5 ? s.slice(0, at) + ch + s.slice(at) : s.slice(0, at) + s.slice(at + 1);
    }
    for (const t of types) {
      let v;
      try {
        v = parse(s, t);
      } catch (e) {
        assert.ok(e instanceof SfError, `parse(${JSON.stringify(s)}, ${t}) threw ${String(e)}`);
        continue;
      }
      ok++;
      const once = ser(t, v);
      const again = parse(once, t);
      assert.deepEqual(again, v, `${JSON.stringify(s)} -> ${JSON.stringify(once)} parses differently`);
      assert.equal(ser(t, again), once, `${JSON.stringify(once)} is not a fixed point`);
    }
  }
  assert.ok(ok > ITERATIONS, `only ${ok} inputs parsed`);
});

test("verifyMessage does not throw on arbitrary bytes that happen to parse", () => {
  const r = rng(7230);
  const keys = { keys: [rfcKey("test-key-ed25519"), rfcKey("test-shared-secret")] };
  const heads = ["GET / HTTP/1.1\r\nHost: a\r\n", "HTTP/1.1 200 OK\r\n"];
  const fieldBits = ["Signature-Input: ", "Signature: ", "sig1=", "(", ")", '"@method"', '"@query-param";name="a"', ';req', ';key="x"', ";created=1", ";alg=\"hmac-sha256\"", ":AAAA:", ", ", "\r\n", "X: y", "@status"];
  for (let i = 0; i < ITERATIONS; i++) {
    let text = heads[Math.floor(r() * heads.length)] ?? "";
    const n = Math.floor(r() * 12);
    for (let j = 0; j < n; j++) text += fieldBits[Math.floor(r() * fieldBits.length)];
    text += "\r\n\r\n";
    let message: Message;
    try {
      message = parseMessage(Buffer.from(text, "latin1"));
    } catch (e) {
      assert.ok(e instanceof MessageError, String(e));
      continue;
    }
    assert.doesNotThrow(() => verifyMessage({ message }, keys, { now: 1700000000 }), JSON.stringify(text));
  }
});
