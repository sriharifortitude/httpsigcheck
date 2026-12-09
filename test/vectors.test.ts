// The signed examples of RFC 9421 and of the Web Bot Auth draft
// (testdata/vectors.json, extracted by scripts/extract-vectors.ts). The
// signatures are the oracle: they were made by the documents' authors over
// their own signature bases, so a base built here that differs by one byte
// fails to verify.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sign } from "../src/algorithms.ts";
import { readSignatureFields, signatureBase } from "../src/base.ts";
import type { Request } from "../src/message.ts";
import { verifyMessage } from "../src/verify.ts";
import { fromText, rfcKey, root } from "./helpers.ts";

interface Vector {
  name: string;
  message: string;
  request?: string;
  label: string;
  key: string;
  alg?: string;
  base: string;
  valid: boolean;
  deterministic?: string;
}

const vectors = JSON.parse(readFileSync(join(root, "testdata", "vectors.json"), "utf8")) as Vector[];

test("vector file has every example", () => {
  assert.equal(vectors.length, 23);
  assert.equal(vectors.filter((v) => !v.valid).length, 3);
});

for (const v of vectors) {
  test(v.name, () => {
    const message = fromText(v.message);
    const ctx = v.request ? { message, request: fromText(v.request) as Request } : { message };
    const key = rfcKey(v.key, v.alg !== undefined ? { alg: v.alg } : {});
    const report = verifyMessage(ctx, { keys: [key] }, { now: 1618884480 });
    const sig = report.signatures.find((s) => s.label === v.label);
    assert.ok(sig, `no signature ${v.label}`);
    assert.equal(sig.status, v.valid ? "valid" : "invalid", sig.reason);
    if (v.base !== "") assert.equal(sig.base, v.base);

    if (v.deterministic !== undefined) {
      // Ed25519 and HMAC are deterministic: signing the base again with the
      // private key gives the published bytes.
      const entry = readSignatureFields(message).entries.find((e) => e.label === v.label);
      assert.ok(entry?.input);
      const base = signatureBase(entry.input, ctx).text;
      const signer = rfcKey(v.key, { priv: true });
      const alg = v.key === "test-shared-secret" ? "hmac-sha256" : "ed25519";
      assert.equal(Buffer.from(sign(alg, signer, Buffer.from(base))).toString("base64"), v.deterministic);
    }
  });
}
