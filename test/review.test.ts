// Found in a review of the code rather than of the RFC: names that come from
// messages and key files must not reach Object.prototype, and nothing from a
// message may reach the terminal as a control character.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { checkDigests } from "../src/digest.ts";
import { keysFromText } from "../src/keys.ts";
import { parseMessage } from "../src/message.ts";
import { formatReport } from "../src/report.ts";
import { verifyMessage } from "../src/verify.ts";
import { root } from "./helpers.ts";

const payment = readFileSync(join(root, "testdata", "examples", "payment.http"));
const jwk = { kty: "OKP", crv: "Ed25519", x: "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs", kid: "client-1" };

test("a JWK alg named after an Object.prototype member is an unknown algorithm", () => {
  for (const alg of ["constructor", "toString", "__proto__", "hasOwnProperty"]) {
    const keys = keysFromText(JSON.stringify({ ...jwk, alg }), undefined, "test");
    const r = verifyMessage({ message: parseMessage(payment) }, { keys }, { now: 1796119230 });
    assert.equal(r.signatures[0]?.status, "invalid", alg);
    assert.equal(r.signatures[0]?.reason, `unknown algorithm ${alg}`, alg);
  }
});

test("a digest algorithm named constructor is not in the registry", () => {
  const m = parseMessage(Buffer.from("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Digest: constructor=:AAAA:\r\n\r\nx", "latin1"));
  assert.deepEqual(
    checkDigests(m).map((d) => [d.algorithm, d.status]),
    [["constructor", "unknown"]],
  );
});

test("escape sequences in a field value are shown, not sent to the terminal", () => {
  const m = parseMessage(Buffer.from("GET http://a.example/ HTTP/1.1\r\nHost: b\x1b[31mred\r\n\r\n", "latin1"));
  const text = formatReport("x", verifyMessage({ message: m }, { keys: [] }), false);
  assert.ok(!text.includes("\x1b"));
  assert.ok(text.includes(String.raw`Host is b\x1b[31mred`), text);
});
