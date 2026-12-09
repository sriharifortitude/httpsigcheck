// Content-Digest and Repr-Digest against RFC 9530's examples (appendix B
// and D) and RFC 9421's test messages.

import { test } from "node:test";
import assert from "node:assert/strict";
import { checkDigests } from "../src/digest.ts";
import { http, req } from "./helpers.ts";

const status = (r: ReturnType<typeof checkDigests>): string[] => r.map((d) => `${d.field} ${d.algorithm} ${d.status}`);

test("RFC 9530 B.1: identical Repr-Digest and Content-Digest", () => {
  const m = http(
    [
      "HTTP/1.1 200 OK",
      "Content-Type: application/json",
      "Content-Length: 19",
      "Content-Digest: sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",
      "Repr-Digest: sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",
    ],
    '{"hello": "world"}\n',
  );
  assert.deepEqual(status(checkDigests(m)), ["content-digest sha-256 match", "repr-digest sha-256 match"]);
});

test("RFC 9530 B.2: response to HEAD", () => {
  const m = http([
    "HTTP/1.1 200 OK",
    "Content-Type: application/json",
    "Content-Digest: sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
    "Repr-Digest: sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",
    "Content-Length: 0",
  ]);
  const head = req(["HEAD /items/123 HTTP/1.1", "Host: foo.example"]);
  assert.deepEqual(status(checkDigests(m, head)), ["content-digest sha-256 match", "repr-digest sha-256 not-checked"]);
  assert.deepEqual(status(checkDigests(m)), ["content-digest sha-256 match", "repr-digest sha-256 not-checked"]);
});

test("RFC 9530 B.3: partial response", () => {
  const m = http(
    [
      "HTTP/1.1 206 Partial Content",
      "Content-Type: application/json",
      "Content-Range: bytes 10-18/19",
      "Content-Digest: sha-256=:jjcgBDWNAtbYUXI37CVG3gRuGOAjaaDRGpIUFsdyepQ=:",
      "Repr-Digest: sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",
      "Content-Length: 9",
    ],
    '"world"}\n',
  );
  assert.deepEqual(status(checkDigests(m)), ["content-digest sha-256 match", "repr-digest sha-256 not-checked"]);
});

test("RFC 9530 appendix D: algorithms", () => {
  const m = req(
    [
      "POST / HTTP/1.1",
      "Host: x",
      "Content-Length: 18",
      "Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:, " +
        "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:, md5=:Sd/dVLAcvNLSq16eXua5uQ==:, sha=:07CavjDP4u3/TungoUHJO/Wzr4c=:, " +
        "unixsum=:GQU=:, crc32c=:Q3lHIA==:, blake9=:AAAA:",
    ],
    '{"hello": "world"}',
  );
  assert.deepEqual(status(checkDigests(m)), [
    "content-digest sha-512 match",
    "content-digest sha-256 match",
    "content-digest md5 insecure",
    "content-digest sha insecure",
    "content-digest unixsum insecure",
    "content-digest crc32c insecure",
    "content-digest blake9 unknown",
  ]);
});

test("mismatch and malformed digests", () => {
  const m = req(
    ["POST / HTTP/1.1", "Host: x", "Content-Length: 5", "Content-Digest: sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:, sha-512=:AAAA:"],
    "hello",
  );
  const r = checkDigests(m);
  assert.deepEqual(status(r), ["content-digest sha-256 mismatch", "content-digest sha-512 malformed"]);
  assert.match(r[0]?.detail ?? "", /LPJNul\+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=/);
  const bad = req(["POST / HTTP/1.1", "Host: x", "Content-Digest: sha-256=abc"]);
  assert.deepEqual(status(checkDigests(bad)), ["content-digest sha-256 malformed"]);
  const notDict = req(["POST / HTTP/1.1", "Host: x", "Content-Digest: =="]);
  assert.deepEqual(status(checkDigests(notDict)), ["content-digest  malformed"]);
});
