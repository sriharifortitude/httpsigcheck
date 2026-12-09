// Content-Digest and Repr-Digest (RFC 9530). A signature that covers
// Content-Digest protects the content only if somebody also checks that the
// digest matches the content; this module does that check.

import { createHash } from "node:crypto";
import { lines, values, type Message, type Request } from "./message.ts";
import { parseDictionary, SfError } from "./sf.ts";

export type DigestStatus = "match" | "mismatch" | "insecure" | "unknown" | "malformed" | "not-checked";

export interface DigestResult {
  field: "content-digest" | "repr-digest";
  algorithm: string;
  status: DigestStatus;
  detail: string;
}

// RFC 9530 section 7.2 (Hash Algorithms for HTTP Digest Fields registry).
const ACTIVE: Record<string, { hash: string; size: number }> = {
  "sha-256": { hash: "sha256", size: 32 },
  "sha-512": { hash: "sha512", size: 64 },
};
const DEPRECATED = new Set(["md5", "sha", "unixsum", "unixcksum", "adler", "crc32c"]);

export function checkDigests(msg: Message, request?: Request): DigestResult[] {
  const out: DigestResult[] = [];
  for (const field of ["content-digest", "repr-digest"] as const) {
    if (lines(msg.headers, field).length === 0 && lines(msg.trailers, field).length === 0) continue;
    const raw = [...values(msg.headers, field), ...values(msg.trailers, field)].join(", ");
    let dict;
    try {
      dict = parseDictionary(raw);
    } catch (e) {
      if (!(e instanceof SfError)) throw e;
      out.push({ field, algorithm: "", status: "malformed", detail: `not a valid Dictionary: ${e.message}` });
      continue;
    }
    // The content is the whole representation only for a full response that
    // carries content. A partial response carries a range of it; a response
    // to HEAD, and a 304, carry none of it although the representation is not
    // empty (RFC 9530 appendix B.2 and B.3).
    let reprMissing: string | null = null;
    if (msg.kind === "response") {
      if (msg.status === 206 || lines(msg.headers, "content-range").length > 0) {
        reprMissing = "a partial response carries only part of the representation";
      } else if (request?.method === "HEAD" || msg.status === 304) {
        reprMissing = "the response has no content; the representation is not in the message";
      } else if (msg.content.length === 0 && !request) {
        reprMissing = "the response has no content, and without the request it cannot be told whether it answers a HEAD";
      }
    }
    for (const [alg, member] of dict) {
      if (member.kind !== "item" || member.value.type !== "binary") {
        out.push({ field, algorithm: alg, status: "malformed", detail: "the value is not a Byte Sequence" });
        continue;
      }
      const spec = Object.hasOwn(ACTIVE, alg) ? ACTIVE[alg] : undefined;
      if (!spec) {
        out.push({
          field,
          algorithm: alg,
          status: DEPRECATED.has(alg) ? "insecure" : "unknown",
          detail: DEPRECATED.has(alg) ? "RFC 9530 lists this algorithm as insecure" : "not in the RFC 9530 registry",
        });
        continue;
      }
      if (member.value.value.length !== spec.size) {
        out.push({ field, algorithm: alg, status: "malformed", detail: `the digest is ${member.value.value.length} bytes; ${alg} gives ${spec.size}` });
        continue;
      }
      if (field === "repr-digest" && reprMissing !== null) {
        out.push({ field, algorithm: alg, status: "not-checked", detail: reprMissing });
        continue;
      }
      const actual = createHash(spec.hash).update(msg.content).digest();
      const ok = Buffer.compare(actual, Buffer.from(member.value.value)) === 0;
      out.push({
        field,
        algorithm: alg,
        status: ok ? "match" : "mismatch",
        detail: ok ? `matches the ${msg.content.length}-byte content` : `the ${msg.content.length}-byte content has ${alg}=:${actual.toString("base64")}:`,
      });
    }
  }
  return out;
}
