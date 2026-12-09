// Signature algorithms: the HTTP Signature Algorithms registry (RFC 9421
// section 3.3 and 6.2.2) and JWS algorithms (section 3.3.7, RFC 7518).

import { constants, createHmac, sign as nodeSign, timingSafeEqual, verify as nodeVerify, type KeyObject } from "node:crypto";
import type { Key } from "./keys.ts";

export const HTTP_ALGORITHMS = ["rsa-pss-sha512", "rsa-v1_5-sha256", "hmac-sha256", "ecdsa-p256-sha256", "ecdsa-p384-sha384", "ed25519"] as const;
export const JWS_ALGORITHMS = ["PS256", "PS384", "PS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "HS256", "HS384", "HS512", "EdDSA", "Ed25519"] as const;

type Spec =
  | { family: "pss"; hash: string; salt: number }
  | { family: "pkcs1"; hash: string }
  | { family: "hmac"; hash: string }
  | { family: "ecdsa"; hash: string; curve: string; size: number }
  | { family: "ed25519" };

const SPECS: Record<string, Spec> = {
  "rsa-pss-sha512": { family: "pss", hash: "sha512", salt: 64 },
  "rsa-v1_5-sha256": { family: "pkcs1", hash: "sha256" },
  "hmac-sha256": { family: "hmac", hash: "sha256" },
  "ecdsa-p256-sha256": { family: "ecdsa", hash: "sha256", curve: "P-256", size: 32 },
  "ecdsa-p384-sha384": { family: "ecdsa", hash: "sha384", curve: "P-384", size: 48 },
  ed25519: { family: "ed25519" },
  PS256: { family: "pss", hash: "sha256", salt: 32 },
  PS384: { family: "pss", hash: "sha384", salt: 48 },
  PS512: { family: "pss", hash: "sha512", salt: 64 },
  RS256: { family: "pkcs1", hash: "sha256" },
  RS384: { family: "pkcs1", hash: "sha384" },
  RS512: { family: "pkcs1", hash: "sha512" },
  ES256: { family: "ecdsa", hash: "sha256", curve: "P-256", size: 32 },
  ES384: { family: "ecdsa", hash: "sha384", curve: "P-384", size: 48 },
  ES512: { family: "ecdsa", hash: "sha512", curve: "P-521", size: 66 },
  HS256: { family: "hmac", hash: "sha256" },
  HS384: { family: "hmac", hash: "sha384" },
  HS512: { family: "hmac", hash: "sha512" },
  EdDSA: { family: "ed25519" },
  Ed25519: { family: "ed25519" },
};

// JWS algorithms that compute exactly what a registry algorithm computes.
// When the key's JWK says PS512 and the signature says rsa-pss-sha512 they
// resolve to the same algorithm (section 3.2, step 6.5).
const SAME_AS: Record<string, string> = {
  PS512: "rsa-pss-sha512",
  RS256: "rsa-v1_5-sha256",
  HS256: "hmac-sha256",
  ES256: "ecdsa-p256-sha256",
  ES384: "ecdsa-p384-sha384",
  EdDSA: "ed25519",
  Ed25519: "ed25519",
};

// Algorithm names come from messages and key files: "constructor" must not
// find Object.prototype.constructor.
function specOf(alg: string): Spec | undefined {
  return Object.hasOwn(SPECS, alg) ? SPECS[alg] : undefined;
}

export function isKnownAlgorithm(alg: string): boolean {
  return Object.hasOwn(SPECS, alg);
}

export function isHttpAlgorithm(alg: string): boolean {
  return (HTTP_ALGORITHMS as readonly string[]).includes(alg);
}

export function canonicalAlgorithm(alg: string): string {
  return Object.hasOwn(SAME_AS, alg) ? (SAME_AS[alg] ?? alg) : alg;
}

// Why key cannot be used with alg, or null when it can.
export function keyMismatch(alg: string, key: Key): string | null {
  const spec = specOf(alg);
  if (!spec) return `unknown algorithm ${alg}`;
  switch (spec.family) {
    case "pss":
      return key.kind === "rsa" || key.kind === "rsa-pss" ? null : `${alg} needs an RSA key; ${key.id} is ${describeKind(key)}`;
    case "pkcs1":
      if (key.kind === "rsa-pss") return `${alg} needs an RSA key; ${key.id} is restricted to RSASSA-PSS`;
      return key.kind === "rsa" ? null : `${alg} needs an RSA key; ${key.id} is ${describeKind(key)}`;
    case "hmac":
      return key.kind === "secret" ? null : `${alg} needs a shared secret; ${key.id} is ${describeKind(key)}`;
    case "ecdsa":
      return key.kind === "ec" && key.curve === spec.curve ? null : `${alg} needs a ${spec.curve} key; ${key.id} is ${describeKind(key)}`;
    case "ed25519":
      return key.kind === "ed25519" ? null : `${alg} needs an Ed25519 key; ${key.id} is ${describeKind(key)}`;
  }
}

export function describeKind(key: Key): string {
  switch (key.kind) {
    case "rsa":
    case "rsa-pss":
      return `an RSA key (${key.bits ?? "?"} bits)`;
    case "ec":
      return `an EC ${key.curve ?? "?"} key`;
    case "ed25519":
      return "an Ed25519 key";
    case "secret":
      return `a shared secret (${key.bits ?? "?"} bits)`;
  }
}

// The algorithm a key implies on its own, when there is only one.
export function impliedAlgorithm(key: Key): string | null {
  switch (key.kind) {
    case "ec":
      return key.curve === "P-256" ? "ecdsa-p256-sha256" : key.curve === "P-384" ? "ecdsa-p384-sha384" : null;
    case "ed25519":
      return "ed25519";
    case "secret":
      return "hmac-sha256";
    default:
      return null; // RSA could be PSS or PKCS#1 v1.5
  }
}

export type VerifyOutcome = { ok: true } | { ok: false; reason: string };

export function verify(alg: string, key: Key, data: Uint8Array, signature: Uint8Array): VerifyOutcome {
  const spec = specOf(alg);
  if (!spec) return { ok: false, reason: `unknown algorithm ${alg}` };
  const mismatch = keyMismatch(alg, key);
  if (mismatch) return { ok: false, reason: mismatch };
  switch (spec.family) {
    case "hmac": {
      const mac = createHmac(spec.hash, key.secret ?? new Uint8Array()).update(data).digest();
      if (mac.length !== signature.length) return { ok: false, reason: `the signature is ${signature.length} bytes; an HMAC here is ${mac.length}` };
      return timingSafeEqual(mac, signature) ? { ok: true } : { ok: false, reason: "the HMAC does not match" };
    }
    case "ecdsa": {
      if (signature.length !== spec.size * 2) {
        const der = signature[0] === 0x30 && safeVerify(spec.hash, data, { key: pub(key), dsaEncoding: "der" }, signature);
        return {
          ok: false,
          reason: der
            ? "the signature is DER-encoded; RFC 9421 requires r and s as fixed-length big-endian integers, concatenated"
            : `the signature is ${signature.length} bytes; ${alg} signatures are ${spec.size * 2}`,
        };
      }
      return result(safeVerify(spec.hash, data, { key: pub(key), dsaEncoding: "ieee-p1363" }, signature));
    }
    case "pss":
      return result(safeVerify(spec.hash, data, { key: pub(key), padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: spec.salt }, signature));
    case "pkcs1":
      return result(safeVerify(spec.hash, data, { key: pub(key), padding: constants.RSA_PKCS1_PADDING }, signature));
    case "ed25519":
      return result(safeVerify(null, data, pub(key), signature));
  }
}

function result(ok: boolean): VerifyOutcome {
  return ok ? { ok: true } : { ok: false, reason: "the signature does not verify" };
}

function pub(key: Key): KeyObject {
  if (!key.publicKey) throw new Error(`${key.id} has no public key`);
  return key.publicKey;
}

function safeVerify(hash: string | null, data: Uint8Array, key: Parameters<typeof nodeVerify>[2], sig: Uint8Array): boolean {
  try {
    return nodeVerify(hash, data, key, sig);
  } catch {
    return false;
  }
}

export function sign(alg: string, key: Key, data: Uint8Array): Uint8Array {
  const spec = specOf(alg);
  if (!spec) throw new Error(`unknown algorithm ${alg}`);
  const mismatch = keyMismatch(alg, key);
  if (mismatch) throw new Error(mismatch);
  if (spec.family === "hmac") return createHmac(spec.hash, key.secret ?? new Uint8Array()).update(data).digest();
  const priv = key.privateKey;
  if (!priv) throw new Error(`${key.id} has no private key`);
  switch (spec.family) {
    case "ecdsa":
      return nodeSign(spec.hash, data, { key: priv, dsaEncoding: "ieee-p1363" });
    case "pss":
      return nodeSign(spec.hash, data, { key: priv, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: spec.salt });
    case "pkcs1":
      return nodeSign(spec.hash, data, { key: priv, padding: constants.RSA_PKCS1_PADDING });
    case "ed25519":
      return nodeSign(null, data, priv);
  }
}
