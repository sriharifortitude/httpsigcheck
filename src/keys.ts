// Key material: PEM (SPKI, PKCS#1, PKCS#8, SEC1, certificates), JWK and JWK
// Sets, and shared secrets.

import { createHash, createPrivateKey, createPublicKey, createSecretKey, X509Certificate, type JsonWebKey, type KeyObject } from "node:crypto";

export type KeyKind = "rsa" | "rsa-pss" | "ec" | "ed25519" | "secret";

export interface Key {
  id: string; // the keyid it answers to
  kind: KeyKind;
  publicKey?: KeyObject;
  privateKey?: KeyObject; // only for signing
  secret?: Uint8Array;
  curve?: string; // P-256, P-384, P-521
  bits?: number; // RSA modulus size, or secret size
  alg?: string; // pinned by configuration
  jwkAlg?: string; // the JWK "alg" member, a JWS algorithm name
  thumbprint?: string; // RFC 7638 SHA-256 thumbprint, base64url
  source: string; // where it came from, for reports
}

export class KeyError extends Error {}

export function keyFromSecret(id: string, secret: Uint8Array, source: string): Key {
  return { id, kind: "secret", secret, bits: secret.length * 8, source };
}

// Reads a file's contents as PEM, a JWK or a JWK Set. A PEM file or a single
// JWK gives one key, named id (or the JWK "kid"); a JWK Set gives one key per
// member, named by its "kid", and each is also reachable by its thumbprint.
export function keysFromText(text: string, id: string | undefined, source: string): Key[] {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    let json: unknown;
    try {
      json = JSON.parse(trimmed);
    } catch (e) {
      throw new KeyError(`${source}: not valid JSON: ${(e as Error).message}`);
    }
    const o = json as { keys?: unknown };
    if (Array.isArray(o.keys)) {
      return o.keys.map((k, i) => {
        const jwk = k as JsonWebKey & { kid?: string };
        return keyFromJwk(jwk, jwk.kid ?? `${source}#${i}`, `${source} (keys[${i}])`);
      });
    }
    const jwk = json as JsonWebKey & { kid?: string };
    return [keyFromJwk(jwk, id ?? jwk.kid ?? source, source)];
  }
  if (trimmed.includes("-----BEGIN")) return [keyFromPem(trimmed, id ?? source, source)];
  throw new KeyError(`${source}: neither PEM nor JSON`);
}

function keyFromPem(pem: string, id: string, source: string): Key {
  const block = /-----BEGIN ([A-Z0-9 ]+)-----/.exec(pem)?.[1] ?? "";
  try {
    if (block === "CERTIFICATE") {
      return describe({ id, source, publicKey: new X509Certificate(pem).publicKey });
    }
    if (block.includes("PRIVATE KEY")) {
      const privateKey = createPrivateKey(pem);
      return describe({ id, source, privateKey, publicKey: createPublicKey(privateKey) });
    }
    return describe({ id, source, publicKey: createPublicKey(pem) });
  } catch (e) {
    if (e instanceof KeyError) throw e;
    throw new KeyError(`${source}: cannot read ${block || "PEM"}: ${(e as Error).message}`);
  }
}

function keyFromJwk(jwk: JsonWebKey & { kid?: string }, id: string, source: string): Key {
  if (jwk.kty === "oct") {
    if (typeof jwk.k !== "string") throw new KeyError(`${source}: oct JWK without "k"`);
    const k: Key = keyFromSecret(id, Buffer.from(jwk.k, "base64url"), source);
    if (typeof jwk.alg === "string") k.jwkAlg = jwk.alg;
    k.thumbprint = thumbprintOf({ k: jwk.k, kty: "oct" });
    return k;
  }
  try {
    let key: Key;
    if (typeof jwk.d === "string") {
      const privateKey = createPrivateKey({ key: jwk, format: "jwk" });
      key = describe({ id, source, privateKey, publicKey: createPublicKey(privateKey) });
    } else {
      key = describe({ id, source, publicKey: createPublicKey({ key: jwk, format: "jwk" }) });
    }
    if (typeof jwk.alg === "string") key.jwkAlg = jwk.alg;
    return key;
  } catch (e) {
    if (e instanceof KeyError) throw e;
    throw new KeyError(`${source}: cannot read JWK: ${(e as Error).message}`);
  }
}

function describe(k: { id: string; source: string; publicKey: KeyObject; privateKey?: KeyObject }): Key {
  const pub = k.publicKey;
  const details = pub.asymmetricKeyDetails ?? {};
  const base = { id: k.id, source: k.source, publicKey: pub, ...(k.privateKey ? { privateKey: k.privateKey } : {}) };
  switch (pub.asymmetricKeyType) {
    case "rsa":
    case "rsa-pss": {
      const key: Key = { ...base, kind: pub.asymmetricKeyType, bits: details.modulusLength ?? 0 };
      const { n, e } = rsaPublicNumbers(pub);
      key.thumbprint = thumbprintOf({ e, kty: "RSA", n });
      return key;
    }
    case "ec": {
      const names: Record<string, string> = { prime256v1: "P-256", secp384r1: "P-384", secp521r1: "P-521" };
      const curve = names[details.namedCurve ?? ""] ?? details.namedCurve ?? "unknown";
      const jwk = pub.export({ format: "jwk" });
      return { ...base, kind: "ec", curve, thumbprint: thumbprintOf({ crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y }) };
    }
    case "ed25519": {
      const jwk = pub.export({ format: "jwk" });
      return { ...base, kind: "ed25519", thumbprint: thumbprintOf({ crv: "Ed25519", kty: "OKP", x: jwk.x }) };
    }
  }
  throw new KeyError(`${k.source}: ${pub.asymmetricKeyType ?? "unknown"} keys are not supported`);
}

// The modulus and exponent of an RSA public key, base64url, read from its
// SubjectPublicKeyInfo. Node exports RSASSA-PSS keys as PEM or DER but not as
// JWK, so this reads the DER: SEQUENCE { AlgorithmIdentifier, BIT STRING {
// SEQUENCE { INTEGER n, INTEGER e } } }.
function rsaPublicNumbers(pub: KeyObject): { n: string; e: string } {
  const der = pub.export({ format: "der", type: "spki" });
  const tlv = (at: number): { tag: number; start: number; end: number } => {
    const tag = der[at] ?? -1;
    let len = der[at + 1] ?? 0;
    let start = at + 2;
    if (len & 0x80) {
      const count = len & 0x7f;
      len = 0;
      for (let i = 0; i < count; i++) len = len * 256 + (der[start + i] ?? 0);
      start += count;
    }
    return { tag, start, end: start + len };
  };
  const spki = tlv(0);
  const alg = tlv(spki.start);
  const bits = tlv(alg.end);
  const rsaKey = tlv(bits.start + 1); // skip the unused-bits octet
  const n = tlv(rsaKey.start);
  const e = tlv(n.end);
  if (spki.tag !== 0x30 || bits.tag !== 0x03 || rsaKey.tag !== 0x30 || n.tag !== 0x02 || e.tag !== 0x02) {
    throw new KeyError("cannot read the RSA public key");
  }
  const unsigned = (b: Buffer): string => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    return b.subarray(i).toString("base64url");
  };
  return { n: unsigned(der.subarray(n.start, n.end)), e: unsigned(der.subarray(e.start, e.end)) };
}

// RFC 7638: the required members, in lexicographic order, with no whitespace,
// hashed with SHA-256. RFC 8037 appendix A.3 gives the members for OKP keys.
// Callers pass the members already in order.
function thumbprintOf(members: Record<string, unknown>): string {
  return createHash("sha256").update(JSON.stringify(members)).digest("base64url");
}

export function secretKeyObject(k: Key): KeyObject {
  if (!k.secret) throw new KeyError(`${k.id} is not a shared secret`);
  return createSecretKey(k.secret);
}

// A key pair made in memory (tests, the sign command with a generated key).
export function keyFromPrivateKey(id: string, privateKey: KeyObject, source: string): Key {
  return describe({ id, source, privateKey, publicKey: createPublicKey(privateKey) });
}
