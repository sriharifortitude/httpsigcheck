# 3. How the algorithm is chosen, and when the choice fails

## Context

RFC 9421 section 3.2, step 6, has the verifier find the algorithm from what it
knows about the key, and section 3.2 step 6.5 says:

> If the algorithm is known through external means such as static
> configuration or external key material, and the value of the "alg" signature
> parameter is present and does not match, verification MUST fail.

There are up to three sources:

- the verifier's configuration for the key, or for all keys;
- the key material, when it is a JWK with an `alg` member;
- the `alg` signature parameter, which the signer chose.

The `alg` parameter is not protected by anything the verifier has
independently. A verifier that takes the algorithm from `alg` and the key
from `keyid`, and does not check that they fit, can be made to:

- verify an HMAC with the bytes of a public key as the secret;
- verify RSASSA-PKCS1-v1_5 with a key meant only for PSS.

These are the algorithm-confusion bugs JWT libraries had.

JWS algorithm names (section 3.3.7) can be used in RFC 9421, but only when the
algorithm is known from the key. They are not values for the `alg`
parameter. Some JWS names compute exactly what a registry algorithm
computes: `PS512` and `rsa-pss-sha512` (64-byte salt), `ES256` and
`ecdsa-p256-sha256`, and so on.

## Decision

For each key that `keyid` selects, every source present must name the same
algorithm, after the JWS names are mapped to their registry equivalents
(`SAME_AS` in `src/algorithms.ts`). If they disagree, the signature is
invalid (HS011).

If no source names one, the key's type decides when that leaves one
possibility: P-256, P-384, Ed25519, a shared secret. RSA does not decide
(PSS or PKCS#1 v1.5), and the signature is reported as unverified (HS015).
That is not invalid, but not accepted either.

Then:

- An `alg` parameter that is not in the HTTP registry is rejected (HS013),
  and so is a JWS name there.
- An algorithm that does not fit the key is rejected (HS012), whichever
  source named it. An RSA key marked for PSS only is not used with
  PKCS#1 v1.5.
- `--allow` limits the algorithms accepted, by registry name, after mapping.
- ECDSA signatures must be the fixed-length r‖s form. A DER-encoded
  signature fails, and when it would have verified as DER the reason says so:
  that is the most common interoperability mistake with ECDSA here.

## Consequences

- A keyring entry can pin the algorithm (`--alg`, or `alg` in a JWK), and the
  signer cannot then pick another.
- A verifier that accepted what the signer named in `alg` will accept
  signatures httpsigcheck rejects with HS011 or HS012. That is the point of
  the check, but it means httpsigcheck is stricter than some deployed
  verifiers, and its report says which rule applied.
- All the JWS names above verify when they come from the configuration or
  from a JWK (`PS256` with a 32-byte salt, `ES512` on P-521, `HS384`, ...).
  When they appear in `alg`, they are refused, with HS013, as the RFC asks.
  `--allow` applies to them as to registry names.
