# 1. Its own Structured Fields code, and no runtime dependencies

## Context

An RFC 9421 signature is over a signature base, and most of the base is
Structured Fields (RFC 9651) serialisation:

- the `@signature-params` line is a serialised inner list;
- a component with `;sf` is the field re-serialised in canonical form;
- a component with `;key="x"` is one Dictionary member, serialised;
- `Signature-Input` and `Signature` are Dictionaries, and how strictly they
  are read decides which signatures the verifier sees at all.

If the parser and the serialiser are not exact, the verifier builds a
different base from the signer, and the signature fails for no visible
reason. If the parser is lenient where the signer's was strict, the
verifier can accept a `Signature-Input` that a stricter intermediary would
reject or read differently.

The tool also reports things a generic parser does not expose: whether a
Dictionary repeated a key (the last one wins, and a reader that took the
first would see another value), and whether `Signature-Input` was in
canonical form as sent (HS005).

Separately, httpsigcheck is meant to run inside CI pipelines and API
gateways, on messages from outside. Every runtime dependency is code that
runs there.

## Decision

`src/sf.ts` implements RFC 9651 parsing and serialisation: all eight bare item
types, including Date and Display String. Parsing records keys it overwrote
(`ParseNotes.duplicateKeys`).

Cryptography is `node:crypto`. Keys are read from PEM, certificates, JWK and
JWK Sets with the same module. The JWK thumbprint (RFC 7638) is computed here.
For RSASSA-PSS keys Node cannot export a JWK, so the modulus and exponent are
read from the SubjectPublicKeyInfo DER.

The package has no runtime dependencies. The development dependencies are
TypeScript and the Node type definitions.

## Consequences

- More code to own. It is tested against the httpwg structured-field-tests
  corpus, at a pinned commit, in CI: every parsing case (1607) and every
  serialisation case (1287) passes. A seeded fuzz test checks that anything
  that parses serialises to a form that parses to the same value and
  serialises to itself.
- Decimal serialisation rounds half to even on the decimal digits, not on
  the binary double. The corpus has cases that catch rounding through the
  double, and it caught one during development.
- The minimum Node version is 22.18. That version runs `.ts` files with
  type stripping, which the CLI tests and scripts rely on. The published
  package is compiled JavaScript.
