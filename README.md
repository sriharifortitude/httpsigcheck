# httpsigcheck

Verifies HTTP Message Signatures (RFC 9421) in a captured request or response,
and reports what each signature actually covers.

A valid RFC 9421 signature says that some components of the message are as
the signer sent them. Which components is the signer's choice, made per
signature in `Signature-Input`. The RFC does not set a minimum, and a
verifier that only answers "valid" leaves out the question that decides
whether the message can be trusted:

- **Is the body covered?** Only through `Content-Digest` or `Repr-Digest`,
  and only if the digest is then checked against the content. A signature over
  `@method`, `@authority` and `@path` stays valid when the body is replaced.
- **Is the target covered?** A signature without `@authority` verifies on a
  request to any host that trusts the key. Without `@query`, parameters can be
  added.
- **Who chose the algorithm?** The `alg` parameter comes from the signer. A
  verifier that believes it can be made to check an HMAC keyed with the bytes
  of a public key.
- **Can it be replayed, and for how long?** Without `expires`, a nonce or a
  maximum age, a captured signature is valid forever.
- **Do the verifier and the application read the same message?** Duplicate
  labels in `Signature-Input`, a field sent on two lines, `Content-Length`
  next to `Transfer-Encoding`: each lets two readers disagree, and the
  signature covers what one of them saw.

httpsigcheck builds the signature base for each signature, verifies it, and
then reports, by code and severity, what an attacker can still change. It also
checks the profile of Web Bot Auth
([draft-ietf-webbotauth-httpsig-protocol-01](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/01/)).

It is TypeScript on Node, with no runtime dependencies: the Structured Fields
parser and serialiser (RFC 9651) are its own, and the cryptography is
`node:crypto` ([ADR 0001](docs/adr/0001-own-structured-fields-and-no-dependencies.md)).

## Install

Node 22.18 or later.

```
npm install -g github:sriharifortitude/httpsigcheck
```

or from a clone: `npm ci && npm run build`, then `node dist/bin.js`.

## Use

The input is the message as sent: an HTTP/1.1 request or response, with
CRLF or LF line endings, chunked or not. The examples below are in
[testdata/examples](testdata/examples), signed with the Ed25519 example key
from RFC 9421 by [make.sh](testdata/examples/make.sh). CI runs every example
here and compares the output.

A payment request signed over its method, target, Content-Type and
Content-Digest:

```
$ httpsigcheck --key client-1=client-1.pub.pem --now 2026-12-01T10:00:30Z payment.http
payment.http: request POST /payments?account=42, 1 signature

signature sig1
  result     valid
  key        client-1 (an Ed25519 key, client-1.pub.pem)
  algorithm  ed25519 (from the key type)
  created    2026-12-01T10:00:00Z
  expires    2026-12-01T10:05:00Z
  covers     @method @authority @path @query content-type content-digest

content-digest sha-256: match (matches the 30-byte content)
```

The same request, signed without the digest, and with the body then changed
from 100 to alice into 900 to mallo. The signature is still valid:

```
$ httpsigcheck --key client-1=client-1.pub.pem --now 2026-12-01T10:00:30Z body-swapped.http # exit 1
body-swapped.http: request POST /payments?account=42, 1 signature

signature sig1
  result     valid
  key        client-1 (an Ed25519 key, client-1.pub.pem)
  algorithm  ed25519 (from the key type)
  created    2026-12-01T10:00:00Z
  expires    2026-12-01T10:05:00Z
  covers     @method @authority @path
  high   HS026 the message has 30 bytes of content and the signature covers no Content-Digest or Repr-Digest; the content can be replaced
  low    HS025 the query is not covered; parameters can be added or changed

content-digest sha-256: mismatch (the 30-byte content has sha-256=:batoVs58tZfRvwLk1ugEVGMh+rcJifwM+V/r3oA6lA0=:)

message
  medium HS027 content-digest sha-256 does not match the content (not covered by a valid signature): the 30-byte content has sha-256=:batoVs58tZfRvwLk1ugEVGMh+rcJifwM+V/r3oA6lA0=:
```

An HMAC whose secret is the client's public key file, with `alg="hmac-sha256"`
asking for it. Anyone can compute this signature:

```
$ httpsigcheck --key client-1=client-1.pub.pem --now 2026-12-01T10:00:30Z alg-confusion.http # exit 1
alg-confusion.http: request POST /payments?account=42, 1 signature

signature sig1
  result     invalid: the alg parameter asks for hmac-sha256 but the key for this keyid is an Ed25519 key; trusting alg over the key is algorithm confusion: hmac-sha256 needs a shared secret; client-1 is an Ed25519 key
...
  high   HS012 the alg parameter asks for hmac-sha256 but the key for this keyid is an Ed25519 key; trusting alg over the key is algorithm confusion: hmac-sha256 needs a shared secret; client-1 is an Ed25519 key
...
```

The Web Bot Auth draft's own Ed25519 example (appendix E.2.1). The key
comes from a JWK Set shaped like the key directory in section 5.5.1. The
signature's `keyid` is the key's JWK thumbprint, as the draft requires, and a
key in a JWK Set answers to its thumbprint as well as its `kid`:

```
$ httpsigcheck --jwks directory.json --now 2025-01-01T00:00:30Z bot.http # exit 1
bot.http: request POST /foo?param=Value&Pet=dog, 1 signature

signature sig2
  result     valid
  key        NFcWBst6DXG-N35nHdzMrioWntdzNZghQSkjHNMMSjw (an Ed25519 key, directory.json (keys[0]))
  algorithm  ed25519 (from the alg parameter)
  created    2025-01-01T00:00:00Z
  expires    2124-12-08T00:00:00Z
  nonce      n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==
  tag        web-bot-auth
  covers     @authority signature-agent;key="sig2"
  high   HS026 the message has 18 bytes of content and the signature covers no Content-Digest or Repr-Digest; the content can be replaced
  medium HS023 @method is not covered; the method can be changed
  medium HS024 the path is not covered (@path, @target-uri or @request-target); the request can be pointed at another resource
  low    HS025 the query is not covered; parameters can be added or changed
  low    HS071 Web Bot Auth: expires is 876000 hours after created; the draft recommends at most 24

content-digest sha-512: match (matches the 18-byte content)
```

All of that is as the draft intends. Web Bot Auth identifies the bot. The
draft says itself that a signature over `@authority` alone "verifies against
any method, path, or body sent to that authority until it expires". The
findings say what that means for this request. An API that wants more
should `--require` it.

`base` prints the signature base, for comparing with another
implementation:

```
$ httpsigcheck base bot.http
"@authority": example.com
"signature-agent";key="sig2": "https://signature-agent.test"
"@signature-params": ("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"
```

`sign` adds a signature, and with `--digest` a Content-Digest first; it is
how the examples were made. `--json` writes the report as JSON. The exit
status is 1 when a finding is at or above `--fail-on` (default `high`), so
the tool can gate a CI job that replays captured traffic.

Keys: `--key ID=FILE` (PEM public key, private key or certificate, or a JWK),
`--jwks FILE`, `--secret ID=BASE64`. `--secret` puts the secret on the
command line, where other users of the machine can read it from the process
list; a JWK with `"kty": "oct"` in a file, given with `--key`, does not.
`--alg` pins the algorithm for keys
whose algorithm is known out of band, and `--allow` limits the accepted
algorithms. A signed response is checked against its request with
`--request FILE`, which `;req` components need. `httpsigcheck --help` lists
the rest.

As a library:

```ts
import { parseMessage, verifyMessage, keysFromText } from "httpsigcheck";

const message = parseMessage(rawBytes);
const keys = keysFromText(pem, "client-1", "client-1.pem");
const report = verifyMessage({ message }, { keys }, { maxAge: 300, require: ["@method", "@authority", "@path", "content-digest"] });
```

## Findings

Severity is what an attacker gains if the finding is ignored. **high**: the
message can be changed or misattributed under a signature that verifies, or
verification is wrong. **medium**: a part of the message that usually
matters is open, or the signature cannot be checked as configured. **low**:
open in ways that matter for some APIs. **info**: worth knowing.

| Code | Severity | Finding |
| --- | --- | --- |
| HS001 | high | The signature does not verify |
| HS002 | high | The signature base cannot be built (a covered field is missing, `;req` on a request, ...) |
| HS003 | high | `Signature-Input` or `Signature` is malformed, or a label is in one and not the other |
| HS004 | high | A label is repeated in `Signature-Input` or `Signature`; readers that keep the first and the last see different signatures |
| HS005 | info | `Signature-Input` is not in strict serialization; verifiers that copy the raw text build a different base |
| HS006 | low | The signature fields are trailers, which intermediaries may drop |
| HS007 | info | No signature |
| HS010 | medium | No key for the `keyid`, or no `keyid` and more than one key |
| HS011 | high | The configuration, the JWK and `alg` name different algorithms (section 3.2, step 6.5) |
| HS012 | high | The algorithm does not fit the key: algorithm confusion ([ADR 0003](docs/adr/0003-algorithm-resolution.md)) |
| HS013 | high | `alg` is not a registered HTTP algorithm (a JWS name, or unknown), or the algorithm is not `--allow`ed |
| HS014 | medium | RSA under 2048 bits, or an HMAC secret under 256 bits |
| HS015 | medium | The algorithm cannot be determined (RSA, with no `alg` and none configured) |
| HS020 | high | Nothing is covered, or a `--require`d component is not |
| HS021 | high | Nothing about the request's method or target is covered |
| HS022 | medium | The authority is not covered |
| HS023 | medium | `@method` is not covered |
| HS024 | medium | The path is not covered |
| HS025 | low | The query, or some query parameters, are not covered |
| HS026 | high | There is content and no digest of it is covered |
| HS027 | high | A covered digest does not match the content (medium when the digest is not covered) |
| HS028 | medium | A digest is malformed, or the covered one uses only a deprecated algorithm |
| HS029 | low | The content is covered and Content-Type is not |
| HS030 | low | Authorization is present and not covered |
| HS031 | low | `host` is covered instead of `@authority` |
| HS032 | low | A covered field is on several lines; `a, b` on one line and `a` and `b` on two give the same value |
| HS033 | low | A covered field uses obsolete line folding |
| HS034 | info | `@request-target` is covered; it is reliable only for HTTP/1.1 |
| HS035 | low | A signature value is covered; that does not cover what it covered (section 7.3.7) |
| HS036 | low | A response's `@status` is not covered |
| HS037 | low | A response covers nothing of its request (`;req`), so it can answer another request |
| HS040 | medium | No `created` |
| HS041 | high | Expired |
| HS042 | medium | `created` is in the future |
| HS043 | medium | Older than `--max-age` |
| HS044 | low | No `expires`, no nonce and no maximum age: nothing limits replay |
| HS045 | high | Signature parameters of the wrong type, or `expires` not after `created` |
| HS046 | info | Unregistered signature parameters, not checked |
| HS050 | medium | Some signatures are valid and some are not |
| HS051 | high | No signature has the `--tag` asked for |
| HS060 | high / medium | Framing: Content-Length with Transfer-Encoding (high), bytes after the end of the message |
| HS061 | high / medium | Host: several Host fields (high), none, or different from an absolute-form target |
| HS070 | high | Web Bot Auth: neither `@authority` nor `@target-uri` is covered |
| HS071 | medium / low | Web Bot Auth: `created` or `expires` missing, tag not `web-bot-auth`; `expires` more than 24 hours on (low) |
| HS072 | medium | Web Bot Auth: `keyid` is not the JWK thumbprint of the key |
| HS073 | high / medium / low | Web Bot Auth: `Signature-Agent` missing, not covered by its member, not a Dictionary, not an https URI, or in the legacy String form (low) |
| HS074 | high | Web Bot Auth: the key is published by another directory than the one `Signature-Agent` names |
| HS075 | medium | Web Bot Auth: a signature is covered without its `Signature-Input` member |

## What is tested

- **Structured Fields** against the httpwg
  [structured-field-tests](https://github.com/httpwg/structured-field-tests)
  corpus, fetched at a pinned commit in CI: all 1607 parsing cases and all
  1287 serialisation cases pass.
- **The published examples.** [testdata/vectors.json](testdata/vectors.json)
  holds the 23 signed messages of RFC 9421 (sections 2.4, 3.2 and 4.3, and
  appendices B.2 to B.4) and of the Web Bot Auth draft (appendix E). Each is
  cut from the document by [a script](scripts/extract-vectors.ts). CI fetches
  both documents, checks their SHA-256, re-extracts, and fails if the file
  differs. Every signature verifies, and every signature base matches the
  published one byte for byte. For Ed25519 and HMAC, which are deterministic,
  signing the base again gives the published signature.
- **Attacks.** [test/findings.test.ts](test/findings.test.ts) signs a request
  properly, then does to it what an attacker or a careless signer would:
  swapping the body, moving the request to another host, algorithm
  confusion, DER-encoded ECDSA, duplicate labels, replay, Web Bot Auth key
  lookup by `keyid` alone. Each test checks what is reported.
- **Differential.** CI builds the signature base of the same 383 cases
  (83 hand-picked edge cases, 300 drawn from a fixed seed) with
  [http-message-signatures](https://pypi.org/project/http-message-signatures/)
  3.1.0 for Python, and compares. 355 bases are identical and 22 cases are
  rejected by both. The other 6 are listed, with the reason, in
  [known-pyhms.txt](scripts/differential/known-pyhms.txt). They come down to
  four choices: the library refuses a URL with a bad %-escape and a
  lower-case method, it adds `;bs` to Set-Cookie on its own, and it checks a
  Content-Digest before signing. A
  difference not on the list fails the job, and so does a listed one that has
  gone away. The first run found a real bug here: httpsigcheck normalised the
  authority in `@target-uri`, which section 2.2.2 does not ask for, so a
  signer using the Host as sent would not have verified.
- **Fuzzing**, seeded so that every run tests the same inputs:
  - The fuzzer mutates signed requests: bytes, framing and lines. The
    reader may fail only with its own error, and `verifyMessage` must not
    throw.
  - Whenever a signature that covers Content-Digest still verifies, the
    digest matches and there is no framing finding, the body the reader
    returns must be the body that was signed.
  - Structured fields that parse must serialise to a fixed point.
  - CI runs 60,000 iterations, and a local soak ran 100,000.
- **Mutation testing.** [scripts/mutate.ts](scripts/mutate.ts) removes or
  bends one check at a time, across the verifier, the component and base
  code, digests, framing, keys and Structured Fields. It then runs the
  tests, which must fail. All 72 mutants are killed.
- Node 22.18, 24 and 26, on Linux and Windows.

## What the documents get wrong

Found while building the vectors. They are worth knowing when an
implementation disagrees with the documents:

- **RFC 9421 section 4.3** says the client's original signature "was made
  using the key test-key-rsa-pss and an RSA-PSS signature algorithm". The
  signature in the example has `keyid="test-key-ecc-p256"`, and it verifies
  with the P-256 key and ECDSA, not with the RSA-PSS key.
- **RFC 9421 section 2.2.8** defines `@query-param` values by the WHATWG
  urlencoded serializer, which writes a space as `+`, but its example writes
  `%20`. httpsigcheck follows the example
  ([ADR 0002](docs/adr/0002-query-param-spaces-as-percent-20.md)).
- **Web Bot Auth draft -01, section 5.5.1**: the key directory example gives
  the Ed25519 key `kid` `NFcWBst6DXG-N35nHdzMrioWntdzNZghQSkjHNMMSjw`. The
  key's JWK SHA-256 thumbprint, which section 5.2 requires as the `keyid`, is
  `poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U`. The draft's own signed
  examples in appendix E use the latter.

## What it does not do

- It reads HTTP/1.1 messages only. An HTTP/2 or HTTP/3 capture has to be
  written out as HTTP/1.1 first, and `@request-target` and field order mean
  less there.
- It does not fetch anything. Web Bot Auth directories are given as files
  (`--directory URL=FILE`); the `Signature-Agent` URL is checked, not
  visited.
- No `Accept-Signature` (section 5), and no nonce store: a nonce is shown,
  not checked for reuse.
- Repr-Digest is checked only where the content in hand is the whole
  representation. It is not checked for 206 responses, responses to HEAD,
  or 304.
- RSA keys smaller than 2048 bits are reported, and still verified. Key
  lifetimes in a JWK (`nbf`, `exp`) are not checked.
- The Python differential runs in CI only. The differential covers
  signature bases, not verification: that is covered by the published
  examples and by re-signing.

## Licence

MIT. See [LICENSE](LICENSE).
