# 2. `@query-param` writes a space as `%20`, not `+`

## Context

RFC 9421 section 2.2.8 builds an `@query-param` value in two steps:

1. Parse the query with WHATWG URL section 5.1
   (application/x-www-form-urlencoded parsing). This turns `+` into a space
   and decodes percent-escapes as UTF-8.
2. Encode the name and the value with the "percent-encode after encoding"
   process of WHATWG URL section 5.2 (application/x-www-form-urlencoded
   serializing).

The urlencoded serializer in section 5.2 calls that process with
*spaceAsPlus* set, so read literally, step 2 writes a space as `+`.

The RFC's own example in the same section writes `%20`:

```
GET /parameters?var=this%20is%20a%20big%0Amultiline%20value&\
  bar=with+plus+whitespace&fa%C3%A7ade%22%3A%20=something HTTP/1.1

"@query-param";name="var": this%20is%20a%20big%0Amultiline%20value
"@query-param";name="bar": with%20plus%20whitespace
"@query-param";name="fa%C3%A7ade%22%3A%20": something
```

`bar=with+plus+whitespace` comes out as `with%20plus%20whitespace`, and the
name, whose decoded form ends in a space, is `...%3A%20`. Under the literal
reading these would be `with+plus+whitespace` and `...%3A+`.

A signer and a verifier that read the section differently build different
bases for any parameter with a space in it. The signature fails, and nothing
says why.

## Decision

httpsigcheck follows the example. It writes a space as `%20`, and otherwise
uses the urlencoded percent-encode set: ASCII letters and digits and
`*-._` stay as they are; every other byte of the UTF-8 encoding becomes
`%XX` in upper case. `~` therefore becomes `%7E`, which the example does not
show either way.

A percent-escape that does not decode as UTF-8 becomes U+FFFD, as the
WHATWG parser does, so `%E9` alone is covered as `%EF%BF%BD`.

## Consequences

- The `@query-param` examples in RFC 9421 verify, and the base matches the
  published one byte for byte.
- An implementation that takes the literal reading will disagree on every
  value with a space. The differential test against http-message-signatures
  (Python) includes `+` and `%20` cases, so a disagreement there shows up
  in CI as a known or new difference.
- Where a parameter value can contain a space, `@query` covers the query as
  sent and is not affected. The report does not suggest that switch on its
  own; it is a choice for the API's signing profile.
