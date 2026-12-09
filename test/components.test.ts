// Component values: the examples in RFC 9421 section 2, and the errors
// section 2.5 requires.

import { test } from "node:test";
import assert from "node:assert/strict";
import { componentValue, normaliseAuthority, targetOf, type Context } from "../src/components.ts";
import { signatureBase, BaseError } from "../src/base.ts";
import { parseItem, parseDictionary, type InnerList } from "../src/sf.ts";
import { http, req } from "./helpers.ts";

const value = (id: string, ctx: Context): string => componentValue(parseItem(id), ctx);

// Section 2.1's example fragment.
const fields = http([
  "GET /foo HTTP/1.1",
  "Host: www.example.com",
  "Date: Tue, 20 Apr 2021 02:07:56 GMT",
  "X-OWS-Header:   Leading and trailing whitespace.   ",
  "X-Obs-Fold-Header: Obsolete",
  "    line folding.",
  "Cache-Control: max-age=60",
  "Cache-Control:    must-revalidate",
  "Example-Dict:  a=1,    b=2;x=1;y=2,   c=(a   b   c)",
  "X-Empty-Header: ",
]);

test("2.1 field values", () => {
  const ctx = { message: fields };
  assert.equal(value('"host"', ctx), "www.example.com");
  assert.equal(value('"date"', ctx), "Tue, 20 Apr 2021 02:07:56 GMT");
  assert.equal(value('"x-ows-header"', ctx), "Leading and trailing whitespace.");
  assert.equal(value('"x-obs-fold-header"', ctx), "Obsolete line folding.");
  assert.equal(value('"cache-control"', ctx), "max-age=60, must-revalidate");
  assert.equal(value('"example-dict"', ctx), "a=1,    b=2;x=1;y=2,   c=(a   b   c)");
  assert.equal(value('"x-empty-header"', ctx), "");
});

test("2.1.1 strict serialization with sf", () => {
  const ctx = { message: fields, fieldTypes: new Map([["example-dict", "dictionary" as const]]) };
  assert.equal(value('"example-dict";sf', ctx), "a=1, b=2;x=1;y=2, c=(a b c)");
  // Without a known type, sf is an error.
  assert.throws(() => value('"example-dict";sf', { message: fields }), /structured type of this field is not known/);
});

test("2.1.2 dictionary members with key", () => {
  const msg = http(["GET / HTTP/1.1", "Host: a", "Example-Dict:  a=1, b=2;x=1;y=2, c=(a   b    c), d"]);
  const ctx = { message: msg };
  assert.equal(value('"example-dict";key="a"', ctx), "1");
  assert.equal(value('"example-dict";key="d"', ctx), "?1");
  assert.equal(value('"example-dict";key="b"', ctx), "2;x=1;y=2");
  assert.equal(value('"example-dict";key="c"', ctx), "(a b c)");
  assert.throws(() => value('"example-dict";key="e"', ctx), /no member "e"/);
  // A field known to be something other than a Dictionary cannot use key.
  const cert = http(["GET / HTTP/1.1", "Host: a", "Client-Cert: :AAAA:"]);
  assert.throws(() => value('"client-cert";key="a"', { message: cert }), /needs a Dictionary/);
});

test("2.1.3 binary-wrapped fields with bs", () => {
  const two = http(["GET / HTTP/1.1", "Host: a", "Example-Header: value, with, lots", "Example-Header: of, commas"]);
  const one = http(["GET / HTTP/1.1", "Host: a", "Example-Header: value, with, lots, of, commas"]);
  assert.equal(value('"example-header"', { message: two }), "value, with, lots, of, commas");
  assert.equal(value('"example-header"', { message: one }), "value, with, lots, of, commas");
  assert.equal(value('"example-header";bs', { message: two }), ":dmFsdWUsIHdpdGgsIGxvdHM=:, :b2YsIGNvbW1hcw==:");
  assert.equal(value('"example-header";bs', { message: one }), ":dmFsdWUsIHdpdGgsIGxvdHMsIG9mLCBjb21tYXM=:");
  assert.throws(() => value('"example-header";bs;sf', { message: one }), /bs cannot be combined/);
});

test("non-ASCII field values need bs", () => {
  const msg = http(["GET / HTTP/1.1", "Host: a", "X-Name: caf\xe9"]);
  assert.throws(() => value('"x-name"', { message: msg }), /not ASCII/);
  assert.equal(value('"x-name";bs', { message: msg }), ":Y2Fm6Q==:");
});

test("2.1.4 trailer fields with tr", () => {
  const msg = http(
    ["HTTP/1.1 200 OK", "Content-Type: text/plain", "Transfer-Encoding: chunked", "Trailer: Expires"],
    "4\r\nHTTP\r\n7\r\nMessage\r\na\r\nSignatures\r\n0\r\nExpires: Wed, 9 Nov 2022 07:28:00 GMT\r\n\r\n",
  );
  const ctx = { message: msg };
  assert.equal(value('"@status"', ctx), "200");
  assert.equal(value('"trailer"', ctx), "Expires");
  assert.equal(value('"expires";tr', ctx), "Wed, 9 Nov 2022 07:28:00 GMT");
  assert.throws(() => value('"expires"', ctx), /header field is not in the response/);
  assert.equal(Buffer.from(msg.content).toString(), "HTTPMessageSignatures");
});

const post = req(["POST /path?param=value HTTP/1.1", "Host: www.example.com"]);

test("2.2.1 to 2.2.7 derived components", () => {
  const ctx = { message: post };
  assert.equal(value('"@method"', ctx), "POST");
  assert.equal(value('"@target-uri"', ctx), "https://www.example.com/path?param=value");
  assert.equal(value('"@authority"', ctx), "www.example.com");
  assert.equal(value('"@scheme"', ctx), "https");
  assert.equal(value('"@scheme"', { message: post, scheme: "http" }), "http");
  assert.equal(value('"@request-target"', ctx), "/path?param=value");
  assert.equal(value('"@path"', ctx), "/path");
  assert.equal(value('"@query"', ctx), "?param=value");
  const q = req(["GET /path?param=value&foo=bar&baz=bat%2Dman HTTP/1.1", "Host: www.example.com"]);
  assert.equal(value('"@query"', { message: q }), "?param=value&foo=bar&baz=bat%2Dman");
  const qs = req(["POST /path?queryString HTTP/1.1", "Host: www.example.com"]);
  assert.equal(value('"@query"', { message: qs }), "?queryString");
  const none = req(["GET /path HTTP/1.1", "Host: www.example.com"]);
  assert.equal(value('"@query"', { message: none }), "?");
  const empty = req(["GET /path? HTTP/1.1", "Host: www.example.com"]);
  assert.equal(value('"@query"', { message: empty }), "?");
});

test("2.2.5 request-target forms", () => {
  const abs = req(["GET https://www.example.com/path?param=value HTTP/1.1", "Host: www.example.com"]);
  assert.equal(value('"@request-target"', { message: abs }), "https://www.example.com/path?param=value");
  assert.equal(value('"@target-uri"', { message: abs }), "https://www.example.com/path?param=value");
  const connect = req(["CONNECT www.example.com:80 HTTP/1.1", "Host: www.example.com"]);
  assert.equal(value('"@request-target"', { message: connect }), "www.example.com:80");
  assert.equal(value('"@authority"', { message: connect, scheme: "http" }), "www.example.com");
  assert.throws(() => value('"@path"', { message: connect }), /authority form has no path/);
  const star = req(["OPTIONS * HTTP/1.1", "Host: www.example.com"]);
  assert.equal(value('"@request-target"', { message: star }), "*");
  assert.throws(() => value('"@query"', { message: star }), /asterisk form has no query/);
});

test("2.2.3 authority normalisation", () => {
  assert.equal(normaliseAuthority("WWW.Example.COM", "https"), "www.example.com");
  assert.equal(normaliseAuthority("example.com:443", "https"), "example.com");
  assert.equal(normaliseAuthority("example.com:80", "http"), "example.com");
  assert.equal(normaliseAuthority("example.com:80", "https"), "example.com:80");
  assert.equal(normaliseAuthority("example.com:", "https"), "example.com");
  assert.equal(normaliseAuthority("example.com:0443", "https"), "example.com");
  assert.equal(normaliseAuthority("example.com:08443", "https"), "example.com:08443");
  assert.equal(normaliseAuthority("[2001:DB8::1]:8443", "https"), "[2001:db8::1]:8443");
  assert.throws(() => normaliseAuthority("user@example.com", "https"), /userinfo/);
  const twoHosts = req(["GET / HTTP/1.1", "Host: a.example", "Host: b.example"]);
  assert.throws(() => targetOf(twoHosts, "https"), /more than one Host/);
  const noHost = req(["GET / HTTP/1.1"]);
  assert.throws(() => value('"@authority"', { message: noHost }), /no Host field/);
});

test("2.2.2 @target-uri keeps the authority as sent; only @authority is normalised", () => {
  // Section 2.2.3 requires normalisation for @authority; section 2.2.2 takes
  // the target URI of RFC 9110 section 7.1, whose authority is the Host value.
  const m = req(["GET /a?b=c HTTP/1.1", "Host: API.Example.com:443"]);
  assert.equal(value('"@authority"', { message: m }), "api.example.com");
  assert.equal(value('"@target-uri"', { message: m }), "https://API.Example.com:443/a?b=c");
  const abs = req(["GET https://API.Example.com:443/a HTTP/1.1", "Host: API.Example.com:443"]);
  assert.equal(value('"@target-uri"', { message: abs }), "https://API.Example.com:443/a");
});

test("2.2.6 an empty path is /", () => {
  const abs = req(["GET https://example.com HTTP/1.1", "Host: example.com"]);
  assert.equal(value('"@path"', { message: abs }), "/");
});

test("2.2.8 query parameters", () => {
  const q = req(["GET /path?param=value&foo=bar&baz=batman&qux= HTTP/1.1", "Host: www.example.com"]);
  const ctx = { message: q };
  assert.equal(value('"@query-param";name="baz"', ctx), "batman");
  assert.equal(value('"@query-param";name="qux"', ctx), "");
  assert.equal(value('"@query-param";name="param"', ctx), "value");
  assert.throws(() => value('"@query-param";name="nope"', ctx), /no parameter with this name/);
  assert.throws(() => value('"@query-param"', ctx), /needs a "name"/);

  const enc = req([
    "GET /parameters?var=this%20is%20a%20big%0Amultiline%20value&bar=with+plus+whitespace&fa%C3%A7ade%22%3A%20=something HTTP/1.1",
    "Host: www.example.com",
  ]);
  const e = { message: enc };
  assert.equal(value('"@query-param";name="var"', e), "this%20is%20a%20big%0Amultiline%20value");
  assert.equal(value('"@query-param";name="bar"', e), "with%20plus%20whitespace");
  assert.equal(value('"@query-param";name="fa%C3%A7ade%22%3A%20"', e), "something");

  // A name that occurs twice must not be covered.
  const dup = req(["GET /p?a=1&a=2 HTTP/1.1", "Host: x"]);
  assert.throws(() => value('"@query-param";name="a"', { message: dup }), /2 parameters with this name/);
  // Encoded and unencoded spellings of a name are the same parameter.
  const spelled = req(["GET /p?%61=1&a=2 HTTP/1.1", "Host: x"]);
  assert.throws(() => value('"@query-param";name="a"', { message: spelled }), /2 parameters/);
  // Characters the urlencoded set keeps, and ones it does not.
  const keep = req(["GET /p?k=a*b-c.d_e~f!g'h(i)j%zz HTTP/1.1", "Host: x"]);
  assert.equal(value('"@query-param";name="k"', { message: keep }), "a*b-c.d_e%7Ef%21g%27h%28i%29j%25zz");
});

test("2.2.9 status, and request components on a response", () => {
  const resp = http(["HTTP/1.1 200 OK", "Date: Fri, 26 Mar 2010 00:05:00 GMT"]);
  assert.equal(value('"@status"', { message: resp }), "200");
  assert.throws(() => value('"@status"', { message: post }), /only defined for a response/);
  assert.throws(() => value('"@method"', { message: resp }), /needs ;req/);
  assert.throws(() => value('"@method";req', { message: resp }), /no request was given/);
  assert.equal(value('"@method";req', { message: resp, request: post }), "POST");
  assert.equal(value('"host";req', { message: resp, request: post }), "www.example.com");
  assert.throws(() => value('"@method";req', { message: post }), /not allowed in a signature on a request/);
});

test("component identifier errors", () => {
  const ctx = { message: post };
  assert.throws(() => value('"Host"', ctx), /must be lowercase/);
  assert.throws(() => value('"@unknown"', ctx), /unknown derived component/);
  assert.throws(() => value('"host";foo', ctx), /unknown component parameter "foo"/);
  assert.throws(() => value('"host";name="x"', ctx), /does not apply to an HTTP field/);
  assert.throws(() => value('"@method";sf', ctx), /does not apply to a derived component/);
  assert.throws(() => value('"@method";name="x"', ctx), /only applies to @query-param/);
  assert.throws(() => value('"host";sf=?0', ctx), /must be a Boolean true/);
  assert.throws(() => value('"host";key=1', ctx), /must be a String/);
  assert.throws(() => value('"x-missing"', ctx), /not in the request/);
});

const list = (s: string): InnerList => {
  const m = parseDictionary(`l=${s}`).get("l");
  if (m?.kind !== "inner") throw new Error("not an inner list");
  return m;
};

test("2.5 signature base errors", () => {
  const ctx = { message: post };
  assert.throws(() => signatureBase(list('("@method" "@method")'), ctx), /covered twice/);
  // Parameter order does not make two identifiers different.
  const d = http(["GET / HTTP/1.1", "Host: a", "Example-Dict: a=1"]);
  assert.throws(() => signatureBase(list('("example-dict";key="a";sf "example-dict";sf;key="a")'), { message: d }), /covered twice/);
  assert.throws(() => signatureBase(list('("@signature-params")'), ctx), /@signature-params is listed/);
  assert.throws(() => signatureBase(list("(method)"), ctx), /is not a String/);
  assert.throws(() => signatureBase(list('("x-missing")'), ctx), BaseError);
  // Distinct parameters make distinct identifiers.
  const ok = signatureBase(list('("example-dict" "example-dict";key="a")'), { message: d });
  assert.equal(ok.text, '"example-dict": a=1\n"example-dict";key="a": 1\n"@signature-params": ("example-dict" "example-dict";key="a")');
});

test("2.3 signature params are the strict serialization of the input", () => {
  const b = signatureBase(list('(   "@method"  "@path");created=1;keyid="k"'), { message: post });
  assert.equal(b.params, '("@method" "@path");created=1;keyid="k"');
});
