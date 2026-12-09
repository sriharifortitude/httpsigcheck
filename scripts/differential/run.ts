// Differential test of signature bases against another implementation.
//
//   node scripts/differential/run.ts cases OUT_DIR
//       writes OUT_DIR/cases.json and OUT_DIR/ours.json
//   node scripts/differential/run.ts compare OUT_DIR THEIRS.json KNOWN.txt
//       compares OUT_DIR/ours.json with THEIRS.json; exits 1 on a difference
//       that KNOWN.txt does not list
//
// Each case is a message, a list of covered components and signature
// parameters. Both sides build the signature base, or fail; the bases are
// compared as strings. Cases are hand-picked edge cases plus combinations
// drawn with a fixed seed, so every run tests the same cases.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { signatureBase } from "../../src/base.ts";
import { parseMessage, type Request } from "../../src/message.ts";
import { componentId } from "../../src/sign.ts";
import type { InnerList, Params } from "../../src/sf.ts";

export interface Case {
  id: string;
  message: string; // latin1
  request?: string;
  scheme: string;
  components: string[];
  created: number;
  keyid: string;
}

type Outcome = { base: string } | { error: string };

const H = (lines: string[], body = ""): string => lines.join("\r\n") + "\r\n\r\n" + body;

function handPicked(): Case[] {
  const c: Case[] = [];
  const add = (id: string, message: string, components: string[], extra: Partial<Case> = {}): void => {
    c.push({ id, message, scheme: "https", components, created: 1700000000, keyid: "k", ...extra });
  };
  const get = (target: string, host = "example.com", more: string[] = []): string => H([`GET ${target} HTTP/1.1`, `Host: ${host}`, ...more]);
  const target = ["@method", "@authority", "@target-uri", "@path", "@query", "@scheme", "@request-target"];

  add("authority-case", get("/a", "Example.COM"), target);
  add("authority-default-port", get("/a", "example.com:443"), target);
  add("authority-http-default-port", get("/a", "example.com:80"), target, { scheme: "http" });
  add("authority-other-port", get("/a", "example.com:8443"), target);
  add("authority-port-leading-zero", get("/a", "example.com:0443"), target);
  add("authority-empty-port", get("/a", "example.com:"), target);
  add("authority-ipv6", get("/a", "[2001:DB8::1]:8443"), target);
  add("authority-trailing-dot", get("/a", "example.com."), target);
  add("authority-empty-host", get("/a", ""), ["@authority"]);
  add("path-encoded-slash", get("/a%2Fb/c"), target);
  add("path-dot-segments", get("/a/../b/./c"), target);
  add("path-root", get("/"), target);
  add("query-empty", get("/p?"), target);
  add("query-none", get("/p"), target);
  add("query-plain", get("/p?a=1&b=2"), target);

  const qp = (q: string, names: string[]): void =>
    add(`query-param ${q} ${names.join(",")}`, get(`/p?${q}`), names.map((n) => `"@query-param";name=${JSON.stringify(n)}`));
  qp("a=1&b=2", ["a", "b"]);
  qp("a=1&a=2", ["a"]);
  qp("a+b=c+d", ["a%20b"]);
  qp("a%20b=c%20d", ["a%20b"]);
  qp("%61=1", ["a"]);
  qp("%61=1&a=2", ["a"]);
  qp("a=%zz", ["a"]);
  qp("a=%C3%A9", ["a"]);
  qp("a=%E9", ["a"]);
  qp("a", ["a"]);
  qp("a=", ["a"]);
  qp("=x", [""]);
  qp("a=b=c", ["a"]);
  qp("a=1;b=2", ["a"]);
  qp("&&a=1&&", ["a"]);
  qp("a=~*-._!'()", ["a"]);
  qp("a=%2B", ["a"]);
  qp("a=%7e", ["a"]);
  qp("fa%C3%A7ade%22%3A%20=something", ["fa%C3%A7ade%22%3A%20"]);
  qp("a=1", ["A"]);

  add("method-lowercase", H(["get /a HTTP/1.1", "Host: example.com"]), ["@method"]);
  add("method-extension", H(["PURGE /a HTTP/1.1", "Host: example.com"]), ["@method"]);
  add("absolute-form", get("https://example.com/a?b=c", "example.com"), target);
  add("absolute-form-no-path", get("https://example.com", "example.com"), target);
  add("absolute-form-host-differs", get("https://a.example/x", "b.example"), target);
  add("options-asterisk", H(["OPTIONS * HTTP/1.1", "Host: example.com"]), ["@method", "@authority", "@request-target"]);
  add("connect", H(["CONNECT example.com:443 HTTP/1.1", "Host: example.com:443"]), ["@method", "@authority", "@request-target"]);

  const f = (id: string, lines: string[], components: string[]): void => add(id, get("/", "example.com", lines), components);
  f("field-two-lines", ["X-A: one", "X-A: two"], ["x-a"]);
  f("field-two-lines-bs", ["X-A: one", "X-A: two"], ['"x-a";bs']);
  f("field-commas-bs", ["X-A: value, with, lots"], ['"x-a";bs']);
  f("field-obs-fold", ["X-A: one", "  two  "], ["x-a"]);
  f("field-obs-fold-bs", ["X-A: one", "\ttwo"], ['"x-a";bs']);
  f("field-empty", ["X-A: "], ["x-a"]);
  f("field-empty-and-not", ["X-A: ", "X-A: b"], ["x-a"]);
  f("field-inner-tab", ["X-A: a\tb"], ["x-a"]);
  f("field-ows", ["X-A: \t a  \t"], ["x-a"]);
  f("field-latin1", ["X-A: caf\xe9"], ["x-a"]);
  f("field-latin1-bs", ["X-A: caf\xe9"], ['"x-a";bs']);
  f("field-missing", [], ["x-a"]);
  f("field-uppercase-id", ["X-A: 1"], ["X-A"]);
  f("field-host", [], ["host"]);
  f("set-cookie-two", ["Set-Cookie: a=1", "Set-Cookie: b=2"], ["set-cookie"]);
  f("set-cookie-two-bs", ["Set-Cookie: a=1", "Set-Cookie: b=2"], ['"set-cookie";bs']);
  f("sf-content-digest", ["Content-Digest: sha-256=:AAAA:,   sha-512=:BBBB:"], ['"content-digest";sf']);
  f("sf-priority", ["Priority: u=1,  i"], ['"priority";sf']);
  f("sf-unknown", ["X-D: a=1,  b=2"], ['"x-d";sf']);
  f("sf-invalid", ["Content-Digest: sha-256=AAAA"], ['"content-digest";sf']);
  f("key-member", ["Content-Digest: sha-256=:AAAA:, sha-512=:BBBB:"], ['"content-digest";key="sha-512"']);
  f("key-missing", ["Content-Digest: sha-256=:AAAA:"], ['"content-digest";key="sha-512"']);
  f("key-boolean", ["X-D: a, b=?0"], ['"x-d";key="a"', '"x-d";key="b"']);
  f("key-params-inner", ["X-D: a=(1   2);p=x, b=3;q;r=\"s\""], ['"x-d";key="a"', '"x-d";key="b"']);
  f("key-dup-member", ["X-D: a=1, a=2"], ['"x-d";key="a"']);
  f("key-two-lines", ["X-D: a=1", "X-D: b=2"], ['"x-d";key="b"']);
  f("key-and-sf", ["X-D: a=1"], ['"x-d";key="a";sf']);
  f("bs-and-sf", ["X-D: a=1"], ['"x-d";bs;sf']);
  f("unknown-param", ["X-D: a=1"], ['"x-d";foo']);
  f("dup-component", ["X-D: a=1"], ['"x-d";key="a";sf', '"x-d";sf;key="a"']);
  f("distinct-params", ["X-D: a=1"], ["x-d", '"x-d";key="a"']);
  f("status-on-request", [], ["@status"]);
  f("req-on-request", [], ['"@method";req']);
  f("unknown-derived", [], ["@foo"]);
  f("signature-params-listed", [], ["@signature-params"]);
  f("empty-components", [], []);

  const resp = H(["HTTP/1.1 503 Service Unavailable", "Content-Type: application/json", "X-A: 1"]);
  const req = H(["POST /foo?param=Value&Pet=dog HTTP/1.1", "Host: Example.com:443", "X-A: req"]);
  add("response-status", resp, ["@status", "content-type"]);
  add("response-req", resp, ["@status", '"@method";req', '"@authority";req', '"@path";req', '"@query";req', '"x-a";req', "x-a"], { request: req });
  add("response-req-query-param", resp, ['"@query-param";req;name="Pet"'], { request: req });
  add("response-method-without-req", resp, ["@method"], { request: req });
  add("response-status-req", resp, ['"@status";req'], { request: req });
  return c;
}

// A small, seeded generator: the same cases on every run and every platform.
function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function generated(n: number): Case[] {
  const r = rng(9421);
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)] as T;
  const hosts = ["example.com", "API.Example.com", "example.com:443", "example.com:8080", "[::1]:8443", "xn--bcher-kva.example"];
  const methods = ["GET", "POST", "PUT", "DELETE", "PATCH"];
  const paths = ["/", "/a", "/a/b/", "/a%20b", "/caf%C3%A9", "/a;p=1", "/~user", "/a:b@c", "/a/../b"];
  const queries = [
    "",
    "?",
    "?a=1",
    "?a=1&b=2",
    "?a=1&a=2",
    "?q=hello+world",
    "?q=hello%20world",
    "?x=%2F%3F%23",
    "?e=%C3%A9&f=%E2%82%AC",
    "?empty=&flag",
    "?a=b=c",
    "?u=%7E%2a",
  ];
  // Each field set comes with the components that can cover it, so most
  // generated cases produce a base rather than a "field missing" error.
  const fieldSets: [string[], string[]][] = [
    [[], []],
    [["Content-Type: application/json"], ["content-type"]],
    [["Accept: text/html", "Accept: */*"], ["accept", '"accept";bs']],
    [["Cache-Control: max-age=60", "Cache-Control:  must-revalidate"], ["cache-control", '"cache-control";bs']],
    [["Content-Digest: sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"], ["content-digest", '"content-digest";sf', '"content-digest";key="sha-256"']],
    [["Priority: u=3, i"], ['"priority";sf', '"priority";key="u"', '"priority";key="i"']],
    [["X-Dict: a=1, b=(x y);p, c"], ['"x-dict";key="a"', '"x-dict";key="b"', '"x-dict";key="c"']],
    [["X-Fold: one", " two"], ["x-fold", '"x-fold";bs']],
    [["X-Empty: "], ["x-empty"]],
  ];
  const derived = ["@method", "@authority", "@target-uri", "@path", "@query", "@scheme", "@request-target", "host"];
  const out: Case[] = [];
  for (let i = 0; i < n; i++) {
    const [fields, fieldComponents] = pick(fieldSets);
    const query = pick(queries);
    const names = [...new Set(query.slice(1).split("&").filter((p) => p !== "").map((p) => p.split("=")[0] ?? ""))];
    const message = H([`${pick(methods)} ${pick(paths)}${query} HTTP/1.1`, `Host: ${pick(hosts)}`, ...fields]);
    const pool = [...derived, ...fieldComponents, ...fieldComponents, ...names.map((q) => `"@query-param";name=${JSON.stringify(q)}`)];
    const k = 1 + Math.floor(r() * 5);
    const components: string[] = [];
    for (let j = 0; j < k; j++) {
      const comp = pick(pool);
      if (!components.includes(comp)) components.push(comp);
    }
    out.push({ id: `gen-${String(i).padStart(3, "0")}`, message, scheme: pick(["https", "https", "http"]), components, created: 1700000000 + i, keyid: "k" });
  }
  return out;
}

export function allCases(): Case[] {
  return [...handPicked(), ...generated(300)];
}

export function ours(c: Case): Outcome {
  try {
    const message = parseMessage(Buffer.from(c.message, "latin1"));
    const ctx = c.request ? { message, request: parseMessage(Buffer.from(c.request, "latin1")) as Request, scheme: c.scheme } : { message, scheme: c.scheme };
    const params: Params = new Map([
      ["created", { type: "integer", value: c.created }],
      ["keyid", { type: "string", value: c.keyid }],
    ]);
    const input: InnerList = { kind: "inner", items: c.components.map(componentId), params };
    return { base: signatureBase(input, ctx).text };
  } catch (e) {
    return { error: (e as Error).message };
  }
}

function main(): number {
  const [cmd, dir, theirsPath, knownPath] = process.argv.slice(2);
  if (cmd === "cases" && dir) {
    mkdirSync(dir, { recursive: true });
    const cases = allCases();
    writeFileSync(join(dir, "cases.json"), JSON.stringify(cases, null, 1));
    writeFileSync(join(dir, "ours.json"), JSON.stringify(Object.fromEntries(cases.map((c) => [c.id, ours(c)])), null, 1));
    console.log(`${cases.length} cases written to ${dir}`);
    return 0;
  }
  if (cmd === "compare" && dir && theirsPath && knownPath) {
    const cases = JSON.parse(readFileSync(join(dir, "cases.json"), "utf8")) as Case[];
    const mine = JSON.parse(readFileSync(join(dir, "ours.json"), "utf8")) as Record<string, Outcome>;
    const theirs = JSON.parse(readFileSync(theirsPath, "utf8")) as Record<string, Outcome>;
    const known = new Map<string, string>();
    for (const line of readFileSync(knownPath, "utf8").split("\n")) {
      const m = /^([^#\t][^\t]*)\t(.+)$/.exec(line.trimEnd());
      if (m) known.set(m[1] ?? "", m[2] ?? "");
    }
    let same = 0;
    let bothFail = 0;
    let expected = 0;
    const fresh: string[] = [];
    const seenKnown = new Set<string>();
    for (const c of cases) {
      const a = mine[c.id];
      const b = theirs[c.id];
      if (!a || !b) {
        fresh.push(`${c.id}: missing result`);
        continue;
      }
      const agree = "base" in a && "base" in b ? a.base === b.base : "error" in a && "error" in b;
      if (agree) {
        if ("base" in a) same++;
        else bothFail++;
        if (known.has(c.id)) fresh.push(`${c.id}: listed as a known difference but now agrees`);
        continue;
      }
      if (known.has(c.id)) {
        expected++;
        seenKnown.add(c.id);
        continue;
      }
      const show = (o: Outcome): string => ("base" in o ? JSON.stringify(o.base) : `error: ${o.error}`);
      fresh.push(`${c.id}:\n  ours:   ${show(a)}\n  theirs: ${show(b)}`);
    }
    for (const id of known.keys()) if (!seenKnown.has(id) && !cases.some((c) => c.id === id)) fresh.push(`${id}: listed as known but there is no such case`);
    console.log(`${cases.length} cases: ${same} identical bases, ${bothFail} rejected by both, ${expected} known differences, ${fresh.length} new`);
    for (const f of fresh) console.log(f);
    return fresh.length === 0 ? 0 : 1;
  }
  console.error("usage: run.ts cases OUT_DIR | run.ts compare OUT_DIR THEIRS.json KNOWN.txt");
  return 2;
}

if (import.meta.main) process.exitCode = main();
