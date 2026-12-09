// Runs the httpwg structured-field-tests corpus (scripts/fetch-sft.sh) against
// the parser and serializer. Every test in every file is run; a test marked
// can_fail is allowed to fail parsing, and nothing else is skipped.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  parse,
  serializeDictionary,
  serializeItem,
  serializeList,
  SfError,
  type BareItem,
  type Dictionary,
  type FieldType,
  type Item,
  type List,
  type Member,
  type Params,
} from "../src/sf.ts";

const dir = process.env.HTTPSIGCHECK_SFT ?? join(import.meta.dirname, "..", "testdata", "sft");
const required = process.env.REQUIRE_CORPUS === "1";

interface Case {
  name: string;
  raw?: string[];
  header_type: FieldType;
  expected?: unknown;
  must_fail?: boolean;
  can_fail?: boolean;
  canonical?: string[];
}

function base32(s: string): Uint8Array {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const c of s.replace(/=+$/, "")) {
    acc = (acc << 5) | alphabet.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

// JSON test notation -> our data model, for the serialisation direction.
function bare(v: unknown): BareItem {
  if (typeof v === "boolean") return { type: "boolean", value: v };
  if (typeof v === "string") return { type: "string", value: v };
  if (typeof v === "number") {
    return Number.isInteger(v) && !/[.e]/i.test(String(v)) && !Object.is(v, -0)
      ? { type: "integer", value: v }
      : { type: "decimal", value: v };
  }
  const o = v as { __type: string; value: unknown };
  switch (o.__type) {
    case "number":
      return /[.eE]/.test(o.value as string)
        ? { type: "decimal", value: Number(o.value) }
        : { type: "integer", value: Number(o.value) };
    case "token":
      return { type: "token", value: o.value as string };
    case "binary":
      return { type: "binary", value: base32(o.value as string) };
    case "date":
      return { type: "date", value: o.value as number };
    case "displaystring":
      return { type: "displaystring", value: o.value as string };
  }
  throw new Error(`unknown __type ${o.__type}`);
}

function params(v: unknown): Params {
  return new Map((v as [string, unknown][]).map(([k, x]) => [k, bare(x)]));
}

function member(v: unknown): Member {
  const [value, p] = v as [unknown, unknown];
  if (Array.isArray(value)) {
    return { kind: "inner", items: value.map((x) => member(x) as Item), params: params(p) };
  }
  return { kind: "item", value: bare(value), params: params(p) };
}

function build(type: FieldType, expected: unknown): Item | List | Dictionary {
  if (type === "item") return member(expected) as Item;
  if (type === "list") return (expected as unknown[]).map(member);
  return new Map((expected as [string, unknown][]).map(([k, m]) => [k, member(m)]));
}

// Our data model -> JSON test notation, for the parsing direction. Decimals
// are compared as numbers: JSON.parse and the parser both produce the double
// nearest to the written decimal.
function toJson(type: FieldType, v: Item | List | Dictionary): unknown {
  const b = (x: BareItem): unknown => {
    switch (x.type) {
      case "integer":
      case "decimal":
      case "string":
      case "boolean":
        return x.value;
      case "token":
        return { __type: "token", value: x.value };
      case "binary":
        return { __type: "binary", value: Buffer.from(x.value).toString("hex") };
      case "date":
        return { __type: "date", value: x.value };
      case "displaystring":
        return { __type: "displaystring", value: x.value };
    }
  };
  const p = (m: Params): unknown => [...m].map(([k, x]) => [k, b(x)]);
  const mem = (m: Member): unknown =>
    m.kind === "inner" ? [m.items.map((i) => mem(i)), p(m.params)] : [b(m.value), p(m.params)];
  if (type === "item") return mem(v as Item);
  if (type === "list") return (v as List).map(mem);
  return [...(v as Dictionary)].map(([k, m]) => [k, mem(m)]);
}

function normaliseExpected(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(normaliseExpected);
  if (v !== null && typeof v === "object") {
    const o = v as { __type?: string; value?: unknown };
    if (o.__type === "binary") return { __type: "binary", value: Buffer.from(base32(o.value as string)).toString("hex") };
    return v;
  }
  return v;
}

function serialize(type: FieldType, v: Item | List | Dictionary): string {
  if (type === "item") return serializeItem(v as Item);
  if (type === "list") return serializeList(v as List);
  return serializeDictionary(v as Dictionary);
}

function files(sub: string): string[] {
  const d = join(dir, sub);
  return readdirSync(d)
    .filter((f) => f.endsWith(".json"))
    .map((f) => join(d, f));
}

test("structured-field-tests corpus", { skip: !existsSync(dir) && !required ? "corpus not fetched" : false }, () => {
  let parsed = 0;
  let serialised = 0;
  const failures: string[] = [];
  for (const file of files(".")) {
    for (const c of JSON.parse(readFileSync(file, "utf8")) as Case[]) {
      const label = `${file.split(/[\\/]/).pop()}: ${c.name}`;
      const input = (c.raw ?? []).join(", ");
      let got: Item | List | Dictionary | undefined;
      try {
        got = parse(input, c.header_type);
      } catch (e) {
        if (!(e instanceof SfError)) throw e;
        if (!c.must_fail && !c.can_fail) failures.push(`${label}: parse failed: ${e.message}`);
        parsed++;
        continue;
      }
      parsed++;
      if (c.must_fail) {
        failures.push(`${label}: parsed, but must fail`);
        continue;
      }
      try {
        assert.deepStrictEqual(toJson(c.header_type, got), normaliseExpected(c.expected));
      } catch {
        failures.push(`${label}: parsed to ${JSON.stringify(toJson(c.header_type, got))}`);
        continue;
      }
      // Round trip: serialising what was parsed gives the canonical form.
      const canonical = c.canonical ?? c.raw ?? [];
      const out = serialize(c.header_type, got);
      const want = canonical.length === 0 ? "" : canonical[0];
      if (out !== want) failures.push(`${label}: serialised to ${JSON.stringify(out)}, want ${JSON.stringify(want)}`);
      serialised++;
    }
  }
  for (const file of files("serialisation-tests")) {
    // Keep each number's source text: 2.0 is a Decimal and 2 an Integer, and
    // JSON.parse alone cannot tell them apart.
    const keepSource = (_k: string, v: unknown, ctx?: { source?: string }): unknown =>
      typeof v === "number" ? { __type: "number", value: ctx?.source ?? String(v) } : v;
    const cases = (JSON.parse as (t: string, r: typeof keepSource) => unknown)(readFileSync(file, "utf8"), keepSource) as Case[];
    for (const c of cases) {
      const label = `serialisation-tests/${file.split(/[\\/]/).pop()}: ${c.name}`;
      let out: string;
      try {
        out = serialize(c.header_type, build(c.header_type, c.expected));
      } catch (e) {
        if (!(e instanceof SfError)) throw e;
        if (!c.must_fail) failures.push(`${label}: serialisation failed: ${e.message}`);
        serialised++;
        continue;
      }
      serialised++;
      if (c.must_fail) {
        failures.push(`${label}: serialised to ${JSON.stringify(out)}, but must fail`);
        continue;
      }
      const want = (c.canonical ?? [])[0] ?? "";
      if (out !== want) failures.push(`${label}: serialised to ${JSON.stringify(out)}, want ${JSON.stringify(want)}`);
    }
  }
  assert.deepStrictEqual(failures, []);
  assert.ok(parsed > 1000, `only ${parsed} parsing tests ran`);
  console.log(`structured-field-tests: ${parsed} parsed, ${serialised} serialised`);
});
