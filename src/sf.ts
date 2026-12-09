// Structured Field Values for HTTP, RFC 9651 (which obsoletes RFC 8941).
//
// The parser follows the algorithms in section 4.2 step by step, and the
// serializer those in section 4.1. Signature-Input and Signature are
// Dictionaries, every covered component identifier is a String with
// parameters, and the @signature-params line is a serialized Inner List, so
// RFC 9421 depends on both directions being exact.

export type BareItem =
  | { type: "integer"; value: number }
  | { type: "decimal"; value: number }
  | { type: "string"; value: string }
  | { type: "token"; value: string }
  | { type: "binary"; value: Uint8Array }
  | { type: "boolean"; value: boolean }
  | { type: "date"; value: number }
  | { type: "displaystring"; value: string };

export type Params = Map<string, BareItem>;

export interface Item {
  kind: "item";
  value: BareItem;
  params: Params;
}

export interface InnerList {
  kind: "inner";
  items: Item[];
  params: Params;
}

export type Member = Item | InnerList;
export type List = Member[];
export type Dictionary = Map<string, Member>;

export type FieldType = "item" | "list" | "dictionary";

export class SfError extends Error {}

// Keys that a later member or parameter overwrote. RFC 9651 says the last
// one wins; a reader that keeps the first sees a different value, so callers
// that care about disagreement between readers ask for this list.
export interface ParseNotes {
  duplicateKeys: string[];
}

const DIGIT = /^[0-9]$/;
const LCALPHA = /^[a-z]$/;
const ALPHA = /^[A-Za-z]$/;
const KEY_CHAR = /^[a-z0-9_\-.*]$/;
// tchar from RFC 9110 section 5.6.2, plus ":" and "/" for tokens.
const TOKEN_CHAR = /^[!#$%&'*+\-.^_`|~0-9A-Za-z:/]$/;
const B64_CHAR = /^[A-Za-z0-9+/=]$/;

class Parser {
  private s: string;
  private i = 0;
  readonly notes: ParseNotes = { duplicateKeys: [] };

  constructor(input: string) {
    this.s = input;
  }

  private peek(): string {
    return this.i < this.s.length ? this.s.charAt(this.i) : "";
  }

  private empty(): boolean {
    return this.i >= this.s.length;
  }

  private fail(msg: string): never {
    throw new SfError(`${msg} at offset ${this.i}`);
  }

  private skipSP(): void {
    while (this.peek() === " ") this.i++;
  }

  private skipOWS(): void {
    while (this.peek() === " " || this.peek() === "\t") this.i++;
  }

  parse(type: FieldType): Item | List | Dictionary {
    for (let k = 0; k < this.s.length; k++) {
      if (this.s.charCodeAt(k) > 0x7f) {
        this.i = k;
        this.fail("non-ASCII character");
      }
    }
    this.skipSP();
    let out: Item | List | Dictionary;
    if (type === "list") out = this.list();
    else if (type === "dictionary") out = this.dictionary();
    else out = this.item();
    this.skipSP();
    if (!this.empty()) this.fail("unexpected trailing characters");
    return out;
  }

  private list(): List {
    const members: List = [];
    while (!this.empty()) {
      members.push(this.itemOrInnerList());
      this.skipOWS();
      if (this.empty()) return members;
      if (this.s.charAt(this.i++) !== ",") {
        this.i--;
        this.fail("expected comma in list");
      }
      this.skipOWS();
      if (this.empty()) this.fail("trailing comma in list");
    }
    return members;
  }

  private itemOrInnerList(): Member {
    return this.peek() === "(" ? this.innerList() : this.item();
  }

  private innerList(): InnerList {
    if (this.s.charAt(this.i) !== "(") this.fail("expected (");
    this.i++;
    const items: Item[] = [];
    while (!this.empty()) {
      this.skipSP();
      if (this.peek() === ")") {
        this.i++;
        return { kind: "inner", items, params: this.params() };
      }
      items.push(this.item());
      const c = this.peek();
      if (c !== " " && c !== ")") this.fail("expected space or ) in inner list");
    }
    this.fail("inner list not closed");
  }

  private dictionary(): Dictionary {
    const dict: Dictionary = new Map();
    while (!this.empty()) {
      const key = this.key();
      let member: Member;
      if (this.peek() === "=") {
        this.i++;
        member = this.itemOrInnerList();
      } else {
        member = { kind: "item", value: { type: "boolean", value: true }, params: this.params() };
      }
      if (dict.has(key)) this.notes.duplicateKeys.push(key);
      dict.set(key, member);
      this.skipOWS();
      if (this.empty()) return dict;
      if (this.s.charAt(this.i++) !== ",") {
        this.i--;
        this.fail("expected comma in dictionary");
      }
      this.skipOWS();
      if (this.empty()) this.fail("trailing comma in dictionary");
    }
    return dict;
  }

  private item(): Item {
    const value = this.bareItem();
    return { kind: "item", value, params: this.params() };
  }

  private bareItem(): BareItem {
    const c = this.peek();
    if (c === "-" || DIGIT.test(c)) return this.number();
    if (c === '"') return { type: "string", value: this.string() };
    if (ALPHA.test(c) || c === "*") return { type: "token", value: this.token() };
    if (c === ":") return { type: "binary", value: this.binary() };
    if (c === "?") return { type: "boolean", value: this.boolean() };
    if (c === "@") return this.date();
    if (c === "%") return { type: "displaystring", value: this.displayString() };
    this.fail("unrecognised item type");
  }

  private params(): Params {
    const params: Params = new Map();
    while (!this.empty()) {
      if (this.peek() !== ";") break;
      this.i++;
      this.skipSP();
      const key = this.key();
      let value: BareItem = { type: "boolean", value: true };
      if (this.peek() === "=") {
        this.i++;
        value = this.bareItem();
      }
      if (params.has(key)) this.notes.duplicateKeys.push(key);
      params.set(key, value);
    }
    return params;
  }

  private key(): string {
    const first = this.peek();
    if (!LCALPHA.test(first) && first !== "*") this.fail("key must start with a lowercase letter or *");
    const start = this.i;
    while (!this.empty() && KEY_CHAR.test(this.peek())) this.i++;
    return this.s.slice(start, this.i);
  }

  private number(): BareItem {
    let type: "integer" | "decimal" = "integer";
    let sign = 1;
    let num = "";
    if (this.peek() === "-") {
      this.i++;
      sign = -1;
    }
    if (this.empty()) this.fail("empty integer");
    if (!DIGIT.test(this.peek())) this.fail("expected digit");
    while (!this.empty()) {
      const c = this.s.charAt(this.i++);
      if (DIGIT.test(c)) {
        num += c;
      } else if (type === "integer" && c === ".") {
        if (num.length > 12) this.fail("too many integer digits in decimal");
        num += c;
        type = "decimal";
      } else {
        this.i--;
        break;
      }
      if (type === "integer" && num.length > 15) this.fail("integer too long");
      if (type === "decimal" && num.length > 16) this.fail("decimal too long");
    }
    if (type === "integer") {
      const v = sign * Number.parseInt(num, 10);
      return { type: "integer", value: v === 0 ? 0 : v };
    }
    if (num.endsWith(".")) this.fail("decimal ends with .");
    if (num.length - num.indexOf(".") - 1 > 3) this.fail("more than three fractional digits");
    const v = sign * Number.parseFloat(num);
    return { type: "decimal", value: v === 0 ? 0 : v };
  }

  private string(): string {
    if (this.peek() !== '"') this.fail('expected "');
    this.i++;
    let out = "";
    while (!this.empty()) {
      const c = this.s.charAt(this.i++);
      if (c === "\\") {
        if (this.empty()) this.fail("backslash at end of string");
        const n = this.s.charAt(this.i++);
        if (n !== '"' && n !== "\\") this.fail("invalid escape in string");
        out += n;
      } else if (c === '"') {
        return out;
      } else {
        const code = c.charCodeAt(0);
        if (code < 0x20 || code > 0x7e) this.fail("invalid character in string");
        out += c;
      }
    }
    this.fail("string not closed");
  }

  private token(): string {
    const first = this.peek();
    if (!ALPHA.test(first) && first !== "*") this.fail("invalid token start");
    const start = this.i;
    while (!this.empty() && TOKEN_CHAR.test(this.peek())) this.i++;
    return this.s.slice(start, this.i);
  }

  private binary(): Uint8Array {
    if (this.peek() !== ":") this.fail("expected :");
    this.i++;
    const end = this.s.indexOf(":", this.i);
    if (end < 0) this.fail("byte sequence not closed");
    const b64 = this.s.slice(this.i, end);
    for (const c of b64) if (!B64_CHAR.test(c)) this.fail("invalid base64 character");
    const bytes = decodeBase64(b64);
    if (bytes === null) this.fail("invalid base64");
    this.i = end + 1;
    return bytes;
  }

  private boolean(): boolean {
    if (this.peek() !== "?") this.fail("expected ?");
    this.i++;
    const c = this.peek();
    if (c === "1") {
      this.i++;
      return true;
    }
    if (c === "0") {
      this.i++;
      return false;
    }
    this.fail("invalid boolean");
  }

  private date(): BareItem {
    if (this.peek() !== "@") this.fail("expected @");
    this.i++;
    const n = this.number();
    if (n.type !== "integer") this.fail("date is not an integer");
    return { type: "date", value: n.value };
  }

  private displayString(): string {
    if (this.s.slice(this.i, this.i + 2) !== '%"') this.fail('expected %"');
    this.i += 2;
    const bytes: number[] = [];
    while (!this.empty()) {
      const c = this.s.charAt(this.i++);
      const code = c.charCodeAt(0);
      if (code < 0x20 || code > 0x7e) this.fail("invalid character in display string");
      if (c === "%") {
        const hex = this.s.slice(this.i, this.i + 2);
        if (hex.length < 2) this.fail("truncated percent-encoding");
        if (!/^[0-9a-f]{2}$/.test(hex)) this.fail("percent-encoding must be lowercase hex");
        bytes.push(Number.parseInt(hex, 16));
        this.i += 2;
      } else if (c === '"') {
        try {
          return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(new Uint8Array(bytes));
        } catch {
          this.fail("display string is not valid UTF-8");
        }
      } else {
        bytes.push(code);
      }
    }
    this.fail("display string not closed");
  }
}

// Base64 decoding with the recipient behaviour RFC 9651 section 4.2.7 asks
// for: missing "=" padding and non-zero pad bits are accepted, anything else
// that RFC 4648 rejects (a stray "=", a length that cannot be decoded) is not.
function decodeBase64(s: string): Uint8Array | null {
  const pad = s.indexOf("=");
  let body = s;
  if (pad >= 0) {
    if (!/^=+$/.test(s.slice(pad))) return null;
    if (s.length % 4 !== 0 || s.length - pad > 2) return null;
    body = s.slice(0, pad);
  }
  if (body.length % 4 === 1) return null;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const c of body) {
    acc = (acc << 6) | alphabet.indexOf(c);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

export function parseItem(value: string, notes?: ParseNotes): Item {
  return run(value, "item", notes) as Item;
}

export function parseList(value: string, notes?: ParseNotes): List {
  return run(value, "list", notes) as List;
}

export function parseDictionary(value: string, notes?: ParseNotes): Dictionary {
  return run(value, "dictionary", notes) as Dictionary;
}

export function parse(value: string, type: FieldType, notes?: ParseNotes): Item | List | Dictionary {
  return run(value, type, notes);
}

function run(value: string, type: FieldType, notes?: ParseNotes): Item | List | Dictionary {
  const p = new Parser(value);
  const out = p.parse(type);
  if (notes) notes.duplicateKeys.push(...p.notes.duplicateKeys);
  return out;
}

// ---- serialization (RFC 9651 section 4.1) ----

export function serializeList(list: List): string {
  return list.map(serializeMember).join(", ");
}

export function serializeDictionary(dict: Dictionary): string {
  const parts: string[] = [];
  for (const [key, member] of dict) {
    let s = serializeKey(key);
    if (member.kind === "item" && member.value.type === "boolean" && member.value.value) {
      s += serializeParams(member.params);
    } else {
      s += "=" + serializeMember(member);
    }
    parts.push(s);
  }
  return parts.join(", ");
}

export function serializeMember(member: Member): string {
  return member.kind === "inner" ? serializeInnerList(member) : serializeItem(member);
}

export function serializeInnerList(inner: InnerList): string {
  return "(" + inner.items.map(serializeItem).join(" ") + ")" + serializeParams(inner.params);
}

export function serializeItem(item: Item): string {
  return serializeBareItem(item.value) + serializeParams(item.params);
}

export function serializeParams(params: Params): string {
  let out = "";
  for (const [key, value] of params) {
    out += ";" + serializeKey(key);
    if (!(value.type === "boolean" && value.value)) out += "=" + serializeBareItem(value);
  }
  return out;
}

export function serializeKey(key: string): string {
  if (!/^[a-z*][a-z0-9_\-.*]*$/.test(key)) throw new SfError(`invalid key ${JSON.stringify(key)}`);
  return key;
}

export function serializeBareItem(item: BareItem): string {
  switch (item.type) {
    case "integer":
      return serializeInteger(item.value);
    case "decimal":
      return serializeDecimal(item.value);
    case "string":
      return serializeString(item.value);
    case "token":
      if (!/^[A-Za-z*][!#$%&'*+\-.^_`|~0-9A-Za-z:/]*$/.test(item.value)) {
        throw new SfError(`invalid token ${JSON.stringify(item.value)}`);
      }
      return item.value;
    case "binary":
      return ":" + Buffer.from(item.value).toString("base64") + ":";
    case "boolean":
      return item.value ? "?1" : "?0";
    case "date":
      return "@" + serializeInteger(item.value);
    case "displaystring":
      return serializeDisplayString(item.value);
  }
}

export function serializeString(s: string): string {
  let out = '"';
  for (const c of s) {
    const code = c.charCodeAt(0);
    if (c.length > 1 || code < 0x20 || code > 0x7e) throw new SfError("string contains a character outside VCHAR and SP");
    if (c === "\\" || c === '"') out += "\\";
    out += c;
  }
  return out + '"';
}

function serializeInteger(n: number): string {
  if (!Number.isInteger(n) || n < -999_999_999_999_999 || n > 999_999_999_999_999) {
    throw new SfError(`integer out of range: ${n}`);
  }
  return n === 0 ? "0" : String(n);
}

// Rounds on the decimal digits of the shortest representation of the number,
// not on its binary value: 0.5015 is a tie and rounds to 0.502, although the
// double nearest to it is slightly below 0.5015.
function serializeDecimal(n: number): string {
  if (!Number.isFinite(n)) throw new SfError("decimal is not finite");
  const negative = n < 0;
  const m = /^(\d)(?:\.(\d+))?e([+-]\d+)$/.exec(Math.abs(n).toExponential());
  if (!m) throw new SfError("cannot format decimal");
  const digits = (m[1] ?? "") + (m[2] ?? "");
  const exp = Number.parseInt(m[3] ?? "0", 10);
  // value = 0.digits * 10^(exp+1); split into integer and fraction digit strings
  const pointAt = exp + 1;
  let intPart: string;
  let frac: string;
  if (pointAt <= 0) {
    intPart = "0";
    frac = "0".repeat(-pointAt) + digits;
  } else if (pointAt >= digits.length) {
    intPart = digits + "0".repeat(pointAt - digits.length);
    frac = "";
  } else {
    intPart = digits.slice(0, pointAt);
    frac = digits.slice(pointAt);
  }
  if (frac.length > 3) {
    const keep = frac.slice(0, 3);
    const rest = frac.slice(3);
    const first = rest.charCodeAt(0) - 48;
    const beyond = /[1-9]/.test(rest.slice(1));
    const last = keep.charCodeAt(2) - 48;
    const up = first > 5 || (first === 5 && (beyond || last % 2 === 1));
    let n3 = BigInt(intPart + keep);
    if (up) n3 += 1n;
    const s = n3.toString().padStart(4, "0");
    intPart = s.slice(0, -3);
    frac = s.slice(-3);
  }
  intPart = intPart.replace(/^0+(?=\d)/, "");
  if (intPart.length > 12) throw new SfError("decimal has more than 12 integer digits");
  frac = frac.replace(/0+$/, "");
  if (frac === "") frac = "0";
  const zero = intPart === "0" && frac === "0";
  return (negative && !zero ? "-" : "") + intPart + "." + frac;
}

function serializeDisplayString(s: string): string {
  if (!s.isWellFormed()) throw new SfError("display string contains a lone surrogate");
  const bytes = new TextEncoder().encode(s);
  let out = '%"';
  for (const b of bytes) {
    if (b === 0x25 || b === 0x22 || b < 0x20 || b > 0x7e) out += "%" + b.toString(16).padStart(2, "0");
    else out += String.fromCharCode(b);
  }
  return out + '"';
}

// Convenience constructors used throughout.
export const sfString = (value: string): BareItem => ({ type: "string", value });
export const sfInteger = (value: number): BareItem => ({ type: "integer", value });
export const sfTrue: BareItem = { type: "boolean", value: true };
