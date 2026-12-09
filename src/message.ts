// Reads an HTTP/1.1 message as it would appear on the wire: start line,
// header lines, content (with chunked transfer coding and trailers), from a
// file. Header lines are kept as they arrived, one entry per line, because the
// checks care about duplicates and folding that a header map would hide.

export interface Field {
  name: string; // as sent
  value: string; // latin1, leading and trailing whitespace removed, obs-fold replaced by one SP
  folded: boolean; // the line used obsolete line folding
}

export interface Request {
  kind: "request";
  method: string;
  target: string; // the request-target exactly as sent
  version: string;
  headers: Field[];
  trailers: Field[];
  content: Uint8Array;
  notes: string[];
}

export interface Response {
  kind: "response";
  status: number;
  reason: string;
  version: string;
  headers: Field[];
  trailers: Field[];
  content: Uint8Array;
  notes: string[];
}

export type Message = Request | Response;

export class MessageError extends Error {}

const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export function parseMessage(input: Uint8Array): Message {
  const text = Buffer.from(input).toString("latin1");
  let pos = 0;
  const notes: string[] = [];

  // Reads one line ending in CRLF or a bare LF; returns null at end of input.
  const line = (): string | null => {
    if (pos >= text.length) return null;
    const nl = text.indexOf("\n", pos);
    if (nl < 0) {
      const rest = text.slice(pos);
      pos = text.length;
      return rest;
    }
    const end = nl > pos && text.charAt(nl - 1) === "\r" ? nl - 1 : nl;
    const out = text.slice(pos, end);
    pos = nl + 1;
    return out;
  };

  // RFC 9112 section 2.2: a recipient should ignore empty lines before the
  // start line.
  let start = line();
  while (start === "") start = line();
  if (start === null) throw new MessageError("empty message");

  let msg: Message;
  // RFC 9112 allows no control characters in the request-target or the
  // reason phrase (tab aside); they would also end up on a terminal.
  const resp = /^(HTTP\/\d\.\d) (\d{3})(?: ([^\x00-\x08\x0a-\x1f\x7f]*))?$/.exec(start);
  if (resp) {
    msg = {
      kind: "response",
      version: resp[1] ?? "",
      status: Number(resp[2]),
      reason: resp[3] ?? "",
      headers: [],
      trailers: [],
      content: new Uint8Array(),
      notes,
    };
  } else {
    const req = /^([!#$%&'*+\-.^_`|~0-9A-Za-z]+) ([^\x00-\x20\x7f]+) (HTTP\/\d\.\d)$/.exec(start);
    if (!req) throw new MessageError(`not an HTTP/1.1 request or status line: ${JSON.stringify(start.slice(0, 80))}`);
    msg = {
      kind: "request",
      method: req[1] ?? "",
      target: req[2] ?? "",
      version: req[3] ?? "",
      headers: [],
      trailers: [],
      content: new Uint8Array(),
      notes,
    };
  }

  msg.headers = fieldSection(line, "header");

  const te = values(msg.headers, "transfer-encoding");
  const cl = values(msg.headers, "content-length");
  if (te.length > 0 && cl.length > 0) {
    notes.push("both Transfer-Encoding and Content-Length are present; Transfer-Encoding was used (RFC 9112 section 6.3)");
  }

  const rest = (): Uint8Array => input.subarray(pos);
  if (te.length > 0) {
    const codings = te
      .join(",")
      .split(",")
      .map((c) => c.trim().toLowerCase())
      .filter((c) => c !== "");
    if (codings.at(-1) !== "chunked") {
      if (msg.kind === "request") throw new MessageError("request Transfer-Encoding does not end in chunked");
      throw new MessageError(`transfer coding ${codings.join(", ")} is not supported`);
    }
    if (codings.length > 1) throw new MessageError(`transfer coding ${codings.join(", ")} is not supported`);
    const chunks: Uint8Array[] = [];
    for (;;) {
      const size = line();
      if (size === null) throw new MessageError("chunked content ends without the last chunk");
      const m = /^([0-9A-Fa-f]+)[ \t]*(?:;.*)?$/.exec(size);
      if (!m) throw new MessageError(`bad chunk size line ${JSON.stringify(size)}`);
      const n = Number.parseInt(m[1] ?? "", 16);
      if (!Number.isSafeInteger(n)) throw new MessageError("chunk size too large");
      if (n === 0) break;
      if (pos + n > input.length) throw new MessageError("chunk runs past the end of the message");
      chunks.push(input.subarray(pos, pos + n));
      pos += n;
      const crlf = line();
      if (crlf !== "") throw new MessageError("chunk data not followed by a line ending");
    }
    msg.content = concat(chunks);
    msg.trailers = fieldSection(line, "trailer");
  } else if (cl.length > 0) {
    const distinct = new Set(cl.join(",").split(",").map((v) => v.trim()));
    if (distinct.size !== 1) throw new MessageError(`conflicting Content-Length values: ${[...distinct].join(", ")}`);
    const v = [...distinct][0] ?? "";
    if (!/^\d+$/.test(v)) throw new MessageError(`bad Content-Length ${JSON.stringify(v)}`);
    const n = Number(v);
    if (pos + n > input.length) {
      throw new MessageError(`Content-Length is ${n} but only ${input.length - pos} bytes follow the header section`);
    }
    msg.content = input.subarray(pos, pos + n);
    pos += n;
  } else if (msg.kind === "response" && !noContent(msg.status)) {
    // A response without a length runs to the end of the connection.
    msg.content = rest();
    pos = input.length;
  }

  if (pos < input.length) {
    const extra = input.length - pos;
    const blank = /^[\r\n]*$/.test(text.slice(pos));
    if (!blank) notes.push(`${extra} byte(s) after the end of the message were not read as part of it`);
  }
  return msg;
}

function noContent(status: number): boolean {
  return (status >= 100 && status < 200) || status === 204 || status === 304;
}

function fieldSection(line: () => string | null, what: string): Field[] {
  const fields: Field[] = [];
  for (;;) {
    const l = line();
    if (l === null || l === "") return fields;
    if (l.startsWith(" ") || l.startsWith("\t")) {
      const prev = fields.at(-1);
      if (!prev) throw new MessageError(`${what} section starts with a continuation line`);
      const more = l.replace(/^[ \t]+|[ \t]+$/g, "");
      prev.value = prev.value === "" ? more : more === "" ? prev.value : `${prev.value} ${more}`;
      prev.folded = true;
      continue;
    }
    const colon = l.indexOf(":");
    if (colon <= 0) throw new MessageError(`${what} line without a field name: ${JSON.stringify(l.slice(0, 80))}`);
    const name = l.slice(0, colon);
    if (!TOKEN.test(name)) {
      throw new MessageError(`invalid ${what} field name ${JSON.stringify(name)} (whitespace before the colon is not allowed)`);
    }
    const value = l.slice(colon + 1).replace(/^[ \t]+|[ \t]+$/g, "");
    if (/[\0\r]/.test(value)) throw new MessageError(`${what} ${name} contains NUL or CR`);
    fields.push({ name, value, folded: false });
  }
}

export function lines(fields: Field[], name: string): Field[] {
  const lower = name.toLowerCase();
  return fields.filter((f) => f.name.toLowerCase() === lower);
}

export function values(fields: Field[], name: string): string[] {
  return lines(fields, name).map((f) => f.value);
}

function concat(parts: Uint8Array[]): Uint8Array {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}
