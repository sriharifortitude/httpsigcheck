// Message framing the reader must refuse: each of these lets two readers
// disagree on where the content ends or what a field says.

import { test } from "node:test";
import assert from "node:assert/strict";
import { MessageError, parseMessage } from "../src/message.ts";

const parse = (s: string) => parseMessage(Buffer.from(s, "latin1"));

test("conflicting Content-Length values", () => {
  assert.throws(() => parse("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd"), (e) => e instanceof MessageError && /conflicting Content-Length/.test(e.message));
  assert.throws(() => parse("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3, 4\r\n\r\nabcd"), MessageError);
  // The same value twice is one length (RFC 9110 section 8.6).
  assert.equal(Buffer.from(parse("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc").content).toString(), "abc");
});

test("NUL or a bare CR in a field value", () => {
  assert.throws(() => parse("GET / HTTP/1.1\r\nHost: a\r\nX: a\0b\r\n\r\n"), (e) => e instanceof MessageError && /NUL or CR/.test(e.message));
  assert.throws(() => parse("GET / HTTP/1.1\r\nHost: a\r\nX: a\rb\r\n\r\n"), MessageError);
});

test("a chunk longer than what follows", () => {
  assert.throws(() => parse("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc\r\n0\r\n\r\n"), (e) => e instanceof MessageError && /runs past the end/.test(e.message));
});

test("control characters in the request-target or the reason phrase", () => {
  assert.throws(() => parse("GET /a\x1b[2J HTTP/1.1\r\nHost: a\r\n\r\n"), MessageError);
  assert.throws(() => parse("HTTP/1.1 200 O\x1b]0;x\x07K\r\n\r\n"), MessageError);
  assert.equal(parse("HTTP/1.1 200 OK\tthen\r\nContent-Length: 0\r\n\r\n").kind, "response");
});
