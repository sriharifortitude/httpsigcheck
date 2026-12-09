import { readFileSync } from "node:fs";
import { join } from "node:path";
import { keyFromSecret, keysFromText, type Key } from "../src/keys.ts";
import { parseMessage, type Message, type Request } from "../src/message.ts";

export const root = join(import.meta.dirname, "..");
const rfcDir = join(root, "testdata", "rfc9421");

// The example keys of RFC 9421 appendix B.1, by name. With priv, the private
// key (for signing); otherwise only the public key.
export function rfcKey(name: string, opts: { priv?: boolean; alg?: string; id?: string } = {}): Key {
  let key: Key;
  if (name === "test-shared-secret") {
    const b64 = readFileSync(join(rfcDir, "test-shared-secret.b64"), "utf8").trim();
    key = keyFromSecret(name, Buffer.from(b64, "base64"), "RFC 9421 B.1.5");
  } else {
    const file = join(rfcDir, `${name}${opts.priv ? "" : ".pub"}.pem`);
    const k = keysFromText(readFileSync(file, "utf8"), name, `RFC 9421 ${name}`)[0];
    if (!k) throw new Error(`no key in ${file}`);
    key = k;
  }
  if (opts.alg !== undefined) key.alg = opts.alg;
  if (opts.id !== undefined) key.id = opts.id;
  return key;
}

// A message from lines; the content follows an empty line. Lines end in CRLF.
export function http(head: string[], content = ""): Message {
  return parseMessage(Buffer.from(head.join("\r\n") + "\r\n\r\n" + content, "latin1"));
}

export function req(head: string[], content = ""): Request {
  const m = http(head, content);
  if (m.kind !== "request") throw new Error("not a request");
  return m;
}

export function fromText(text: string): Message {
  return parseMessage(Buffer.from(text, "latin1"));
}
