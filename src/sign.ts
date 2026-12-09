// Creating a signature (RFC 9421 section 3.1) and adding it to a message.

import { sign as cryptoSign } from "./algorithms.ts";
import { signatureBase } from "./base.ts";
import type { Context } from "./components.ts";
import type { Key } from "./keys.ts";
import { parseItem, serializeInnerList, serializeKey, type BareItem, type InnerList, type Params } from "./sf.ts";

export interface SignOptions {
  label: string;
  components: string[]; // component identifiers as written in Signature-Input, e.g. "@method" or "\"example-dict\";key=\"a\""
  key: Key;
  alg: string;
  created?: number | null; // null leaves it out; undefined means now
  expires?: number;
  nonce?: string;
  keyid?: string | null; // null leaves it out; undefined means the key's id
  tag?: string;
  includeAlg?: boolean; // add the alg parameter
}

export interface Signed {
  signatureInput: string; // the member, e.g. sig1=("@method");created=1
  signature: string; // the member, e.g. sig1=:...:
  base: string;
}

// Accepts @method, "@method" or "example-dict";key="a".
export function componentId(s: string): ReturnType<typeof parseItem> {
  return parseItem(s.startsWith('"') ? s : JSON.stringify(s));
}

export function signMessage(ctx: Context, o: SignOptions): Signed {
  const params: Params = new Map<string, BareItem>();
  const created = o.created === undefined ? Math.floor(Date.now() / 1000) : o.created;
  if (created !== null) params.set("created", { type: "integer", value: created });
  if (o.expires !== undefined) params.set("expires", { type: "integer", value: o.expires });
  if (o.nonce !== undefined) params.set("nonce", { type: "string", value: o.nonce });
  if (o.includeAlg) params.set("alg", { type: "string", value: o.alg });
  const keyid = o.keyid === undefined ? o.key.id : o.keyid;
  if (keyid !== null) params.set("keyid", { type: "string", value: keyid });
  if (o.tag !== undefined) params.set("tag", { type: "string", value: o.tag });

  const input: InnerList = { kind: "inner", items: o.components.map(componentId), params };
  const base = signatureBase(input, ctx).text;
  const sig = cryptoSign(o.alg, o.key, Buffer.from(base, "ascii"));
  const label = serializeKey(o.label);
  return {
    signatureInput: `${label}=${serializeInnerList(input)}`,
    signature: `${label}=:${Buffer.from(sig).toString("base64")}:`,
    base,
  };
}

// Adds Signature-Input and Signature header lines to raw message bytes, just
// before the empty line that ends the header section.
export function addSignatureFields(raw: Uint8Array, s: Signed): Uint8Array {
  const text = Buffer.from(raw).toString("latin1");
  const crlf = text.indexOf("\r\n\r\n");
  const lf = text.indexOf("\n\n");
  const useCrlf = crlf >= 0 && (lf < 0 || crlf < lf);
  const at = useCrlf ? crlf : lf;
  if (at < 0) throw new Error("the message has no end of header section");
  const nl = useCrlf ? "\r\n" : "\n";
  const out = text.slice(0, at) + nl + `Signature-Input: ${s.signatureInput}` + nl + `Signature: ${s.signature}` + text.slice(at);
  return Buffer.from(out, "latin1");
}
