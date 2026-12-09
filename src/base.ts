// The Signature-Input and Signature fields (RFC 9421 section 4) and the
// signature base (section 2.5).

import { componentValue, ComponentError, identifierKey, identifierString, type Context } from "./components.ts";
import { lines, type Field, type Message } from "./message.ts";
import { parseDictionary, serializeInnerList, SfError, type Dictionary, type InnerList, type Item, type Params } from "./sf.ts";

export interface SignatureEntry {
  label: string;
  input?: InnerList; // from Signature-Input
  inputSerialized?: string; // its strict serialization, the @signature-params value
  value?: Uint8Array; // from Signature
  problems: string[]; // why this entry cannot be verified as it stands
}

export interface SignatureFields {
  entries: SignatureEntry[];
  // Labels that appeared more than once across all Signature-Input (or
  // Signature) field lines. A Dictionary keeps the last one; section 4.1
  // requires labels to be unique.
  duplicateLabels: { field: string; label: string }[];
  // Field lines in the trailer section, which intermediaries may drop.
  inTrailers: string[];
  errors: string[]; // a field that does not parse at all
  // The Signature-Input field lines as received, for comparison with the
  // strict serialization.
  rawInput: string;
}

export function readSignatureFields(msg: Message): SignatureFields {
  const out: SignatureFields = { entries: [], duplicateLabels: [], inTrailers: [], errors: [], rawInput: "" };
  const byLabel = new Map<string, SignatureEntry>();
  const entry = (label: string): SignatureEntry => {
    let e = byLabel.get(label);
    if (!e) {
      e = { label, problems: [] };
      byLabel.set(label, e);
      out.entries.push(e);
    }
    return e;
  };

  const read = (name: string): Dictionary | null => {
    const h = lines(msg.headers, name);
    const t = lines(msg.trailers, name);
    if (t.length > 0) out.inTrailers.push(name);
    const all: Field[] = [...h, ...t];
    if (all.length === 0) return null;
    const combined = all.map((f) => f.value).join(", ");
    if (name === "Signature-Input") out.rawInput = combined;
    const notes = { duplicateKeys: [] as string[] };
    try {
      const d = parseDictionary(combined, notes);
      for (const label of new Set(notes.duplicateKeys)) out.duplicateLabels.push({ field: name, label });
      return d;
    } catch (e) {
      if (e instanceof SfError) {
        out.errors.push(`${name} is not a valid Dictionary: ${e.message}`);
        return null;
      }
      throw e;
    }
  };

  const inputs = read("Signature-Input");
  const sigs = read("Signature");
  for (const [label, member] of inputs ?? []) {
    const e = entry(label);
    if (member.kind !== "inner") {
      e.problems.push("its Signature-Input member is not an Inner List");
      continue;
    }
    e.input = member;
    try {
      e.inputSerialized = serializeInnerList(member);
    } catch (err) {
      if (!(err instanceof SfError)) throw err;
      e.problems.push(`its Signature-Input member cannot be serialized: ${err.message}`);
    }
  }
  for (const [label, member] of sigs ?? []) {
    const e = entry(label);
    if (member.kind !== "item" || member.value.type !== "binary") {
      e.problems.push("its Signature member is not a Byte Sequence");
      continue;
    }
    e.value = member.value.value;
  }
  for (const e of out.entries) {
    if (inputs && !e.input && e.problems.length === 0) e.problems.push("it has a Signature member but no Signature-Input member");
    if (!inputs && !e.input) e.problems.push("there is no Signature-Input field");
    if (e.input && !e.value && !e.problems.some((p) => p.includes("Signature member"))) {
      e.problems.push(sigs ? "it has a Signature-Input member but no Signature member" : "there is no Signature field");
    }
  }
  return out;
}

export interface BaseLine {
  id: string; // serialized component identifier
  value: string;
}

export interface SignatureBase {
  lines: BaseLine[];
  params: string; // the @signature-params value
  text: string; // the whole base, as signed
}

export class BaseError extends Error {
  readonly component: string | undefined;
  constructor(message: string, component?: string) {
    super(message);
    this.component = component;
  }
}

// Section 2.5. Any error stops the algorithm without a base.
export function signatureBase(input: InnerList, ctx: Context): SignatureBase {
  const seen = new Set<string>();
  const out: BaseLine[] = [];
  for (const id of input.items) {
    if (id.value.type !== "string") {
      throw new BaseError(`covered component ${JSON.stringify(String(id.value.value))} is not a String`);
    }
    if (id.value.value === "@signature-params") {
      throw new BaseError("@signature-params is listed as a covered component", "@signature-params");
    }
    const key = identifierKey(id);
    const label = identifierString(id);
    if (seen.has(key)) throw new BaseError(`component ${label} is covered twice`, label);
    seen.add(key);
    let value: string;
    try {
      value = componentValue(id, ctx);
    } catch (e) {
      if (e instanceof ComponentError) throw new BaseError(e.message, label);
      throw e;
    }
    // componentValue never returns a newline today. A value with one would
    // add a line of its own choosing to the base, so the check stays.
    if (value.includes("\n")) throw new BaseError(`${label}: the value contains a newline`, label);
    out.push({ id: label, value });
  }
  const params = serializeInnerList(input);
  let text = "";
  for (const l of out) text += `${l.id}: ${l.value}\n`;
  text += `"@signature-params": ${params}`;
  if (/[^\x00-\x7f]/.test(text)) throw new BaseError("the signature base is not ASCII");
  return { lines: out, params, text };
}

// Convenience for building a Signature-Input member from parts.
export function innerList(components: Item[], params: Params): InnerList {
  return { kind: "inner", items: components, params };
}
