// Component values (RFC 9421 section 2): HTTP fields with their sf, key, bs,
// tr and req parameters, and the derived components that start with "@".

import { lines, type Field, type Message, type Request } from "./message.ts";
import { parseQueryParams } from "./query.ts";
import {
  parse,
  serializeDictionary,
  serializeItem,
  serializeList,
  serializeMember,
  serializeString,
  serializeParams,
  SfError,
  type Dictionary,
  type FieldType,
  type Item,
  type List,
  type Params,
} from "./sf.ts";

export class ComponentError extends Error {
  readonly id: string;
  constructor(id: string, message: string) {
    super(`${id}: ${message}`);
    this.id = id;
  }
}

export interface Context {
  message: Message;
  // The request a signed response answers, for components with ;req.
  request?: Request;
  // Scheme of the connection the request arrived on; the request line of an
  // origin-form request does not carry it. Defaults to https.
  scheme?: string;
  // Structured types of fields, for ;sf and ;key, on top of the built-in list.
  fieldTypes?: Map<string, FieldType>;
}

// Fields whose registration names a structured type (IANA HTTP Field Name
// Registry, "Structured Type" column), for the ones this tool is likely to
// meet. Others can be added with Context.fieldTypes.
export const KNOWN_FIELD_TYPES: ReadonlyMap<string, FieldType> = new Map<string, FieldType>([
  ["accept-signature", "dictionary"],
  ["cdn-cache-control", "dictionary"],
  ["content-digest", "dictionary"],
  ["priority", "dictionary"],
  ["repr-digest", "dictionary"],
  ["signature", "dictionary"],
  ["signature-agent", "dictionary"],
  ["signature-input", "dictionary"],
  ["want-content-digest", "dictionary"],
  ["want-repr-digest", "dictionary"],
  ["accept-ch", "list"],
  ["cache-status", "list"],
  ["client-cert-chain", "list"],
  ["proxy-status", "list"],
  ["client-cert", "item"],
]);

export const DERIVED = new Set([
  "@method",
  "@target-uri",
  "@authority",
  "@scheme",
  "@request-target",
  "@path",
  "@query",
  "@query-param",
  "@status",
]);

const REQUEST_ONLY = new Set(["@method", "@target-uri", "@authority", "@scheme", "@request-target", "@path", "@query", "@query-param"]);

const FIELD_NAME = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/;

// The component identifier as it appears in the signature base:
// "name";param=value...
export function identifierString(id: Item): string {
  if (id.value.type !== "string") throw new ComponentError(String(id.value.value), "component identifier is not a String");
  return serializeString(id.value.value) + serializeParams(id.params);
}

// Two identifiers are the same component when the name and the set of
// parameters match; parameter order does not matter (section 2).
export function identifierKey(id: Item): string {
  const name = id.value.type === "string" ? id.value.value : "";
  const params = [...id.params].map(([k, v]) => serializeParams(new Map([[k, v]]))).sort();
  return JSON.stringify([name, params]);
}

export function componentValue(id: Item, ctx: Context): string {
  const label = identifierString(id);
  if (id.value.type !== "string") throw new ComponentError(label, "component identifier is not a String");
  const name = id.value.value;
  const params = id.params;

  for (const [k, v] of params) {
    if (!["sf", "key", "bs", "req", "tr", "name"].includes(k)) {
      throw new ComponentError(label, `unknown component parameter "${k}"`);
    }
    if (["sf", "bs", "req", "tr"].includes(k) && !(v.type === "boolean" && v.value)) {
      throw new ComponentError(label, `parameter "${k}" must be a Boolean true flag`);
    }
    if ((k === "key" || k === "name") && v.type !== "string") {
      throw new ComponentError(label, `parameter "${k}" must be a String`);
    }
  }

  let target: Message = ctx.message;
  if (params.has("req")) {
    if (ctx.message.kind === "request") throw new ComponentError(label, "req is not allowed in a signature on a request");
    if (!ctx.request) throw new ComponentError(label, "covers a component of the request, and no request was given");
    target = ctx.request;
  }

  if (name.startsWith("@")) return derived(label, name, params, target, ctx);

  for (const k of ["name"]) if (params.has(k)) throw new ComponentError(label, `parameter "${k}" does not apply to an HTTP field`);
  if (!FIELD_NAME.test(name)) {
    throw new ComponentError(label, /[A-Z]/.test(name) ? "field component names must be lowercase" : "not a valid field name");
  }
  return fieldValue(label, name, params, target, ctx);
}

function fieldValue(label: string, name: string, params: Params, msg: Message, ctx: Context): string {
  const section: Field[] = params.has("tr") ? msg.trailers : msg.headers;
  const found = lines(section, name);
  if (found.length === 0) {
    throw new ComponentError(label, `the ${params.has("tr") ? "trailer" : "header"} field is not in the ${msg.kind}`);
  }

  const bs = params.has("bs");
  const sf = params.has("sf");
  const key = params.get("key");
  if (bs && (sf || key)) throw new ComponentError(label, "bs cannot be combined with sf or key");

  if (bs) {
    const list: List = found.map((f) => ({
      kind: "item",
      value: { type: "binary", value: Buffer.from(f.value, "latin1") },
      params: new Map(),
    }));
    return serializeList(list);
  }

  const combined = found.map((f) => f.value).join(", ");
  if (sf || key) {
    const type = ctx.fieldTypes?.get(name) ?? KNOWN_FIELD_TYPES.get(name);
    if (key && type !== undefined && type !== "dictionary") {
      throw new ComponentError(label, `key needs a Dictionary field; ${name} is a ${type}`);
    }
    const t: FieldType | undefined = key ? "dictionary" : type;
    if (t === undefined) throw new ComponentError(label, "the structured type of this field is not known");
    let parsed: Item | List | Dictionary;
    try {
      parsed = parse(combined, t);
    } catch (e) {
      if (e instanceof SfError) throw new ComponentError(label, `field does not parse as a ${t}: ${e.message}`);
      throw e;
    }
    if (key) {
      if (key.type !== "string") throw new ComponentError(label, "key must be a String");
      const member = (parsed as Dictionary).get(key.value);
      if (!member) throw new ComponentError(label, `the Dictionary has no member "${key.value}"`);
      return serializeMember(member);
    }
    if (t === "item") return serializeItem(parsed as Item);
    if (t === "list") return serializeList(parsed as List);
    return serializeDictionary(parsed as Dictionary);
  }

  if (/[^\x20-\x7e\t]/.test(combined)) {
    throw new ComponentError(label, "field value is not ASCII; it can only be covered with ;bs");
  }
  return combined;
}

export interface Target {
  form: "origin" | "absolute" | "authority" | "asterisk";
  scheme: string;
  authority: string; // normalised, for @authority (RFC 9421 section 2.2.3)
  rawAuthority: string; // as sent, for @target-uri (section 2.2.2 has no normalisation)
  path: string | null; // null for authority and asterisk forms
  query: string | null; // without "?", null when there is no "?"
}

// The target URI of a request (RFC 9110 section 7.1) from its request-target
// and Host field.
export function targetOf(req: Request, schemeHint: string | undefined): Target {
  const t = req.target;
  const hosts = lines(req.headers, "host");
  const host = (): string => {
    if (hosts.length !== 1) {
      throw new ComponentError("@authority", hosts.length === 0 ? "the request has no Host field" : "the request has more than one Host field");
    }
    return hosts[0]?.value ?? "";
  };

  const abs = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?$/.exec(t);
  if (abs) {
    const scheme = (abs[1] ?? "").toLowerCase();
    return {
      form: "absolute",
      scheme,
      authority: normaliseAuthority(abs[2] ?? "", scheme),
      rawAuthority: abs[2] ?? "",
      path: abs[3] === "" ? "/" : (abs[3] ?? "/"),
      query: abs[4] ?? null,
    };
  }
  const scheme = (schemeHint ?? "https").toLowerCase();
  if (t.startsWith("/")) {
    const q = t.indexOf("?");
    return {
      form: "origin",
      scheme,
      authority: normaliseAuthority(host(), scheme),
      rawAuthority: host(),
      path: q < 0 ? t : t.slice(0, q),
      query: q < 0 ? null : t.slice(q + 1),
    };
  }
  if (t === "*") return { form: "asterisk", scheme, authority: normaliseAuthority(host(), scheme), rawAuthority: host(), path: null, query: null };
  if (req.method === "CONNECT") return { form: "authority", scheme, authority: normaliseAuthority(t, scheme), rawAuthority: t, path: null, query: null };
  throw new ComponentError("@target-uri", `request-target ${JSON.stringify(t)} is not in a form RFC 9112 allows`);
}

// RFC 9110 section 4.2.3: the host is case-insensitive and the default port
// for the scheme is left out.
export function normaliseAuthority(authority: string, scheme: string): string {
  if (authority.includes("@")) throw new ComponentError("@authority", "the authority contains userinfo");
  if (authority === "") throw new ComponentError("@authority", "the authority is empty");
  const m = /^(\[[^\]]*\]|[^:]*)(?::(\d*))?$/.exec(authority);
  if (!m) throw new ComponentError("@authority", `cannot read authority ${JSON.stringify(authority)}`);
  const hostPart = (m[1] ?? "").toLowerCase();
  const port = m[2];
  const dflt = scheme === "https" ? "443" : scheme === "http" ? "80" : undefined;
  // "Equal to the default port" is numeric: 0443 is 443.
  if (port === undefined || port === "" || (dflt !== undefined && Number(port) === Number(dflt))) return hostPart;
  return `${hostPart}:${port}`;
}

function derived(label: string, name: string, params: Params, msg: Message, ctx: Context): string {
  if (!DERIVED.has(name)) throw new ComponentError(label, "unknown derived component");
  for (const k of ["sf", "key", "bs", "tr"]) {
    if (params.has(k)) throw new ComponentError(label, `parameter "${k}" does not apply to a derived component`);
  }
  if (name !== "@query-param" && params.has("name")) throw new ComponentError(label, `parameter "name" only applies to @query-param`);

  if (name === "@status") {
    if (msg.kind !== "response") throw new ComponentError(label, "@status is only defined for a response");
    return String(msg.status).padStart(3, "0");
  }
  if (msg.kind !== "request") {
    throw new ComponentError(label, `${name} is defined for requests; on a response it needs ;req`);
  }
  if (!REQUEST_ONLY.has(name)) throw new ComponentError(label, "unknown derived component");

  const value = (): string => {
    switch (name) {
      case "@method":
        return msg.method;
      case "@request-target":
        return msg.target;
    }
    const t = targetOf(msg, ctx.scheme);
    switch (name) {
      case "@scheme":
        return t.scheme;
      case "@authority":
        return t.authority;
      case "@target-uri":
        if (t.form === "asterisk") return `${t.scheme}://${t.rawAuthority}`;
        if (t.form === "authority") return t.rawAuthority;
        return `${t.scheme}://${t.rawAuthority}${t.path ?? ""}${t.query === null ? "" : "?" + t.query}`;
      case "@path":
        if (t.path === null) throw new ComponentError(label, `a request in ${t.form} form has no path`);
        return t.path === "" ? "/" : t.path;
      case "@query":
        if (t.form === "authority" || t.form === "asterisk") throw new ComponentError(label, `a request in ${t.form} form has no query`);
        return "?" + (t.query ?? "");
      case "@query-param": {
        const want = params.get("name");
        if (!want) throw new ComponentError(label, `@query-param needs a "name" parameter`);
        if (want.type !== "string") throw new ComponentError(label, `parameter "name" must be a String`);
        const all = parseQueryParams(t.query ?? "").filter((p) => p.name === want.value);
        if (all.length === 0) throw new ComponentError(label, "the query has no parameter with this name");
        if (all.length > 1) {
          throw new ComponentError(label, `the query has ${all.length} parameters with this name; section 2.2.8 forbids covering it`);
        }
        return all[0]?.value ?? "";
      }
    }
    throw new ComponentError(label, "unknown derived component");
  };

  const v = value();
  // Section 2.2: derived values are printable characters and spaces, with no
  // leading or trailing whitespace.
  if (/[^\x20-\x7e]/.test(v)) throw new ComponentError(label, "the value has characters outside printable ASCII");
  return v;
}
