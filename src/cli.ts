#!/usr/bin/env node
// httpsigcheck: verify HTTP Message Signatures (RFC 9421) in a captured
// message and report what each signature covers.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { isHttpAlgorithm, isKnownAlgorithm } from "./algorithms.ts";
import { readSignatureFields, signatureBase, BaseError } from "./base.ts";
import type { Context } from "./components.ts";
import { keyFromSecret, keysFromText, KeyError, type Key } from "./keys.ts";
import { parseMessage, MessageError, type Message, type Request } from "./message.ts";
import { formatReport } from "./report.ts";
import type { FieldType } from "./sf.ts";
import { addSignatureFields, signMessage } from "./sign.ts";
import { SEVERITIES, verifyMessage, type Keyring, type Options, type Severity } from "./verify.ts";

const USAGE = `usage:
  httpsigcheck [options] MESSAGE        verify the signatures in MESSAGE
  httpsigcheck base [options] MESSAGE   print the signature base of each signature
  httpsigcheck sign [options] MESSAGE   add a signature and print the message
  httpsigcheck version

MESSAGE is an HTTP/1.1 request or response as sent, or - for standard input.

keys:
  --key ID=FILE        key for keyid ID: PEM (public key, private key or
                       certificate) or JWK; repeatable
  --jwks FILE          JWK Set; each key answers to its kid and its thumbprint
  --secret ID=BASE64   shared secret for keyid ID; repeatable
  --alg ALG            the algorithm the keys use, when it is known out of band
  --allow ALG,...      accept only these algorithms

verifying:
  --request FILE       the request a signed response answers (for ;req)
  --scheme SCHEME      scheme the request arrived over (default https)
  --now TIME           verify as of TIME: UNIX seconds or RFC 3339
  --skew SECONDS       allowed clock difference (default 60)
  --max-age SECONDS    report signatures created longer ago than this
  --tag TAG            verify only signatures with this tag
  --require LIST       components every signature must cover, comma-separated
  --sf-type NAME=TYPE  structured type (item, list, dictionary) of a field
  --web-bot-auth       apply the Web Bot Auth rules to every signature
  --directory URL=FILE Web Bot Auth: JWK Set published at URL; repeatable
  --base               show each signature base
  --json               write the report as JSON
  --fail-on LEVEL      exit 1 if a finding is at least this severe: info, low,
                       medium, high (default high)

signing (sign):
  --label LABEL        signature label (default sig1)
  --components LIST    covered components, comma-separated, e.g.
                       @method,@authority,@path,content-digest
  --keyid ID           keyid parameter (default: the key's ID); "none" to omit
  --created TIME       creation time (default now); "none" to omit
  --expires SECONDS    expires this many seconds after created
  --nonce NONCE, --tag TAG
  --include-alg        add the alg parameter
  --digest ALG         first add Content-Digest (sha-256 or sha-512)

Exit status: 0 no finding at or above --fail-on, 1 at least one, 2 usage error
or a message or key that cannot be read.
`;

class UsageError extends Error {}

interface Io {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  readFile: (path: string) => Uint8Array;
}

const defaultIo: Io = {
  stdout: (s) => process.stdout.write(s),
  stderr: (s) => process.stderr.write(s),
  readFile: (p) => (p === "-" ? readFileSync(0) : readFileSync(p)),
};

export function version(): string {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
  return pkg.version;
}

export function run(argv: string[], io: Io = defaultIo): number {
  try {
    return main(argv, io);
  } catch (e) {
    if (e instanceof UsageError) {
      io.stderr(`httpsigcheck: ${e.message}\n\n${USAGE}`);
      return 2;
    }
    if (e instanceof MessageError || e instanceof KeyError || e instanceof BaseError) {
      io.stderr(`httpsigcheck: ${e.message}\n`);
      return 2;
    }
    throw e;
  }
}

function main(argv: string[], io: Io): number {
  let command = "verify";
  if (argv[0] === "base" || argv[0] === "sign" || argv[0] === "version") command = argv.shift() ?? "verify";
  if (command === "version") {
    io.stdout(`httpsigcheck ${version()}\n`);
    return 0;
  }
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        key: { type: "string", multiple: true },
        jwks: { type: "string", multiple: true },
        secret: { type: "string", multiple: true },
        alg: { type: "string" },
        allow: { type: "string" },
        request: { type: "string" },
        scheme: { type: "string" },
        now: { type: "string" },
        skew: { type: "string" },
        "max-age": { type: "string" },
        tag: { type: "string" },
        require: { type: "string" },
        "sf-type": { type: "string", multiple: true },
        "web-bot-auth": { type: "boolean" },
        directory: { type: "string", multiple: true },
        base: { type: "boolean" },
        json: { type: "boolean" },
        "fail-on": { type: "string" },
        label: { type: "string" },
        components: { type: "string" },
        keyid: { type: "string" },
        created: { type: "string" },
        expires: { type: "string" },
        nonce: { type: "string" },
        "include-alg": { type: "boolean" },
        digest: { type: "string" },
        help: { type: "boolean", short: "h" },
      },
    });
  } catch (e) {
    throw new UsageError((e as Error).message);
  }
  const o = parsed.values;
  if (o.help) {
    io.stdout(USAGE);
    return 0;
  }
  if (parsed.positionals.length !== 1) throw new UsageError("give one MESSAGE file");
  const file = parsed.positionals[0] ?? "-";

  const keys: Key[] = [];
  const pair = (s: string, what: string): [string, string] => {
    const eq = s.indexOf("=");
    if (eq <= 0) throw new UsageError(`${what} must be ID=VALUE, got ${JSON.stringify(s)}`);
    return [s.slice(0, eq), s.slice(eq + 1)];
  };
  for (const k of o.key ?? []) {
    const [id, path] = pair(k, "--key");
    keys.push(...keysFromText(text(io, path), id, path));
  }
  for (const path of o.jwks ?? []) keys.push(...keysFromText(text(io, path), undefined, path));
  for (const s of o.secret ?? []) {
    const [id, b64] = pair(s, "--secret");
    if (!/^[A-Za-z0-9+/_-]+=*$/.test(b64)) throw new UsageError(`--secret ${id}: not base64`);
    keys.push(keyFromSecret(id, Buffer.from(b64, b64.includes("-") || b64.includes("_") ? "base64url" : "base64"), `--secret ${id}`));
  }
  const algCheck = (a: string): string => {
    if (!isKnownAlgorithm(a)) throw new UsageError(`unknown algorithm ${a}`);
    return a;
  };

  const fieldTypes = new Map<string, FieldType>();
  for (const t of o["sf-type"] ?? []) {
    const [name, type] = pair(t, "--sf-type");
    if (type !== "item" && type !== "list" && type !== "dictionary") throw new UsageError(`--sf-type ${name}: type must be item, list or dictionary`);
    fieldTypes.set(name.toLowerCase(), type);
  }

  const message = parseMessage(io.readFile(file));
  const ctx: Context = { message };
  if (o.request !== undefined) {
    const r = parseMessage(io.readFile(o.request));
    if (r.kind !== "request") throw new UsageError("--request is not a request");
    ctx.request = r as Request;
  }
  if (o.scheme !== undefined) {
    if (!/^[a-z][a-z0-9+.-]*$/i.test(o.scheme)) throw new UsageError("--scheme is not a scheme");
    ctx.scheme = o.scheme.toLowerCase();
  }
  if (fieldTypes.size > 0) ctx.fieldTypes = fieldTypes;

  const now = o.now === undefined ? undefined : time(o.now, "--now");

  if (command === "sign") return sign(io, file, ctx, keys, o, now);
  if (command === "base") return base(io, message, ctx);

  const opt: Options = {};
  if (now !== undefined) opt.now = now;
  if (o.skew !== undefined) opt.skew = seconds(o.skew, "--skew");
  if (o["max-age"] !== undefined) opt.maxAge = seconds(o["max-age"], "--max-age");
  if (o.alg !== undefined) opt.algorithm = algCheck(o.alg);
  if (o.allow !== undefined) opt.allow = o.allow.split(",").map((a) => algCheck(a.trim()));
  if (o.tag !== undefined) opt.tag = o.tag;
  if (o.require !== undefined) opt.require = o.require.split(",").map((c) => c.trim()).filter((c) => c !== "");
  if (o["web-bot-auth"]) opt.webBotAuth = true;
  const failOn = (o["fail-on"] ?? "high") as Severity;
  if (!SEVERITIES.includes(failOn)) throw new UsageError("--fail-on must be info, low, medium or high");

  const keyring: Keyring = { keys };
  for (const d of o.directory ?? []) {
    const [url, path] = pair(d, "--directory");
    const dirKeys = keysFromText(text(io, path), undefined, path);
    keyring.directories ??= new Map();
    keyring.directories.set(url, dirKeys);
    keys.push(...dirKeys);
  }

  const report = verifyMessage(ctx, keyring, opt);
  io.stdout(o.json ? JSON.stringify(report, null, 2) + "\n" : formatReport(file === "-" ? "stdin" : file, report, o.base ?? false));
  const threshold = SEVERITIES.indexOf(failOn);
  return report.findings.some((f) => SEVERITIES.indexOf(f.severity) >= threshold) ? 1 : 0;
}

function base(io: Io, message: Message, ctx: Context): number {
  const fields = readSignatureFields(message);
  if (fields.entries.length === 0) {
    io.stderr("httpsigcheck: the message has no signature\n");
    return 1;
  }
  let status = 0;
  for (const e of fields.entries) {
    if (!e.input) {
      io.stderr(`httpsigcheck: ${e.label}: ${e.problems.join("; ")}\n`);
      status = 1;
      continue;
    }
    try {
      io.stdout(`${fields.entries.length > 1 ? `# ${e.label}\n` : ""}${signatureBase(e.input, ctx).text}\n`);
    } catch (err) {
      if (!(err instanceof BaseError)) throw err;
      io.stderr(`httpsigcheck: ${e.label}: ${err.message}\n`);
      status = 1;
    }
  }
  return status;
}

function sign(io: Io, file: string, ctx: Context, keys: Key[], o: Record<string, unknown>, now: number | undefined): number {
  if (keys.length !== 1) throw new UsageError("sign needs exactly one --key or --secret");
  const key = keys[0] as Key;
  const alg = (o.alg as string | undefined) ?? (key.kind === "ed25519" ? "ed25519" : key.kind === "secret" ? "hmac-sha256" : undefined);
  if (alg === undefined) throw new UsageError("give --alg for this key");
  if (!isHttpAlgorithm(alg)) throw new UsageError(`${alg} is not in the HTTP Signature Algorithms registry`);
  if (key.kind !== "secret" && !key.privateKey) throw new UsageError("sign needs a private key");
  const components = ((o.components as string | undefined) ?? "@method,@authority,@path,@query").split(",").map((c) => c.trim()).filter((c) => c !== "");

  let raw = io.readFile(file);
  const digest = o.digest as string | undefined;
  if (digest !== undefined) {
    if (digest !== "sha-256" && digest !== "sha-512") throw new UsageError("--digest must be sha-256 or sha-512");
    const value = createHash(digest === "sha-256" ? "sha256" : "sha512").update(ctx.message.content).digest("base64");
    raw = setHeader(raw, "Content-Digest", `${digest}=:${value}:`);
    ctx.message = parseMessage(raw);
  }

  const createdArg = o.created as string | undefined;
  const created = createdArg === "none" ? null : createdArg !== undefined ? time(createdArg, "--created") : (now ?? Math.floor(Date.now() / 1000));
  const keyidArg = o.keyid as string | undefined;
  const signed = signMessage(ctx, {
    label: (o.label as string | undefined) ?? "sig1",
    components,
    key,
    alg,
    created,
    ...(o.expires !== undefined ? { expires: (created ?? now ?? Math.floor(Date.now() / 1000)) + seconds(o.expires as string, "--expires") } : {}),
    ...(o.nonce !== undefined ? { nonce: o.nonce as string } : {}),
    ...(o.tag !== undefined ? { tag: o.tag as string } : {}),
    ...(keyidArg !== undefined ? { keyid: keyidArg === "none" ? null : keyidArg } : {}),
    includeAlg: (o["include-alg"] as boolean | undefined) ?? false,
  });
  io.stdout(Buffer.from(addSignatureFields(raw, signed)).toString("latin1"));
  return 0;
}

// Replaces the header lines named name with one line, or adds it.
function setHeader(raw: Uint8Array, name: string, value: string): Uint8Array {
  const text = Buffer.from(raw).toString("latin1");
  const end = text.search(/\r?\n\r?\n/);
  const nl = text.includes("\r\n") ? "\r\n" : "\n";
  const head = text
    .slice(0, end)
    .split(/\r?\n/)
    .filter((l) => !l.toLowerCase().startsWith(name.toLowerCase() + ":"));
  head.push(`${name}: ${value}`);
  return Buffer.from(head.join(nl) + text.slice(end), "latin1");
}

function text(io: Io, path: string): string {
  return Buffer.from(io.readFile(path)).toString("utf8");
}

function time(s: string, what: string): number {
  if (/^-?\d+$/.test(s)) return Number(s);
  const t = Date.parse(s);
  if (Number.isNaN(t) || !/^\d{4}-\d{2}-\d{2}T/.test(s)) throw new UsageError(`${what} must be UNIX seconds or an RFC 3339 time`);
  return Math.floor(t / 1000);
}

function seconds(s: string, what: string): number {
  if (!/^\d+$/.test(s)) throw new UsageError(`${what} must be a number of seconds`);
  return Number(s);
}

if (import.meta.main) process.exitCode = run(process.argv.slice(2));
