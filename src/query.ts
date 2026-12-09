// @query-param (RFC 9421 section 2.2.8): the query is parsed as
// application/x-www-form-urlencoded (WHATWG URL Standard, section 5.1), and
// each name and value is percent-encoded again so that the result is ASCII
// with no newlines.
//
// The RFC says to use the URL Standard's serializer, which writes a space as
// "+". Its own example (bar=with+plus+whitespace becoming
// with%20plus%20whitespace) writes "%20", and so do the implementations this
// project was compared with; docs/adr/0002-query-param-spaces.md has the
// reasoning. Spaces are written as "%20" here.

export interface QueryParam {
  name: string; // encoded
  value: string; // encoded
}

export function parseQueryParams(query: string): QueryParam[] {
  const out: QueryParam[] = [];
  for (const seq of query.split("&")) {
    if (seq === "") continue;
    const eq = seq.indexOf("=");
    const rawName = eq < 0 ? seq : seq.slice(0, eq);
    const rawValue = eq < 0 ? "" : seq.slice(eq + 1);
    out.push({ name: encode(decode(rawName)), value: encode(decode(rawValue)) });
  }
  return out;
}

// "+" becomes a space, then percent-decoding on bytes (a "%" not followed by
// two hex digits stays as it is), then UTF-8 decoding with replacement.
function decode(s: string): Uint8Array {
  const src = Buffer.from(s.replace(/\+/g, " "), "latin1");
  const out: number[] = [];
  for (let i = 0; i < src.length; i++) {
    const b = src[i] ?? 0;
    if (b === 0x25 && i + 2 < src.length && isHex(src[i + 1]) && isHex(src[i + 2])) {
      out.push(Number.parseInt(String.fromCharCode(src[i + 1] ?? 0, src[i + 2] ?? 0), 16));
      i += 2;
    } else {
      out.push(b);
    }
  }
  // The URL Standard decodes the bytes as UTF-8 without BOM, with
  // replacement, then encodes the string as UTF-8 again.
  const str = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true }).decode(new Uint8Array(out));
  return new TextEncoder().encode(str);
}

function isHex(b: number | undefined): boolean {
  return b !== undefined && ((b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66));
}

// The application/x-www-form-urlencoded percent-encode set leaves only ASCII
// alphanumerics and * - . _ unencoded.
function encode(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) {
    const keep =
      (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || b === 0x2a || b === 0x2d || b === 0x2e || b === 0x5f;
    out += keep ? String.fromCharCode(b) : "%" + b.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}
