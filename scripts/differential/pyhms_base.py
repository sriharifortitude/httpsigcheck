"""Signature bases from http-message-signatures (pyauth), for the differential.

    python pyhms_base.py OUT_DIR/cases.json OUT_DIR/pyhms.json

Reads the cases written by run.ts and writes, for each, the signature base
that HTTPMessageSigner.prepare() builds, or the error it raises. The raw
messages are split into header lines here; the library does its own
unfolding, trimming and combining, so none of that is done for it.
"""

import datetime
import importlib.metadata
import json
import sys

from http_message_signatures import HTTPMessageSigner, algorithms


class Headers:
    """Field lines in wire order, as the library's resolver expects."""

    def __init__(self, lines):
        self.lines = lines

    def items(self):
        return list(self.lines)

    def __iter__(self):
        return iter(name for name, _ in self.lines)

    def __contains__(self, name):
        return any(n.lower() == name.lower() for n, _ in self.lines)


class Request:
    def __init__(self, method, url, request_target, headers):
        self.method = method
        self.url = url
        self.request_target = request_target
        self.headers = headers


class Response:
    def __init__(self, status_code, headers, request):
        self.status_code = status_code
        self.headers = headers
        self.request = request


def header_lines(head):
    lines = []
    for raw in head:
        if raw[:1] in (" ", "\t") and lines:
            # obs-fold: hand the folded value to the library as it arrived.
            name, value = lines[-1]
            lines[-1] = (name, value + "\r\n" + raw)
            continue
        name, _, value = raw.partition(":")
        lines.append((name, value))
    return lines


def parse(text, scheme):
    head = text.split("\r\n\r\n", 1)[0].split("\r\n")
    start, fields = head[0], header_lines(head[1:])
    headers = Headers(fields)
    if start.startswith("HTTP/"):
        return Response(int(start.split(" ")[1]), headers, None)
    method, target, _ = start.split(" ")
    host = next((v.strip(" \t") for n, v in fields if n.lower() == "host"), "")
    if "://" in target:
        url = target
    elif target.startswith("/"):
        url = f"{scheme}://{host}{target}"
    else:
        url = f"{scheme}://{host}/"
    return Request(method, url, target, headers)


def main():
    cases = json.load(open(sys.argv[1], encoding="utf-8"))
    signer = HTTPMessageSigner(signature_algorithm=algorithms.ED25519)
    out = {}
    for case in cases:
        try:
            message = parse(case["message"], case["scheme"])
            if case.get("request"):
                message.request = parse(case["request"], case["scheme"])
            prepared = signer.prepare(
                message,
                key_id=case["keyid"],
                created=datetime.datetime.fromtimestamp(case["created"], tz=datetime.timezone.utc),
                include_alg=False,
                # With a Content-Digest present the library refuses to sign
                # unless told to reuse it, and refuses that flag without one.
                use_existing_digest="content-digest" in message.headers,
                covered_component_ids=case["components"],
            )
            out[case["id"]] = {"base": prepared.signature_base.decode("ascii")}
        except Exception as e:  # noqa: BLE001 - every failure is a result here
            out[case["id"]] = {"error": f"{type(e).__name__}: {e}"}
    json.dump(out, open(sys.argv[2], "w", encoding="utf-8"), indent=1)
    print(f"http-message-signatures {importlib.metadata.version('http-message-signatures')}: {len(out)} results")


if __name__ == "__main__":
    main()
