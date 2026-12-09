#!/bin/sh
# Rebuilds the signed examples the README uses, with the CLI itself and the
# Ed25519 example key of RFC 9421 (B.1.4). Run from this directory after
# `npm run build`. bot.http and directory.json are copied from the Web Bot
# Auth draft (E.2.1 and section 5.5.1) and are not rebuilt.
set -eu
cli="node ../../dist/bin.js"
key=client-1=../rfc9421/test-key-ed25519.pem
at=2026-12-01T10:00:00Z

$cli sign --key $key --alg ed25519 --digest sha-256 --created $at --expires 300 \
  --components @method,@authority,@path,@query,content-type,content-digest \
  unsigned.http > payment.http

# Signed without the content, then the body is changed (same length).
$cli sign --key $key --alg ed25519 --digest sha-256 --created $at --expires 300 \
  --components @method,@authority,@path unsigned.http |
  sed 's/{"amount": 100, "to": "alice"}/{"amount": 900, "to": "mallo"}/' > body-swapped.http

# An HMAC keyed with the bytes of the client's public key, with alg saying so.
$cli sign --secret "client-1=$(base64 < client-1.pub.pem | tr -d '\n')" --alg hmac-sha256 --include-alg \
  --digest sha-256 --created $at --expires 300 \
  --components @method,@authority,@path,@query,content-type,content-digest \
  unsigned.http > alg-confusion.http
