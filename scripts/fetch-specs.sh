#!/bin/sh
# Fetches the documents the test vectors are extracted from and checks that
# they are the copies the line ranges in scripts/extract-vectors.ts refer to.
set -eu
dest=${1:-testdata/specs}
mkdir -p "$dest"
fetch() {
  curl -sSfL -o "$dest/$1" "$2"
  echo "$3  $dest/$1" | sha256sum -c -
}
fetch rfc9421.txt https://www.rfc-editor.org/rfc/rfc9421.txt \
  612655786bf4293bfc486e4177571467fbb3de6e6f0eea90cb74c346a34fdf3c
fetch draft-ietf-webbotauth-httpsig-protocol-01.txt \
  https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.txt \
  28d85996810063563cd3fd65611275b2b118d7dbc68d380bc51c24b180ba1193
