#!/bin/sh
# Fetches the httpwg structured-field-tests corpus at a pinned commit into
# testdata/sft. Fetching by commit hash is what makes the pin hold: git checks
# the hash of what it receives.
set -eu
SHA=d2631437ac370a3a231be9f1d71aa8bfbf91a007
dest=${1:-testdata/sft}
rm -rf "$dest"
mkdir -p "$dest"
cd "$dest"
git init -q
git fetch -q --depth 1 https://github.com/httpwg/structured-field-tests.git "$SHA"
git checkout -q FETCH_HEAD
test "$(git rev-parse HEAD)" = "$SHA"
echo "structured-field-tests at $SHA"
