#!/bin/sh
# Builds the browser owner verifier in a pinned image, so that every host gives the same bytes:
# the image fixes the operating system, the processor architecture and the tools, and
# scripts/build-browser-owner-verifier.sh maps the paths of the build out of the Wasm.
# Without an argument it compares the build with the committed verifier and its hash pins.
# With --update it writes them. It needs Docker; a host of another architecture runs the image
# under emulation, which takes longer and gives the same bytes.
set -eu

IMAGE=rust:1.98-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e

cd "$(dirname "$0")/.."
# The sources go into the Wasm as the checkout holds them: a checkout that Git converted to CRLF
# line endings builds other bytes, and its hash pins do not compare. A new clone is LF by
# .gitattributes; a checkout from before that file can still hold CRLF. Outside a Git checkout
# there is nothing to ask.
if git rev-parse --is-inside-work-tree >/dev/null 2>&1 &&
  [ -n "$(git ls-files --eol crates contracts Cargo.lock scripts npm/stellar | grep -E 'w/(crlf|mixed)' | head -n 1)" ]; then
  echo "$0: this checkout has CRLF line endings, which change the verifier's bytes." >&2
  echo "Clone the repository again and run the script there." >&2
  exit 1
fi
# Git Bash on Windows rewrites arguments that look like paths: the folder goes to Docker as
# Windows names it, and the paths inside the image stay as written.
root=$(pwd -W 2>/dev/null || pwd)
export MSYS_NO_PATHCONV=1
docker run --rm --platform linux/amd64 -v "$root:/build" -w /build \
  -e CARGO_TARGET_DIR=/tmp/browser-owner-verifier "$IMAGE" sh -euc '
    rustup toolchain install 1.98.0 --no-self-update --profile minimal --target wasm32-unknown-unknown >/dev/null
    rustc +1.98.0 --version --verbose
    sh scripts/build-browser-owner-verifier.sh "$@"' sh ${1:+"$1"}
