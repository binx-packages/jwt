#!/bin/sh
# Tokens, signed messages and encrypted ones exchanged both ways with
# github.com/golang-jwt/jwt v5 and go-jose v4, on random claims and payloads:
#
#   interop/run.sh [how many of each, 1000]
#
# Needs Go. Nothing is left behind.
set -eu
cd "$(dirname "$0")"

dir=$(mktemp -d)
trap 'rm -f "$dir/keys.json" "$dir/go.jsonl" "$dir/binx.jsonl" "$dir/interop" "$dir/tool"; rmdir "$dir"' EXIT

go build -o "$dir/interop" .
"$dir/interop" make "${1:-1000}" "$dir"
binx build tool.bx -o "$dir/tool"
"$dir/tool" "$dir"
"$dir/interop" check "$dir"
