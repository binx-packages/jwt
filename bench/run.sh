#!/bin/sh
# Microseconds to make and to check a token, with BinX, golang-jwt (Go) and
# jsonwebtoken (Rust): three runs each, taking turns, the best of each kept.
# Needs Go, Rust, openssl and python3.
set -eu
cd "$(dirname "$0")"

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$dir/rsa.pem" 2>/dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/ec.pem"
openssl genpkey -algorithm ED25519 -out "$dir/ed.pem"
for k in rsa ec ed; do openssl pkey -in "$dir/$k.pem" -pubout -out "$dir/$k-public.pem"; done

binx build bench.bx -o "$dir/binx"
binx build --unchecked bench.bx -o "$dir/tuned"
(cd go && go build -o "$dir/go" .)
(cd rust && cargo build --release --quiet --target-dir "$dir/target")

for turn in 1 2 3; do
  "$dir/binx" >> "$dir/binx.txt"
  "$dir/tuned" >> "$dir/tuned.txt"
  "$dir/go" >> "$dir/go.txt"
  "$dir/target/release/jwtbench" "$dir" >> "$dir/rust.txt"
done

python3 - "$dir" <<'P'
import sys
best = {}
names = []
for who in ("binx", "tuned", "go", "rust"):
    for line in open(f"{sys.argv[1]}/{who}.txt"):
        name, us = line.split()
        if name not in names:
            names.append(name)
        best[who, name] = min(float(us), best.get((who, name), 1e9))
print("| | BinX default | BinX tuned | Go | Rust |\n|---|---|---|---|---|")
for n in names:
    print(f"| {n} | " + " | ".join(f"{best[w, n]:.1f}" for w in ("binx", "tuned", "go", "rust")) + " |")
P
