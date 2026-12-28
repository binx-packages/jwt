#!/usr/bin/env python3
"""Makes tests/data/rfc.json and tests/data/wycheproof.json.

    python3 -I tools/make_testdata.py <folder>

The folder holds rfc7515.txt, rfc7517.txt, rfc7520.txt, rfc7638.txt,
rfc7797.txt and rfc8037.txt from https://www.rfc-editor.org, and
json_web_signature_test.json, json_web_key_test.json and
json_web_encryption_test.json from Project Wycheproof's testvectors_v1.

An RFC breaks long values over lines: here they're whole again.
"""
import json
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests/data")
PAGE = re.compile(r"\n+[^\n]*\[Page \d+\]\n\f?\n*(RFC \d+ [^\n]*\n)?\n*")
RESULT = {"valid": True, "invalid": False}


def objects(text):
    """Every JSON object whose first line starts with a brace."""
    for start in re.finditer(r"^ +(?=\{)", text, re.M):
        depth, i = 0, start.end()
        while i < len(text) and i < start.end() + 20000:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
            if depth == 0:
                break
        joined = re.sub(r"\n+ *", "", text[start.end():i])
        try:
            yield json.loads(joined)
        except ValueError:
            pass


def compacts(text):
    """Every compact message: lines of base64url and dots."""
    for block in re.split(r"\n\s*\n", text):
        lines = [line.strip() for line in block.split("\n")]
        joined = "".join(lines)
        if re.fullmatch(r"eyJ[\w-]+\.[\w-]*\.[\w-]*", joined):
            yield joined


def rfc(folder, number):
    text = open(os.path.join(folder, f"rfc{number}.txt"), encoding="utf-8").read()
    text = PAGE.sub("\n", text)
    found = {"keys": [], "json": [], "compact": []}
    for o in objects(text):
        if "kty" in o:
            place = "keys"
        elif "keys" in o:
            found["keys"] += [k for k in o["keys"] if k not in found["keys"]]
            continue
        elif "signature" in o or "signatures" in o:
            place = "json"
        else:
            continue
        if o not in found[place]:
            found[place].append(o)
    found["compact"] = list(dict.fromkeys(compacts(text)))
    return found


def wycheproof(folder, name, message):
    data = json.load(open(os.path.join(folder, name), encoding="utf-8"))
    groups = []
    for g in data["testGroups"]:
        key = g.get("private") or g.get("public")
        tests = [[t["tcId"], RESULT[t["result"]], t["comment"], t[message]] for t in g["tests"]]
        if not key:
            continue
        # Only what can be read here: AES-256-GCM, with a secret.
        if message == "jwe" and key.get("alg") not in ("A256GCMKW", "A256GCM"):
            continue
        groups.append({"key": key, "public": g.get("public"), "tests": tests})
    return groups


def write(name, value):
    with open(os.path.join(ROOT, name), "w", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=False, separators=(",", ":"))
        f.write("\n")


def main():
    folder = sys.argv[1]
    write("rfc.json", {n: rfc(folder, n) for n in ("7515", "7517", "7520", "7638", "7797", "8037")})
    write("wycheproof.json", {
        "signatures": wycheproof(folder, "json_web_signature_test.json", "jws"),
        "keys": wycheproof(folder, "json_web_key_test.json", "jws"),
        "encryption": wycheproof(folder, "json_web_encryption_test.json", "jwe"),
    })


main()
