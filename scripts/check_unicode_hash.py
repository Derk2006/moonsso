"""Check the Unicode uppercase step of the NTLMv2 hash.

MS-NLMP 3.1.5.1.3 hashes `Uppercase(User) + UserDom`, where "uppercase" is the
one-code-point simple mapping. This script recomputes the response with a
from-scratch MD4 and that mapping, then compares it with what the CLI printed.
The point is that the reference does not call into the library: a client that
uses ASCII-only uppercase (or Python's full case conversion) disagrees here.

Usage:
    moon build --target js
    python3 scripts/check_unicode_hash.py
"""

import hashlib
import hmac
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_ntlmv2 import md4  # noqa: E402  (path is set up above)

JS = "_build/js/debug/build/cmd/moonsso/moonsso.js"
CALLER = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CHALLENGE = bytes.fromhex("0123456789abcdef")
DOMAIN = "Domain"
PASSWORD = "Password"

USERS = [
    ("User", "USER"),
    ("josé", "JOSÉ"),
    ("JOSÉ", "JOSÉ"),
    ("straße", "STRAßE"),
    ("ışık", "IŞIK"),
    ("σίσυφος", "ΣΊΣΥΦΟΣ"),
    ("😀", "😀"),
]


def simple_upper(text):
    """One code point in, one code point out, as Windows applies it."""
    out = []
    for char in text:
        mapped = char.upper()
        out.append(mapped if len(mapped) == 1 else char)
    return "".join(out)


def nt_hash(password):
    return md4(password.encode("utf-16-le"))


def v2_hash(user, domain, password):
    material = (simple_upper(user) + domain).encode("utf-16-le")
    return hmac.new(nt_hash(password), material, hashlib.md5).digest()


def response(user):
    completed = subprocess.run(
        [
            "node",
            JS,
            "respond",
            "--user", user,
            "--domain", DOMAIN,
            "--password", PASSWORD,
            "--challenge", CHALLENGE.hex(),
            "--client-challenge", "bbbbbbbbbbbbbbbb",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=CALLER,
        check=True,
    )
    line = [
        item for item in completed.stdout.splitlines()
        if item.startswith("ntlmv2 response: ")
    ]
    if not line:
        raise SystemExit("the CLI printed no response:\n" + completed.stdout)
    return bytes.fromhex(line[0].split(": ", 1)[1])


def main():
    if not os.path.exists(os.path.join(CALLER, JS)):
        raise SystemExit("build the js target first: " + JS)

    seen = {}
    for user, expected_upper in USERS:
        raw = response(user)
        proof, blob = raw[:16], raw[16:]
        expected = hmac.new(
            v2_hash(user, DOMAIN, PASSWORD), CHALLENGE + blob, hashlib.md5
        ).digest()
        if proof != expected:
            raise SystemExit(
                "hash mismatch for %r (uppercase %r): %s != %s"
                % (user, simple_upper(user), proof.hex(), expected.hex())
            )
        if simple_upper(user) != expected_upper:
            raise SystemExit(
                "reference uppercase for %r is %r, not %r"
                % (user, simple_upper(user), expected_upper)
            )
        seen[user] = proof.hex()
        print("%-10r -> %-10r %s" % (user, simple_upper(user), proof.hex()))

    # The two spellings are the same identity; a full case conversion would
    # turn ß into SS and disagree with Windows.
    if seen["josé"] != seen["JOSÉ"]:
        raise SystemExit("mixed-case and uppercase spellings disagree")
    if v2_hash("straße", DOMAIN, PASSWORD) == v2_hash("STRASSE", DOMAIN, PASSWORD):
        raise SystemExit("the simple mapping folded ß into SS")
    print("result : ok")


if __name__ == "__main__":
    main()
