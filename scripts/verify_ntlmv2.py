"""Re-derive the NTLMv2 proof from a recorded HTTP conversation.

The point is not to trust moonsso's own verifier. This script takes the
`Authorization` header that `moonsso negotiate` printed, pulls the type 3
message out of the SPNEGO wrapper, rebuilds the client blob according to
MS-NLMP 3.3.2, and recomputes the proof with Python's `hashlib`/`hmac` plus a
from-scratch MD4 (RFC 1320). The bytes must match exactly.

Usage:
    moonsso negotiate > /tmp/negotiate.txt
    python3 scripts/verify_ntlmv2.py /tmp/negotiate.txt
"""

import base64
import hashlib
import hmac
import re
import struct
import sys

USER = "User"
DOMAIN = "Domain"
PASSWORD = "Password"
SERVER_CHALLENGE = bytes.fromhex("0123456789abcdef")


def md4(data: bytes) -> bytes:
    """RFC 1320, written out rather than borrowed."""

    def f(x, y, z):
        return (x & y) | (~x & z)

    def g(x, y, z):
        return (x & y) | (x & z) | (y & z)

    def h(x, y, z):
        return x ^ y ^ z

    def rol(v, n):
        v &= 0xFFFFFFFF
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    bit_len = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", msg[off : off + 64]))
        aa, bb, cc, dd = a, b, c, d
        for i in range(16):
            s = [3, 7, 11, 19][i % 4]
            a = rol(a + f(b, c, d) + x[i], s)
            a, b, c, d = d, a, b, c
        for i in range(16):
            k = (i % 4) * 4 + i // 4
            s = [3, 5, 9, 13][i % 4]
            a = rol(a + g(b, c, d) + x[k] + 0x5A827999, s)
            a, b, c, d = d, a, b, c
        order = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
        for i in range(16):
            s = [3, 9, 11, 15][i % 4]
            a = rol(a + h(b, c, d) + x[order[i]] + 0x6ED9EBA1, s)
            a, b, c, d = d, a, b, c
        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> bytes:
    return md4(password.encode("utf-16-le"))


def ntlmv2_hash(user: str, domain: str, password: str) -> bytes:
    material = (user.upper() + domain).encode("utf-16-le")
    return hmac.new(nt_hash(password), material, hashlib.md5).digest()


def last_authorization(text: str) -> bytes:
    values = re.findall(r"^Authorization:\s*Negotiate\s+(\S+)\s*$", text, re.M)
    if not values:
        raise SystemExit("no 'Authorization: Negotiate' header in the input")
    return base64.b64decode(values[-1])


def nt_response(token: bytes) -> bytes:
    at = token.find(b"NTLMSSP\x00")
    if at < 0:
        raise SystemExit("no NTLMSSP message inside the SPNEGO token")
    msg = token[at:]
    if msg[8] != 3:
        raise SystemExit("the last header is not a type 3 message")
    length, _, offset = struct.unpack("<HHI", msg[20:28])
    return msg[offset : offset + length]


def check_blob_layout(blob: bytes):
    """Walk the blob the way a server would, per MS-NLMP 3.3.2.

    Returns (timestamp, client_challenge, av_pairs) or raises SystemExit if the
    structure is not 28-byte header + AV pairs + EOL + Reserved4.
    """
    if len(blob) < 36:
        raise SystemExit("the blob is too short")
    if blob[0:4] != b"\x01\x01\x00\x00":
        raise SystemExit("blob does not start with RespType/HiRespType 1,1")
    if blob[24:28] != b"\x00\x00\x00\x00":
        raise SystemExit("Reserved3 is not zero")

    at = 28
    while True:
        if at + 4 > len(blob):
            raise SystemExit("the AV pair list has no end-of-list pair")
        pair_id, pair_len = struct.unpack("<HH", blob[at : at + 4])
        if pair_id == 0 and pair_len == 0:
            break
        at += 4 + pair_len
        if at > len(blob):
            raise SystemExit("an AV pair overruns the blob")

    if at + 8 != len(blob):
        raise SystemExit(
            "expected the end-of-list pair plus 4 reserved bytes after the AV "
            "pairs, got %d bytes" % (len(blob) - at)
        )
    if blob[at + 4 : at + 8] != b"\x00\x00\x00\x00":
        raise SystemExit("Reserved4 is not zero")

    return struct.unpack("<Q", blob[4:12])[0], blob[12:20], blob[28:at]


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as handle:
        text = handle.read()

    response = nt_response(last_authorization(text))
    proof, blob = response[:16], response[16:]
    timestamp, client_challenge, av_pairs = check_blob_layout(blob)

    expected = hmac.new(
        ntlmv2_hash(USER, DOMAIN, PASSWORD),
        SERVER_CHALLENGE + blob,
        hashlib.md5,
    ).digest()

    print("nt_response    :", response.hex())
    print(
        "blob layout    : 28-byte header + %d AV bytes + EOL + Reserved4"
        % len(av_pairs)
    )
    print("timestamp      :", timestamp)
    print("client_chall.  :", client_challenge.hex())
    print("recomputed     :", (expected + blob).hex())
    match = expected == proof
    print("result         :", "ok" if match else "fail")
    return 0 if match else 1


if __name__ == "__main__":
    sys.exit(main())
