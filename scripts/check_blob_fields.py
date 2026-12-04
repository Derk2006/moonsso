"""Check the two fields MS-NLMP requires in a signed NTLMv2 answer.

Run on the output of `moonsso negotiate --mic`:

    python3 scripts/check_blob_fields.py /tmp/mic.txt

The client has to use the challenge's MsvAvTimestamp as the blob's Time
(3.1.5.2.1), and has to set MsvAvFlags bit 0x2 so that the acceptor knows a
MIC is present (3.2.5.1.2). Neither is visible in the printed MIC, and an
answer that gets them wrong still verifies against this library's own server —
which is exactly why the check is separate and runs in CI.
"""

import base64
import struct
import sys

EXPECTED_FLAGS = 0x00888211


def av_pairs(info):
    """Walk a target-info buffer, returning {id: value}."""
    pairs = {}
    at = 0
    while at + 4 <= len(info):
        aid, alen = struct.unpack("<HH", info[at : at + 4])
        if aid == 0:
            break
        pairs[aid] = info[at + 4 : at + 4 + alen]
        at += 4 + alen
    return pairs


def main(path):
    text = open(path, encoding="utf-8").read()
    auths = [
        line.split("Negotiate ", 1)[1]
        for line in text.splitlines()
        if line.startswith("Authorization: Negotiate ")
    ]
    wwws = [
        line.split("Negotiate ", 1)[1]
        for line in text.splitlines()
        if line.startswith("WWW-Authenticate: Negotiate ")
    ]
    if not auths or not wwws:
        raise SystemExit("no Negotiate headers in " + path)

    type3 = base64.b64decode(auths[-1])
    type3 = type3[type3.find(b"NTLMSSP") :]
    if struct.unpack("<I", type3[8:12])[0] != 3:
        raise SystemExit("the last Authorization is not an authenticate message")

    flags = struct.unpack("<I", type3[60:64])[0]
    if flags != EXPECTED_FLAGS:
        raise SystemExit("flags %#010x, expected %#010x" % (flags, EXPECTED_FLAGS))

    nt_len, _alloc, nt_off = struct.unpack("<HHI", type3[20:28])
    nt_response = type3[nt_off : nt_off + nt_len]
    blob = nt_response[16:]
    pairs = av_pairs(blob[28:])

    if pairs.get(6) != b"\x02\x00\x00\x00":
        raise SystemExit("MsvAvFlags is %r, expected 2" % (pairs.get(6),))

    challenge = base64.b64decode(wwws[0])
    challenge = challenge[challenge.find(b"NTLMSSP") :]
    name_len, _, name_off = struct.unpack("<HHI", challenge[12:20])
    info_len, _, info_off = struct.unpack("<HHI", challenge[40:48])
    challenge_pairs = av_pairs(challenge[info_off : info_off + info_len])
    server_time = challenge_pairs.get(7)
    blob_time = blob[8:16]
    if server_time is not None and blob_time != server_time:
        raise SystemExit(
            "blob time %s, challenge time %s"
            % (blob_time.hex(), server_time.hex())
        )

    print("flags          : %#010x" % flags)
    print("MsvAvFlags     : 0x%08x" % struct.unpack("<I", pairs[6])[0])
    print("blob timestamp : %s" % blob_time.hex())
    print("result         : ok")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_blob_fields.py <negotiate output>")
    main(sys.argv[1])
