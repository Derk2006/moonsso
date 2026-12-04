"""Interoperability check against pyspnego, an independent NTLM implementation.

The exchange runs in the direction that matters: pyspnego's pure-Python
acceptor takes our type 1, issues a challenge, and has to accept the type 3
this library produces. Neither side of that check is ours.

Requires `pip install pyspnego`. The acceptor needs a credential store; this
script writes one to a temporary file and points NTLM_USER_FILE at it, so no
password file is committed.

Run from the repository root after `moon build --target js`.
"""

import base64
import os
import struct
import subprocess
import sys
import tempfile

DOMAIN = "Domain"
USER = "User"
PASSWORD = "Password"
CLIENT_CHALLENGE = "bbbbbbbbbbbbbbbb"
WORKSTATION = "WS01"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JS = os.path.join(ROOT, "_build", "js", "debug", "build", "cmd", "moonsso", "moonsso.js")


def configure_credentials():
    handle, path = tempfile.mkstemp(suffix=".ntlm")
    with os.fdopen(handle, "w") as store:
        store.write(f"{DOMAIN}:{USER}:{PASSWORD}\n")
    os.environ["NTLM_USER_FILE"] = path
    return path


def run(*args):
    out = subprocess.run(
        ["node", JS, *args], capture_output=True, text=True, cwd=ROOT, check=True
    )
    return out.stdout


def field(wire, at):
    length, _alloc, offset = struct.unpack("<HHI", wire[at : at + 8])
    return length, offset


def strip_eol(info):
    at = 0
    while at + 4 <= len(info):
        aid, alen = struct.unpack("<HH", info[at : at + 4])
        if aid == 0:
            return info[:at]
        at += 4 + alen
    return info


def av_value(info, wanted, start=0):
    """The value of one AV pair, or None. Walks by the pair lengths."""
    at = start
    while at + 4 <= len(info):
        aid, alen = struct.unpack("<HH", info[at : at + 4])
        if aid == 0:
            return None
        if aid == wanted and at + 4 + alen <= len(info):
            return info[at + 4 : at + 4 + alen]
        at += 4 + alen
    return None


def blob_of(type3):
    nt_len, _alloc, nt_off = struct.unpack("<HHI", type3[20:28])
    return type3[nt_off + 16 : nt_off + nt_len]


def main():
    if not os.path.exists(JS):
        raise SystemExit("build the js target first: " + JS)

    import spnego
    from spnego.exceptions import SpnegoError

    store = configure_credentials()
    try:
        type1 = base64.b64decode(run("type1").strip())
        print("type1 bytes      :", len(type1))

        cred = spnego.Password(DOMAIN + "\\" + USER, PASSWORD)
        ctx = spnego.server(
            protocol="ntlm",
            credentials=cred,
            options=spnego.NegotiateOptions.use_ntlm,
        )
        type2 = ctx.step(type1)
        print("type2 bytes      :", len(type2))
        if struct.unpack("<I", type2[8:12])[0] != 2:
            raise SystemExit("pyspnego did not answer with a challenge")

        name_len, name_off = field(type2, 12)
        info_len, info_off = field(type2, 40)
        challenge = type2[24:32]
        target_name = type2[name_off : name_off + name_len]
        info = type2[info_off : info_off + info_len]
        print("server challenge :", challenge.hex())
        print("target name      :", target_name.decode("utf-16-le", "replace"))
        print("av pairs         :", len(info), "bytes")

        target_info = strip_eol(info)
        out = run(
            "respond",
            "--user", USER,
            "--domain", DOMAIN,
            "--password", PASSWORD,
            "--challenge", challenge.hex(),
            "--client-challenge", CLIENT_CHALLENGE,
            "--target-info", target_info.hex(),
            "--workstation", WORKSTATION,
        )
        line = [l for l in out.splitlines() if l.startswith("type3 (base64):")]
        if not line:
            raise SystemExit("the CLI printed no type 3:\n" + out)
        type3 = base64.b64decode(line[0].split(":", 1)[1].strip())
        print("type3 bytes      :", len(type3))

        # MS-NLMP 3.1.5.2.1: the blob's Time is the challenge's timestamp.
        # A blob that says 1970 while the challenge says now is what a Windows
        # server rejects even when the password is right.
        server_time = av_value(info, 7)
        blob = blob_of(type3)
        blob_time = struct.unpack("<Q", blob[8:16])[0]
        if server_time is not None:
            expected_time = struct.unpack("<Q", server_time)[0]
            if blob_time != expected_time:
                raise SystemExit(
                    "blob timestamp %d does not echo the challenge's %d"
                    % (blob_time, expected_time)
                )
        print("blob timestamp   :", blob_time, "(echoes the challenge)")

        ctx.step(type3)
        print("acceptor         :", "accepted" if ctx.complete else "incomplete")
        if not ctx.complete:
            raise SystemExit("pyspnego did not complete the exchange")

        # The reverse direction: pyspnego issues the challenge and our HTTP
        # client answers it. Its challenge carries MsvAvTimestamp, so the
        # client has to sign; pyspnego then has to complete on that answer.
        ctx2 = spnego.server(
            protocol="ntlm",
            credentials=cred,
            options=spnego.NegotiateOptions.use_ntlm,
        )
        type2b = ctx2.step(type1)
        www = "Negotiate " + base64.b64encode(type2b).decode()
        out2 = run(
            "answer",
            "--user", USER,
            "--domain", DOMAIN,
            "--password", PASSWORD,
            "--www", www,
            "--client-challenge", CLIENT_CHALLENGE,
            "--bare",
        )
        line2 = [l for l in out2.splitlines() if l.startswith("authorization :")]
        if not line2:
            raise SystemExit("the CLI printed no Authorization value:\n" + out2)
        if "MIC" not in out2:
            raise SystemExit("the answer was not signed:\n" + out2)
        auth = line2[0].split(":", 1)[1].strip()
        signed = base64.b64decode(auth.split(" ", 1)[1])
        signed_blob = blob_of(signed)
        # The blob is a 28-byte header (resp type, timestamp, client
        # challenge, reserved) followed by the AV pairs.
        claimed = av_value(signed_blob, 6, 28)
        if claimed is None or not (struct.unpack("<I", claimed)[0] & 0x2):
            raise SystemExit("the blob does not claim the MIC it carries")
        print("blob MIC flag    : present")
        ctx2.step(signed)
        print("signed answer    :", "accepted" if ctx2.complete else "incomplete")
        if not ctx2.complete:
            raise SystemExit("pyspnego did not accept the signed answer")

        # The mechListMIC direction. `negotiate --mechlist-mic` runs a session
        # where the server asks for the mechanism list to be signed, and prints
        # everything that went over the wire. The values are recomputed here
        # with pyspnego's own SIGNKEY and MAC, from the password alone, so the
        # check does not reuse a single line of this project's code.
        from spnego._ntlm_raw.crypto import (
            hmac_md5,
            ntowfv1,
            ntowfv2,
            rc4init,
            signkey,
        )
        from spnego._ntlm_raw.security import sign
        from spnego._spnego import pack_mech_type_list, unpack_token

        out3 = run("negotiate", "--mechlist-mic")
        auths = [
            line.split("Negotiate", 1)[1].strip()
            for line in out3.splitlines()
            if line.startswith("Authorization: Negotiate ")
        ]
        wwws = [
            line.split("Negotiate", 1)[1].strip()
            for line in out3.splitlines()
            if line.startswith("WWW-Authenticate: Negotiate ")
        ]
        if len(auths) != 2 or len(wwws) != 2:
            raise SystemExit("unexpected negotiate output:\n" + out3)

        init = unpack_token(base64.b64decode(auths[0]))
        challenge_targ = unpack_token(base64.b64decode(wwws[0]))
        answer_targ = unpack_token(base64.b64decode(auths[1]))
        final_targ = unpack_token(base64.b64decode(wwws[1]))

        type3b = answer_targ.response_token
        nt_len, nt_off = field(type3b, 20)
        nt_response = type3b[nt_off : nt_off + nt_len]
        session_key = hmac_md5(
            ntowfv2(USER, ntowfv1(PASSWORD), DOMAIN), nt_response[:16]
        )
        flags = struct.unpack("<I", type3b[60:64])[0]
        mech_list = pack_mech_type_list(["1.3.6.1.4.1.311.2.2.10"])

        expected_client = sign(
            flags,
            rc4init(signkey(flags, session_key, "initiate")),
            signkey(flags, session_key, "initiate"),
            0,
            mech_list,
        )
        expected_server = sign(
            flags,
            rc4init(signkey(flags, session_key, "accept")),
            signkey(flags, session_key, "accept"),
            0,
            mech_list,
        )
        if not challenge_targ.neg_state or challenge_targ.neg_state != 3:
            raise SystemExit("the challenge did not ask for a mechListMIC")
        print("mechListMIC      :", "matches pyspnego"
              if answer_targ.mech_list_mic == expected_client else "MISMATCH")
        print("acceptor MIC     :", "matches pyspnego"
              if final_targ.mech_list_mic == expected_server else "MISMATCH")
        if answer_targ.mech_list_mic != expected_client:
            raise SystemExit("the client mechListMIC does not recompute")
        if final_targ.mech_list_mic != expected_server:
            raise SystemExit("the acceptor mechListMIC does not recompute")
    except SpnegoError as err:
        raise SystemExit("pyspnego rejected the exchange: " + str(err))
    finally:
        os.unlink(store)

    print("result           : ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
