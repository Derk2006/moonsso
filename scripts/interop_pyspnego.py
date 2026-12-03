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
        ctx2.step(base64.b64decode(auth.split(" ", 1)[1]))
        print("signed answer    :", "accepted" if ctx2.complete else "incomplete")
        if not ctx2.complete:
            raise SystemExit("pyspnego did not accept the signed answer")
    except SpnegoError as err:
        raise SystemExit("pyspnego rejected the exchange: " + str(err))
    finally:
        os.unlink(store)

    print("result           : ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
