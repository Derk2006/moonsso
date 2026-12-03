# moonsso

NTLMv2 for MoonBit: challenge-response authentication against Windows
domains, written in MoonBit with no FFI and no dependencies outside the
standard library.

NTLM is the authentication scheme a lot of intranets still speak. A server
that wants MoonBit on the inside of such a network has to answer a type 2
challenge, and until now there was nothing in the ecosystem that could.

## What it does

- `nt_hash`, `ntlmv2_hash` — the two one-way functions the protocol is built
  from, MD4 and HMAC-MD5 respectively.
- `make_blob`, `ntlmv2_response`, `lmv2_response`, `session_base_key` — the
  client side of the exchange.
- `parse_type2`, `encode_type2`, `parse_type3`, `encode_type3` — the wire
  format, with security buffers bounds-checked.
- `verify_response` — the server side: recompute the proof over the blob the
  client sent and compare.
- `moonsso` CLI — describe a challenge, build an answer, check one.

## What it does not do

- **NTLMv1 and LM.** Both are weaker than the protocol that replaced them and
  every server that matters negotiates v2. Refusing them is a feature.
- **Kerberos.** Planned, not present. `src/crypto` already carries the RC4 and
  HMAC-MD5 that RC4-HMAC needs, which is why it is laid out this way.
- **SPNEGO wrapping.** A raw NTLM token is what goes in the header today; the
  ASN.1 wrapper is a later step.
- **Message signing and sealing.** RC4 is implemented because the protocol
  uses it, not because it should be used for anything new.
- **Transport security.** NTLM authenticates a client to a server. It does not
  encrypt the channel and does not replace TLS.

## Install

```sh
moon add Derk2006/moonsso
```

Then import the module root:

```moonbit
// moon.pkg
import {
  "Derk2006/moonsso" @moonsso,
}

// or, to pull in only the wire format:
//   "Derk2006/moonsso/src/ntlm" @ntlm
```

## CLI

Describe a challenge received in `WWW-Authenticate`:

```sh
moonsso type2 "TlRMTVNTUAACAAAADAAMADAAAAABgoggASNFZ4mrze8..."
```

```
message  : challenge (2)
flags    : 0x20888201  UNICODE NTLM ALWAYS_SIGN EXTENDED_SESSION_SECURITY TARGET_INFO 128
challenge: 0123456789abcdef
target   : DOMAIN
av pairs : 32 bytes
target info (hex): 02000c0044004f004d00410049004e0001000c005300450052005600450052
```

Build an answer:

```sh
moonsso respond --user User --domain Domain --password Password \
    --challenge 0123456789abcdef --client-challenge aaaaaaaaaaaaaaaa \
    --target-info 02000c0044004f004d00410049004e0001000c005300450052005600450052
```

```
ntlmv2 response: 59794363584165df50b9e420f52f23560101000000000000000000...
type3 (base64):TlRMTVNTUAADAAAAGAAYAFQAAABPAE8AbAAAAAwADABAAAAACAAI...
```

Check one that arrived from a client:

```sh
moonsso verify --user User --domain Domain --password Password \
    --challenge 0123456789abcdef --type3 "TlRMTVNTUAADAAAA..."
```

## Library

```moonbit
let challenge = @moonsso.token_from_header(header_value)
let msg = @moonsso.parse_type2(challenge)
let blob = @moonsso.make_blob(0UL, client_challenge, msg.av_pairs())
let response = @moonsso.ntlmv2_response("User", "Domain", "Password", msg.server_challenge(), blob)
let type3 = @moonsso.encode_type3("User", "Domain", "WS01", lmv2, response, b"", flags)
```

## Verification

Tests are known-answer tests wherever a specification provides them:

| Source | Covers |
|---|---|
| RFC 1320 | MD4, 7 vectors |
| RFC 1321 | MD5, 7 vectors |
| RFC 2202 | HMAC-MD5, 4 vectors |
| RC4 reference vectors | keystream, 3 vectors |
| MS-NLMP 4.2.2 | NT hash, NTLMv2 hash, LMv2 response |

The wire format is additionally checked by replaying a type 3 message
produced by a different implementation (`node-ntlm-client`) through
`parse_type3` and `verify_response`. That fixture is the only byte string in
the test suite this project did not produce itself, which is what makes it
worth keeping.

```sh
moon test
```

## Status

0.1.1, December 2026. The client response and the server check work; the
Kerberos half is the next milestone.

## License

Apache-2.0.
