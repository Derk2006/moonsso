# MoonSSO

NTLMv2 for MoonBit: challenge-response authentication against Windows
domains, written in MoonBit with no FFI and no dependencies outside the
standard library. The package is published as `Derk2006/moonsso`.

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
- `compute_mic`, `verify_mic` — the message integrity code over the three
  messages, placed where the payload offset says it goes.
- `signing_key`, `mac`, `verify_mac`, `mech_list_mic`,
  `verify_mech_list_mic`, `acceptor_mech_list_mic`,
  `verify_acceptor_mech_list_mic` — NTLM's signature function (MS-NLMP 3.4.5)
  and the `mechListMIC` built on it, in both directions.
- `wrap_init`, `wrap_response`, `wrap_targ`, `unwrap` — the SPNEGO wrapper from
  RFC 4178, both the `NegTokenInit` a client opens with and the `NegTokenTarg`
  both sides use afterwards. `unwrap` also takes a bare NTLM message.
- `parse_neg_targ`, `wrap_final`, `NegState` — all four `NegTokenTarg`
  fields: `negState`, `supportedMech`, the response token and `mechListMIC`.
  The server's first token names NTLMSSP as RFC 4178 requires, and
  `mech_list_der` / `offered_mech_list` give the exact bytes a MIC covers.
- `Authorization` / `WWW-Authenticate` handling — several schemes in one
  header, quoted commas, case-insensitive scheme names.
- `Client` and `Server` — the whole 401 → type 1 → type 2 → type 3 → 200
  conversation, in either scheme, including the `request-mic` round when a
  server wants the mechanism list signed.
- `moonsso` CLI — describe a challenge, build an answer, check one, answer a
  real `WWW-Authenticate` value, show the negotiation, show a `mechListMIC`
  exchange.

## What it does not do

- **NTLMv1 and LM.** Both are weaker than the protocol that replaced them and
  every server that matters negotiates v2. Refusing them is a feature.
- **Full case folding in user names.** MS-NLMP uppercases the name before
  hashing, and the mapping is the simple one: `josé` and `JOSÉ` agree, while a
  character with no one-to-one uppercase stays put (`ß` is not `SS`). A peer
  that applies Python's full `str.upper()` disagrees on such names; this
  library follows Windows, because Windows is the side that checks the hash.
- **Kerberos.** Planned, not present. `src/crypto` already carries the RC4 and
  HMAC-MD5 that RC4-HMAC needs, which is why it is laid out this way.
- **Message signing and sealing.** RC4 is implemented because the protocol
  uses it, not because it should be used for anything new.
- **`mechListMIC` for mechanisms other than NTLM.** The value is computed and
  verified here — RFC 4178 leaves it to the GSS mechanism, and for NTLM that
  mechanism is the signing key derived from the exported session key, which is
  what `src/ntlm/sign.mbt` implements. A mechanism this library does not
  implement cannot produce one, and nothing is invented for it.
- **Transport security.** NTLM authenticates a client to a server. It does not
  encrypt the channel and does not replace TLS.
- **Sockets.** The HTTP layer works on header values, not on connections. What
  to do with a 401 is the caller's loop; what to put in the header is this
  library's job.
- **Replay policy.** `Server` verifies the proof, the MIC and the mechanism
  list, but it has no clock, so it does not reject a blob whose timestamp is
  outside a maximum skew. A deployment that keeps accounts must add that check
  next to the credential store.
- **Channel binding and target SPN.** The client passes through the AV pairs a
  challenge carries, but it does not add `MsvAvChannelBindings` from a TLS
  channel, and `Server` does not validate that pair or the service principal
  name it is expected to protect. A deployment that relies on Extended
  Protection must supply and check those values around this library.

## Install

```sh
moon add Derk2006/moonsso
```

Then import the module root. It re-exports the wire format, the SPNEGO
wrapper and the HTTP conversation:

```moonbit
// moon.pkg
import {
  "Derk2006/moonsso" @moonsso,
}

// or, to pull in only one layer:
//   "Derk2006/moonsso/src/ntlm" @ntlm
//   "Derk2006/moonsso/src/spnego" @spnego
//   "Derk2006/moonsso/src/http" @http
```

## HTTP

```moonbit
fn conversation() -> Bool raise {
  let challenge : Bytes = b"\x01\x23\x45\x67\x89\xab\xcd\xef"
  let client = @moonsso.Client::new("User", "Domain", "Password")
  let server = @moonsso.Server::new("User", "Domain", "Password", challenge)

  let first = client.start()                    // Authorization: Negotiate <type 1>
  let www = server.challenge_for(first)         // WWW-Authenticate: Negotiate <type 2>
  let answer = client.answer(www)               // Authorization: Negotiate <type 3>
  server.accept(answer)                         // true if the password is right
}
```

`Client::new` starts from a zero client challenge and timestamp so that a
demo is reproducible. A real connection should pass fresh values —
`Client::with_fixed_challenge(user, domain, password, eight_random_bytes,
filetime)` — because the library does not read a clock or an entropy source
(the wasm-gc backend has no entropy source in the standard library). The
parameters are not a testing-only hook; they are how randomness enters the
protocol. When the challenge carries `MsvAvTimestamp`, that value replaces the
timestamp argument: MS-NLMP 3.1.5.2.1 makes the server's time the blob's time,
and a server that sent one compares the two.

The same code with `.bare()` keeps the whole exchange on plain `NTLM`; the
default client follows whichever scheme the server used.

`moonsso negotiate` prints the exchange:

```
GET / HTTP/1.1

401 Unauthorized
WWW-Authenticate: Negotiate

GET / HTTP/1.1
Authorization: Negotiate YEAGBisGAQUFAqA2MDSgDjAMBgorBgEEAYI3AgIKoiIEIE5UTE1TU1AAAQAAABeCiAAAAAAAIAAAAAAAAAAgAAAA

401 Unauthorized
WWW-Authenticate: Negotiate oXkwd6ADCgEBoQwGCisGAQQBgjcCAgqiYgRgTlRMTVNTUAACAAAADAAMADAAAAARgoggASNFZ4mrze8AAAAAAAAAACQAJAA8AAAARABvAG0AYQBpAG4AAgAMAEQAbwBtAGEAaQBuAAEADABTAEUAUgBWAEUAUgAAAAAA

GET / HTTP/1.1
Authorization: Negotiate oYGxMIGuooGrBIGoTlRMTVNTUAADAAAAAAAAAFQAAABUAFQAVAAAAAwADABAAAAACAAIAEwAAAAAAAAAVAAAAAAAAACoAAAAEYKIAEQAbwBtAGEAaQBuAFUAcwBlAHIAOmnZuiG/HYEGKhytdhkLtgEBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAwARABvAG0AYQBpAG4AAQAMAFMARQBSAFYARQBSAAAAAAAAAAAA

200 OK
```

The second `WWW-Authenticate` is a `NegTokenTarg` with `negState`
accept-incomplete (1), `supportedMech` 1.3.6.1.4.1.311.2.2.10 and the type 2
message in `responseToken`.

## MIC

A server asks for a message integrity code by setting `MsvAvFlags` bit 1 in
the challenge, or by sending an `MsvAvTimestamp` pair. MS-NLMP 3.1.5.1.2 gives
both as signals, so `Client::answer` reads both and signs on its own; a server
that wants to check one calls `require_mic`:

```moonbit
let server = @moonsso.Server::new("User", "Domain", "Password", challenge).require_mic()
```

```sh
moonsso negotiate        # no MIC: the challenge does not ask for one
moonsso negotiate --mic  # the challenge asks, the answer carries 16 bytes
```

Signing also changes the blob, and both changes are part of the answer the
server checks: the Timestamp field takes the value of the challenge's
`MsvAvTimestamp` when there is one, and `MsvAvFlags` gets bit 0x2 so the
acceptor can tell a signed message from an unsigned one. A client that sent a
MIC without setting that bit would be accepted by servers that trust their own
configuration and quietly ignored by those that trust the message — the
difference CVE-2019-1040 is made of. `Server::accept` therefore verifies a MIC
the blob claims even when the server did not require one, and refuses a
demanded MIC the blob does not acknowledge.

The value is HMAC-MD5 over the negotiate message, the challenge and the
authenticate message, keyed by the exported session key, with the MIC field
zeroed while it is computed. Where the field sits depends on whether the
optional Version field is present — at 64 without it, at 72 with it. The
reader decides from where the payload starts rather than from
`NEGOTIATE_VERSION`, because pyspnego sets that flag and writes no field; the
writer emits the layout its flags imply, with a Version field that passes
MS-NLMP 2.2.1.1 rather than eight zero bytes.

## The mechanism list MIC

A server that wants the offered mechanism list protected answers the first
message with `negState = request-mic`. The client then signs the DER of that
list with NTLM's signature function, keyed by the signing key derived from the
exported session key, and the server verifies it before it completes:

```moonbit
let server = @moonsso.Server::new("User", "Domain", "Password", challenge)
  .require_mech_list_mic()
```

```sh
moonsso negotiate --mechlist-mic   # four requests: request-mic, answer, accept-completed, 200
```

The acceptor sends its own MIC back over the same list, keyed in the other
direction, and the client checks it. `offered_mech_list` returns the bytes a
peer actually sent, so a client that offers several mechanisms is verified
against its own encoding rather than against this library's.


## CLI

Describe a challenge received in `WWW-Authenticate` (SPNEGO or bare):

```sh
moonsso type2 "TlRMTVNTUAACAAAADAAMADAAAAABgoggASNFZ4mrze8AAAAAAAAAACQAJAA8AAAARABPAE0AQQBJAE4AAgAMAEQATwBNAEEASQBOAAEADABTAEUAUgBWAEUAUgAAAAAA"
```

```
message  : challenge (2)
flags    : 0x20888201  UNICODE NTLM ALWAYS_SIGN EXTENDED_SESSION_SECURITY TARGET_INFO 128
challenge: 0123456789abcdef
target   : DOMAIN
av pairs : 32 bytes
target info (hex): 02000c0044004f004d00410049004e0001000c00530045005200560045005200
```

Build an answer:

```sh
moonsso respond --user User --domain Domain --password Password \
    --challenge 0123456789abcdef --client-challenge aaaaaaaaaaaaaaaa \
    --target-info 02000c0044004f004d00410049004e0001000c005300450052005600450052 \
    --spnego
```

```
ntlmv2 response: ef708ba61dcf311ac7d78604310b4f1f01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044004f004d00410049004e0001000c0053004500520056004500520000000000000000
type3 (base64):TlRMTVNTUAADAAAAGAAYAFQAAABTAFMAbAAAAAwADABAAAAACAAIAEwAAAAAAAAAVAAAAAAAAAC/AAAAF4KIAEQAbwBtAGEAaQBuAFUAcwBlAHIAhsNQl6yc7BAlVHZKV8zMGaqqqqqqqqqq73CLph3PMRrH14YEMQtPHwEBAAAAAAAAAAAAAAAAAACqqqqqqqqqqgAAAAACAAwARABPAE0AQQBJAE4AAQAMAFMARQBSAFYARQBSAAAAAAAAAAA=
authorization : Negotiate oYHIMIHFooHCBIG/TlRMTVNTUAADAAAAGAAYAFQAAABTAFMAbAAAAAwADABAAAAACAAIAEwAAAAAAAAAVAAAAAAAAAC/AAAAF4KIAEQAbwBtAGEAaQBuAFUAcwBlAHIAhsNQl6yc7BAlVHZKV8zMGaqqqqqqqqqq73CLph3PMRrH14YEMQtPHwEBAAAAAAAAAAAAAAAAAACqqqqqqqqqqgAAAAACAAwARABPAE0AQQBJAE4AAQAMAFMARQBSAFYARQBSAAAAAAAAAAA=
```

Check one that arrived from a client, straight from the header:

```sh
moonsso verify --user User --domain Domain --password Password \
    --challenge 0123456789abcdef \
    --authorization "Negotiate oYGxMIGuooGrBIGoTlRMTVNTUAADAAAAAAAAAFQAAABUAFQAVAAAAAwADABAAAAACAAIAEwAAAAAAAAAVAAAAAAAAACoAAAAEYKIAEQAbwBtAGEAaQBuAFUAcwBlAHIAOmnZuiG/HYEGKhytdhkLtgEBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAwARABvAG0AYQBpAG4AAQAMAFMARQBSAFYARQBSAAAAAAAAAAAA"
```

Answer a challenge that came from a real server, without writing a program:

```sh
moonsso answer --user User --domain Domain --password Password \
    --www "Negotiate oXkwd6ADCgEBoQwGCisGAQQBgjcCAgqiYgRgTlRMTVNTUAACAAAADAAMADAAAAABgoggASNFZ4mrze8AAAAAAAAAACQAJAA8AAAARABvAG0AYQBpAG4AAgAMAEQAbwBtAGEAaQBuAAEADABTAEUAUgBWAEUAUgAAAAAA"
```

`moonsso unwrap <token>` names the layers of any token and, for a type 2
message, shows the challenge inside. `answer` prints the full
`Authorization` value and, when the challenge asks for one, the MIC it put in
the message.

## Library

```moonbit
/// Build the type 3 message for a decoded type 2 token.
fn answer(type2 : Bytes, client_challenge : Bytes) -> Bytes raise {
  let msg = @moonsso.parse_type2(type2)
  let blob = @moonsso.make_blob(0UL, client_challenge, msg.av_pairs())
  let proof = @moonsso.ntlmv2_response(
    "User", "Domain", "Password", msg.server_challenge(), blob,
  )
  let lmv2 = @moonsso.lmv2_response(
    "User", "Domain", "Password", msg.server_challenge(), client_challenge,
  )
  @moonsso.encode_type3("User", "Domain", "WS01", lmv2, proof, b"", msg.flags())
}
```

`token_from_header` takes the base64 text, not the whole header line. If all
you have is a `WWW-Authenticate` value, `@moonsso.parse_authorization(header)`
splits off the scheme and hands you the bytes. `client_challenge` is eight
bytes; use a fresh random value per connection. `make_blob`'s first argument
is the Windows timestamp, `0UL` meaning "not recorded". The HTTP layer does
all of this for you; the snippet is here for callers that already own their
request loop.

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
`parse_type3` and `verify_response`. That fixture and the pyspnego MIC fixture
described below are the only byte strings in the NTLM test suite this project
did not produce itself, which is what makes them worth keeping.

The SPNEGO encoding is checked by `openssl asn1parse`, which parses the DER
independently of this code: CI asserts that the OIDs `1.3.6.1.5.5.2` and
`1.3.6.1.4.1.311.2.2.10` appear where RFC 4178 puts them. The NTLMv2 proof
produced by the HTTP conversation is re-derived from MS-NLMP in Python, with a
from-scratch MD4, and must match byte for byte.

That script, `scripts/verify_ntlmv2.py`, also walks the client blob pair by
pair and insists on the full tail: AV pairs, an end-of-list pair, then the four
reserved bytes. A blob that ends one field early fails the build instead of
being accepted by our own verifier.

The user name is uppercased before hashing, and that step is checked on its
own: `scripts/check_unicode_hash.py` recomputes the response for `josé`,
`straße`, `ışık`, a Greek name and a non-BMP character with a from-scratch
MD4 and the one-code-point uppercase mapping, then compares the bytes with the
CLI's output. A client that used ASCII-only uppercase (or Python's full `ß` to
`SS` conversion) disagrees on that vector.

`pyspnego` 0.13, an independent implementation, is used in both directions:
its pure-Python acceptor has to accept the type 3 this library produces, and
it also has to accept a signed answer produced by `moonsso answer` from a
challenge it issued itself (both run in CI by `scripts/interop_pyspnego.py`).
In the other direction, a type 3 it produces for a challenge that asks for a
MIC has to pass `verify_mic`; a fixture is pinned in
`src/ntlm/interop_mic_test.mbt`. Its SPNEGO client also produces a
`mechListMIC` for a `request-mic` challenge, and that answer has to pass this
library's acceptor — pinned in `src/http/interop_mechlist_test.mbt`.

```sh
moon test
```

## Status

0.4.4, December 2026. The client response, the server check, the MIC, the
`mechListMIC` in both directions and the HTTP conversation work in SPNEGO and
bare NTLM; Kerberos is the next milestone. 0.4.4 closes the last two of the
same class: a security buffer offset near the 32-bit boundary wrapped the
bounds check and made the parser index out of range, and an AV pair longer
than 16 bits was truncated. 0.4.3 fixes the edges found by a
line-by-line reading of the primitives and the parsers: the user name is
uppercased with the Unicode simple mapping instead of ASCII-only
`to_upper`, a 40-byte challenge without `TargetInfo` parses, the Version
field reports build 19041 instead of a byte-swapped 24906, the client checks
the acceptor's `supportedMech`, a failed answer no longer leaves the previous
session key behind, the server refuses an answer it never challenged, and
oversized fields are rejected instead of silently truncated. 0.4.2 hardened
the CLI and the signature predicates; 0.4.1 was the correctness pass over
0.4.0: the client uses the challenge's `MsvAvTimestamp` and records the MIC in
`MsvAvFlags`, the authenticate message carries the negotiated flags rather
than the whole offer, and the acceptor verifies a MIC the message claims.
0.4.0 added the mechanism-level signature function (MS-NLMP 3.4.5),
`request-mic` handling and the four-request HTTP round it implies.

## License

Apache-2.0.
