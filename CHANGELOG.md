# Changelog

## 0.3.0

- NTLM message integrity code: `compute_mic` and `verify_mic`, over the
  negotiate message, the challenge and the authenticate message, keyed by the
  exported session key.
- `Type2::av_flags` and `Type2::requires_mic` read `MsvAvFlags` bit 1, which is
  how a server asks for the MIC.
- `encode_type3_with_mic` and `Type3::mic`. The MIC follows the optional
  Version field, so it sits at 64 when NEGOTIATE_VERSION is clear and at 72
  when it is set; both layouts are read.
- `Client::answer` signs when the challenge asks for it, and
  `Server::require_mic` makes `Server::accept` check the MIC instead of
  ignoring it.
- `NegState` (`accept-completed`, `accept-incomplete`, `rejected`,
  `request-mic`), `parse_neg_targ`, and `wrap_targ`, which can carry a
  `mechListMIC`.
- `moonsso negotiate --mic` prints the signed exchange; `moonsso type1` prints
  the opening message.
- Interoperability with pyspnego 0.13: its acceptor must accept this client's
  answer (`scripts/interop_pyspnego.py`, run in CI), and a MIC-bearing
  authenticate message it produces is pinned as a fixture that `verify_mic`
  must accept.

## 0.2.1

- Fix the client blob in `make_blob`: it now carries the AV pairs' end-of-list
  pair *and* the four reserved bytes, as MS-NLMP 3.3.2 requires. 0.2.0 wrote
  only one four-byte block at the end, so the blob was four bytes short and an
  end-of-list pair was missing.
- Target info is walked pair by pair instead of "are the last four bytes
  zero", so a final AV pair whose value is zero (`MsvAvFlags = 0`) is no longer
  mistaken for the terminator. `av_pairs()` uses the same walk.
- `make_blob` accepts target info with or without its terminator.
- CI runs `scripts/verify_ntlmv2.py`, which checks the blob structure and
  re-derives the proof independently of this code.

## 0.2.0

- SPNEGO (RFC 4178): `NegTokenInit` and `NegTokenTarg` encoding, `unwrap`
  that also accepts a bare NTLM message.
- `Authorization` and `WWW-Authenticate` parsing: several schemes in one
  header, quoted commas, case-insensitive scheme names.
- `Client` and `Server`: the 401 → type 1 → type 2 → type 3 → 200
  conversation, in SPNEGO or bare NTLM, following the server's choice.
- CLI: `spnego`, `unwrap`, `negotiate`; `respond --spnego` prints the ready
  `Authorization` value; `verify --authorization` takes the header as sent.
- CI parses the generated DER with `openssl asn1parse` and re-derives the
  NTLMv2 proof from MS-NLMP in Python.

## 0.1.1

- The module root is now a package that re-exports the NTLM API, so
  `import "Derk2006/moonsso"` works without naming `src/ntlm`.
- Test files name the package explicitly, as the current compiler requires.

## 0.1.0

- MD4, MD5, HMAC-MD5 and RC4, each checked against the vectors in its RFC.
- NTLMv2: NT hash, v2 hash, client blob, NTLMv2 and LMv2 responses, session
  base key.
- Type 1, type 2 and type 3 messages, with security buffers bounds-checked.
- `verify_response` for the server side of the exchange.
- `moonsso` CLI: `type2`, `respond`, `verify`.
- Test suite includes a type 3 message produced by another implementation.
