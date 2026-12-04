# Changelog

## 0.4.4

- `slice` rejects an out-of-range security buffer without indexing past the
  end of the message. The bounds check was `offset + length > len`, and Int is
  32 bits, so a wire offset of `0x7FFFFFF8` with length 12 wrapped negative and
  slipped through: a 40-byte type 2 challenge — the smallest legal one — made
  `parse_type2` abort with an out-of-range index. The check now compares
  `length` against `len - offset`, which cannot wrap. Found after 0.4.3 by
  probing the boundary rather than by the byte-flip fuzzer, which does not
  reach a value that specific.
- An AV pair whose id or value does not fit in 16 bits is refused instead of
  being truncated while the value stays whole. The same class of defect as the
  security buffer fixed in 0.4.3, in `av_pair` rather than `write_sec_buffer`.

## 0.4.3

- The NTLMv2 hash uppercases the user name with the simple Unicode mapping
  that MS-NLMP 3.1.5.1.3 and Windows use, instead of `String::to_upper`, which
  only touches ASCII. `josé` hashed as `JOSé`, so an account whose name has a
  lowercase non-ASCII letter failed even with the right password. The table is
  generated from Unicode 15.1 by `scripts/gen_upper_table.py`;
  `scripts/check_unicode_hash.py` recomputes the proof independently in CI.
- `parse_type2` accepts a challenge without `TargetInfoFields`. MS-NLMP
  2.2.1.2 makes the field optional, and the parser required 48 bytes, so every
  legal 40-byte challenge ended in `Truncated`. `NEGOTIATE_TARGET_INFO` now
  decides whether the field is read, which also stops a Version field from
  being read as a security buffer when TargetInfo is absent.
- The Version field's build number was byte-swapped: 19041 (0x4A61) went out as
  `4A 61`, which is build 24906. Both `encode_type1` and `encode_type2` used
  the same constant.
- `Client::answer` raises instead of aborting when the configured client
  challenge is not eight bytes, refuses a `supportedMech` that names a
  mechanism other than NTLMSSP (RFC 4178 4.2.2), and publishes
  `last_session_key`/`last_flags` only after an answer was built. A refused
  answer used to leave the previous session's key in place for
  `verify_acceptor_mic`.
- `Server::accept` refuses an answer when this instance never issued a
  challenge, instead of verifying a proof against the configured challenge and
  skipping the exchange.
- `encode_type3_with_mic` rejects a MIC that is neither empty nor 16 bytes
  instead of silently emitting an unsigned message, and `write_sec_buffer`
  aborts when a field does not fit in its 16-bit length instead of truncating
  the number while the payload stays whole.
- `Rc4::new(b"")` returns the identity cipher its comment promised. It used to
  run the permutation on an unkeyed state anyway.
- The CLI reports a missing option value instead of reading it as an empty
  string: `--password` at the end of the line was a silent empty password.

## 0.4.2

- `moonsso respond` no longer traps on a non-BMP character in `--challenge` or
  `--timestamp`. A surrogate half has no `Char`, and unwrapping it turned a
  mistyped argument into a stack trace; it is now an `invalid hex digit` or
  `invalid decimal digit` message. This is the same defect `char_at` had in
  0.4.1, in the two places the CLI decodes text on its own.
- `--timestamp` is parsed strictly: `abc` used to become zero without a word,
  and a value above `UINT64_MAX` wrapped. Both are errors now, so a mistyped
  FILETIME cannot silently produce a blob stamped 1601.
- `respond` refuses a `--timestamp` that disagrees with the challenge's
  `MsvAvTimestamp` pair. MS-NLMP 3.1.5.2.1 requires the blob's `Time` and AV 7
  to be the same value; the CLI used to emit two disagreeing numbers, which a
  server rejects as a replay with no hint about which argument was wrong.
- `verify_mac`, `verify_mech_list_mic` and `verify_acceptor_mech_list_mic`
  return false for flags that cannot be signed. They check bytes from the wire,
  and a set without extended session security used to abort inside `mac` rather
  than report a mismatch. `Server::accept` already guarded its call; the public
  predicates now do too.
- `Client::answer` refuses to answer a `NegTokenTarg` whose `negState` is
  `rejected`. RFC 4178 4.2.2 forbids another token after a rejection; the state
  was parsed but not acted on.
- The README's `negotiate` transcript is regenerated. It still showed the
  pre-0.4.1 `0x00888207` flags, so the bytes on the page were not the bytes the
  command prints.
- CI checks the three CLI error paths and that no panic marker appears.

## 0.4.1

- The client uses the challenge's `MsvAvTimestamp` as the NTLMv2 blob's Time.
  MS-NLMP 3.1.5.2.1 is explicit: the server's value when present, the current
  time otherwise. A blob stamped 1970 is rejected by a Windows server whose
  clock is anywhere near the present, even when the password is right.
- A signed answer sets `MsvAvFlags` bit 0x2 in the blob. MS-NLMP 3.2.5.1.2
  defines "this message carries a MIC" by that bit, so without it an acceptor
  that trusts the message never checks the MIC — the shape of CVE-2019-1040.
  `Server::accept` now verifies a MIC the blob claims even when the server did
  not ask for one, and refuses a demanded MIC the blob does not acknowledge.
- The authenticate message carries the flags both sides negotiated, not the
  full set the client offered (`client & (server | target-type bits)`), as
  MS-NLMP 3.1.5.2.1 requires. A peer can no longer read support for a feature
  it never selected.
- A `mechListMIC` demand over bare NTLM is an error at the challenge, not an
  impossible conversation that fails a step later.
- `can_sign` guards the signature paths. Flags are read from the wire, and an
  ESS-less or key-exchange set now makes `accept` return false instead of
  tripping the assertion inside `mac` — a malformed message must not be able to
  panic a server.
- `Server::accept` clears the session before checking and writes the key only
  after every check passes, so a refused answer cannot be finished by
  `finish_token`.
- `char_at` no longer unwraps a code unit that a non-BMP character splits; a
  header with an emoji is parsed instead of panicking.
- `moonsso respond` defaults `--timestamp` to the challenge's
  `MsvAvTimestamp`, and the CLI reports a missing positional argument instead
  of trapping on an empty array.
- `scripts/check_blob_fields.py` asserts the flag and the timestamp in CI.


## 0.4.0

- `mechListMIC` is now computed and verified instead of only carried. RFC 4178
  hands the value to the GSS mechanism; for NTLM that means MS-NLMP 3.4.5's
  signature function over the DER of the offered `MechTypeList`, keyed by the
  signing key derived from the exported session key. `mech_list_mic`,
  `verify_mech_list_mic`, `acceptor_mech_list_mic` and
  `verify_acceptor_mech_list_mic` do it in both directions.
- `NEGOTIATE_SIGN` is negotiated. Without it the signature function is the
  `ALWAYS_SIGN` placeholder — sixteen bytes of `01 00 ...` — which any acceptor
  accepts and which protects nothing.
- The HTTP layer understands `negState = request-mic`: the client answers with
  a `mechListMIC`, the server refuses an answer that lacks it or carries one
  that does not verify, and `Server::finish_token` produces the acceptor's own
  MIC with `accept-completed`. The round is four requests, which is what a
  server that verifies the list before completing requires.
- `Server::require_mech_list_mic` and `Client::verify_acceptor_mic` expose it.
- `offered_mech_list` returns the `MechTypeList` an incoming `NegTokenInit`
  carried, byte for byte, so a client offering several mechanisms is verified
  against its own encoding.
- The MIC position is read from where the payload starts, not from
  `NEGOTIATE_VERSION`. pyspnego 0.13 sets that flag and writes no Version
  field; reading the flag put the MIC eight bytes late and rejected a correct
  message.
- `moonsso negotiate --mechlist-mic` prints the whole four-request exchange.
- The CLI's flag table no longer labels 0x00400000 as SIGN (that bit is
  `TARGET_TYPE_SHARE`; SIGN is 0x00000010) and now names SEAL as well.

## 0.3.1

- A message that sets `NEGOTIATE_VERSION` now carries a valid Version field
  (major 0x0A, revision 0x0F). 0.3.0 reserved the eight bytes but left them
  zero, which MS-NLMP 2.2.1.1 forbids. Type 1, type 2 and type 3 all follow it.
- `requires_mic` also reads `MsvAvTimestamp`: MS-NLMP 3.1.5.1.2 treats the
  timestamp as a request to sign, not only `MsvAvFlags` bit 1. A challenge
  with a timestamp and no flag now gets a signed answer.
- The acceptor's first `NegTokenTarg` carries `supportedMech`
  (1.3.6.1.4.1.311.2.2.10), as RFC 4178 requires; `parse_neg_targ` reads
  `[1]`, and `NegTarg::supported_mech` exposes it.
- The module root re-exports `Client`, `Server` and the header helpers, so the
  HTTP snippet in the README works with a single import.
- `Client::answer` respects `.bare()`: a client that asked with plain NTLM
  does not wrap its answer in SPNEGO just because the server did.
- `moonsso answer --www <header>` builds the second `Authorization` value from
  a real challenge, including the MIC, and CI runs it against pyspnego.
- Length checks with explicit messages for a non-8-byte client challenge,
  server challenge, and type 2 encoder; the CLI reports bad hex instead of
  panicking. `--mic` no longer swallows the following option.
- CI's type 2 sample had a 35-byte TargetInfo (a truncated end-of-list pair);
  it is now the 36-byte form the protocol requires.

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
