# Changelog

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
