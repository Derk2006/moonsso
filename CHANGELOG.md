# Changelog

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
