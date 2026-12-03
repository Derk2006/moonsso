///|
/// A type 3 message captured from a different NTLM implementation
/// (node-ntlm-client), replayed against our parser and verifier. This is the
/// only test here whose bytes were not produced by this code base: it is what
/// keeps the wire-format reader honest.
///
/// That client puts the domain inside the user field, so the identity used to
/// verify is "Domain\\User" with domain "DOMAIN". Both are read back from the
/// message, which is the point of the test.
test "type 3 from an independent client is accepted" {
  let wire = @ntlm.token_from_header(
    "TlRMTVNTUAADAAAAGAAYAEAAAABUAFQAWAAAAAwADACsAAAAFgAWALgAAAAIAAgAzgAAAAAAAAAAAAAAAYKIIDAyKxjnXXOjogNyTH/f4gqF+gcQhi9aJQkHlfcsgVMfkGMHk/8UjlIBAQAAAAAAAJADUWd1gt0BhfoHEIYvWiUAAAAAAgAMAEQATwBNAEEASQBOAAEADABTAEUAUgBWAEUAUgAAAAAAAAAAAEQATwBNAEEASQBOAEQAbwBtAGEAaQBuAFwAVQBzAGUAcgBXAFMAMAAxAA",
  )
  let parsed = @ntlm.parse_type3(wire)
  assert_eq(parsed.user(), "Domain\\User")
  assert_eq(parsed.domain(), "DOMAIN")
  assert_eq(parsed.workstation(), "WS01")
  assert_eq(@crypto.hex_u32(parsed.flags()), "20888201")
  assert_true(
    @ntlm.verify_response(
      "Domain\\User",
      "DOMAIN",
      "Password",
      b"\x01\x23\x45\x67\x89\xab\xcd\xef",
      parsed.nt_response(),
    ),
  )
}
