///|
/// Round-trip and rejection tests. The structural shape of the encoded bytes is
/// checked independently in CI by `openssl asn1parse`, so these tests focus on
/// what a round trip cannot prove on its own: the tags and the OIDs.

// A type 1 message built by hand, so this package's tests do not depend on the
// NTLM package. 32 bytes: signature, type 1, flags, two empty security buffers.
fn type1() -> Bytes {
  let out = FixedArray::make(32, b'\x00')
  let signature = b"NTLMSSP\x00"
  for i = 0; i < 8; i = i + 1 {
    out[i] = signature[i]
  }
  out[8] = b'\x01'
  out[12] = b'\x07'
  out[13] = b'\x82'
  out[14] = b'\x08'
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
test "the fixture is a real type 1 message" {
  assert_eq(type1().length(), 32)
  assert_eq(
    @crypto.to_hex(type1()),
    "4e544c4d53535000010000000782080000000000000000000000000000000000",
  )
}

///|
test "wrap_init puts the SPNEGO OID and the NTLMSSP OID in the right places" {
  let token = @spnego.wrap_init(type1())
  // 0x60: GSS-API InitialContextToken (application tag 0)
  assert_eq(token[0].to_int(), 0x60)
  let hex = @crypto.to_hex(token)
  // 06 06 2b 06 01 05 05 02 — id-spnego, right after the application header
  assert_true(hex.contains("2b0601050502"))
  // mechTypes carries 1.3.6.1.4.1.311.2.2.10
  assert_true(hex.contains("060a2b06010401823702020a"))
}

///|
test "init round trips back to the NTLM message" {
  let token = @spnego.wrap_init(type1())
  assert_eq(@crypto.to_hex(@spnego.unwrap(token)), @crypto.to_hex(type1()))
  assert_true(@spnego.is_spnego(token))
  assert_false(@spnego.is_ntlmssp(token))
}

///|
test "a bare NTLM message needs no unwrapping" {
  assert_eq(@crypto.to_hex(@spnego.unwrap(type1())), @crypto.to_hex(type1()))
  assert_true(@spnego.is_ntlmssp(type1()))
  assert_false(@spnego.is_spnego(type1()))
}

///|
test "server response carries negState and round trips" {
  let token = @spnego.wrap_response_state(type1(), 1)
  assert_eq(token[0].to_int(), 0xA1)
  // a0 03 0a 01 01 — negState accept-incomplete
  assert_true(@crypto.to_hex(token).contains("a0030a0101"))
  assert_eq(@crypto.to_hex(@spnego.unwrap(token)), @crypto.to_hex(type1()))
}

///|
test "client response is a bare negtokenresp" {
  let token = @spnego.wrap_response(type1())
  assert_eq(token[0].to_int(), 0xA1)
  assert_eq(@crypto.to_hex(@spnego.unwrap(token)), @crypto.to_hex(type1()))
}

///|
test "truncated and malformed tokens are rejected" {
  let full = @spnego.wrap_init(type1())
  let short = FixedArray::make(full.length() - 20, b'\x00')
  for i = 0; i < short.length(); i = i + 1 {
    short[i] = full[i]
  }
  let mut truncated_rejected = false
  try {
    let _ = @spnego.unwrap(FixedArray::unsafe_reinterpret_as_bytes(short))
  } catch {
    _ => truncated_rejected = true
  }
  assert_true(truncated_rejected)

  let mut wrong_tag_rejected = false
  try {
    let _ = @spnego.unwrap(b"\x99\x02\x00\x00")
  } catch {
    _ => wrong_tag_rejected = true
  }
  assert_true(wrong_tag_rejected)
}

///|
test "describe names the layer" {
  assert_eq(@spnego.describe(type1()), "ntlmssp message")
  assert_eq(
    @spnego.describe(@spnego.wrap_init(type1())),
    "spnego initial context token",
  )
  assert_eq(
    @spnego.describe(@spnego.wrap_response(type1())),
    "spnego negtokenresp",
  )
}

///|
test "a NegTokenTarg carries negState and mechListMIC" {
  let token = b"NTLMSSP\x00\x03\x00\x00\x00"
  let mic = b"\xde\xad\xbe\xef"
  let wire = @spnego.wrap_targ(token, Some(@spnego.AcceptIncomplete), Some(mic))
  let parsed = @spnego.parse_neg_targ(wire)
  match parsed.state() {
    Some(state) => assert_eq(state.to_int(), 1)
    None => assert_true(false)
  }
  match parsed.response_token() {
    Some(value) => assert_eq(value.length(), token.length())
    None => assert_true(false)
  }
  match parsed.mech_list_mic() {
    Some(value) => assert_eq(value.length(), 4)
    None => assert_true(false)
  }
  // The NTLM token is still reachable through the old entry point.
  assert_eq(@spnego.unwrap(wire).length(), token.length())
}

///|
test "the acceptor's first NegTokenTarg names the selected mechanism" {
  let token = b"NTLMSSP\x00\x02\x00\x00\x00"
  let wire = @spnego.wrap_challenge(token, @spnego.AcceptIncomplete)
  let parsed = @spnego.parse_neg_targ(wire)
  match parsed.state() {
    Some(state) => assert_eq(state.to_int(), 1)
    None => assert_true(false)
  }
  match parsed.supported_mech() {
    // 1.3.6.1.4.1.311.2.2.10, the NTLMSSP OID.
    Some(oid) => assert_eq(@crypto.to_hex(oid), "2b06010401823702020a")
    None => assert_true(false)
  }
  match parsed.response_token() {
    Some(value) => assert_eq(@crypto.to_hex(value), @crypto.to_hex(token))
    None => assert_true(false)
  }
  assert_eq(@spnego.unwrap(wire).length(), token.length())
}

///|
test "request-mic and reject survive the round trip" {
  let token = b"NTLMSSP\x00\x01\x00\x00\x00"
  let wire = @spnego.wrap_targ(token, Some(@spnego.RequestMic), None)
  match @spnego.parse_neg_targ(wire).state() {
    Some(state) => assert_eq(state.to_int(), 3)
    None => assert_true(false)
  }
  let rejected = @spnego.wrap_targ(token, Some(@spnego.Rejected), None)
  match @spnego.parse_neg_targ(rejected).state() {
    Some(state) => assert_eq(state.to_int(), 2)
    None => assert_true(false)
  }
}

///|
/// The exact DER a `mechListMIC` is computed over. 30 0c — a SEQUENCE of 12
/// bytes — holding 06 0a and the NTLMSSP OID.
const MECH_LIST : Bytes = b"\x30\x0c\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"

///|
test "the offered mechanism list is the DER a MIC is computed over" {
  assert_eq(@crypto.to_hex(@spnego.mech_list_der()), @crypto.to_hex(MECH_LIST))
  let init = @spnego.wrap_init(type1())
  assert_eq(
    @crypto.to_hex(@spnego.offered_mech_list(init)),
    @crypto.to_hex(MECH_LIST),
  )
}

///|
test "a list with two mechanisms comes back exactly as sent" {
  // Kerberos (1.2.840.113554.1.2.2, a nine-byte OID body), then NTLMSSP: the
  // MIC covers both entries, so the acceptor must return the bytes that
  // arrived rather than re-encode a single-mechanism list.
  let two = b"\x30\x17\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"
  let neg_init = @spnego.sequence(
    @crypto.concat(
      @spnego.context(0, two),
      @spnego.context(2, @spnego.octet_string(type1())),
    ),
  )
  let init = @spnego.tlv(
    0x60,
    @crypto.concat(
      @spnego.oid(b"\x2b\x06\x01\x05\x05\x02"),
      @spnego.context(0, neg_init),
    ),
  )
  assert_eq(
    @crypto.to_hex(@spnego.offered_mech_list(init)),
    @crypto.to_hex(two),
  )
}
