///|
/// MIC support: the challenge asks for one, the client computes it over the
/// three messages, and the server checks the field in place.

///|
let mic_flags : UInt = 0x20888201U

///|
let mic_challenge : Bytes = b"\x01\x23\x45\x67\x89\xab\xcd\xef"

///|
let mic_client_challenge : Bytes = b"\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb"

///|
/// A domain AV pair, then `MsvAvFlags = 0x00000002` (MIC present), then the
/// end-of-list pair. A server that wants a MIC sets exactly this bit.
let mic_target_info : Bytes = b"\x02\x00\x0c\x00D\x00O\x00M\x00A\x00I\x00N\x00\x06\x00\x04\x00\x02\x00\x00\x00\x00\x00\x00\x00"

///|
fn mic_first16(data : Bytes) -> Bytes {
  let out = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    out[i] = data[i]
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
/// Drive one handshake up to a signed authenticate message.
fn mic_handshake(
  password : String,
  with_mic : Bool,
) -> (Bytes, Bytes, Bytes, Bytes) raise {
  let type1 = @ntlm.encode_type1(mic_flags)
  let type2 = @ntlm.encode_type2(mic_flags, mic_challenge, b"", mic_target_info)
  let parsed2 = @ntlm.parse_type2(type2)
  let blob = @ntlm.make_blob(0UL, mic_client_challenge, parsed2.av_pairs())
  let nt = @ntlm.ntlmv2_response(
    "User",
    "Domain",
    password,
    parsed2.server_challenge(),
    blob,
  )
  let lm = @ntlm.lmv2_response(
    "User",
    "Domain",
    password,
    parsed2.server_challenge(),
    mic_client_challenge,
  )
  let key = @ntlm.session_base_key("User", "Domain", password, mic_first16(nt))
  let type3 = if with_mic {
    // The MIC covers the message as sent, with the MIC field present and
    // zero: same header length, so the offsets inside the HMAC match.
    let zero_mic = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    let unsigned = @ntlm.encode_type3_with_mic(
      "User", "Domain", "WS01", lm, nt, b"", mic_flags, zero_mic,
    )
    let mic = @ntlm.compute_mic(key, type1, type2, unsigned)
    @ntlm.encode_type3_with_mic(
      "User", "Domain", "WS01", lm, nt, b"", mic_flags, mic,
    )
  } else {
    @ntlm.encode_type3("User", "Domain", "WS01", lm, nt, b"", mic_flags)
  }
  (type1, type2, type3, key)
}

///|
test "the challenge asks for a MIC through MsvAvFlags" {
  let type2 = @ntlm.encode_type2(mic_flags, mic_challenge, b"", mic_target_info)
  let parsed = @ntlm.parse_type2(type2)
  assert_eq(parsed.av_flags(), 0x2U)
  assert_true(parsed.requires_mic())
}

///|
test "a challenge without MsvAvFlags does not ask for a MIC" {
  let info = b"\x02\x00\x0c\x00D\x00O\x00M\x00A\x00I\x00N\x00\x00\x00\x00\x00"
  let type2 = @ntlm.encode_type2(mic_flags, mic_challenge, b"", info)
  let parsed = @ntlm.parse_type2(type2)
  assert_eq(parsed.av_flags(), 0U)
  assert_false(parsed.requires_mic())
}

///|
test "a timestamp alone asks for a MIC" {
  // MsvAvTimestamp (id 7, eight bytes) with no MsvAvFlags: MS-NLMP 3.1.5.1.2
  // still expects the answer to be signed, so the flag cannot be the only
  // signal this client reads.
  let info = b"\x02\x00\x0c\x00D\x00O\x00M\x00A\x00I\x00N\x00\x07\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  let type2 = @ntlm.encode_type2(mic_flags, mic_challenge, b"", info)
  let parsed = @ntlm.parse_type2(type2)
  assert_false((parsed.av_flags() & 0x2U) != 0U)
  assert_true(parsed.has_timestamp())
  assert_true(parsed.requires_mic())
}

///|
test "a MIC sits right after the optional Version field" {
  let (_, _, type3, _) = mic_handshake("Password", true)
  let parsed = @ntlm.parse_type3(type3)
  assert_eq(parsed.mic().length(), 16)
  // The domain is the first payload field, so its offset is the header.
  let wire = @ntlm.encode_type3_with_mic(
    "User",
    "Domain",
    "WS01",
    b"",
    b"",
    b"",
    mic_flags,
    parsed.mic(),
  )
  let domain_offset = wire[32].to_int() |
    (wire[33].to_int() << 8) |
    (wire[34].to_int() << 16) |
    (wire[35].to_int() << 24)
  // These flags do not include NEGOTIATE_VERSION, so the MIC starts at 64 and
  // the payload at 80 — the layout pyspnego and Windows use by default.
  assert_eq(domain_offset, 80)
}

///|
test "NEGOTIATE_VERSION moves the MIC and the payload by eight bytes" {
  let versioned = mic_flags | 0x02000000U
  let zero_mic = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  let wire = @ntlm.encode_type3_with_mic(
    "User", "Domain", "WS01", b"", b"", b"", versioned, zero_mic,
  )
  let domain_offset = wire[32].to_int() |
    (wire[33].to_int() << 8) |
    (wire[34].to_int() << 16) |
    (wire[35].to_int() << 24)
  assert_eq(domain_offset, 88)
  // A Version field with zero major/revision bytes would not be valid, so the
  // writer puts the values MS-NLMP 2.2.1.1 requires there.
  assert_eq(wire[64].to_int(), 0x0A)
  assert_eq(wire[71].to_int(), 0x0F)
  assert_eq(@ntlm.parse_type3(wire).mic().length(), 16)
}

///|
test "a message without a MIC parses as having none" {
  let (_, _, type3, _) = mic_handshake("Password", false)
  let parsed = @ntlm.parse_type3(type3)
  assert_eq(parsed.mic().length(), 0)
}

///|
test "the server accepts the MIC the client computed" {
  let (type1, type2, type3, key) = mic_handshake("Password", true)
  assert_true(@ntlm.verify_mic(key, type1, type2, type3))
}

///|
test "a MIC over a different password is rejected" {
  let (type1, type2, type3, key) = mic_handshake("Password", true)
  let (_, _, other, other_key) = mic_handshake("Guessed", true)
  assert_false(@ntlm.verify_mic(other_key, type1, type2, type3))
  // Same key, message swapped: the HMAC covers the bytes, not just the key.
  assert_false(@ntlm.verify_mic(key, type1, type2, other))
}

///|
test "a message with no MIC fails verification instead of passing" {
  let (type1, type2, type3, key) = mic_handshake("Password", false)
  assert_false(@ntlm.verify_mic(key, type1, type2, type3))
}
