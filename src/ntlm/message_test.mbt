///|
let flags_all : UInt = 0x00000001U |
  0x00000200U |
  0x00008000U |
  0x00080000U |
  0x00800000U |
  0x20000000U

///|
test "type 2 round trip" {
  let name = @utf16.encode("DOMAIN", endianness=Little)
  let info = b"\x02\x00\x0c\x00\x44\x00\x4f\x00\x4d\x00\x41\x00\x49\x00\x4e\x00\x00\x00\x00\x00"
  let wire = @ntlm.encode_type2(flags_all, server_challenge, name, info)
  assert_eq(@ntlm.message_type(wire), 2)
  let parsed = @ntlm.parse_type2(wire)
  assert_eq(parsed.flags(), flags_all)
  assert_eq(
    @crypto.to_hex(parsed.server_challenge()),
    @crypto.to_hex(server_challenge),
  )
  assert_eq(@crypto.to_hex(parsed.target_name()), @crypto.to_hex(name))
  // av_pairs drops the end-of-list pair, the blob builder adds it back.
  assert_eq(parsed.av_pairs().length(), info.length() - 4)
}

///|
test "type 1 carries the flags and stays 32 bytes" {
  let wire = @ntlm.encode_type1(flags_all)
  assert_eq(wire.length(), 32)
  assert_eq(@ntlm.message_type(wire), 1)
  assert_eq(@crypto.read_u32le(wire, 12), flags_all)
}

///|
test "NEGOTIATE_VERSION writes a real Version field, not eight zero bytes" {
  let versioned = flags_all | 0x02000000U
  let wire = @ntlm.encode_type1(versioned)
  assert_eq(wire.length(), 40)
  // MS-NLMP 2.2.1.1: major, minor, then the build as a little-endian 16-bit
  // number: 19041 = 0x4A61, so 61 4A at offsets 34 and 35, not 4A 61.
  assert_eq(wire[32].to_int(), 0x0A)
  assert_eq(wire[33].to_int(), 0x00)
  assert_eq(wire[34].to_int(), 0x61)
  assert_eq(wire[35].to_int(), 0x4A)
  assert_eq(wire[39].to_int(), 0x0F)
  // Both security buffers point past the Version, at 40.
  assert_eq(@crypto.read_u32le(wire, 20).reinterpret_as_int(), 40)
  assert_eq(@crypto.read_u32le(wire, 28).reinterpret_as_int(), 40)
}

///|
test "a versioned type 2 keeps its target info reachable" {
  let versioned = flags_all | 0x02000000U
  let name = @utf16.encode("DOMAIN", endianness=Little)
  let info = b"\x02\x00\x0c\x00\x44\x00\x4f\x00\x4d\x00\x41\x00\x49\x00\x4e\x00\x00\x00\x00\x00"
  let wire = @ntlm.encode_type2(versioned, server_challenge, name, info)
  assert_eq(wire.length(), 48 + 8 + name.length() + info.length())
  assert_eq(wire[48].to_int(), 0x0A)
  assert_eq(wire[55].to_int(), 0x0F)
  let parsed = @ntlm.parse_type2(wire)
  assert_eq(@crypto.to_hex(parsed.target_name()), @crypto.to_hex(name))
  // av_pairs() drops the end-of-list pair, so the prefix is four bytes shorter.
  assert_eq(parsed.av_pairs().length(), info.length() - 4)
}

///|
test "type 3 round trip" {
  let blob = @ntlm.make_blob(0UL, client_challenge, target_info)
  let response = @ntlm.ntlmv2_response(
    "User", "Domain", "Password", server_challenge, blob,
  )
  let wire = @ntlm.encode_type3(
    "User", "Domain", "WS01", b"", response, b"", flags_all,
  )
  assert_eq(@ntlm.message_type(wire), 3)
  let parsed = @ntlm.parse_type3(wire)
  assert_eq(parsed.user(), "User")
  assert_eq(parsed.domain(), "Domain")
  assert_eq(parsed.workstation(), "WS01")
  assert_eq(@crypto.to_hex(parsed.nt_response()), @crypto.to_hex(response))
  assert_true(
    @ntlm.verify_response(
      "User",
      "Domain",
      "Password",
      server_challenge,
      parsed.nt_response(),
    ),
  )
}

///|
test "truncated messages are rejected, not guessed at" {
  let wire = @ntlm.encode_type2(flags_all, server_challenge, b"", b"")
  let short = FixedArray::make(20, b'\x00')
  for i = 0; i < 20; i = i + 1 {
    short[i] = wire[i]
  }
  let mut rejected = false
  try {
    let _ = @ntlm.parse_type2(FixedArray::unsafe_reinterpret_as_bytes(short))
  } catch {
    _ => rejected = true
  }
  assert_true(rejected)
}

///|
test "a broken signature is rejected" {
  let wire = @ntlm.encode_type2(flags_all, server_challenge, b"", b"")
  let bytes = FixedArray::make(wire.length(), b'\x00')
  for i = 0; i < wire.length(); i = i + 1 {
    bytes[i] = wire[i]
  }
  bytes[1] = b'X'
  let mut rejected = false
  try {
    let _ = @ntlm.parse_type2(FixedArray::unsafe_reinterpret_as_bytes(bytes))
  } catch {
    _ => rejected = true
  }
  assert_true(rejected)
}

///|
test "an offset that would overflow the bounds check is rejected, not a panic" {
  // A security buffer offset is 32 bits on the wire and Int is 32 bits, so
  // 0x7FFFFFF8 + 12 wraps negative. The addition used to be the only bounds
  // check, which meant this 40-byte message — the smallest legal challenge —
  // reached the copy loop and indexed out of bounds.
  let bytes = FixedArray::make(40, b'\x00')
  let signature = b"NTLMSSP\x00"
  for i = 0; i < 8; i = i + 1 {
    bytes[i] = signature[i]
  }
  bytes[8] = b'\x02'
  bytes[12] = b'\x0c'
  let offset = 0x7FFFFFF8U
  for i = 0; i < 4; i = i + 1 {
    bytes[16 + i] = ((offset >> (i * 8)) & 0xFFU).to_byte()
  }
  let mut rejected = false
  try {
    let _ = @ntlm.parse_type2(FixedArray::unsafe_reinterpret_as_bytes(bytes))
  } catch {
    _ => rejected = true
  }
  assert_true(rejected)
}

///|
test "offsets near the 32-bit boundary are rejected, not a panic" {
  // Every security buffer offset is a 32-bit field, and Int is 32 bits. Each
  // value below either wraps when 16 is added to it or is simply far past the
  // end of the message; the parser has to reject all of them.
  let offsets = [0x7FFFFFF8U, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFF0U, 0xFFFFFFFFU]
  // Type 2: the target name buffer starts at 12, type 3: five buffers from 12.
  let fields = [(2, 12), (3, 12), (3, 20), (3, 28), (3, 36), (3, 44)]
  for field in fields {
    let (kind, at) = field
    for offset in offsets {
      let wire = FixedArray::make(if kind == 2 { 40 } else { 64 }, b'\x00')
      let signature = b"NTLMSSP\x00"
      for i = 0; i < 8; i = i + 1 {
        wire[i] = signature[i]
      }
      wire[8] = if kind == 2 { b'\x02' } else { b'\x03' }
      wire[at] = b'\x0c'
      for i = 0; i < 4; i = i + 1 {
        wire[at + 4 + i] = ((offset >> (i * 8)) & 0xFFU).to_byte()
      }
      let bytes = FixedArray::unsafe_reinterpret_as_bytes(wire)
      let mut rejected = false
      try {
        if kind == 2 {
          let _ = @ntlm.parse_type2(bytes)
        } else {
          let _ = @ntlm.parse_type3(bytes)
        }
      } catch {
        _ => rejected = true
      }
      assert_true(rejected)
    }
  }
}

///|
test "a message of the wrong type is rejected" {
  let type1 = @ntlm.encode_type1(flags_all)
  let mut rejected = false
  try {
    let _ = @ntlm.parse_type2(type1)
  } catch {
    _ => rejected = true
  }
  assert_true(rejected)
}

///|
test "a security buffer pointing past the end is rejected" {
  let info = b"\x02\x00\x0c\x00D\x00O\x00M\x00A\x00I\x00N\x00"
  let wire = @ntlm.encode_type2(flags_all, server_challenge, b"", info)
  let bytes = FixedArray::make(wire.length(), b'\x00')
  for i = 0; i < wire.length(); i = i + 1 {
    bytes[i] = wire[i]
  }
  // The target-info buffer offset lives at 44..48. Point it far past the end
  // of the message: the length is still plausible, so only a bounds check
  // catches this.
  for i = 0; i < 4; i = i + 1 {
    bytes[44 + i] = b'\xff'
  }
  let mut rejected = false
  try {
    let _ = @ntlm.parse_type2(FixedArray::unsafe_reinterpret_as_bytes(bytes))
  } catch {
    _ => rejected = true
  }
  assert_true(rejected)
}

///|
test "the challenge timestamp is read from MsvAvTimestamp" {
  let stamp : UInt64 = 0x01D31E2C1B2A3C00UL
  let info = @crypto.concat(
    b"\x02\x00\x0c\x00D\x00o\x00m\x00a\x00i\x00n\x00",
    b"\x07\x00\x08\x00\x00\x3c\x2a\x1b\x2c\x1e\xd3\x01\x00\x00\x00\x00",
  )
  let wire = @ntlm.encode_type2(
    0x20888201U,
    b"\x01\x02\x03\x04\x05\x06\x07\x08",
    b"\x00\x00",
    info,
  )
  let parsed = @ntlm.parse_type2(wire)
  match parsed.timestamp() {
    Some(value) => assert_eq(value, stamp)
    None => abort("expected a timestamp")
  }
  // A challenge without the pair reports none.
  let plain = @ntlm.encode_type2(
    0x20888201U,
    b"\x01\x02\x03\x04\x05\x06\x07\x08",
    b"\x00\x00",
    b"\x02\x00\x0c\x00D\x00o\x00m\x00a\x00i\x00n\x00\x00\x00\x00\x00",
  )
  match @ntlm.parse_type2(plain).timestamp() {
    Some(_) => abort("unexpected timestamp")
    None => ()
  }
}

///|
/// MS-NLMP 2.2.1.2 makes `TargetInfoFields` optional. A 40-byte challenge is
/// the shape a server sends when it does not set `NEGOTIATE_TARGET_INFO`;
/// requiring 48 bytes rejected a legal message before the client ever saw it.
test "a challenge without TargetInfo is legal" {
  let wire = @ntlm.token_from_header(
    "TlRMTVNTUAACAAAAAAAAACgAAAARgggAASNFZ4mrze8AAAAAAAAAAA==",
  )
  assert_eq(wire.length(), 40)
  let parsed = @ntlm.parse_type2(wire)
  assert_eq(parsed.flags(), 0x00088211U)
  assert_eq(@crypto.to_hex(parsed.server_challenge()), "0123456789abcdef")
  assert_eq(parsed.target_name().length(), 0)
  assert_eq(parsed.av_pairs().length(), 0)
}

///|
/// With no `TargetInfoFields`, the optional Version field follows the reserved
/// word directly. Reading bytes 40..48 as a security buffer would read the
/// Version — ten bytes at a four-gigabyte offset — so the flag, not the length,
/// decides whether that field exists.
test "a Version field is not mistaken for TargetInfo" {
  // Version + the common flags, but no NEGOTIATE_TARGET_INFO.
  let full = @ntlm.encode_type2(
    0x02088211U,
    b"\x01\x23\x45\x67\x89\xab\xcd\xef",
    b"",
    b"",
  )
  // `encode_type2` always writes an empty TargetInfoFields descriptor; drop it
  // so the Version moves from 48 to 40 and the message is 48 bytes.
  let short = FixedArray::make(48, b'\x00')
  for i = 0; i < 40; i = i + 1 {
    short[i] = full[i]
  }
  for i = 0; i < 8; i = i + 1 {
    short[40 + i] = full[48 + i]
  }
  let wire = FixedArray::unsafe_reinterpret_as_bytes(short)
  let parsed = @ntlm.parse_type2(wire)
  assert_eq(parsed.flags(), 0x02088211U)
  assert_eq(parsed.av_pairs().length(), 0)
  assert_eq(parsed.target_name().length(), 0)
}
