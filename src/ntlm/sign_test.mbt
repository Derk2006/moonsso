///|
/// The NTLM signature function, checked against values produced by pyspnego
/// 0.13 — an independent implementation — for a fixed session key, flag set
/// and mechanism list. If this file and that implementation ever disagree,
/// one of them is wrong about MS-NLMP 3.4.5 and interoperation would fail on a
/// real server rather than in a test.

///|
/// Arbitrary 16-byte exported session key, so the expected values can be
/// reproduced from the specification alone.
let sign_session_key : Bytes = b"\x0d\x4a\x1e\x6b\x9c\x3f\x8a\x2b\x5e\x7d\x1c\x4a\x9f\x0b\x3e\x6d"

///|
/// SIGN | ALWAYS_SIGN | EXTENDED_SESSIONSECURITY | NTLM.
let sign_flags : UInt = 0x00088210U

///|
/// DER of the MechTypeList holding one mechanism, 1.3.6.1.4.1.311.2.2.10.
let sign_mech_list : Bytes = b"\x30\x0c\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"

///|
test "signing keys are derived per direction" {
  assert_eq(
    @crypto.to_hex(@ntlm.signing_key(sign_session_key, sign_flags, true)),
    "faa9be59fad36f4326354f159d912367",
  )
  assert_eq(
    @crypto.to_hex(@ntlm.signing_key(sign_session_key, sign_flags, false)),
    "236127a8f7ad33c237823620e619ff97",
  )
}

///|
test "a mechListMIC matches pyspnego byte for byte" {
  let initiator = @ntlm.mech_list_mic(
    sign_session_key, sign_flags, sign_mech_list,
  )
  assert_eq(@crypto.to_hex(initiator), "01000000a6a48b78fa71456a00000000")
  let acceptor = @ntlm.acceptor_mech_list_mic(
    sign_session_key, sign_flags, sign_mech_list,
  )
  assert_eq(@crypto.to_hex(acceptor), "010000002b64fa943ec5b45300000000")
}

///|
test "a signature carries the version, the checksum and the sequence number" {
  let value = @ntlm.mac(
    @ntlm.signing_key(sign_session_key, sign_flags, true),
    sign_flags,
    1U,
    sign_mech_list,
  )
  assert_eq(value.length(), 16)
  assert_eq(value[0].to_int(), 1)
  assert_eq(value[1].to_int(), 0)
  // The sequence number is the last four bytes, little endian.
  assert_eq(value[12].to_int(), 1)
  assert_eq(value[13].to_int(), 0)
  // Sequence one is not sequence zero.
  let zero = @ntlm.mech_list_mic(sign_session_key, sign_flags, sign_mech_list)
  assert_true(@crypto.to_hex(value) != @crypto.to_hex(zero))
}

///|
test "each direction verifies only its own signature" {
  let mic = @ntlm.mech_list_mic(sign_session_key, sign_flags, sign_mech_list)
  assert_true(
    @ntlm.verify_mech_list_mic(
      sign_session_key, sign_flags, sign_mech_list, mic,
    ),
  )
  // The acceptor's key is the other direction's, so it must not accept the
  // initiator's value as its own.
  assert_false(
    @ntlm.verify_acceptor_mech_list_mic(
      sign_session_key, sign_flags, sign_mech_list, mic,
    ),
  )
  let back = @ntlm.acceptor_mech_list_mic(
    sign_session_key, sign_flags, sign_mech_list,
  )
  assert_true(
    @ntlm.verify_acceptor_mech_list_mic(
      sign_session_key, sign_flags, sign_mech_list, back,
    ),
  )
}

///|
test "a changed mechanism list or a changed byte is rejected" {
  let mic = @ntlm.mech_list_mic(sign_session_key, sign_flags, sign_mech_list)
  // A list with a second mechanism would be different bytes.
  let longer = @crypto.concat(
    sign_mech_list, b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a",
  )
  assert_false(
    @ntlm.verify_mech_list_mic(sign_session_key, sign_flags, longer, mic),
  )
  // Flip one bit of the signature.
  let broken = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    broken[i] = mic[i]
  }
  broken[6] = (broken[6].to_int() ^ 0x01).to_byte()
  assert_false(
    @ntlm.verify_mech_list_mic(
      sign_session_key,
      sign_flags,
      sign_mech_list,
      FixedArray::unsafe_reinterpret_as_bytes(broken),
    ),
  )
  // A truncated signature is not a signature.
  assert_false(
    @ntlm.verify_mech_list_mic(
      sign_session_key, sign_flags, sign_mech_list, b"\x01\x00\x00\x00",
    ),
  )
}

///|
/// These functions check bytes a peer sent, and the flags come from the same
/// message. A set this library cannot sign has to be a rejection: an
/// assertion here would let a malformed message take the process down.
test "a signature check with unusable flags returns false, not an abort" {
  let mic = @ntlm.mech_list_mic(sign_session_key, sign_flags, sign_mech_list)
  // Extended session security is what the signature function needs.
  let without_ess = sign_flags & 0xFFF7FFFFU
  assert_false(@ntlm.can_sign(without_ess))
  assert_false(
    @ntlm.verify_mech_list_mic(
      sign_session_key, without_ess, sign_mech_list, mic,
    ),
  )
  assert_false(
    @ntlm.verify_acceptor_mech_list_mic(
      sign_session_key, without_ess, sign_mech_list, mic,
    ),
  )
  // Key exchange changes how the checksum is sealed, and is not implemented.
  let with_key_exchange = sign_flags | 0x40000000U
  assert_false(@ntlm.can_sign(with_key_exchange))
  assert_false(
    @ntlm.verify_mac(
      sign_session_key, with_key_exchange, 0U, sign_mech_list, mic,
    ),
  )
  assert_false(
    @ntlm.verify_mac(sign_session_key, 0U, 0U, sign_mech_list, mic),
  )
}
