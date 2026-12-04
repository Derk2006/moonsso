///|
/// Known-answer tests from MS-NLMP 4.2.2, plus the structural rules the spec
/// states for the client blob.
let server_challenge : Bytes = b"\x01\x23\x45\x67\x89\xab\xcd\xef"

///|
let client_challenge : Bytes = b"\xaa\xaa\xaa\xaa\xaa\xaa\xaa\xaa"
// MsvAvNbDomainName = "DOMAIN", MsvAvNbComputerName = "SERVER", without the
// end-of-list pair: the blob builder adds that itself.

///|
let target_info : Bytes = b"\x02\x00\x0c\x00\x44\x00\x4f\x00\x4d\x00\x41\x00\x49\x00\x4e\x00\x01\x00\x0c\x00\x53\x00\x45\x00\x52\x00\x56\x00\x45\x00\x52\x00"

///|
test "nt hash of Password" {
  assert_eq(
    @crypto.to_hex(@ntlm.nt_hash("Password")),
    "a4f49c406510bdcab6824ee7c30fd852",
  )
}

///|
test "ntlmv2 hash of User in Domain" {
  assert_eq(
    @crypto.to_hex(@ntlm.ntlmv2_hash("User", "Domain", "Password")),
    "0c868a403bfd7a93a3001ef22ef02e3f",
  )
}

///|
/// MS-NLMP 3.1.5.1.3 says `Uppercase(User)`, and the uppercase Windows applies
/// is the simple one-code-point mapping. These reference values come from a
/// from-scratch MD4 plus that mapping (`scripts/check_unicode_hash.py`).
test "the user name is uppercased with the simple Unicode mapping" {
  // é -> É. The two spellings have to agree: a server uppercases the account
  // name, so a client that leaves é alone hashes a different identity.
  assert_eq(
    @crypto.to_hex(@ntlm.ntlmv2_hash("josé", "Domain", "Password")),
    "3310a3d2eaed47857067cd64498f3164",
  )
  assert_eq(
    @crypto.to_hex(@ntlm.ntlmv2_hash("JOSÉ", "Domain", "Password")),
    "3310a3d2eaed47857067cd64498f3164",
  )
  // ı -> I and ş -> Ş are outside ASCII as well.
  assert_eq(
    @crypto.to_hex(@ntlm.ntlmv2_hash("ışık", "Domain", "Password")),
    "8dff13e7848fe5a7c1e79e871f2d381d",
  )
  // ß has no one-to-one uppercase and stays put. Python's str.upper() maps it
  // to SS; Windows does not, and Windows is the peer that checks the hash.
  assert_eq(
    @crypto.to_hex(@ntlm.ntlmv2_hash("straße", "Domain", "Password")),
    "d63cd23eda76b551cec5780aa8f94b13",
  )
  // A non-BMP character is one code point and has no uppercase here.
  assert_eq(
    @crypto.to_hex(@ntlm.ntlmv2_hash("😀", "Domain", "Password")),
    "652de81ddaf208320dc65df58e7eefa1",
  )
}

///|
test "lmv2 response" {
  assert_eq(
    @crypto.to_hex(
      @ntlm.lmv2_response(
        "User", "Domain", "Password", server_challenge, client_challenge,
      ),
    ),
    "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa",
  )
}

///|
test "blob follows the layout in 3.3.2" {
  let blob = @ntlm.make_blob(0UL, client_challenge, target_info)
  // 28-byte header, the AV pairs, the end-of-list pair, Reserved4.
  assert_eq(blob.length(), 28 + target_info.length() + 8)
  assert_eq(blob[0].to_int(), 1)
  assert_eq(blob[1].to_int(), 1)
  // Timestamp occupies 8..16, client challenge 16..24, AV pairs from 28.
  for i = 16; i < 24; i = i + 1 {
    assert_eq(blob[i].to_int(), 0xaa)
  }
  for i = 0; i < target_info.length(); i = i + 1 {
    assert_eq(blob[28 + i].to_int(), target_info[i].to_int())
  }
  // The end-of-list pair, then Reserved4: eight zero bytes.
  for i = 0; i < 8; i = i + 1 {
    assert_eq(blob[blob.length() - 8 + i].to_int(), 0)
  }
  // The terminator starts right after the last AV pair, which ends with the
  // low byte of the final "R" in "SERVER".
  assert_eq(blob[28 + target_info.length() - 2].to_int(), 0x52)
}

///|
test "a terminated target info produces the same blob" {
  let terminated = @crypto.concat(target_info, b"\x00\x00\x00\x00")
  assert_eq(
    @crypto.to_hex(@ntlm.make_blob(0UL, client_challenge, terminated)),
    @crypto.to_hex(@ntlm.make_blob(0UL, client_challenge, target_info)),
  )
}

///|
test "a final AV pair whose value is zero is not eaten as a terminator" {
  // MsvAvFlags (id 6), length 4, value 0. The last four bytes are zero, but
  // the pair boundary says they belong to the pair.
  let with_flags = @crypto.concat(
    target_info, b"\x06\x00\x04\x00\x00\x00\x00\x00",
  )
  let blob = @ntlm.make_blob(0UL, client_challenge, with_flags)
  assert_eq(blob.length(), 28 + with_flags.length() + 8)
  for i = 0; i < with_flags.length(); i = i + 1 {
    assert_eq(blob[28 + i].to_int(), with_flags[i].to_int())
  }
}

///|
test "blob carries the timestamp little-endian" {
  let stamp = 0x01D31E2C1B2A3C00UL
  let blob = @ntlm.make_blob(stamp, client_challenge, target_info)
  let mut rebuilt = 0UL
  for i = 0; i < 8; i = i + 1 {
    rebuilt = rebuilt | (blob[8 + i].to_int().to_uint64() << (i * 8))
  }
  assert_eq(rebuilt, stamp)
}

///|
test "response is the proof followed by the blob" {
  let blob = @ntlm.make_blob(0UL, client_challenge, target_info)
  let response = @ntlm.ntlmv2_response(
    "User", "Domain", "Password", server_challenge, blob,
  )
  assert_eq(response.length(), 16 + blob.length())
  for i = 0; i < blob.length(); i = i + 1 {
    assert_eq(response[16 + i].to_int(), blob[i].to_int())
  }
  assert_true(
    @ntlm.verify_response(
      "User", "Domain", "Password", server_challenge, response,
    ),
  )
  assert_false(
    @ntlm.verify_response("User", "Domain", "wrong", server_challenge, response),
  )
}

///|
test "MsvAvFlags is replaced, not duplicated, and never left at zero" {
  let with_zero = @crypto.concat(
    target_info, b"\x06\x00\x04\x00\x00\x00\x00\x00",
  )
  let updated = @ntlm.with_av_flags(with_zero, 0x2U)
  assert_eq(@ntlm.av_flags_of(updated), 2U)
  let mut pairs = 0
  let mut at = 0
  while at + 4 <= updated.length() {
    let id = updated[at].to_int() | (updated[at + 1].to_int() << 8)
    let len = updated[at + 2].to_int() | (updated[at + 3].to_int() << 8)
    if id == 6 {
      pairs = pairs + 1
      assert_eq(len, 4)
    }
    at = at + 4 + len
  }
  assert_eq(pairs, 1)
  // The old eight bytes were replaced, not appended to.
  assert_eq(updated.length(), with_zero.length())
}

///|
test "a response's blob says whether it carries a MIC" {
  let plain = @ntlm.make_blob(0UL, client_challenge, target_info)
  assert_false(
    @ntlm.blob_claims_mic(
      @ntlm.ntlmv2_response(
        "User", "Domain", "Password", server_challenge, plain,
      ),
    ),
  )
  let flagged = @ntlm.make_blob(
    0UL, client_challenge, @ntlm.with_av_flags(target_info, 2U),
  )
  assert_true(
    @ntlm.blob_claims_mic(
      @ntlm.ntlmv2_response(
        "User", "Domain", "Password", server_challenge, flagged,
      ),
    ),
  )
}
