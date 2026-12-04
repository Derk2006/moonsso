///|
/// Known-answer tests. Every vector below is copied from the RFC that defines
/// the algorithm, never from another implementation's output.
test "md4: RFC 1320 test suite" {
  let cases : Array[(Bytes, String)] = [
    (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
    (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
    (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
    (b"message digest", "d9130a8164549fe818874806e1c7014b"),
    (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
    (
      b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4",
    ),
    (
      b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
      "e33b4ddc9c38f2199c3e7b164fcc0536",
    ),
  ]
  for pair in cases {
    let (input, expected) = pair
    assert_eq(to_hex(md4(input)), expected)
  }
}

///|
test "md5: RFC 1321 test suite" {
  let cases : Array[(Bytes, String)] = [
    (b"", "d41d8cd98f00b204e9800998ecf8427e"),
    (b"a", "0cc175b9c0f1b6a831c399e269772661"),
    (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
    (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
    (b"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
    (
      b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f",
    ),
    (
      b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
      "57edf4a22be3c955ac49da2e2107b67a",
    ),
  ]
  for pair in cases {
    let (input, expected) = pair
    assert_eq(to_hex(md5(input)), expected)
  }
}

///|
test "hmac-md5: RFC 2202 vectors" {
  let key16 = Bytes::from_array(Array::make(16, (0x0B).to_byte()))
  assert_eq(
    to_hex(hmac_md5(key16, b"Hi There")),
    "9294727a3638bb1c13f48ef8158bfc9d",
  )
  assert_eq(
    to_hex(hmac_md5(b"Jefe", b"what do ya want for nothing?")),
    "750c783e6ab0b503eaa86e310a5db738",
  )
  let key_aa = Bytes::from_array(Array::make(16, (0xAA).to_byte()))
  let data_dd = Bytes::from_array(Array::make(50, (0xDD).to_byte()))
  assert_eq(
    to_hex(hmac_md5(key_aa, data_dd)),
    "56be34521d144c88dbb8c733f0e8b3f6",
  )
  let long_key = Bytes::from_array(Array::make(80, (0xAA).to_byte()))
  assert_eq(
    to_hex(
      hmac_md5(
        long_key, b"Test Using Larger Than Block-Size Key - Hash Key First",
      ),
    ),
    "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",
  )
}

///|
test "rc4: published keystream vectors" {
  assert_eq(to_hex(rc4(b"Key", b"Plaintext")), "bbf316e8d940af0ad3")
  assert_eq(to_hex(rc4(b"Wiki", b"pedia")), "1021bf0420")
  assert_eq(
    to_hex(rc4(b"Secret", b"Attack at dawn")),
    "45a01f645fc35b383552544b9bf5",
  )
}

///|
test "rc4: applying twice restores the input" {
  let key = b"\x01\x02\x03\x04\x05"
  let message = b"the quick brown fox jumps over the lazy dog"
  assert_eq(to_hex(rc4(key, rc4(key, message))), to_hex(message))
}

///|
/// An empty key has no schedule. The documented contract is the identity
/// cipher rather than a panic, which is what a zeroed state produces: every
/// keystream byte is zero.
test "rc4: an empty key is the identity, not a panic" {
  assert_eq(to_hex(rc4(b"", b"hello")), to_hex(b"hello"))
  assert_eq(to_hex(rc4(b"", b"")), "")
}
