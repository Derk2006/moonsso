/// MD4 (RFC 1320).
///
/// NTLM hashes the password with MD4 over its UTF-16LE form, so this is the
/// first thing the authentication code needs. Kept in its own package because
/// MD4 is also what RC4-HMAC uses inside Kerberos.

///|
/// Rotate a 32-bit word left by `n` bits.
fn rotl(x : UInt, n : Int) -> UInt {
  (x << n) | (x >> (32 - n))
}

///|
fn f(x : UInt, y : UInt, z : UInt) -> UInt {
  (x & y) | ((x ^ 0xFFFFFFFFU) & z)
}

///|
fn g(x : UInt, y : UInt, z : UInt) -> UInt {
  (x & y) | (x & z) | (y & z)
}

///|
fn h(x : UInt, y : UInt, z : UInt) -> UInt {
  x ^ y ^ z
}

///|
fn write_u32le(out : FixedArray[Byte], offset : Int, value : UInt) -> Unit {
  out[offset] = (value & 0xFF).to_byte()
  out[offset + 1] = ((value >> 8) & 0xFF).to_byte()
  out[offset + 2] = ((value >> 16) & 0xFF).to_byte()
  out[offset + 3] = ((value >> 24) & 0xFF).to_byte()
}

///|
/// Pad the message the way MD4 wants: 0x80, zeros, then the bit length as a
/// little-endian 64-bit integer. The result is always a multiple of 64 bytes.
pub fn pad(data : Bytes) -> Bytes {
  let len = data.length()
  let padded = ((len + 8) / 64 + 1) * 64
  let out = FixedArray::make(padded, b'\x00')
  for i = 0; i < len; i = i + 1 {
    out[i] = data[i]
  }
  out[len] = b'\x80'
  let bits = len.to_uint64() * 8UL
  for i = 0; i < 8; i = i + 1 {
    out[padded - 8 + i] = ((bits >> (i * 8)) & 0xFFUL).to_byte()
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
fn compress(state : FixedArray[UInt], block : Bytes, offset : Int) -> Unit {
  let x = FixedArray::make(16, 0U)
  for i = 0; i < 16; i = i + 1 {
    x[i] = read_u32le(block, offset + i * 4)
  }
  let mut a = state[0]
  let mut b = state[1]
  let mut c = state[2]
  let mut d = state[3]
  // Round 1: F, k = 0..15 in order, shifts 3, 7, 11, 19.
  for i = 0; i < 16; i = i + 1 {
    let s = [3, 7, 11, 19][i % 4]
    match i % 4 {
      0 => a = rotl(a + f(b, c, d) + x[i], s)
      1 => d = rotl(d + f(a, b, c) + x[i], s)
      2 => c = rotl(c + f(d, a, b) + x[i], s)
      _ => b = rotl(b + f(c, d, a) + x[i], s)
    }
  }
  // Round 2: G, k = 0,4,8,12,1,5,9,13,..., shifts 3, 5, 9, 13.
  for i = 0; i < 16; i = i + 1 {
    let k = i % 4 * 4 + i / 4
    let s = [3, 5, 9, 13][i % 4]
    match i % 4 {
      0 => a = rotl(a + g(b, c, d) + x[k] + 0x5A827999U, s)
      1 => d = rotl(d + g(a, b, c) + x[k] + 0x5A827999U, s)
      2 => c = rotl(c + g(d, a, b) + x[k] + 0x5A827999U, s)
      _ => b = rotl(b + g(c, d, a) + x[k] + 0x5A827999U, s)
    }
  }
  // Round 3: H, k = 0,8,4,12,2,10,6,14,..., shifts 3, 9, 11, 15.
  for i = 0; i < 16; i = i + 1 {
    let k = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i]
    let s = [3, 9, 11, 15][i % 4]
    match i % 4 {
      0 => a = rotl(a + h(b, c, d) + x[k] + 0x6ED9EBA1U, s)
      1 => d = rotl(d + h(a, b, c) + x[k] + 0x6ED9EBA1U, s)
      2 => c = rotl(c + h(d, a, b) + x[k] + 0x6ED9EBA1U, s)
      _ => b = rotl(b + h(c, d, a) + x[k] + 0x6ED9EBA1U, s)
    }
  }
  state[0] = state[0] + a
  state[1] = state[1] + b
  state[2] = state[2] + c
  state[3] = state[3] + d
}

///|
/// MD4 digest, 16 bytes.
pub fn md4(data : Bytes) -> Bytes {
  let state = FixedArray::make(4, 0U)
  state[0] = 0x67452301U
  state[1] = 0xEFCDAB89U
  state[2] = 0x98BADCFEU
  state[3] = 0x10325476U
  let padded = pad(data)
  let mut offset = 0
  while offset < padded.length() {
    compress(state, padded, offset)
    offset = offset + 64
  }
  let out = FixedArray::make(16, b'\x00')
  write_u32le(out, 0, state[0])
  write_u32le(out, 4, state[1])
  write_u32le(out, 8, state[2])
  write_u32le(out, 12, state[3])
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
/// Lowercase hex, for test vectors and for the CLI's debug output.
pub fn to_hex(data : Bytes) -> String {
  let digits = "0123456789abcdef"
  let buf = StringBuilder()
  for i = 0; i < data.length(); i = i + 1 {
    let v = data[i].to_int()
    match digits[(v >> 4) & 0xF].to_char() {
      Some(c) => buf.write_char(c)
      None => ()
    }
    match digits[v & 0xF].to_char() {
      Some(c) => buf.write_char(c)
      None => ()
    }
  }
  buf.to_string()
}
