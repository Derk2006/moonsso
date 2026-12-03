///|
/// MD5 (RFC 1321).
///
/// Needed because NTLM's response and RC4-HMAC both use HMAC-MD5. MD4 (used
/// for the NT hash) is a different function and lives in `md4.mbt`; mixing the
/// two is the classic way to get a wrong answer that still looks plausible.
fn md5_rotl(x : UInt, n : Int) -> UInt {
  (x << n) | (x >> (32 - n))
}

///|
fn md5_f(x : UInt, y : UInt, z : UInt) -> UInt {
  (x & y) | ((x ^ 0xFFFFFFFFU) & z)
}

///|
fn md5_g(x : UInt, y : UInt, z : UInt) -> UInt {
  (x & z) | (y & (z ^ 0xFFFFFFFFU))
}

///|
fn md5_h(x : UInt, y : UInt, z : UInt) -> UInt {
  x ^ y ^ z
}

///|
fn md5_i(x : UInt, y : UInt, z : UInt) -> UInt {
  y ^ (x | (z ^ 0xFFFFFFFFU))
}

///|
/// T[i] = floor(2^32 * abs(sin(i + 1))), the constant table from RFC 1321.
let t_table : FixedArray[UInt] = [
  0xD76AA478U, 0xE8C7B756U, 0x242070DBU, 0xC1BDCEEEU, 0xF57C0FAFU, 0x4787C62AU, 0xA8304613U,
  0xFD469501U, 0x698098D8U, 0x8B44F7AFU, 0xFFFF5BB1U, 0x895CD7BEU, 0x6B901122U, 0xFD987193U,
  0xA679438EU, 0x49B40821U, 0xF61E2562U, 0xC040B340U, 0x265E5A51U, 0xE9B6C7AAU, 0xD62F105DU,
  0x02441453U, 0xD8A1E681U, 0xE7D3FBC8U, 0x21E1CDE6U, 0xC33707D6U, 0xF4D50D87U, 0x455A14EDU,
  0xA9E3E905U, 0xFCEFA3F8U, 0x676F02D9U, 0x8D2A4C8AU, 0xFFFA3942U, 0x8771F681U, 0x6D9D6122U,
  0xFDE5380CU, 0xA4BEEA44U, 0x4BDECFA9U, 0xF6BB4B60U, 0xBEBFBC70U, 0x289B7EC6U, 0xEAA127FAU,
  0xD4EF3085U, 0x04881D05U, 0xD9D4D039U, 0xE6DB99E5U, 0x1FA27CF8U, 0xC4AC5665U, 0xF4292244U,
  0x432AFF97U, 0xAB9423A7U, 0xFC93A039U, 0x655B59C3U, 0x8F0CCC92U, 0xFFEFF47DU, 0x85845DD1U,
  0x6FA87E4FU, 0xFE2CE6E0U, 0xA3014314U, 0x4E0811A1U, 0xF7537E82U, 0xBD3AF235U, 0x2AD7D2BBU,
  0xEB86D391U,
]

///|
let s_table : FixedArray[Int] = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9,
  14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
]

///|
fn md5_compress(state : FixedArray[UInt], block : Bytes, offset : Int) -> Unit {
  let m = FixedArray::make(16, 0U)
  for i = 0; i < 16; i = i + 1 {
    m[i] = read_u32le(block, offset + i * 4)
  }
  let mut a = state[0]
  let mut b = state[1]
  let mut c = state[2]
  let mut d = state[3]
  for i = 0; i < 64; i = i + 1 {
    let (f, g) = if i < 16 {
      (md5_f(b, c, d), i)
    } else if i < 32 {
      (md5_g(b, c, d), (5 * i + 1) % 16)
    } else if i < 48 {
      (md5_h(b, c, d), (3 * i + 5) % 16)
    } else {
      (md5_i(b, c, d), 7 * i % 16)
    }
    let sum = a + f + t_table[i] + m[g]
    let rotated = md5_rotl(sum, s_table[i])
    a = d
    d = c
    c = b
    b = b + rotated
  }
  state[0] = state[0] + a
  state[1] = state[1] + b
  state[2] = state[2] + c
  state[3] = state[3] + d
}

///|
/// MD5 digest, 16 bytes.
pub fn md5(data : Bytes) -> Bytes {
  let state = FixedArray::make(4, 0U)
  state[0] = 0x67452301U
  state[1] = 0xEFCDAB89U
  state[2] = 0x98BADCFEU
  state[3] = 0x10325476U
  let padded = pad(data)
  let mut offset = 0
  while offset < padded.length() {
    md5_compress(state, padded, offset)
    offset = offset + 64
  }
  let out = FixedArray::make(16, b'\x00')
  write_u32le(out, 0, state[0])
  write_u32le(out, 4, state[1])
  write_u32le(out, 8, state[2])
  write_u32le(out, 12, state[3])
  FixedArray::unsafe_reinterpret_as_bytes(out)
}
