///|
/// Concatenation, and little-endian helpers shared by the protocol code.
/// Kept here because the crypto package is the only one that builds buffers
/// byte by byte.
pub fn concat(left : Bytes, right : Bytes) -> Bytes {
  let out = FixedArray::make(left.length() + right.length(), b'\x00')
  for i = 0; i < left.length(); i = i + 1 {
    out[i] = left[i]
  }
  for i = 0; i < right.length(); i = i + 1 {
    out[left.length() + i] = right[i]
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
/// Little-endian 64-bit write, used for FILETIME timestamps.
pub fn write_u64le(
  out : FixedArray[Byte],
  offset : Int,
  value : UInt64,
) -> Unit {
  for i = 0; i < 8; i = i + 1 {
    out[offset + i] = ((value >> (i * 8)) & 0xFFUL).to_byte()
  }
}

///|
/// Little-endian 64-bit read, used for FILETIME timestamps and for the
/// timestamp AV pair.
pub fn read_u64le(data : Bytes, offset : Int) -> UInt64 {
  let mut value = 0UL
  for i = 0; i < 8; i = i + 1 {
    value = value | (data[offset + i].to_int().to_uint64() << (i * 8))
  }
  value
}

///|
/// Little-endian 32-bit read, exposed for the message parsers.
pub fn read_u32le(data : Bytes, offset : Int) -> UInt {
  data[offset].to_int().reinterpret_as_uint() |
  (data[offset + 1].to_int().reinterpret_as_uint() << 8) |
  (data[offset + 2].to_int().reinterpret_as_uint() << 16) |
  (data[offset + 3].to_int().reinterpret_as_uint() << 24)
}

///|
/// 8 hex digits, for printing NTLM negotiation flags.
pub fn hex_u32(value : UInt) -> String {
  let digits = "0123456789abcdef"
  let buf = StringBuilder()
  for i = 0; i < 8; i = i + 1 {
    let nibble = ((value >> ((7 - i) * 4)) & 0xF).reinterpret_as_int()
    match digits[nibble].to_char() {
      Some(c) => buf.write_char(c)
      None => ()
    }
  }
  buf.to_string()
}
