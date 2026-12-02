/// HMAC-MD5 (RFC 2104).
///
/// NTLMv2 answers are HMAC-MD5 over the server's challenge blob, and
/// RC4-HMAC in Kerberos derives its keys the same way. Both use MD4, so the
/// two live next to each other.

const BLOCK : Int = 64

/// HMAC-MD5, 16 bytes.
pub fn hmac_md5(key : Bytes, message : Bytes) -> Bytes {
  let shortened = if key.length() > BLOCK { md5(key) } else { key }
  let key_block = FixedArray::make(BLOCK, b'\x00')
  for i = 0; i < BLOCK; i = i + 1 {
    key_block[i] = if i < shortened.length() {
      shortened[i]
    } else {
      b'\x00'
    }
  }
  let inner = FixedArray::make(BLOCK + message.length(), b'\x00')
  for i = 0; i < BLOCK; i = i + 1 {
    inner[i] = (key_block[i].to_int() ^ 0x36).to_byte()
  }
  for i = 0; i < message.length(); i = i + 1 {
    inner[BLOCK + i] = message[i]
  }
  let inner_digest = md5(FixedArray::unsafe_reinterpret_as_bytes(inner))
  let outer = FixedArray::make(BLOCK + 16, b'\x00')
  for i = 0; i < BLOCK; i = i + 1 {
    outer[i] = (key_block[i].to_int() ^ 0x5C).to_byte()
  }
  for i = 0; i < 16; i = i + 1 {
    outer[BLOCK + i] = inner_digest[i]
  }
  md5(FixedArray::unsafe_reinterpret_as_bytes(outer))
}
