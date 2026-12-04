///|
/// RC4 (also called ARC2), 256-byte state.
///
/// NTLM uses it for the key exchange blob and for message signing; Kerberos
/// RC4-HMAC uses it as the encryption function. The cipher is broken and must
/// not be used for new confidentiality work — here it is only ever applied to
/// material that the protocol already defines.
pub struct Rc4 {
  state : FixedArray[Int]
  mut i : Int
  mut j : Int
}

///|
/// Key schedule. Keys of 1..256 bytes are accepted; an empty key has no
/// schedule to build, so it yields the identity cipher rather than a panic.
/// That is a guard against misuse, not a mode: a zeroed state makes every
/// keystream byte zero, so `apply` returns its input unchanged. Callers must
/// still treat an empty key as a bug.
pub fn Rc4::new(key : Bytes) -> Rc4 {
  if key.length() == 0 {
    return { state: FixedArray::make(256, 0), i: 0, j: 0 }
  }
  let state = FixedArray::make(256, 0)
  for i = 0; i < 256; i = i + 1 {
    state[i] = i
  }
  let mut j = 0
  for i = 0; i < 256; i = i + 1 {
    j = (j + state[i] + key[i % key.length()].to_int()) & 0xFF
    let tmp = state[i]
    state[i] = state[j]
    state[j] = tmp
  }
  { state, i: 0, j: 0, }
}

///|
fn Rc4::next(self : Rc4) -> Int {
  self.i = (self.i + 1) & 0xFF
  self.j = (self.j + self.state[self.i]) & 0xFF
  let tmp = self.state[self.i]
  self.state[self.i] = self.state[self.j]
  self.state[self.j] = tmp
  self.state[(self.state[self.i] + self.state[self.j]) & 0xFF]
}

///|
/// XOR the keystream into `data`, returning a new buffer.
pub fn Rc4::apply(self : Rc4, data : Bytes) -> Bytes {
  let out = FixedArray::make(data.length(), b'\x00')
  for i = 0; i < data.length(); i = i + 1 {
    out[i] = (data[i].to_int() ^ self.next()).to_byte()
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
/// Convenience for the common "encrypt a whole buffer with a fresh key" case.
pub fn rc4(key : Bytes, data : Bytes) -> Bytes {
  Rc4::new(key).apply(data)
}
