///|
/// The three NTLM wire messages.
///
/// Only the fields this project actually consumes are modelled. A type 2
/// message is parsed so the client can answer it; a type 3 message is parsed
/// so a server (and the test suite) can check what a client sent. Encoding a
/// type 1 and a type 2 is enough to drive a real client, which is how the
/// implementation is tested against curl.
pub suberror MessageError {
  Truncated(Int)
  BadSignature
  BadMessageType(Int)
  BadField(Int, Int, Int)
}

///|
const SIGNATURE : Bytes = b"NTLMSSP\x00"

///|
fn has_signature(data : Bytes) -> Bool {
  if data.length() < 12 {
    return false
  }
  let mut same = true
  for i = 0; i < 8; i = i + 1 {
    if data[i] != SIGNATURE[i] {
      same = false
    }
  }
  same
}

///|
fn slice(data : Bytes, offset : Int, length : Int) -> Bytes raise MessageError {
  if offset < 0 || length < 0 || offset + length > data.length() {
    raise BadField(offset, length, data.length())
  }
  let out = FixedArray::make(length, b'\x00')
  for i = 0; i < length; i = i + 1 {
    out[i] = data[offset + i]
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
/// A security buffer: 2-byte length, 2-byte allocated length, 4-byte offset.
fn read_sec_buffer(data : Bytes, at : Int) -> (Int, Int) raise MessageError {
  if at + 8 > data.length() {
    raise Truncated(at + 8)
  }
  let length = data[at].to_int() | (data[at + 1].to_int() << 8)
  let offset = @crypto.read_u32le(data, at + 4).reinterpret_as_int()
  (length, offset)
}

///|
fn write_sec_buffer(
  out : FixedArray[Byte],
  at : Int,
  length : Int,
  offset : Int,
) -> Unit {
  out[at] = (length & 0xFF).to_byte()
  out[at + 1] = ((length >> 8) & 0xFF).to_byte()
  out[at + 2] = (length & 0xFF).to_byte()
  out[at + 3] = ((length >> 8) & 0xFF).to_byte()
  for i = 0; i < 4; i = i + 1 {
    out[at + 4 + i] = ((offset >> (i * 8)) & 0xFF).to_byte()
  }
}

///|
pub fn message_type(data : Bytes) -> Int raise MessageError {
  if data.length() < 12 {
    raise Truncated(data.length())
  }
  if !has_signature(data) {
    raise BadSignature
  }
  @crypto.read_u32le(data, 8).reinterpret_as_int()
}

///|
/// Type 1, the client's opening message. Emitted with empty domain and
/// workstation: both are optional and servers do not require them.
pub fn encode_type1(flags : UInt) -> Bytes {
  let out = FixedArray::make(32, b'\x00')
  for i = 0; i < 8; i = i + 1 {
    out[i] = SIGNATURE[i]
  }
  out[8] = b'\x01'
  for i = 0; i < 4; i = i + 1 {
    out[12 + i] = ((flags >> (i * 8)) & 0xFF).to_byte()
  }
  // Domain and workstation buffers both point past the header and carry 0.
  write_sec_buffer(out, 16, 0, 32)
  write_sec_buffer(out, 24, 0, 32)
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
pub struct Type2 {
  flags : UInt
  server_challenge : Bytes
  target_name : Bytes
  target_info : Bytes
}

///|
/// Parse a type 2 challenge. `target_info` is returned exactly as sent,
/// including its end-of-list pair; `make_blob` wants it without.
pub fn parse_type2(data : Bytes) -> Type2 raise MessageError {
  if message_type(data) != 2 {
    raise BadMessageType(message_type(data))
  }
  if data.length() < 48 {
    raise Truncated(data.length())
  }
  let (name_len, name_off) = read_sec_buffer(data, 12)
  let challenge = slice(data, 24, 8)
  let (info_len, info_off) = read_sec_buffer(data, 40)
  let name = if name_len == 0 { b"" } else { slice(data, name_off, name_len) }
  let info = if info_len == 0 { b"" } else { slice(data, info_off, info_len) }
  {
    flags: @crypto.read_u32le(data, 20),
    server_challenge: challenge,
    target_name: name,
    target_info: info,
  }
}

///|
pub fn Type2::flags(self : Type2) -> UInt {
  self.flags
}

///|
pub fn Type2::server_challenge(self : Type2) -> Bytes {
  self.server_challenge
}

///|
pub fn Type2::target_name(self : Type2) -> Bytes {
  self.target_name
}

///|
/// Target info without the trailing end-of-list pair, ready for `make_blob`.
///
/// The list is walked pair by pair rather than by looking at the last four
/// bytes, so a final pair whose value is zero (`MsvAvFlags = 0`) survives.
pub fn Type2::av_pairs(self : Type2) -> Bytes {
  let end = av_pairs_len(self.target_info)
  if end == self.target_info.length() {
    self.target_info
  } else {
    take_prefix(self.target_info, end)
  }
}

///|
/// Build a challenge message, used by the mock server and by the tests.
pub fn encode_type2(
  flags : UInt,
  server_challenge : Bytes,
  target_name : Bytes,
  target_info : Bytes,
) -> Bytes {
  let header = 48
  let out = FixedArray::make(
    header + target_name.length() + target_info.length(),
    b'\x00',
  )
  for i = 0; i < 8; i = i + 1 {
    out[i] = SIGNATURE[i]
  }
  out[8] = b'\x02'
  write_sec_buffer(out, 12, target_name.length(), header)
  for i = 0; i < 4; i = i + 1 {
    out[20 + i] = ((flags >> (i * 8)) & 0xFF).to_byte()
  }
  for i = 0; i < 8; i = i + 1 {
    out[24 + i] = server_challenge[i]
  }
  write_sec_buffer(out, 40, target_info.length(), header + target_name.length())
  for i = 0; i < target_name.length(); i = i + 1 {
    out[header + i] = target_name[i]
  }
  for i = 0; i < target_info.length(); i = i + 1 {
    out[header + target_name.length() + i] = target_info[i]
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
pub struct Type3 {
  flags : UInt
  lm_response : Bytes
  nt_response : Bytes
  domain : String
  user : String
  workstation : String
}

///|
/// Parse a type 3 message from any client. Strings are decoded as UTF-16LE;
/// malformed units are replaced rather than rejected, because a diagnostic
/// tool should still be able to show what arrived.
pub fn parse_type3(data : Bytes) -> Type3 raise MessageError {
  if message_type(data) != 3 {
    raise BadMessageType(message_type(data))
  }
  if data.length() < 64 {
    raise Truncated(data.length())
  }
  let (lm_len, lm_off) = read_sec_buffer(data, 12)
  let (nt_len, nt_off) = read_sec_buffer(data, 20)
  let (dom_len, dom_off) = read_sec_buffer(data, 28)
  let (user_len, user_off) = read_sec_buffer(data, 36)
  let (ws_len, ws_off) = read_sec_buffer(data, 44)
  {
    flags: @crypto.read_u32le(data, 60),
    lm_response: if lm_len == 0 {
      b""
    } else {
      slice(data, lm_off, lm_len)
    },
    nt_response: if nt_len == 0 {
      b""
    } else {
      slice(data, nt_off, nt_len)
    },
    domain: decode_utf16(slice(data, dom_off, dom_len)),
    user: decode_utf16(slice(data, user_off, user_len)),
    workstation: decode_utf16(slice(data, ws_off, ws_len)),
  }
}

///|
fn decode_utf16(data : Bytes) -> String {
  @utf16.decode_lossy(data, endianness=Little)
}

///|
pub fn Type3::user(self : Type3) -> String {
  self.user
}

///|
pub fn Type3::domain(self : Type3) -> String {
  self.domain
}

///|
pub fn Type3::workstation(self : Type3) -> String {
  self.workstation
}

///|
pub fn Type3::nt_response(self : Type3) -> Bytes {
  self.nt_response
}

///|
pub fn Type3::lm_response(self : Type3) -> Bytes {
  self.lm_response
}

///|
pub fn Type3::flags(self : Type3) -> UInt {
  self.flags
}

///|
/// Build a type 3 message. `session_key` may be empty: without
/// NEGOTIATE_KEY_EXCH the field is unused, and every server this project has
/// been tried against accepts an empty one.
pub fn encode_type3(
  user : String,
  domain : String,
  workstation : String,
  lm_response : Bytes,
  nt_response : Bytes,
  session_key : Bytes,
  flags : UInt,
) -> Bytes {
  let dom = @utf16.encode(domain, endianness=Little)
  let usr = @utf16.encode(user, endianness=Little)
  let ws = @utf16.encode(workstation, endianness=Little)
  let header = 64
  let total = header +
    dom.length() +
    usr.length() +
    ws.length() +
    lm_response.length() +
    nt_response.length() +
    session_key.length()
  let out = FixedArray::make(total, b'\x00')
  for i = 0; i < 8; i = i + 1 {
    out[i] = SIGNATURE[i]
  }
  out[8] = b'\x03'
  let mut offset = header
  write_sec_buffer(out, 28, dom.length(), offset)
  offset = offset + dom.length()
  write_sec_buffer(out, 36, usr.length(), offset)
  offset = offset + usr.length()
  write_sec_buffer(out, 44, ws.length(), offset)
  offset = offset + ws.length()
  write_sec_buffer(out, 12, lm_response.length(), offset)
  offset = offset + lm_response.length()
  write_sec_buffer(out, 20, nt_response.length(), offset)
  offset = offset + nt_response.length()
  write_sec_buffer(out, 52, session_key.length(), offset)
  for i = 0; i < 4; i = i + 1 {
    out[60 + i] = ((flags >> (i * 8)) & 0xFF).to_byte()
  }
  let mut at = header
  for i = 0; i < dom.length(); i = i + 1 {
    out[at + i] = dom[i]
  }
  at = at + dom.length()
  for i = 0; i < usr.length(); i = i + 1 {
    out[at + i] = usr[i]
  }
  at = at + usr.length()
  for i = 0; i < ws.length(); i = i + 1 {
    out[at + i] = ws[i]
  }
  at = at + ws.length()
  for i = 0; i < lm_response.length(); i = i + 1 {
    out[at + i] = lm_response[i]
  }
  at = at + lm_response.length()
  for i = 0; i < nt_response.length(); i = i + 1 {
    out[at + i] = nt_response[i]
  }
  at = at + nt_response.length()
  for i = 0; i < session_key.length(); i = i + 1 {
    out[at + i] = session_key[i]
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
/// Tokens travel base64-encoded inside `Authorization` and
/// `WWW-Authenticate`. These two helpers exist so callers do not have to know
/// which base64 flavour the protocol uses (standard, padded, with whitespace
/// tolerated on the way in).
pub fn token_to_header(token : Bytes) -> String {
  @base64.encode(token)
}

///|
pub fn token_from_header(text : String) -> Bytes raise {
  @base64.decode(text, ignore_whitespace=true)
}
