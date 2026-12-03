///|
/// The conversation: a client that answers a challenge and a server that
/// issues one and checks the answer. Both work on header values, so the HTTP
/// stack around them stays the caller's business.

///|
/// UNICODE | OEM | REQUEST_TARGET | NTLM | ALWAYS_SIGN |
/// EXTENDED_SESSIONSECURITY | TARGET_INFO.
///
/// `TARGET_INFO` is what tells the server to populate the challenge's AV
/// pairs; without it a strict server may omit the timestamp and the SPN, and
/// the blob then loses the binding those pairs provide.
const CLIENT_FLAGS : UInt = 0x00888207U

///|
const SERVER_FLAGS : UInt = 0x20888201U

///|
fn le16(value : Int) -> Bytes {
  let out = FixedArray::make(2, b'\x00')
  out[0] = (value & 0xFF).to_byte()
  out[1] = ((value >> 8) & 0xFF).to_byte()
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
/// One AV pair: 2-byte id, 2-byte length, value.
fn av_pair(id : Int, value : Bytes) -> Bytes {
  @crypto.concat(@crypto.concat(le16(id), le16(value.length())), value)
}

///|
fn utf16(text : String) -> Bytes {
  @utf16.encode(text, endianness=Little)
}

///|
fn u32le(value : UInt) -> Bytes {
  let out = FixedArray::make(4, b'\x00')
  for i = 0; i < 4; i = i + 1 {
    out[i] = ((value >> (i * 8)) & 0xFFU).to_byte()
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
fn u64le(value : UInt64) -> Bytes {
  let out = FixedArray::make(8, b'\x00')
  for i = 0; i < 8; i = i + 1 {
    out[i] = ((value >> (i * 8)) & 0xFFUL).to_byte()
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
/// Target info as a Windows server sends it: the domain and the machine name,
/// then the end-of-list pair. A server that wants a MIC adds `MsvAvFlags` with
/// bit 1 set and a timestamp — a timestamp alone is enough to make most
/// clients sign, and Windows servers send it for the same reason.
fn target_info(
  domain : String,
  computer : String,
  mic_required : Bool,
  timestamp : UInt64,
) -> Bytes {
  let base = @crypto.concat(
    av_pair(2, utf16(domain)),
    av_pair(1, utf16(computer)),
  )
  let signed = if mic_required {
    @crypto.concat(
      @crypto.concat(base, av_pair(6, u32le(2U))),
      av_pair(7, u64le(timestamp)),
    )
  } else {
    base
  }
  @crypto.concat(signed, b"\x00\x00\x00\x00")
}

///|
fn first16(data : Bytes) -> Bytes {
  let out = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    out[i] = data[i]
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
pub struct Client {
  user : String
  domain : String
  password : String
  workstation : String
  spnego : Bool
  client_challenge : Bytes
  timestamp : UInt64
  flags : UInt
}

///|
pub fn Client::new(user : String, domain : String, password : String) -> Client {
  {
    user,
    domain,
    password,
    workstation: "",
    spnego: true,
    client_challenge: b"\x00\x00\x00\x00\x00\x00\x00\x00",
    timestamp: 0UL,
    flags: CLIENT_FLAGS,
  }
}

///|
/// A client with a fixed client challenge and timestamp, which is what tests
/// and reproducible runs need. Deterministic challenges are not for production.
pub fn Client::with_fixed_challenge(
  user : String,
  domain : String,
  password : String,
  client_challenge : Bytes,
  timestamp : UInt64,
) -> Client {
  {
    user,
    domain,
    password,
    workstation: "",
    spnego: true,
    client_challenge,
    timestamp,
    flags: CLIENT_FLAGS,
  }
}

///|
pub fn Client::bare(self : Client) -> Client {
  {
    user: self.user,
    domain: self.domain,
    password: self.password,
    workstation: self.workstation,
    spnego: false,
    client_challenge: self.client_challenge,
    timestamp: self.timestamp,
    flags: self.flags,
  }
}

///|
/// The raw NTLM negotiate message this client sends. Exposed because a MIC is
/// computed over exactly these bytes, so a caller that builds the exchange by
/// hand must use the same message rather than one with its own flags.
pub fn Client::type1_token(self : Client) -> Bytes {
  @ntlm.encode_type1(self.flags)
}

///|
/// The first `Authorization` value, to be sent after a bare 401.
pub fn Client::start(self : Client) -> String {
  let token = self.type1_token()
  if self.spnego {
    authorization_header("Negotiate", @spnego.wrap_init(token))
  } else {
    authorization_header("NTLM", token)
  }
}

///|
/// The second `Authorization` value, built from the server's
/// `WWW-Authenticate` header. The answer uses the scheme the server offered,
/// so a server that skips SPNEGO still gets a bare NTLM message back.
pub fn Client::answer(self : Client, www_authenticate : String) -> String raise {
  let challenges = parse_challenges(www_authenticate)
  let challenge = match preferred(challenges) {
    Some(c) => c
    None => raise Malformed("no usable NTLM or Negotiate challenge")
  }
  let bare = @spnego.unwrap(challenge.token())
  let msg = @ntlm.parse_type2(bare)
  let blob = @ntlm.make_blob(
    self.timestamp,
    self.client_challenge,
    msg.av_pairs(),
  )
  let nt = @ntlm.ntlmv2_response(
    self.user,
    self.domain,
    self.password,
    msg.server_challenge(),
    blob,
  )
  let type3 = if msg.requires_mic() {
    // The MIC covers the negotiate message, the challenge and the answer, with
    // the MIC field itself zero while it is computed.
    let zero_mic = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    let unsigned = @ntlm.encode_type3_with_mic(
      self.user,
      self.domain,
      self.workstation,
      b"",
      nt,
      b"",
      self.flags,
      zero_mic,
    )
    let key = @ntlm.session_base_key(
      self.user,
      self.domain,
      self.password,
      first16(nt),
    )
    let mic = @ntlm.compute_mic(key, self.type1_token(), bare, unsigned)
    @ntlm.encode_type3_with_mic(
      self.user,
      self.domain,
      self.workstation,
      b"",
      nt,
      b"",
      self.flags,
      mic,
    )
  } else {
    @ntlm.encode_type3(
      self.user,
      self.domain,
      self.workstation,
      b"",
      nt,
      b"",
      self.flags,
    )
  }
  if self.spnego && same_scheme(challenge.scheme(), "Negotiate") {
    authorization_header("Negotiate", @spnego.wrap_response(type3))
  } else {
    authorization_header("NTLM", type3)
  }
}

///|
pub struct Server {
  user : String
  domain : String
  password : String
  challenge : Bytes
  target_domain : String
  computer : String
  mic_required : Bool
  mut last_type1 : Bytes
  mut last_type2 : Bytes
}

///|
/// `challenge` must be fresh per connection in real use; it is a parameter so
/// that tests and demos can pin it.
pub fn Server::new(
  user : String,
  domain : String,
  password : String,
  challenge : Bytes,
) -> Server {
  if challenge.length() != 8 {
    abort("Server::new: the challenge must be 8 bytes")
  }
  {
    user,
    domain,
    password,
    challenge,
    target_domain: domain,
    computer: "SERVER",
    mic_required: false,
    last_type1: b"",
    last_type2: b"",
  }
}

///|
/// Ask the client for a MIC. The challenge then carries `MsvAvFlags = 0x2` and
/// a timestamp, and `accept` checks the field instead of ignoring it.
pub fn Server::require_mic(self : Server) -> Server {
  {
    user: self.user,
    domain: self.domain,
    password: self.password,
    challenge: self.challenge,
    target_domain: self.target_domain,
    computer: self.computer,
    mic_required: true,
    last_type1: b"",
    last_type2: b"",
  }
}

///|
/// The type 2 message this server would send, wrapped if the client spoke
/// SPNEGO. `authorization` is what arrived, so the reply mirrors its scheme.
pub fn Server::challenge_for(
  self : Server,
  authorization : String,
) -> String raise {
  let request = parse_authorization(authorization)
  self.last_type1 = @spnego.unwrap(request.token())
  let type2 = @ntlm.encode_type2(
    SERVER_FLAGS,
    self.challenge,
    utf16(self.target_domain),
    target_info(self.target_domain, self.computer, self.mic_required, 0UL),
  )
  self.last_type2 = type2
  if same_scheme(request.scheme(), "Negotiate") {
    challenge_header_with_token(
      "Negotiate",
      @spnego.wrap_challenge(type2, @spnego.AcceptIncomplete),
    )
  } else {
    challenge_header_with_token("NTLM", type2)
  }
}

///|
/// Check a client's answer against the password this server knows.
pub fn Server::accept(self : Server, authorization : String) -> Bool raise {
  let request = parse_authorization(authorization)
  let bare = @spnego.unwrap(request.token())
  let msg = @ntlm.parse_type3(bare)
  let proof_ok = @ntlm.verify_response(
    self.user,
    self.domain,
    self.password,
    self.challenge,
    msg.nt_response(),
  )
  if !proof_ok {
    return false
  }
  if self.mic_required {
    let key = @ntlm.session_base_key(
      self.user,
      self.domain,
      self.password,
      first16(msg.nt_response()),
    )
    return @ntlm.verify_mic(key, self.last_type1, self.last_type2, bare)
  }
  true
}
