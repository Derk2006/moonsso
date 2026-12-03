///|
/// The conversation: a client that answers a challenge and a server that
/// issues one and checks the answer. Both work on header values, so the HTTP
/// stack around them stays the caller's business.
const CLIENT_FLAGS : UInt = 0x00088207U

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
/// Target info as a Windows server sends it: the domain and the machine name,
/// then the end-of-list pair.
fn target_info(domain : String, computer : String) -> Bytes {
  @crypto.concat(
    @crypto.concat(av_pair(2, utf16(domain)), av_pair(1, utf16(computer))),
    b"\x00\x00\x00\x00",
  )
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
/// The first `Authorization` value, to be sent after a bare 401.
pub fn Client::start(self : Client) -> String {
  let token = @ntlm.encode_type1(self.flags)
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
  let type3 = @ntlm.encode_type3(
    self.user,
    self.domain,
    self.workstation,
    b"",
    nt,
    b"",
    self.flags,
  )
  if same_scheme(challenge.scheme(), "Negotiate") {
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
  {
    user,
    domain,
    password,
    challenge,
    target_domain: domain,
    computer: "SERVER",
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
  let type2 = @ntlm.encode_type2(
    SERVER_FLAGS,
    self.challenge,
    utf16(self.target_domain),
    target_info(self.target_domain, self.computer),
  )
  if same_scheme(request.scheme(), "Negotiate") {
    challenge_header_with_token(
      "Negotiate",
      @spnego.wrap_response_state(type2, 1),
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
  @ntlm.verify_response(
    self.user,
    self.domain,
    self.password,
    self.challenge,
    msg.nt_response(),
  )
}
