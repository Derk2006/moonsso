///|
/// moonsso: NTLMv2 from the command line.
///
///   moonsso type2 <base64>                       describe a challenge message
///   moonsso respond --user U --domain D --password P --challenge <hex>
///                   [--client-challenge <hex>] [--target-info <hex>]
///                   [--timestamp <filetime>] [--workstation W]
///   moonsso verify --user U --domain D --password P --challenge <hex>
///                  --type3 <base64>
///
/// Hex is accepted with or without separators; base64 is what goes on the wire
/// inside `WWW-Authenticate` and `Authorization`.
fn usage() -> Unit {
  println("moonsso - NTLMv2 for MoonBit")
  println("")
  println("  moonsso type1")
  println("  moonsso type2 <base64>")
  println(
    "  moonsso respond --user U --domain D --password P --challenge <hex> [options]",
  )
  println(
    "  moonsso verify  --user U --domain D --password P --challenge <hex> --type3 <base64>",
  )
  println("  moonsso spnego  <type1-base64>")
  println("  moonsso unwrap  <token-base64>")
  println(
    "  moonsso answer  --user U --domain D --password P --www <header> [--bare]",
  )
  println("  moonsso negotiate [--user U] [--domain D] [--password P] [--mic]")
  println("                    [--mechlist-mic]")
  println("")
  println("respond options:")
  println("  --spnego                   also print an Authorization value")
  println("  --client-challenge <hex>   8 bytes, default 0000000000000000")
  println("  --target-info <hex>        AV pairs without the end-of-list pair")
  println("  --timestamp <filetime>     default: the challenge's MsvAvTimestamp, else 0")
  println("  --workstation <name>       default empty")
  println("")
  println(
    "respond cannot sign a MIC: it never sees the server's exact type 2 bytes.",
  )
  println("Use `negotiate --mic` or `http.Client` for a signed answer.")
  println("")
  println("answer options:")
  println("  --www <header>             the WWW-Authenticate value, required")
  println("  --client-challenge <hex>   8 bytes, default 0000000000000000")
  println("  --timestamp <filetime>     default: the challenge's MsvAvTimestamp, else 0")
  println("  --bare                     answer with NTLM instead of Negotiate")
}

///|
fn fail(message : String) -> Unit raise {
  raise Failure(message)
}

///|
/// A required positional argument. Indexing `rest[0]` directly traps on an
/// empty array, which turns a missing argument into a stack trace instead of
/// the usage message the caller needs.
fn positional(args : Array[String], at : Int, what : String) -> String raise {
  if at >= args.length() {
    fail("missing argument: " + what)
  }
  args[at]
}

///|
fn hex_digit(c : Char) -> Int? {  let v = c.to_int()
  if v >= 48 && v <= 57 {
    return Some(v - 48)
  }
  if v >= 97 && v <= 102 {
    return Some(v - 87)
  }
  if v >= 65 && v <= 70 {
    return Some(v - 55)
  }
  None
}

///|
/// One UTF-16 code unit as a `Char`. A code unit that is half of a surrogate
/// pair has no `Char`, and unwrapping it turns a mistyped argument into a
/// stack trace. The replacement character fails the digit checks below, so
/// the caller gets a normal error message.
fn unit_or_replacement(text : String, at : Int) -> Char {
  match text[at].to_char() {
    Some(c) => c
    None => '\u{FFFD}'
  }
}

///|
fn parse_hex(text : String) -> Bytes raise {
  let clean = StringBuilder()
  for i = 0; i < text.length(); i = i + 1 {
    let c = unit_or_replacement(text, i)
    if c != ' ' && c != ':' && c != '-' {
      clean.write_char(c)
    }
  }
  let s = clean.to_string()
  if s.length() % 2 != 0 {
    fail("hex needs an even number of digits")
  }
  let out = FixedArray::make(s.length() / 2, b'\x00')
  for i = 0; i < out.length(); i = i + 1 {
    let hi = match hex_digit(unit_or_replacement(s, i * 2)) {
      Some(value) => value
      None => raise Failure("invalid hex digit at " + (i * 2).to_string())
    }
    let lo = match hex_digit(unit_or_replacement(s, i * 2 + 1)) {
      Some(value) => value
      None => raise Failure("invalid hex digit at " + (i * 2 + 1).to_string())
    }
    out[i] = ((hi * 16 + lo) & 0xFF).to_byte()
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
/// A decimal 64-bit value. `abc` used to become zero without a word, which
/// silently turned a mistyped timestamp into the lowest FILETIME value; a
/// timestamp that does not fit is also an error rather than a wrap.
fn parse_u64(text : String) -> UInt64 raise {
  if text.length() == 0 {
    fail("expected a decimal timestamp")
  }
  let mut value = 0UL
  for i = 0; i < text.length(); i = i + 1 {
    let c = unit_or_replacement(text, i)
    if c < '0' || c > '9' {
      fail("invalid decimal digit at " + i.to_string())
    }
    let digit = (c.to_int() - 48).to_uint64()
    // 1844674407370955161 is floor(UINT64_MAX / 10).
    if value > 1844674407370955161UL ||
      (value == 1844674407370955161UL && digit > 5UL) {
      fail("timestamp does not fit in 64 bits")
    }
    value = value * 10UL + digit
  }
  value
}

///|
fn describe_flags(flags : UInt) -> String {
  let names : Array[(UInt, String)] = [
    (0x00000001U, "UNICODE"),
    (0x00000002U, "OEM"),
    (0x00000004U, "REQUEST_TARGET"),
    (0x00000010U, "SIGN"),
    (0x00000020U, "SEAL"),
    (0x00000200U, "NTLM"),
    (0x00008000U, "ALWAYS_SIGN"),
    (0x00080000U, "EXTENDED_SESSION_SECURITY"),
    (0x00400000U, "TARGET_TYPE_SHARE"),
    (0x00800000U, "TARGET_INFO"),
    (0x02000000U, "VERSION"),
    (0x20000000U, "128"),
    (0x40000000U, "KEY_EXCH"),
    (0x80000000U, "56"),
  ]
  let out = StringBuilder()
  for pair in names {
    let (bit, name) = pair
    if (flags & bit) != 0U {
      if out.to_string().length() > 0 {
        out.write_string(" ")
      }
      out.write_string(name)
    }
  }
  out.to_string()
}

///|
fn cmd_type2(arg : String) -> Unit raise {
  let bytes = @ntlm.token_from_header(arg)
  let wrapped = @spnego.is_spnego(bytes)
  let bare = @spnego.unwrap(bytes)
  let msg = @ntlm.parse_type2(bare)
  if wrapped {
    println("layer    : spnego (type 2 was wrapped)")
  }
  println("message  : challenge (2)")
  println(
    "flags    : 0x" +
    @crypto.hex_u32(msg.flags()) +
    "  " +
    describe_flags(msg.flags()),
  )
  println("challenge: " + @crypto.to_hex(msg.server_challenge()))
  let name = @utf16.decode_lossy(msg.target_name(), endianness=Little)
  println("target   : " + name)
  println("av pairs : " + msg.av_pairs().length().to_string() + " bytes")
  println("target info (hex): " + @crypto.to_hex(msg.av_pairs()))
}

///|
fn cmd_respond(args : Array[String]) -> Unit raise {
  let mut user = ""
  let mut domain = ""
  let mut password = ""
  let mut challenge : Bytes = b""
  let mut client_challenge : Bytes = b"\x00\x00\x00\x00\x00\x00\x00\x00"
  let mut target_info : Bytes = b""
  let mut timestamp = 0UL
  let mut timestamp_given = false
  let mut workstation = ""
  let mut spnego = false
  let mut i = 0
  while i < args.length() {
    let key = args[i]
    if key == "--spnego" {
      spnego = true
      i = i + 1
      continue
    }
    if i + 1 >= args.length() {
      fail("missing value for " + key)
    }
    let value = args[i + 1]
    match key {
      "--user" => user = value
      "--domain" => domain = value
      "--password" => password = value
      "--challenge" => challenge = parse_hex(value)
      "--client-challenge" => client_challenge = parse_hex(value)
      "--target-info" => target_info = parse_hex(value)
      "--timestamp" => {
        timestamp = parse_u64(value)
        timestamp_given = true
      }
      "--workstation" => workstation = value
      _ => fail("unknown option " + key)
    }
    i = i + 2
  }
  if challenge.length() != 8 {
    fail("--challenge must be 8 bytes")
  }
  if client_challenge.length() != 8 {
    fail("--client-challenge must be 8 bytes")
  }
  // MS-NLMP 3.1.5.2.1: the blob's Time and an MsvAvTimestamp pair in the same
  // blob are the same value. A caller who extracted the AV pairs and also
  // passed --timestamp could otherwise hand a server two disagreeing numbers,
  // which is rejected as a replay with no hint about which argument was wrong.
  let info_timestamp = @ntlm.av_timestamp_of(target_info)
  if timestamp_given {
    match info_timestamp {
      Some(value) =>
        if value != timestamp {
          fail(
            "--timestamp disagrees with the challenge's MsvAvTimestamp; the blob's Time and AV 7 must be the same value",
          )
        }
      None => ()
    }
  } else {
    timestamp = match info_timestamp {
      Some(value) => value
      None => 0UL
    }
  }
  let blob = @ntlm.make_blob(timestamp, client_challenge, target_info)
  let nt = @ntlm.ntlmv2_response(user, domain, password, challenge, blob)
  let lm = @ntlm.lmv2_response(
    user, domain, password, challenge, client_challenge,
  )
  // UNICODE, OEM, REQUEST_TARGET, SIGN, NTLM, ALWAYS_SIGN,
  // EXTENDED_SESSION_SECURITY and TARGET_INFO: the same set `Client` offers,
  // so a hand-built answer has the same shape as the HTTP client's.
  let flags : UInt = 0x00888217U
  let type3 = @ntlm.encode_type3(user, domain, workstation, lm, nt, b"", flags)
  println("ntlmv2 response: " + @crypto.to_hex(nt))
  println("type3 (base64):" + @ntlm.token_to_header(type3))
  if spnego {
    println(
      "authorization : Negotiate " +
      @ntlm.token_to_header(@spnego.wrap_response(type3)),
    )
  }
}

///|
fn cmd_verify(args : Array[String]) -> Unit raise {
  let mut user = ""
  let mut domain = ""
  let mut password = ""
  let mut challenge : Bytes = b""
  let mut type3 = b""
  let mut i = 0
  while i < args.length() {
    let key = args[i]
    if i + 1 >= args.length() {
      fail("missing value for " + key)
    }
    let value = args[i + 1]
    match key {
      "--user" => user = value
      "--domain" => domain = value
      "--password" => password = value
      "--challenge" => challenge = parse_hex(value)
      "--type3" => type3 = @ntlm.token_from_header(value)
      "--authorization" => {
        let request = @http.parse_authorization(value)
        type3 = @spnego.unwrap(request.token())
      }
      _ => fail("unknown option " + key)
    }
    i = i + 2
  }
  if challenge.length() != 8 {
    fail("--challenge must be 8 bytes")
  }
  let msg = @ntlm.parse_type3(type3)
  println("user     : " + msg.user())
  println("domain   : " + msg.domain())
  println("workstat.: " + msg.workstation())
  println("flags    : 0x" + @crypto.hex_u32(msg.flags()))
  if msg.mic().length() == 16 {
    println("MIC      : " + @crypto.to_hex(msg.mic()))
  }
  if @ntlm.verify_response(user, domain, password, challenge, msg.nt_response()) {
    println("result   : ok")
  } else {
    println("result   : fail")
  }
}

///|
fn cmd_spnego(arg : String) -> Unit raise {
  let type1 = @ntlm.token_from_header(arg)
  let is_type1 = try @ntlm.message_type(type1) == 1 catch {
    _ => false
  }
  if !is_type1 {
    fail("expected a type 1 message")
  }
  let wrapped = @spnego.wrap_init(type1)
  println("spnego (base64): " + @ntlm.token_to_header(wrapped))
  println("spnego (hex)   : " + @crypto.to_hex(wrapped))
}

///|
fn cmd_unwrap(arg : String) -> Unit raise {
  let token = @ntlm.token_from_header(arg)
  println("outer    : " + @spnego.describe(token))
  let bare = @spnego.unwrap(token)
  println(
    "inner    : " +
    @spnego.describe(bare) +
    " (" +
    bare.length().to_string() +
    " bytes)",
  )
  let kind = @ntlm.message_type(bare)
  println("type     : " + kind.to_string())
  if kind == 2 {
    let msg = @ntlm.parse_type2(bare)
    println("challenge: " + @crypto.to_hex(msg.server_challenge()))
  }
}

///|
fn cmd_answer(args : Array[String]) -> Unit raise {
  let mut user = ""
  let mut domain = ""
  let mut password = ""
  let mut www = ""
  let mut client_challenge : Bytes = b"\x00\x00\x00\x00\x00\x00\x00\x00"
  let mut timestamp = 0UL
  let mut bare = false
  let mut i = 0
  while i < args.length() {
    let key = args[i]
    if key == "--bare" {
      bare = true
      i = i + 1
      continue
    }
    if i + 1 >= args.length() {
      fail("missing value for " + key)
    }
    let value = args[i + 1]
    match key {
      "--user" => user = value
      "--domain" => domain = value
      "--password" => password = value
      "--www" => www = value
      "--client-challenge" => client_challenge = parse_hex(value)
      "--timestamp" => timestamp = parse_u64(value)
      _ => fail("unknown option " + key)
    }
    i = i + 2
  }
  if www.length() == 0 {
    fail("--www is required")
  }
  if client_challenge.length() != 8 {
    fail("--client-challenge must be 8 bytes")
  }
  let client = @http.Client::with_fixed_challenge(
    user, domain, password, client_challenge, timestamp,
  )
  let answer = if bare { client.bare().answer(www) } else { client.answer(www) }
  let type3 = @spnego.unwrap(@http.parse_authorization(answer).token())
  let parsed = @ntlm.parse_type3(type3)
  println("authorization : " + answer)
  if parsed.mic().length() == 16 {
    println("MIC           : " + @crypto.to_hex(parsed.mic()))
  }
  println("type3 (base64):" + @ntlm.token_to_header(type3))
}

///|
fn cmd_negotiate(args : Array[String]) -> Unit raise {
  let mut user = "User"
  let mut domain = "Domain"
  let mut password = "Password"
  let mut mic = false
  let mut mechlist_mic = false
  let mut i = 0
  while i < args.length() {
    let key = args[i]
    if key == "--mic" {
      mic = true
      i = i + 1
      continue
    }
    if key == "--mechlist-mic" {
      mechlist_mic = true
      i = i + 1
      continue
    }
    if i + 1 >= args.length() {
      fail("missing value for " + key)
    }
    let value = args[i + 1]
    match key {
      "--user" => user = value
      "--domain" => domain = value
      "--password" => password = value
      _ => fail("unknown option " + key)
    }
    i = i + 2
  }
  let client = @http.Client::new(user, domain, password)
  let plain = @http.Server::new(
    user, domain, password, b"\x01\x23\x45\x67\x89\xab\xcd\xef",
  )
  // A server that wants the mechanism list signed is a server that cares about
  // integrity, so it asks for the message MIC as well — the two are separate
  // values and a real one sets both.
  let server = if mechlist_mic {
    plain.require_mic().require_mech_list_mic()
  } else if mic {
    plain.require_mic()
  } else {
    plain
  }
  println("GET / HTTP/1.1")
  println("")
  println("401 Unauthorized")
  println("WWW-Authenticate: Negotiate")
  println("")
  let first = client.start()
  println("GET / HTTP/1.1")
  println("Authorization: " + first)
  println("")
  let challenge = server.challenge_for(first)
  println("401 Unauthorized")
  println("WWW-Authenticate: " + challenge)
  println("")
  let answer = client.answer(challenge)
  println("GET / HTTP/1.1")
  println("Authorization: " + answer)
  println("")
  let bare = @spnego.unwrap(@http.parse_authorization(answer).token())
  let signed = @ntlm.parse_type3(bare)
  if signed.mic().length() == 16 {
    println("message  : authenticate (3) with a 16-byte MIC")
    println("MIC      : " + @crypto.to_hex(signed.mic()))
    println("")
  }
  if client.mech_list_mic().length() == 16 {
    println("mechListMIC : " + @crypto.to_hex(client.mech_list_mic()))
    println("")
  }
  if server.accept(answer) {
    if mechlist_mic {
      // The acceptor's last token: accept-completed plus its own MIC over the
      // same mechanism list, keyed in the other direction.
      let finish = server.finish_token()
      println("401 Unauthorized")
      println("WWW-Authenticate: " + finish)
      println("")
      if client.verify_acceptor_mic(finish) {
        println("acceptor MIC: verified")
      } else {
        println("acceptor MIC: rejected")
      }
      println("")
      println("GET / HTTP/1.1")
      println("Authorization: Negotiate")
      println("")
      println("200 OK")
    } else {
      println("200 OK")
    }
  } else {
    println("401 Unauthorized")
  }
}

///|
fn main {
  let argv = @env.args()
  // argv[0] is the interpreter on some backends and the program name on
  // others, so the subcommand is located by name instead of by index.
  let mut at = -1
  let mut i = 0
  while i < argv.length() && at < 0 {
    if argv[i] == "type1" ||
      argv[i] == "type2" ||
      argv[i] == "respond" ||
      argv[i] == "verify" ||
      argv[i] == "spnego" ||
      argv[i] == "unwrap" ||
      argv[i] == "answer" ||
      argv[i] == "negotiate" {
      at = i
    }
    i = i + 1
  }
  if at < 0 {
    usage()
    return
  }
  let command = argv[at]
  let rest : Array[String] = []
  let mut j = at + 1
  while j < argv.length() {
    rest.push(argv[j])
    j = j + 1
  }
  try {
    match command {
      "type1" => {
        // The same message `Client::start` wraps, so a caller can drive the
        // exchange by hand and still compute a matching MIC.
        let client = @http.Client::new("", "", "")
        println(@ntlm.token_to_header(client.type1_token()))
      }
      "type2" => cmd_type2(positional(rest, 0, "base64 type 2 token"))
      "respond" => cmd_respond(rest)
      "verify" => cmd_verify(rest)
      "spnego" => cmd_spnego(positional(rest, 0, "base64 type 1 token"))
      "unwrap" => cmd_unwrap(positional(rest, 0, "base64 token"))
      "answer" => cmd_answer(rest)
      "negotiate" => cmd_negotiate(rest)
      _ => usage()
    }
  } catch {
    Failure(message) => println("moonsso: " + message)
    e => println("moonsso: " + e.to_string())
  }
}
