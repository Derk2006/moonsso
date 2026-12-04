///|
/// Header parsing and a full client/server conversation, in both schemes.
const CHALLENGE : Bytes = b"\x01\x23\x45\x67\x89\xab\xcd\xef"

///|
fn scheme_of(header : String) -> String raise {
  @http.parse_authorization(header).scheme()
}

///|
test "two schemes in one header are both seen" {
  let challenges = @http.parse_challenges("Negotiate, NTLM")
  assert_eq(challenges.length(), 2)
  assert_eq(challenges[0].scheme(), "Negotiate")
  assert_eq(challenges[0].token().length(), 0)
  assert_eq(challenges[1].scheme(), "NTLM")
}

///|
test "a quoted comma does not split the header" {
  let challenges = @http.parse_challenges("Basic realm=\"a,b\", NTLM")
  assert_eq(challenges.length(), 2)
  assert_eq(challenges[0].scheme(), "Basic")
  assert_eq(challenges[1].scheme(), "NTLM")
}

///|
test "a challenge without a token is not usable" {
  let mut none_seen = false
  match @http.preferred(@http.parse_challenges("Negotiate, NTLM")) {
    None => none_seen = true
    Some(_) => ()
  }
  assert_true(none_seen)
}

///|
test "spnego is preferred over raw ntlm when both carry a token" {
  let token = @ntlm.token_to_header(b"\x01\x02\x03\x04")
  let picked = @http.preferred(
    @http.parse_challenges("NTLM " + token + ", Negotiate " + token),
  )
  match picked {
    Some(challenge) => assert_eq(challenge.scheme(), "Negotiate")
    None => abort("expected a challenge")
  }
}

///|
test "authorization round trips" {
  let value = @http.authorization_header("NTLM", b"\x01\x02\x03\x04")
  let parsed = @http.parse_authorization(value)
  assert_eq(parsed.scheme(), "NTLM")
  assert_eq(parsed.token().length(), 4)
  assert_eq(parsed.token()[0].to_int(), 1)
}

///|
test "a full spnego conversation ends in acceptance" {
  let client = @http.Client::new("User", "Domain", "Password")
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE)

  let first = client.start()
  assert_eq(scheme_of(first), "Negotiate")
  let challenge = server.challenge_for(first)
  assert_eq(scheme_of(challenge), "Negotiate")
  let answer = client.answer(challenge)
  assert_eq(scheme_of(answer), "Negotiate")
  assert_true(server.accept(answer))

  let wrong = @http.Server::new("User", "Domain", "not-the-password", CHALLENGE)
  assert_false(wrong.accept(answer))
}

///|
test "a bare ntlm conversation still works" {
  let client = @http.Client::new("User", "Domain", "Password").bare()
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE)

  let first = client.start()
  assert_eq(scheme_of(first), "NTLM")
  let challenge = server.challenge_for(first)
  assert_eq(scheme_of(challenge), "NTLM")
  let answer = client.answer(challenge)
  assert_eq(scheme_of(answer), "NTLM")
  assert_true(server.accept(answer))
}

///|
test "a bare client does not wrap its answer just because the server did" {
  let client = @http.Client::new("User", "Domain", "Password").bare()
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE)
  let first = @http.authorization_header(
    "Negotiate",
    @spnego.wrap_init(client.type1_token()),
  )
  let challenge = server.challenge_for(first)
  let answer = client.answer(challenge)
  assert_eq(scheme_of(answer), "NTLM")
  assert_true(server.accept(answer))
}

///|
test "the scheme is matched case-insensitively" {
  let client = @http.Client::new("User", "Domain", "Password")
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE)
  let token = @http.parse_authorization(client.start()).token()
  let challenge = server.challenge_for(
    "negotiate " + @ntlm.token_to_header(token),
  )
  assert_eq(scheme_of(challenge), "Negotiate")
  assert_true(server.accept(client.answer(challenge)))
}

///|
test "a server that requires a MIC accepts a client that signs" {
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE).require_mic()
  let client = @http.Client::with_fixed_challenge(
    "User", "Domain", "Password", b"\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb", 0UL,
  )
  let first = client.start()
  let challenge = server.challenge_for(first)
  let answer = client.answer(challenge)
  assert_true(server.accept(answer))
}

///|
test "a challenge that only carries a timestamp still gets a signed answer" {
  let client = @http.Client::with_fixed_challenge(
    "User", "Domain", "Password", b"\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb", 0UL,
  )
  // Domain name, then MsvAvTimestamp with no MsvAvFlags, then end-of-list.
  let info = @crypto.concat(
    b"\x02\x00\x0c\x00D\x00o\x00m\x00a\x00i\x00n\x00", b"\x07\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
  )
  assert_eq(info.length(), 32)
  let type2 = @ntlm.encode_type2(
    0x20888201U,
    CHALLENGE,
    @utf16.encode("Domain", endianness=Little),
    info,
  )
  let www = @http.challenge_header_with_token(
    "Negotiate",
    @spnego.wrap_challenge(type2, @spnego.AcceptIncomplete),
  )
  let answer = client.answer(www)
  let type3 = @spnego.unwrap(@http.parse_authorization(answer).token())
  assert_eq(@ntlm.parse_type3(type3).mic().length(), 16)
}

///|
test "a client that ignores the MIC request is rejected" {
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE).require_mic()
  let client = @http.Client::with_fixed_challenge(
    "User", "Domain", "Password", b"\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb", 0UL,
  )
  let first = client.start()
  let challenge = server.challenge_for(first)
  let answer = client.answer(challenge)
  // Rebuild the same answer without a MIC: the proof stays valid, so only the
  // MIC check can tell the two apart.
  let type3 = @spnego.unwrap(@http.parse_authorization(answer).token())
  let parsed = @ntlm.parse_type3(type3)
  let unsigned = @ntlm.encode_type3(
    "User",
    "Domain",
    "",
    b"",
    parsed.nt_response(),
    b"",
    parsed.flags(),
  )
  let header = @http.authorization_header(
    "Negotiate",
    @spnego.wrap_response(unsigned),
  )
  assert_false(server.accept(header))
}

///|
/// A server that asks for a `mechListMIC`, the answer that carries one, and
/// the acceptor's own MIC on the way back. This is the flow a server uses when
/// it wants the mechanism list protected against a downgrade.
test "a server that asks for a mechListMIC gets one and completes" {
  let client = @http.Client::new("User", "Domain", "Password")
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE).require_mech_list_mic()

  let challenge = server.challenge_for(client.start())
  match
    @spnego.parse_neg_targ(@http.parse_authorization(challenge).token()).state() {
    Some(state) => assert_eq(state.to_int(), 3)
    None => assert_true(false)
  }

  let answer = client.answer(challenge)
  let targ = @spnego.parse_neg_targ(@http.parse_authorization(answer).token())
  match targ.mech_list_mic() {
    Some(mic) => assert_eq(mic.length(), 16)
    None => assert_true(false)
  }
  assert_true(server.accept(answer))

  let finish = server.finish_token()
  assert_true(client.verify_acceptor_mic(finish))
  match
    @spnego.parse_neg_targ(@http.parse_authorization(finish).token()).state() {
    Some(state) => assert_eq(state.to_int(), 0)
    None => assert_true(false)
  }
}

///|
test "an answer without the mechListMIC is refused" {
  let client = @http.Client::new("User", "Domain", "Password")
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE).require_mech_list_mic()
  let challenge = server.challenge_for(client.start())
  let answer = client.answer(challenge)
  let type3 = @spnego.parse_neg_targ(@http.parse_authorization(answer).token())
    .response_token()
    .unwrap()
  // Same authenticate message, no [3] field.
  let stripped = @http.authorization_header(
    "Negotiate",
    @spnego.wrap_targ(type3, None, None),
  )
  assert_false(server.accept(stripped))
}

///|
test "a mechListMIC that does not verify is refused" {
  let client = @http.Client::new("User", "Domain", "Password")
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE).require_mech_list_mic()
  let challenge = server.challenge_for(client.start())
  let answer = client.answer(challenge)
  let targ = @spnego.parse_neg_targ(@http.parse_authorization(answer).token())
  let type3 = targ.response_token().unwrap()
  let original = targ.mech_list_mic().unwrap()
  let broken = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    broken[i] = original[i]
  }
  broken[5] = (broken[5].to_int() ^ 0x40).to_byte()
  let forged = @http.authorization_header(
    "Negotiate",
    @spnego.wrap_targ(
      type3,
      None,
      Some(FixedArray::unsafe_reinterpret_as_bytes(broken)),
    ),
  )
  assert_false(server.accept(forged))
}

///|
test "the client rejects an acceptor MIC that does not verify" {
  let client = @http.Client::new("User", "Domain", "Password")
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE).require_mech_list_mic()
  let challenge = server.challenge_for(client.start())
  let answer = client.answer(challenge)
  assert_true(server.accept(answer))
  // A MIC of the right shape with the wrong value, in a well-formed token.
  let bogus = b"\x01\x00\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88\x00\x00\x00\x00"
  let wrong = @http.challenge_header_with_token(
    "Negotiate",
    @spnego.wrap_final(@spnego.AcceptCompleted, bogus),
  )
  assert_false(client.verify_acceptor_mic(wrong))
}

///|
/// The client's advertised set, without SIGN dropped by the server: the
/// authenticate message has to report the intersection, not the full offer.
test "the answer carries the negotiated flags, not the whole offer" {
  let client = @http.Client::new("User", "Domain", "Password")
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE)
  let challenge = server.challenge_for(client.start())
  let type2 = @ntlm.parse_type2(
    @spnego.unwrap(@http.parse_authorization(challenge).token()),
  )
  let answer = @ntlm.parse_type3(
    @spnego.unwrap(@http.parse_authorization(client.answer(challenge)).token()),
  )
  // 0x00888217 is what `Client` offers; the server's 0x20888211 wins.
  assert_eq(answer.flags(), (type2.flags() & 0x00888217U) | 0x1U)
  assert_eq(answer.flags(), 0x00888211U)
}

///|
/// MS-NLMP 3.1.5.2.1: the blob's Time is the challenge's MsvAvTimestamp when
/// the server sent one, and the blob says a MIC is present.
test "the blob echoes the server's timestamp and records the MIC" {
  let stamp : UInt64 = 0x01D31E2C1B2A3C00UL
  let client = @http.Client::with_fixed_challenge(
    "User", "Domain", "Password", b"\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb", 0UL,
  )
  // MsvAvNbDomainName then MsvAvTimestamp, with no MsvAvFlags at all.
  let info = @crypto.concat(
    b"\x02\x00\x0c\x00D\x00o\x00m\x00a\x00i\x00n\x00",
    b"\x07\x00\x08\x00\x00\x3c\x2a\x1b\x2c\x1e\xd3\x01\x00\x00\x00\x00",
  )
  let type2 = @ntlm.encode_type2(
    0x20888201U,
    CHALLENGE,
    @utf16.encode("Domain", endianness=Little),
    info,
  )
  let www = @http.challenge_header_with_token(
    "Negotiate",
    @spnego.wrap_challenge(type2, @spnego.AcceptIncomplete),
  )
  let parsed = @ntlm.parse_type3(
    @spnego.unwrap(@http.parse_authorization(client.answer(www)).token()),
  )
  assert_eq(parsed.mic().length(), 16)
  let nt = parsed.nt_response()
  // 16-byte proof, then the blob: Time sits at 8..16 of the blob.
  let mut echoed = 0UL
  for i = 0; i < 8; i = i + 1 {
    echoed = echoed | (nt[24 + i].to_int().to_uint64() << (i * 8))
  }
  assert_eq(echoed, stamp)
  assert_true(@ntlm.blob_claims_mic(nt))
}

///|
/// A header is attacker-controlled text. A four-byte UTF-8 character in it
/// must not turn `char_at`'s code-unit lookup into a panic.
test "a non-BMP character in a header is handled, not a panic" {
  let challenges = @http.parse_challenges("Negotiate 😀")
  assert_eq(challenges.length(), 1)
  assert_eq(challenges[0].scheme(), "Negotiate")
  // The token is not base64, so it decodes to nothing and is not chosen.
  assert_eq(challenges[0].token().length(), 0)
  let mut raised = false
  try {
    @http.parse_authorization("Negotiate 😀") |> ignore
  } catch {
    _ => raised = true
  }
  assert_true(raised)
}

///|
/// RFC 4178 section 4.2.2: after `rejected`, the initiator must not send
/// another token. Answering anyway would keep a conversation alive that the
/// acceptor already ended.
test "a rejected negotiation is not answered" {
  let type2 = @ntlm.encode_type2(
    0x20888201U,
    b"\x01\x23\x45\x67\x89\xab\xcd\xef",
    b"",
    b"",
  )
  let challenge = @spnego.wrap_challenge(type2, @spnego.Rejected)
  let header = "Negotiate " + @ntlm.token_to_header(challenge)
  let client = @http.Client::new("User", "Domain", "Password")
  let mut raised = false
  try {
    client.answer(header) |> ignore
  } catch {
    _ => raised = true
  }
  assert_true(raised)
}

///|
/// The client challenge is eight bytes by definition. A caller who passes a
/// shorter one to `with_fixed_challenge` used to reach `make_blob`'s assertion
/// inside `answer`, which is a panic in a function that already returns
/// errors.
test "a client challenge that is not eight bytes is an error, not a panic" {
  let client = @http.Client::with_fixed_challenge(
    "User", "Domain", "Password", b"\x00\x00\x00\x00", 0UL,
  )
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE)
  let challenge = server.challenge_for(client.start())
  let mut raised = false
  try {
    client.answer(challenge) |> ignore
  } catch {
    _ => raised = true
  }
  assert_true(raised)
}

///|
/// An authenticate message is only an answer to a challenge this server
/// issued. Without that guard a fresh `Server` — whose configured challenge is
/// public in this API — would accept a proof built against the known value and
/// skip the exchange entirely.
test "an answer with no challenge behind it is refused" {
  let client = @http.Client::new("User", "Domain", "Password")
  let issuer = @http.Server::new("User", "Domain", "Password", CHALLENGE)
  let answer = client.answer(issuer.challenge_for(client.start()))
  let fresh = @http.Server::new("User", "Domain", "Password", CHALLENGE)
  assert_false(fresh.accept(answer))
}

///|
/// RFC 4178 4.2.2 requires the initiator to check the selected mechanism. A
/// token that names Kerberos while carrying an NTLM challenge is a
/// contradiction, and answering it would report a negotiation that never
/// happened.
test "a supportedMech other than NTLMSSP is refused" {
  let client = @http.Client::new("User", "Domain", "Password")
  let server = @http.Server::new("User", "Domain", "Password", CHALLENGE)
  let challenge = server.challenge_for(client.start())
  let bare = @spnego.unwrap(@http.parse_authorization(challenge).token())
  // 1.2.840.113554.1.2.2, the Kerberos V5 OID.
  let wrong = @spnego.wrap_targ_with_mech(
    bare,
    Some(@spnego.AcceptIncomplete),
    Some(b"\x2a\x86\x48\x86\xf7\x12\x01\x02\x02"),
    None,
  )
  let header = "Negotiate " + @ntlm.token_to_header(wrong)
  let mut raised = false
  try {
    client.answer(header) |> ignore
  } catch {
    _ => raised = true
  }
  assert_true(raised)
}

///|
/// Every string in the authenticate message is UTF-16. A challenge that never
/// negotiated UNICODE is asking for OEM names, which this library cannot
/// encode; answering anyway would be read as OEM and fail to find the account.
test "a challenge without UNICODE is refused, not answered as UTF-16" {
  let type2 = @ntlm.encode_type2(
    0x00088210U,
    b"\x01\x23\x45\x67\x89\xab\xcd\xef",
    b"",
    b"",
  )
  let token = @spnego.wrap_challenge(type2, @spnego.AcceptIncomplete)
  let header = "Negotiate " + @ntlm.token_to_header(token)
  let client = @http.Client::new("User", "Domain", "Password")
  let mut raised = false
  try {
    client.answer(header) |> ignore
  } catch {
    _ => raised = true
  }
  assert_true(raised)
}
