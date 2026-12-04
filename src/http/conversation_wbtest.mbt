///|
/// The server has to believe the message's own claim about its MIC, not just
/// its own configuration. MS-NLMP 3.2.5.1.2 defines "this message carries a
/// MIC" as `MsvAvFlags` bit 0x2 in the blob, and a server that only checks
/// when it asked for one leaves a claimed MIC unverified — the downgrade that
/// CVE-2019-1040 is about.
test "a MIC the message claims is checked even when the server did not ask" {
  let challenge_bytes = b"\x01\x23\x45\x67\x89\xab\xcd\xef"
  // A server that asks for a MIC produces the transcript the client signs.
  let strict = Server::new("User", "Domain", "Password", challenge_bytes)
    .require_mic()
  let client = Client::with_fixed_challenge(
    "User", "Domain", "Password", b"\xbb\xbb\xbb\xbb\xbb\xbb\xbb\xbb", 0UL,
  )
  let first = client.start()
  let challenge = try strict.challenge_for(first) catch {
    _ => abort("challenge_for failed")
  }
  let answer = try client.answer(challenge) catch {
    _ => abort("answer failed")
  }
  let bare = try @spnego.unwrap(parse_authorization(answer).token()) catch {
    _ => abort("answer is not a token")
  }
  let parsed = try @ntlm.parse_type3(bare) catch {
    _ => abort("answer is not a type 3")
  }
  assert_true(@ntlm.blob_claims_mic(parsed.nt_response()))

  // Same transcript, but this server never called require_mic.
  let lax = Server::new("User", "Domain", "Password", challenge_bytes)
  lax.last_type1 = try @spnego.unwrap(parse_authorization(first).token()) catch {
    _ => abort("type 1 is not a token")
  }
  lax.last_type2 = try
    @spnego.unwrap(parse_authorization(challenge).token())
  catch {
    _ => abort("challenge is not a token")
  }
  assert_true(try lax.accept(answer) catch { _ => false })

  // A zeroed MIC keeps the NT proof intact, so only honouring the claim can
  // tell this message from the real one.
  let zero = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  let forged = @ntlm.encode_type3_with_mic(
    "User",
    "Domain",
    "",
    b"",
    parsed.nt_response(),
    b"",
    parsed.flags(),
    zero,
  )
  let header = authorization_header("Negotiate", @spnego.wrap_response(forged))
  assert_false(try lax.accept(header) catch { _ => false })
}

///|
/// Flags come off the wire, so a set this library cannot sign has to be a
/// rejection. Letting `mac` assert on it would turn a malformed message into
/// a panic in the server process.
test "flags that cannot be signed are rejected, not asserted" {
  let challenge_bytes = b"\x01\x23\x45\x67\x89\xab\xcd\xef"
  let server = Server::new("User", "Domain", "Password", challenge_bytes)
    .require_mech_list_mic()
  let client = Client::new("User", "Domain", "Password")
  let challenge = try server.challenge_for(client.start()) catch {
    _ => abort("challenge_for failed")
  }
  let answer = try client.answer(challenge) catch {
    _ => abort("answer failed")
  }
  let targ = try @spnego.parse_neg_targ(parse_authorization(answer).token())
  catch {
    _ => abort("answer is not a NegTokenTarg")
  }
  let type3 = targ.response_token().unwrap()
  let parsed = try @ntlm.parse_type3(type3) catch {
    _ => abort("answer is not a type 3")
  }
  let mic = targ.mech_list_mic().unwrap()
  // Clear NEGOTIATE_EXTENDED_SESSIONSECURITY; the NT proof is unchanged, so
  // only the signature flags stand between this message and acceptance.
  let no_ess = parsed.flags() & 0xFFF7FFFFU
  let rebuilt = @ntlm.encode_type3_with_mic(
    "User",
    "Domain",
    "",
    b"",
    parsed.nt_response(),
    b"",
    no_ess,
    parsed.mic(),
  )
  let header = authorization_header(
    "Negotiate",
    @spnego.wrap_targ(rebuilt, None, Some(mic)),
  )
  assert_false(try server.accept(header) catch { _ => false })
}

///|
/// `finish_token` must not be able to complete a session that `accept`
/// refused. The session key is written only after every check passes.
test "a refused answer leaves nothing to finish" {
  let challenge_bytes = b"\x01\x23\x45\x67\x89\xab\xcd\xef"
  let server = Server::new("User", "Domain", "Password", challenge_bytes)
    .require_mech_list_mic()
  let client = Client::new("User", "Domain", "Password")
  let challenge = try server.challenge_for(client.start()) catch {
    _ => abort("challenge_for failed")
  }
  let answer = try client.answer(challenge) catch {
    _ => abort("answer failed")
  }
  let targ = try @spnego.parse_neg_targ(parse_authorization(answer).token())
  catch {
    _ => abort("answer is not a NegTokenTarg")
  }
  // Same authenticate message, without the [3] field.
  let stripped = authorization_header(
    "Negotiate",
    @spnego.wrap_targ(targ.response_token().unwrap(), None, None),
  )
  assert_false(try server.accept(stripped) catch { _ => false })
  let mut refused = false
  try {
    server.finish_token() |> ignore
  } catch {
    _ => refused = true
  }
  assert_true(refused)
}
