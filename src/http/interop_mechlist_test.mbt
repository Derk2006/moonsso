///|
/// A `mechListMIC` produced by pyspnego 0.13 — an independent implementation —
/// answering this library's `request-mic` challenge, together with the
/// authenticate message it belongs to.
///
/// This is the direction the local tests cannot prove on their own: the two
/// values were computed by code that shares nothing with this repository. The
/// fixture is a recorded exchange; the test rebuilds the session from the same
/// password and the same fixed server challenge, which is what makes the
/// verification meaningful rather than a replay of a value checked elsewhere.

///|
const PYS_MECHLIST_TYPE1 : String = "YEgGBisGAQUFAqA+MDygDjAMBgorBgEEAYI3AgIKoioEKE5UTE1TU1AAAQAAADeCCOIAAAAAKAAAAAAAAAAoAAAAAA0AAAAAAA8="

///|
const PYS_MECHLIST_ANSWER : String = "oYIBIjCCAR6gAwoBAaKCAQEEgf5OVExNU1NQAAMAAAAYABgAUAAAAIIAggBoAAAADAAMAOoAAAAIAAgA9gAAAAAAAAD+AAAAAAAAAP4AAAARgogg35uO08E/B0Asrf3T0LH6wgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACTKfcoqNOwsAuoB92CVKAkBAQAAAAAAAAAAAAAAAAAAuwDvk3BKMPMAAAAAAgAMAEQAbwBtAGEAaQBuAAEADABTAEUAUgBWAEUAUgAGAAQAAgAAAAcACAAAAAAAAAAAAAkAFgBIAFQAVABQAC8AUwBFAFIAVgBFAFIAAAAAAAAAAABEAG8AbQBhAGkAbgBVAHMAZQByAKMSBBABAAAArWev6VJUReEAAAAA"

///|
test "an acceptor verifies a mechListMIC computed by pyspnego" {
  let server = @http.Server::new(
      "User", "Domain", "Password", b"\x01\x23\x45\x67\x89\xab\xcd\xef",
    )
    .require_mic()
    .require_mech_list_mic()
  let type1 = @ntlm.token_from_header(PYS_MECHLIST_TYPE1)
  // The server has to see the client's opening message first: the message MIC
  // covers it, and the mechListMIC is checked against the list it carried.
  let challenge = server.challenge_for(
    @http.authorization_header("Negotiate", type1),
  )
  assert_eq(@http.parse_authorization(challenge).scheme(), "Negotiate")
  let answer = @ntlm.token_from_header(PYS_MECHLIST_ANSWER)
  // pyspnego sets NEGOTIATE_VERSION but writes no Version field, so the MIC
  // sits at 64. Reading the position from the flag would land eight bytes late;
  // the payload offset says where it really is.
  let parsed = @ntlm.parse_type3(@spnego.unwrap(answer))
  assert_eq(parsed.mic().length(), 16)
  assert_true(server.accept(@http.authorization_header("Negotiate", answer)))
}
