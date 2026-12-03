///|
/// Re-exports the NTLM, SPNEGO and HTTP API so that importing
/// `Derk2006/moonsso` is enough for the common case; the `src/...` paths stay
/// importable for finer control.
pub using @ntlm {
  nt_hash,
  ntlmv2_hash,
  make_blob,
  ntlmv2_response,
  lmv2_response,
  session_base_key,
  verify_response,
  compute_mic,
  verify_mic,
  message_type,
  encode_type1,
  encode_type2,
  parse_type2,
  encode_type3,
  encode_type3_with_mic,
  parse_type3,
  token_to_header,
  token_from_header,
  type Type2,
  type Type3,
}

///|
pub using @spnego {
  wrap_init,
  wrap_response,
  wrap_response_state,
  wrap_targ,
  wrap_targ_with_mech,
  wrap_challenge,
  unwrap,
  parse_neg_targ,
  is_ntlmssp,
  is_spnego,
  describe,
  type NegTarg,
  type NegState,
}

///|
pub using @http {
  type Client,
  type Server,
  parse_authorization,
  parse_challenges,
  preferred,
  authorization_header,
  challenge_header,
  challenge_header_with_token,
  trim,
  type Challenge,
}
