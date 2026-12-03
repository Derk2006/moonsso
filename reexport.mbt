///|
/// Re-exports the NTLM API so that importing `Derk2006/moonsso` is enough for
/// the common case; the `src/...` paths stay importable for finer control.
pub using @ntlm {
  nt_hash,
  ntlmv2_hash,
  make_blob,
  ntlmv2_response,
  lmv2_response,
  session_base_key,
  verify_response,
  message_type,
  encode_type1,
  encode_type2,
  parse_type2,
  encode_type3,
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
  unwrap,
  is_ntlmssp,
  is_spnego,
  describe,
}
