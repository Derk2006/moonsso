/// NTLMv2, the challenge-response half of NTLM.
///
/// Only NTLMv2 is implemented. NTLMv1 and LM are not offered: both are weaker
/// than the protocol they replaced and every supported server negotiates v2.
///
/// The structure follows MS-NLMP: the NT hash is MD4 over the UTF-16LE
/// password, the v2 hash mixes in the uppercased user and the domain, and the
/// response is HMAC-MD5 over the server challenge plus a client blob.

/// NT hash: MD4 of the UTF-16LE password. This is the value a domain
/// controller stores, so it must never be logged or written to disk.
pub fn nt_hash(password : String) -> Bytes {
  @crypto.md4(@utf16.encode(password, endianness=Little))
}

/// NTLMv2 hash: HMAC-MD5 over `UPPER(user) + domain`, keyed by the NT hash.
/// Both strings are UTF-16LE, and the user name is uppercased with the
/// Unicode rules, not the ASCII ones.
pub fn ntlmv2_hash(user : String, domain : String, password : String) -> Bytes {
  let identity = @crypto.concat(
    @utf16.encode(user.to_upper(), endianness=Little),
    @utf16.encode(domain, endianness=Little),
  )
  @crypto.hmac_md5(nt_hash(password), identity)
}

/// The client blob that goes into an NTLMv2 response.
///
/// `timestamp` is Windows FILETIME (100 ns ticks since 1601-01-01), and
/// `target_info` is the raw bytes from the server's type 2 message, including
/// its terminating pair of zero bytes. Passing an already-terminated buffer is
/// the caller's job because servers differ in whether the terminator is part
/// of the advertised length.
pub fn make_blob(
  timestamp : UInt64,
  client_challenge : Bytes,
  target_info : Bytes,
) -> Bytes {
  let out = FixedArray::make(28 + target_info.length() + 4, b'\x00')
  out[0] = b'\x01'
  out[1] = b'\x01'
  // Bytes 2..8 are reserved and stay zero.
  for i = 0; i < 8; i = i + 1 {
    out[8 + i] = ((timestamp >> (i * 8)) & 0xFFUL).to_byte()
  }
  for i = 0; i < 8; i = i + 1 {
    out[16 + i] = client_challenge[i]
  }
  // Bytes 24..28 are reserved and stay zero.
  for i = 0; i < target_info.length(); i = i + 1 {
    out[28 + i] = target_info[i]
  }
  // The final four bytes are Reserved4. `target_info` must arrive without its
  // own terminating end-of-list pair; this is where the blob closes it.
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

/// NTLMv2 response: `HMAC-MD5(v2 hash, server challenge + blob) || blob`.
pub fn ntlmv2_response(
  user : String,
  domain : String,
  password : String,
  server_challenge : Bytes,
  blob : Bytes,
) -> Bytes {
  let proof = @crypto.hmac_md5(
    ntlmv2_hash(user, domain, password),
    @crypto.concat(server_challenge, blob),
  )
  @crypto.concat(proof, blob)
}

/// LMv2 response: `HMAC-MD5(v2 hash, server challenge + client challenge) || client challenge`.
/// Still sent by some clients for compatibility; it proves the same secret
/// without protecting any payload.
pub fn lmv2_response(
  user : String,
  domain : String,
  password : String,
  server_challenge : Bytes,
  client_challenge : Bytes,
) -> Bytes {
  @crypto.concat(
    @crypto.hmac_md5(
      ntlmv2_hash(user, domain, password),
      @crypto.concat(server_challenge, client_challenge),
    ),
    client_challenge,
  )
}

/// Session base key: HMAC-MD5 over the NT proof, keyed by the v2 hash.
/// The key exchange in the type 3 message starts from this value.
pub fn session_base_key(
  user : String,
  domain : String,
  password : String,
  nt_proof : Bytes,
) -> Bytes {
  @crypto.hmac_md5(ntlmv2_hash(user, domain, password), nt_proof)
}

/// Server-side check: recompute the proof over the blob the client sent and
/// compare. Written for the local mock server and for the tests; a real
/// deployment would do this against the stored NT hash instead of a password.
pub fn verify_response(
  user : String,
  domain : String,
  password : String,
  server_challenge : Bytes,
  response : Bytes,
) -> Bool {
  if response.length() <= 16 {
    return false
  }
  let proof = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    proof[i] = response[i]
  }
  let blob = FixedArray::make(response.length() - 16, b'\x00')
  for i = 0; i < blob.length(); i = i + 1 {
    blob[i] = response[16 + i]
  }
  let expected = @crypto.hmac_md5(
    ntlmv2_hash(user, domain, password),
    @crypto.concat(server_challenge, FixedArray::unsafe_reinterpret_as_bytes(blob)),
  )
  let mut same = true
  for i = 0; i < 16; i = i + 1 {
    if expected[i] != proof[i] {
      same = false
    }
  }
  same
}
