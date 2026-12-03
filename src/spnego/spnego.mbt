///|
/// SPNEGO (RFC 4178) as it is used in HTTP authentication: the ASN.1 wrapper
/// that carries an NTLM token inside `Authorization: Negotiate`.
///
/// Two shapes matter in practice. The first client message is a full GSS-API
/// `InitialContextToken` — application tag 0, the SPNEGO OID, then a
/// `NegTokenInit` whose `mechToken [2]` is the NTLM type 1 message. Every
/// message after that is a bare `NegTokenTarg` — `[1]` — whose
/// `responseToken [2]` is the type 2 or type 3 message.
///
/// Some servers skip SPNEGO entirely and put the NTLM message straight in the
/// header. `unwrap` accepts both, because a client that cannot read what the
/// server actually sent is not much of a client.
const OID_SPNEGO : Bytes = b"\x2b\x06\x01\x05\x05\x02"
// 1.3.6.1.4.1.311.2.2.10

///|
const OID_NTLMSSP : Bytes = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"

///|
pub fn is_ntlmssp(token : Bytes) -> Bool {
  if token.length() < 8 {
    return false
  }
  let signature = b"NTLMSSP\x00"
  let mut same = true
  for i = 0; i < 8; i = i + 1 {
    if token[i] != signature[i] {
      same = false
    }
  }
  same
}

///|
/// A SPNEGO token starts with either the GSS application tag (0x60) or one of
/// the NegotiationToken choice tags.
pub fn is_spnego(token : Bytes) -> Bool {
  if token.length() < 2 || is_ntlmssp(token) {
    return false
  }
  let first = token[0].to_int()
  first == 0x60 || first == 0xA0 || first == 0xA1 || first == 0x30
}

///|
fn copy_range(data : Bytes, start : Int, length : Int) -> Bytes {
  let out = FixedArray::make(length, b'\x00')
  for i = 0; i < length; i = i + 1 {
    out[i] = data[start + i]
  }
  FixedArray::unsafe_reinterpret_as_bytes(out)
}

///|
/// The client's opening message: GSS-API wrapper around a NegTokenInit whose
/// only offered mechanism is NTLMSSP.
pub fn wrap_init(ntlm_token : Bytes) -> Bytes {
  let mech_types = sequence(oid(OID_NTLMSSP))
  let neg_init = sequence(
    @crypto.concat(context(0, mech_types), context(2, octet_string(ntlm_token))),
  )
  tlv(0x60, @crypto.concat(oid(OID_SPNEGO), context(0, neg_init)))
}

///|
/// A NegTokenTarg with no negState, which is what a client sends last.
pub fn wrap_response(ntlm_token : Bytes) -> Bytes {
  tlv(0xA1, sequence(context(2, octet_string(ntlm_token))))
}

///|
/// A NegTokenTarg carrying `negState` — a server uses
/// 1 (accept-incomplete) with its challenge.
pub fn wrap_response_state(ntlm_token : Bytes, state : Int) -> Bytes {
  tlv(
    0xA1,
    sequence(
      @crypto.concat(
        context(0, enumerated(state)),
        context(2, octet_string(ntlm_token)),
      ),
    ),
  )
}

///|
fn find_token(data : Bytes, tlv_value : Tlv) -> Bytes raise DerError {
  // The content of [0]/[1] is a SEQUENCE; a bare 0x30 is that sequence already.
  let (at, length) = if tlv_value.tag() == 0x30 {
    (tlv_value.content(), tlv_value.length())
  } else if tlv_value.tag() == 0xA0 || tlv_value.tag() == 0xA1 {
    let inner = read_tlv(data, tlv_value.content())
    if inner.tag() != 0x30 {
      raise BadTag(inner.tag(), 0x30)
    }
    (inner.content(), inner.length())
  } else {
    raise BadTag(tlv_value.tag(), 0x30)
  }
  let end = at + length
  let mut cursor = at
  while cursor < end {
    let field = read_tlv(data, cursor)
    if field.tag() == 0xA2 {
      let octets = read_tlv(data, field.content())
      if octets.tag() != 0x04 {
        raise BadTag(octets.tag(), 0x04)
      }
      return copy_range(data, octets.content(), octets.length())
    }
    cursor = field.content() + field.length()
  }
  raise MissingToken
}

///|
/// Pull the NTLM message out of whatever the peer sent: a bare NTLMSSP
/// message, a GSS-wrapped NegTokenInit, or a NegTokenTarg.
pub fn unwrap(token : Bytes) -> Bytes raise DerError {
  if is_ntlmssp(token) {
    return token
  }
  if token.length() < 2 {
    raise Truncated(token.length())
  }
  let outer = read_tlv(token, 0)
  if outer.tag() == 0x60 {
    // App 0 { thisMech OID, innerContextToken NegotiationToken }
    let mech = read_tlv(token, outer.content())
    if mech.tag() != 0x06 {
      raise BadTag(mech.tag(), 0x06)
    }
    let inner = read_tlv(token, mech.content() + mech.length())
    if inner.tag() != 0xA0 && inner.tag() != 0xA1 && inner.tag() != 0x30 {
      raise BadTag(inner.tag(), 0xA0)
    }
    return find_token(token, inner)
  }
  find_token(token, outer)
}

///|
/// A one-line description of a token, for the CLI and for error messages.
pub fn describe(token : Bytes) -> String {
  if is_ntlmssp(token) {
    return "ntlmssp message"
  }
  if token.length() < 2 {
    return "empty"
  }
  let tag = token[0].to_int()
  if tag == 0x60 {
    "spnego initial context token"
  } else if tag == 0xA1 {
    "spnego negtokenresp"
  } else if tag == 0xA0 {
    "spnego negtokeninit"
  } else if tag == 0x30 {
    "der sequence"
  } else {
    "unknown"
  }
}
