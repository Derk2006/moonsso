///|
/// Interoperability fixture produced by pyspnego 0.13, not by this package.
///
/// The challenge carries MsvAvTimestamp and MsvAvFlags = 0x2, which is what
/// makes a client compute the MIC. pyspnego writes the MIC at 64 because it
/// does not set NEGOTIATE_VERSION, so this fixture also pins the rule that the
/// MIC follows the optional Version field rather than a fixed offset.

///|
test "a pyspnego authenticate message carries a MIC this code verifies" {
  let type1 = @ntlm.token_from_header(
    "TlRMTVNTUAABAAAAN4II4gAAAAAoAAAAAAAAACgAAAAADQAAAAAADw==",
  )
  let type2 = @ntlm.token_from_header(
    "TlRMTVNTUAACAAAADAAMADAAAAABgoggASNFZ4mrze8AAAAAAAAAADgAOAA8AAAAUwBFAFIAVgBFAFIAAgAMAEQAbwBtAGEAaQBuAAEADABTAEUAUgBWAEUAUgAGAAQAAgAAAAcACABQTz4tHDvaAQAAAAA=",
  )
  let type3 = @ntlm.token_from_header(
    "TlRMTVNTUAADAAAAGAAYAFAAAACCAIIAaAAAAAwADADqAAAACAAIAPYAAAAAAAAA/gAAAAAAAAD+AAAAAYKIIHyoNu0lwpDVuhTTvKQpKwkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADLSuwB5CQJx9Vw55nIIQYWAQEAAAAAAABQTz4tHDvaATz91RfAw07KAAAAAAIADABEAG8AbQBhAGkAbgABAAwAUwBFAFIAVgBFAFIABgAEAAIAAAAHAAgAUE8+LRw72gEJABYASABUAFQAUAAvAHMAZQByAHYAZQByAAAAAAAAAAAARABvAG0AYQBpAG4AVQBzAGUAcgA=",
  )
  let parsed = @ntlm.parse_type3(type3)
  assert_eq(parsed.user(), "User")
  assert_eq(parsed.domain(), "Domain")
  assert_eq(parsed.mic().length(), 16)
  let challenge = b"\x01\x23\x45\x67\x89\xab\xcd\xef"
  let nt = parsed.nt_response()
  assert_true(
    @ntlm.verify_response("User", "Domain", "Password", challenge, nt),
  )
  let key = @ntlm.session_base_key(
    "User",
    "Domain",
    "Password",
    mic_first16(nt),
  )
  assert_true(@ntlm.verify_mic(key, type1, type2, type3))
  // The MIC covers the negotiate message too: change one byte of type 1 and
  // the same key no longer reproduces it.
  let tampered = FixedArray::make(type1.length(), b'\x00')
  for i = 0; i < type1.length(); i = i + 1 {
    tampered[i] = type1[i]
  }
  tampered[24] = (tampered[24].to_int() ^ 0x01).to_byte()
  assert_false(
    @ntlm.verify_mic(
      key,
      FixedArray::unsafe_reinterpret_as_bytes(tampered),
      type2,
      type3,
    ),
  )
}
