///|
/// The uppercase step of the NTLMv2 hash.
///
/// MS-NLMP 3.1.5.1.3 hashes `Uppercase(User) + UserDom`. The standard library's
/// `String::to_upper` only touches ASCII, so `josé` used to stay `JOSé` — a
/// server that uppercases the account name with the Unicode rules computes a
/// different hash, and the password fails for every name with a lowercase
/// non-ASCII letter. The table in `upper_table.mbt` is the simple (one-to-one)
/// Unicode mapping Windows applies; see `scripts/gen_upper_table.py` for why
/// it is not a full case conversion.
fn lookup_upper(code_point : Int) -> Int? {
  let mut low = 0
  let mut high = upper_pairs.length() - 1
  while low <= high {
    let mid = (low + high) / 2
    let (source, target) = upper_pairs[mid]
    if code_point == source {
      return Some(target)
    }
    if code_point < source {
      high = mid - 1
    } else {
      low = mid + 1
    }
  }
  None
}

///|
/// Uppercase a user name one code point at a time. Iterating the string yields
/// code points, so a surrogate pair stays one character and an unmapped code
/// point is copied unchanged.
fn uppercase_user_name(name : String) -> String {
  let out = StringBuilder()
  for ch in name {
    match lookup_upper(ch.to_int()) {
      Some(up) => out.write_char(up.unsafe_to_char())
      None => out.write_char(ch)
    }
  }
  out.to_string()
}
