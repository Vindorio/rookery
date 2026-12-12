//// The atproto names a write must check before it reaches the repository:
//// NSIDs, which name collections (`io.vindor.teaming.profile`), and record
//// keys (`self`, or a TID such as `3kq2u4cz3rk2a`).

import gleam/bit_array
import gleam/list
import gleam/string

/// NSID syntax: three or more dot-separated parts of letters, digits and
/// hyphens, the last letters and digits only and not starting with a digit.
pub fn is_nsid(text: String) -> Bool {
  case list.reverse(string.split(text, ".")) {
    [name, second, first, ..rest] ->
      bit_array.byte_size(bit_array.from_string(text)) <= 317
      && is_name(name)
      && list.all([second, first, ..rest], is_domain_part)
    _ -> False
  }
}

fn is_domain_part(part: String) -> Bool {
  let bytes = bit_array.from_string(part)
  let size = bit_array.byte_size(bytes)
  size >= 1
  && size <= 63
  && all_bytes(bytes, fn(byte) { is_alphanumeric(byte) || byte == 45 })
  && !string.starts_with(part, "-")
  && !string.ends_with(part, "-")
}

fn is_name(part: String) -> Bool {
  let bytes = bit_array.from_string(part)
  let size = bit_array.byte_size(bytes)
  case bytes {
    <<first, _:bytes>> ->
      size <= 63 && is_letter(first) && all_bytes(bytes, is_alphanumeric)
    _ -> False
  }
}

/// Record key syntax: 1 to 512 of `A-Z a-z 0-9 . - _ : ~`, but not `.` or
/// `..`.
pub fn is_record_key(text: String) -> Bool {
  let bytes = bit_array.from_string(text)
  let size = bit_array.byte_size(bytes)
  size >= 1
  && size <= 512
  && text != "."
  && text != ".."
  && all_bytes(bytes, fn(byte) {
    is_alphanumeric(byte)
    || byte == 46
    || byte == 45
    || byte == 95
    || byte == 58
    || byte == 126
  })
}

fn all_bytes(bytes: BitArray, allowed: fn(Int) -> Bool) -> Bool {
  case bytes {
    <<byte, rest:bytes>> -> allowed(byte) && all_bytes(rest, allowed)
    _ -> True
  }
}

fn is_letter(byte: Int) -> Bool {
  { byte >= 65 && byte <= 90 } || { byte >= 97 && byte <= 122 }
}

fn is_alphanumeric(byte: Int) -> Bool {
  is_letter(byte) || { byte >= 48 && byte <= 57 }
}
