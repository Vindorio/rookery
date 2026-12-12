//// Password hashes: PBKDF2-SHA256 with a random 16-byte salt, stored with
//// their iteration count so the count can rise later without breaking old
//// hashes:
////
////     pbkdf2-sha256$600000$<salt>$<hash>
////
//// Salt and hash are base64url without padding.

import gleam/bit_array
import gleam/crypto
import gleam/int
import gleam/result
import gleam/string

/// What production uses. Tests pass fewer through the context.
pub const iterations = 600_000

pub const min_length = 8

/// Long enough for any passphrase, short enough that hashing one is cheap.
pub const max_length = 256

pub fn hash(password: String, iterations: Int) -> String {
  let salt = crypto.strong_random_bytes(16)
  let derived = ffi_pbkdf2(<<password:utf8>>, salt, iterations)
  string.join(
    [
      "pbkdf2-sha256",
      int.to_string(iterations),
      bit_array.base64_url_encode(salt, False),
      bit_array.base64_url_encode(derived, False),
    ],
    "$",
  )
}

/// True when `password` is the one `stored` was made from.
pub fn verify(password: String, stored: String) -> Bool {
  {
    use #(iterations, salt, expected) <- result.map(parse(stored))
    equal(ffi_pbkdf2(<<password:utf8>>, salt, iterations), expected)
  }
  |> result.unwrap(False)
}

/// Long enough, and not absurdly long.
pub fn is_acceptable(password: String) -> Bool {
  let length = string.length(password)
  length >= min_length && length <= max_length
}

/// A comparison whose time does not depend on where the inputs differ.
pub fn equal(a: BitArray, b: BitArray) -> Bool {
  ffi_hash_equals(a, b)
}

fn parse(stored: String) -> Result(#(Int, BitArray, BitArray), Nil) {
  case string.split(stored, "$") {
    ["pbkdf2-sha256", count, salt, derived] -> {
      use iterations <- result.try(int.parse(count))
      use salt <- result.try(bit_array.base64_url_decode(salt))
      use derived <- result.try(bit_array.base64_url_decode(derived))
      case iterations > 0 {
        True -> Ok(#(iterations, salt, derived))
        False -> Error(Nil)
      }
    }
    _ -> Error(Nil)
  }
}

@external(erlang, "rookery_accounts_ffi", "pbkdf2")
fn ffi_pbkdf2(password: BitArray, salt: BitArray, iterations: Int) -> BitArray

@external(erlang, "rookery_accounts_ffi", "hash_equals")
fn ffi_hash_equals(a: BitArray, b: BitArray) -> Bool
