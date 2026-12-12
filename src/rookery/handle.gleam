//// Handles: an account's public name, `<name><domain>`, such as
//// `acme.vindor.io`. Every handle on rookery is under the one handle domain
//// of its settings. The name is 3 to 18 characters of a-z, 0-9 and hyphen,
//// and does not start or end with a hyphen. A few names are kept back.

import gleam/list
import gleam/string

pub type Problem {
  /// Not a handle rookery can give: the text says why.
  InvalidHandle(String)
  /// Not under this server's handle domain.
  UnsupportedDomain
  /// A name kept back for the service itself.
  Reserved
}

pub const reserved = [
  "admin", "administrator", "support", "help", "www", "api", "pds", "plc",
  "root", "system", "vindor", "rookery", "mail", "security",
]

/// The handle in its one stored form (lower case), or what is wrong with it.
pub fn check(input: String, domain: String) -> Result(String, Problem) {
  let handle = normalize(input)
  case string.ends_with(handle, domain) {
    False -> Error(UnsupportedDomain)
    True -> {
      let name = string.drop_end(handle, string.length(domain))
      case check_name(name) {
        Ok(Nil) ->
          case list.contains(reserved, name) {
            True -> Error(Reserved)
            False -> Ok(handle)
          }
        Error(problem) -> Error(problem)
      }
    }
  }
}

/// Handles are compared in lower case, without surrounding space.
pub fn normalize(input: String) -> String {
  input |> string.trim |> string.lowercase
}

fn check_name(name: String) -> Result(Nil, Problem) {
  let length = string.length(name)
  let letters = string.to_graphemes(name)
  case length >= 3 && length <= 18 {
    False -> Error(InvalidHandle("The name must be 3 to 18 characters long"))
    True ->
      case list.all(letters, is_allowed) {
        False ->
          Error(InvalidHandle(
            "The name may only use the letters a to z, digits and hyphens",
          ))
        True ->
          case string.starts_with(name, "-") || string.ends_with(name, "-") {
            True ->
              Error(InvalidHandle(
                "The name must not start or end with a hyphen",
              ))
            False -> Ok(Nil)
          }
      }
  }
}

fn is_allowed(letter: String) -> Bool {
  case letter {
    "-" -> True
    _ ->
      case string.to_utf_codepoints(letter) {
        [point] -> {
          let code = string.utf_codepoint_to_int(point)
          { code >= 0x61 && code <= 0x7A } || { code >= 0x30 && code <= 0x39 }
        }
        _ -> False
      }
  }
}
