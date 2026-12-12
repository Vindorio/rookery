//// A copy of Vindor's DPoP and PKCE code (`vindor/server/src/vindor/atproto/dpop.gleam`
//// at Vindor commit a4182d4), byte for byte below this note. Its Erlang
//// functions are copied in `test/vindor_atproto_ffi.erl`.
////
//// DPoP proofs (RFC 9449) and PKCE, as atproto OAuth requires them.
////
//// Every token request and every PDS call carries a short JWT signed with
//// a key generated for that sign-in, proving the caller holds the key the
//// tokens are bound to. A stolen access token is useless without it.

import gleam/bit_array
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string

pub type Key {
  Key(private: BitArray, x: BitArray, y: BitArray)
}

@external(erlang, "vindor_atproto_ffi", "generate_key")
fn generate_key() -> #(BitArray, BitArray, BitArray)

@external(erlang, "vindor_atproto_ffi", "sign")
fn sign(message: BitArray, private: BitArray) -> BitArray

@external(erlang, "vindor_atproto_ffi", "sha256")
fn sha256(data: BitArray) -> BitArray

@external(erlang, "vindor_atproto_ffi", "random_bytes")
fn random_bytes(count: Int) -> BitArray

pub fn generate() -> Key {
  let #(private, x, y) = generate_key()
  Key(private:, x:, y:)
}

/// A URL-safe random string from `bytes` bytes of entropy.
pub fn random_token(bytes: Int) -> String {
  b64(random_bytes(bytes))
}

/// PKCE: a secret verifier and the S256 challenge sent in its place.
pub fn pkce() -> #(String, String) {
  let verifier = random_token(48)
  #(verifier, b64(sha256(bit_array.from_string(verifier))))
}

/// A DPoP proof for one HTTP request. `url` is used without its query or
/// fragment. `nonce` is the server's latest DPoP-Nonce, if it has sent one.
/// `access_token` is set when calling a resource server (adds `ath`).
pub fn proof(
  key: Key,
  method method: String,
  url url: String,
  nonce nonce: Option(String),
  access_token access_token: Option(String),
  now now: Int,
) -> String {
  let header =
    json.object([
      #("typ", json.string("dpop+jwt")),
      #("alg", json.string("ES256")),
      #(
        "jwk",
        json.object([
          #("kty", json.string("EC")),
          #("crv", json.string("P-256")),
          #("x", json.string(b64(key.x))),
          #("y", json.string(b64(key.y))),
        ]),
      ),
    ])
  let payload =
    json.object(
      list.flatten([
        [
          #("jti", json.string(random_token(16))),
          #("htm", json.string(method)),
          #("htu", json.string(strip(url))),
          #("iat", json.int(now)),
        ],
        case nonce {
          Some(n) -> [#("nonce", json.string(n))]
          None -> []
        },
        case access_token {
          Some(token) -> [
            #("ath", json.string(b64(sha256(bit_array.from_string(token))))),
          ]
          None -> []
        },
      ]),
    )
  let signing_input =
    b64(bit_array.from_string(json.to_string(header)))
    <> "."
    <> b64(bit_array.from_string(json.to_string(payload)))
  signing_input
  <> "."
  <> b64(sign(bit_array.from_string(signing_input), key.private))
}

/// A key as three base64url strings, for storage.
pub fn encode(key: Key) -> #(String, String, String) {
  #(b64(key.private), b64(key.x), b64(key.y))
}

pub fn decode(private: String, x: String, y: String) -> Result(Key, Nil) {
  case
    bit_array.base64_url_decode(private),
    bit_array.base64_url_decode(x),
    bit_array.base64_url_decode(y)
  {
    Ok(private), Ok(x), Ok(y) -> Ok(Key(private:, x:, y:))
    _, _, _ -> Error(Nil)
  }
}

fn b64(data: BitArray) -> String {
  bit_array.base64_url_encode(data, False)
}

fn strip(url: String) -> String {
  let before = fn(text, mark) {
    case string.split_once(text, mark) {
      Ok(#(head, _)) -> head
      Error(_) -> text
    }
  }
  url |> before("?") |> before("#")
}
