//// Session tokens: JSON Web Tokens signed with HMAC-SHA256 (HS256), under a
//// key derived from `ROOKERY_SECRET_KEY`. The claims are the ones the
//// reference server uses: `scope`, `sub` (the DID), `aud` (the server's
//// DID), `iat` and `exp` in seconds, and `jti` on refresh tokens.

import gleam/bit_array
import gleam/crypto
import gleam/dynamic/decode
import gleam/json
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import rookery/password

pub opaque type Signer {
  Signer(key: BitArray)
}

pub type Claims {
  Claims(
    scope: String,
    subject: String,
    audience: String,
    issued_at: Int,
    expires_at: Int,
    id: Option(String),
  )
}

pub type Error {
  /// Not a token this server signed, or not a JWT at all.
  Invalid
  Expired
}

pub fn signer(secret: String) -> Signer {
  Signer(crypto.hash(crypto.Sha256, <<"rookery jwt v1:", secret:utf8>>))
}

/// `typ` goes in the header: `at+jwt` for access, `refresh+jwt` for refresh.
pub fn sign(signer: Signer, typ: String, claims: Claims) -> String {
  let header =
    json.object([#("typ", json.string(typ)), #("alg", json.string("HS256"))])
  let payload =
    json.object([
      #("scope", json.string(claims.scope)),
      #("sub", json.string(claims.subject)),
      #("aud", json.string(claims.audience)),
      #("iat", json.int(claims.issued_at)),
      #("exp", json.int(claims.expires_at)),
      ..case claims.id {
        Some(id) -> [#("jti", json.string(id))]
        None -> []
      }
    ])
  let body =
    encode(json.to_string(header)) <> "." <> encode(json.to_string(payload))
  body <> "." <> bit_array.base64_url_encode(mac(signer, body), False)
}

/// The claims of a token this server signed that has not expired at `now`
/// (seconds).
pub fn verify(
  signer: Signer,
  token: String,
  now: Int,
) -> Result(Claims, Error) {
  case string.split(token, ".") {
    [header, payload, signature] -> {
      use signature <- result.try(
        bit_array.base64_url_decode(signature) |> result.replace_error(Invalid),
      )
      let body = header <> "." <> payload
      use <- bool_or(password.equal(mac(signer, body), signature), Invalid)
      use alg <- result.try(read(header, decode.at(["alg"], decode.string)))
      use <- bool_or(alg == "HS256", Invalid)
      use claims <- result.try(read(payload, claims_decoder()))
      case claims.expires_at > now {
        True -> Ok(claims)
        False -> Error(Expired)
      }
    }
    _ -> Error(Invalid)
  }
}

fn claims_decoder() -> decode.Decoder(Claims) {
  use scope <- decode.field("scope", decode.string)
  use subject <- decode.field("sub", decode.string)
  use audience <- decode.field("aud", decode.string)
  use issued_at <- decode.field("iat", decode.int)
  use expires_at <- decode.field("exp", decode.int)
  use id <- decode.optional_field("jti", None, decode.map(decode.string, Some))
  decode.success(Claims(
    scope:,
    subject:,
    audience:,
    issued_at:,
    expires_at:,
    id:,
  ))
}

fn read(part: String, decoder: decode.Decoder(a)) -> Result(a, Error) {
  use bytes <- result.try(
    bit_array.base64_url_decode(part) |> result.replace_error(Invalid),
  )
  use text <- result.try(
    bit_array.to_string(bytes) |> result.replace_error(Invalid),
  )
  json.parse(text, decoder) |> result.replace_error(Invalid)
}

fn encode(text: String) -> String {
  bit_array.base64_url_encode(<<text:utf8>>, False)
}

fn mac(signer: Signer, body: String) -> BitArray {
  crypto.hmac(<<body:utf8>>, crypto.Sha256, signer.key)
}

fn bool_or(
  condition: Bool,
  error: Error,
  next: fn() -> Result(a, Error),
) -> Result(a, Error) {
  case condition {
    True -> next()
    False -> Error(error)
  }
}
