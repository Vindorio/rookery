//// DPoP proofs (RFC 9449): the short JWT an app sends with each token
//// request and each authorized call, signed with a key it made for that
//// sign-in. Tokens are bound to that key's thumbprint (`cnf.jkt`), so a
//// stolen token is useless without the key.
////
//// The checks follow RFC 9449 section 4.3 and the reference
//// implementation's `packages/oauth/oauth-provider/src/dpop/dpop-manager.ts`:
//// `typ` is `dpop+jwt`, `alg` is ES256 with a public P-256 `jwk` in the
//// header, `htm` and `htu` match the request, `iat` is within three minutes
//// of now, `ath` is the hash of the access token on resource requests and
//// absent otherwise, and `nonce` is one this server issued. The caller
//// makes sure each `jti` is used once (`rookery/oauth/store.use_jti`).
////
//// Nonces are computed, not stored, as in the reference's `dpop-nonce.ts`:
//// an HMAC of the current minute under a key derived from the server's
//// secret. The nonces of the minute before and the minute after are taken
//// too, so a nonce lives three minutes at most (the spec's ceiling is five).

import gleam/bit_array
import gleam/crypto
import gleam/dynamic/decode
import gleam/json
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import rookery/password

pub type Proof {
  Proof(
    jti: String,
    /// The SHA-256 thumbprint of the proof's key (RFC 7638), base64url.
    jkt: String,
    iat: Int,
  )
}

pub type Problem {
  /// The proof has no nonce, or an old one: the answer is `use_dpop_nonce`
  /// with a fresh nonce, and the app tries again.
  NonceNeeded(message: String)
  Invalid(message: String)
}

/// How far `iat` may be from now, in seconds.
pub const max_age = 180

/// How long a nonce is the newest one, in seconds.
pub const nonce_interval = 60

pub opaque type Nonces {
  Nonces(key: BitArray)
}

pub fn nonces(secret: String) -> Nonces {
  Nonces(crypto.hash(crypto.Sha256, <<"rookery dpop nonce v1:", secret:utf8>>))
}

/// The nonce to hand out now (`now` in seconds).
pub fn nonce(nonces: Nonces, now: Int) -> String {
  nonce_for(nonces, now / nonce_interval + 1)
}

fn nonce_for(nonces: Nonces, counter: Int) -> String {
  crypto.hmac(<<counter:size(64)>>, crypto.Sha256, nonces.key)
  |> bit_array.base64_url_encode(False)
}

fn valid_nonce(nonces: Nonces, given: String, now: Int) -> Bool {
  let counter = now / nonce_interval
  let given = <<given:utf8>>
  let matches = fn(n) { password.equal(<<nonce_for(nonces, n):utf8>>, given) }
  // All three are compared, whichever matches.
  let a = matches(counter - 1)
  let b = matches(counter)
  let c = matches(counter + 1)
  a || b || c
}

type Header {
  Header(
    typ: String,
    alg: String,
    kty: String,
    crv: String,
    x: String,
    y: String,
  )
}

type Claims {
  Claims(
    jti: String,
    htm: String,
    htu: String,
    iat: Int,
    nonce: Option(String),
    ath: Option(String),
  )
}

/// Checks the proof sent with a request to `url` (this server's own URL for
/// the endpoint, without a query) by `method`. `access_token` is the token
/// of a resource request, whose hash must be the proof's `ath`.
pub fn check(
  proof: String,
  method method: String,
  url url: String,
  access_token access_token: Option(String),
  nonces nonces: Nonces,
  now now: Int,
) -> Result(Proof, Problem) {
  use #(header_text, payload_text, signature_text) <- result.try(
    case string.split(proof, ".") {
      [a, b, c] -> Ok(#(a, b, c))
      _ -> Error(Invalid("The DPoP proof is not a JWT"))
    },
  )
  use header <- result.try(read(header_text, header_decoder()))
  use <- refuse(
    header.typ != "dpop+jwt",
    "The DPoP proof's typ is not dpop+jwt",
  )
  use <- refuse(header.alg != "ES256", "The DPoP proof's alg is not ES256")
  use <- refuse(
    header.kty != "EC" || header.crv != "P-256",
    "The DPoP proof's key is not a P-256 key",
  )
  use x <- result.try(coordinate(header.x))
  use y <- result.try(coordinate(header.y))
  use signature <- result.try(
    bit_array.base64_url_decode(signature_text)
    |> result.replace_error(Invalid("The DPoP proof's signature is not valid")),
  )
  let signed = <<header_text:utf8, ".":utf8, payload_text:utf8>>
  use <- refuse(
    !ffi_es256_verify(x, y, signed, signature),
    "The DPoP proof's signature is not valid",
  )
  use claims <- result.try(read(payload_text, claims_decoder()))
  use <- refuse(
    claims.iat > now + max_age || claims.iat < now - max_age,
    "The DPoP proof is too old or from the future",
  )
  use <- refuse(
    claims.jti == "" || string.length(claims.jti) > 256,
    "The DPoP proof's jti is missing",
  )
  use <- refuse(claims.htm != method, "The DPoP proof's htm does not match")
  use <- refuse(
    normalize(claims.htu) != normalize(url) || normalize(url) == Error(Nil),
    "The DPoP proof's htu does not match",
  )
  use _ <- result.try(case claims.nonce {
    None ->
      Error(NonceNeeded("Authorization server requires nonce in DPoP proof"))
    Some(given) ->
      case valid_nonce(nonces, given, now) {
        True -> Ok(Nil)
        False -> Error(NonceNeeded("DPoP \"nonce\" mismatch"))
      }
  })
  use _ <- result.try(case access_token, claims.ath {
    Some(token), Some(ath) ->
      case password.equal(<<ath:utf8>>, <<token_hash(token):utf8>>) {
        True -> Ok(Nil)
        False -> Error(Invalid("The DPoP proof's ath does not match"))
      }
    Some(_), None -> Error(Invalid("The DPoP proof has no ath"))
    None, Some(_) -> Error(Invalid("The DPoP proof's ath is not allowed here"))
    None, None -> Ok(Nil)
  })
  // The thumbprint is of the coordinates written canonically, so one key
  // always has one thumbprint.
  let jkt = thumbprint(encode(x), encode(y))
  Ok(Proof(jti: claims.jti, jkt:, iat: claims.iat))
}

fn encode(bytes: BitArray) -> String {
  bit_array.base64_url_encode(bytes, False)
}

/// An access token's hash, as a proof's `ath` carries it.
pub fn token_hash(token: String) -> String {
  crypto.hash(crypto.Sha256, <<token:utf8>>)
  |> bit_array.base64_url_encode(False)
}

/// The RFC 7638 thumbprint of a P-256 key: the SHA-256 of its required
/// members, in order, with no spaces.
pub fn thumbprint(x: String, y: String) -> String {
  let canonical =
    "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\""
    <> x
    <> "\",\"y\":\""
    <> y
    <> "\"}"
  crypto.hash(crypto.Sha256, <<canonical:utf8>>)
  |> bit_array.base64_url_encode(False)
}

/// A URL as `htu` compares it: scheme and host in lower case, no default
/// port, no query or fragment, `/` for an empty path.
fn normalize(url: String) -> Result(String, Nil) {
  use parsed <- result.try(uri.parse(url))
  use scheme <- result.try(option.to_result(parsed.scheme, Nil))
  use host <- result.try(option.to_result(parsed.host, Nil))
  let scheme = string.lowercase(scheme)
  use <- bool_guard(scheme != "http" && scheme != "https")
  use <- bool_guard(parsed.userinfo != None)
  let port = case scheme, parsed.port {
    "http", Some(80) | "https", Some(443) | _, None -> ""
    _, Some(port) -> ":" <> string.inspect(port)
  }
  let path = case parsed.path {
    "" -> "/"
    path -> path
  }
  Ok(scheme <> "://" <> string.lowercase(host) <> port <> path)
}

fn bool_guard(condition: Bool, next: fn() -> Result(a, Nil)) -> Result(a, Nil) {
  case condition {
    True -> Error(Nil)
    False -> next()
  }
}

fn header_decoder() -> decode.Decoder(Header) {
  use typ <- decode.field("typ", decode.string)
  use alg <- decode.field("alg", decode.string)
  use #(kty, crv, x, y) <- decode.field("jwk", {
    use kty <- decode.field("kty", decode.string)
    use crv <- decode.field("crv", decode.string)
    use x <- decode.field("x", decode.string)
    use y <- decode.field("y", decode.string)
    // A private key in the header is refused outright.
    use d <- decode.optional_field("d", None, decode.map(decode.dynamic, Some))
    case d {
      None -> decode.success(#(kty, crv, x, y))
      Some(_) -> decode.failure(#("", "", "", ""), "public key")
    }
  })
  decode.success(Header(typ:, alg:, kty:, crv:, x:, y:))
}

fn claims_decoder() -> decode.Decoder(Claims) {
  use jti <- decode.field("jti", decode.string)
  use htm <- decode.field("htm", decode.string)
  use htu <- decode.field("htu", decode.string)
  use iat <- decode.field("iat", decode.int)
  use nonce <- decode.optional_field(
    "nonce",
    None,
    decode.map(decode.string, Some),
  )
  use ath <- decode.optional_field("ath", None, decode.map(decode.string, Some))
  decode.success(Claims(jti:, htm:, htu:, iat:, nonce:, ath:))
}

fn coordinate(text: String) -> Result(BitArray, Problem) {
  case bit_array.base64_url_decode(text) {
    Ok(bytes) ->
      case bit_array.byte_size(bytes) {
        32 -> Ok(bytes)
        _ -> Error(Invalid("The DPoP proof's key is not a P-256 key"))
      }
    Error(Nil) -> Error(Invalid("The DPoP proof's key is not a P-256 key"))
  }
}

fn read(part: String, decoder: decode.Decoder(a)) -> Result(a, Problem) {
  {
    use bytes <- result.try(bit_array.base64_url_decode(part))
    use text <- result.try(bit_array.to_string(bytes))
    json.parse(text, decoder) |> result.replace_error(Nil)
  }
  |> result.replace_error(Invalid("The DPoP proof is not valid"))
}

fn refuse(
  condition: Bool,
  message: String,
  next: fn() -> Result(a, Problem),
) -> Result(a, Problem) {
  case condition {
    True -> Error(Invalid(message))
    False -> next()
  }
}

@external(erlang, "rookery_oauth_ffi", "es256_verify")
fn ffi_es256_verify(
  x: BitArray,
  y: BitArray,
  message: BitArray,
  signature: BitArray,
) -> Bool
