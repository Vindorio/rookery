//// `did:plc` operations: how an account's identity is made and checked.
////
//// A new account gets a genesis operation, following the did:plc spec
//// (v0.1): the operation without `sig` is encoded as DAG-CBOR and signed by
//// one of its rotation keys (64 bytes, low s, base64url without padding).
//// The DID is `did:plc:` and the first 24 characters of the lowercase
//// base32 of the SHA-256 of the signed operation's DAG-CBOR.
////
//// Rookery's rotation key is the server's own, so the server can move an
//// account's identity later; the account's signing key goes under
//// `verificationMethods.atproto`.
////
//// Only genesis operations are made and accepted here: changing an identity
//// later (a new handle, a new server) is not in this work.

import gleam/bit_array
import gleam/crypto
import gleam/dict
import gleam/dynamic/decode.{type Decoder}
import gleam/http
import gleam/http/request
import gleam/httpc
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/set
import gleam/string
import rookery/base32
import rookery/cbor
import rookery/keys

pub type Service {
  Service(kind: String, endpoint: String)
}

pub type Operation {
  Operation(
    rotation_keys: List(String),
    /// Name to `did:key`. atproto reads `atproto`.
    verification_methods: List(#(String, String)),
    also_known_as: List(String),
    /// Name to service. atproto reads `atproto_pds`.
    services: List(#(String, Service)),
    /// The CID of the operation before this one; `None` for genesis.
    prev: Option(String),
    /// base64url of the signature, without padding.
    sig: String,
  )
}

/// The largest operation the directory accepts, as DAG-CBOR.
pub const max_size = 7500

/// The first operation of a new account's identity.
pub fn genesis(
  rotation_key rotation_key: keys.PrivateKey,
  signing_key signing_key: keys.PublicKey,
  handle handle: String,
  endpoint endpoint: String,
) -> Result(Operation, Nil) {
  let unsigned =
    Operation(
      rotation_keys: [keys.to_did_key(keys.public(rotation_key))],
      verification_methods: [#("atproto", keys.to_did_key(signing_key))],
      also_known_as: ["at://" <> handle],
      services: [
        #("atproto_pds", Service("AtprotoPersonalDataServer", endpoint)),
      ],
      prev: None,
      sig: "",
    )
  use bytes <- result.map(unsigned_bytes(unsigned))
  let signature = keys.sign(rotation_key, bytes)
  Operation(..unsigned, sig: bit_array.base64_url_encode(signature, False))
}

/// The DID a genesis operation names.
pub fn did(operation: Operation) -> Result(String, Nil) {
  use bytes <- result.map(signed_bytes(operation))
  let digest = crypto.hash(crypto.Sha256, bytes)
  "did:plc:" <> string.slice(base32.encode(digest, base32.Standard), 0, 24)
}

/// What the signature covers: the operation without `sig`.
pub fn unsigned_bytes(operation: Operation) -> Result(BitArray, Nil) {
  cbor.encode(cbor.object(fields(operation)))
  |> result.replace_error(Nil)
}

pub fn signed_bytes(operation: Operation) -> Result(BitArray, Nil) {
  cbor.encode(
    cbor.object([#("sig", cbor.Text(operation.sig)), ..fields(operation)]),
  )
  |> result.replace_error(Nil)
}

/// Checks a genesis operation that claims to make the DID `claimed`. The error says
/// what is wrong, in words safe to send back.
pub fn check_genesis(
  claimed: String,
  operation: Operation,
) -> Result(Nil, String) {
  use signed <- result.try(
    signed_bytes(operation)
    |> result.replace_error("The operation cannot be encoded"),
  )
  use <- guard(
    bit_array.byte_size(signed) <= max_size,
    "The operation is too large",
  )
  use <- guard(
    operation.prev == None,
    "Only genesis operations are accepted here",
  )
  let count = list.length(operation.rotation_keys)
  use <- guard(
    count >= 1 && count <= 5,
    "An operation has one to five rotation keys",
  )
  use <- guard(
    set.size(set.from_list(operation.rotation_keys)) == count,
    "Rotation keys must not repeat",
  )
  use rotation_keys <- result.try(
    list.try_map(operation.rotation_keys, keys.from_did_key)
    |> result.replace_error("A rotation key is not a did:key"),
  )
  use <- guard(
    list.all(operation.verification_methods, fn(method) {
      result.is_ok(keys.from_did_key(method.1))
    }),
    "A verification method is not a did:key",
  )
  use <- guard(
    list.all(operation.services, fn(service) {
      !string.contains(service.0, "#")
    }),
    "A service name must not contain #",
  )
  use signature <- result.try(
    decode_signature(operation.sig)
    |> result.replace_error("The signature is not base64url without padding"),
  )
  use unsigned <- result.try(
    unsigned_bytes(operation)
    |> result.replace_error("The operation cannot be encoded"),
  )
  use <- guard(
    list.any(rotation_keys, fn(key) {
      keys.verify(key, message: unsigned, signature:)
    }),
    "The signature is not by a rotation key",
  )
  use derived <- result.try(
    did(operation) |> result.replace_error("The operation cannot be encoded"),
  )
  use <- guard(derived == claimed, "The operation does not make this DID")
  Ok(Nil)
}

/// The JSON form, as the directory stores and serves it.
pub fn to_json(operation: Operation) -> Json {
  json.object([
    #("type", json.string("plc_operation")),
    #("rotationKeys", json.array(operation.rotation_keys, json.string)),
    #(
      "verificationMethods",
      json.object(
        list.map(operation.verification_methods, fn(method) {
          #(method.0, json.string(method.1))
        }),
      ),
    ),
    #("alsoKnownAs", json.array(operation.also_known_as, json.string)),
    #(
      "services",
      json.object(
        list.map(operation.services, fn(service) {
          #(
            service.0,
            json.object([
              #("type", json.string({ service.1 }.kind)),
              #("endpoint", json.string({ service.1 }.endpoint)),
            ]),
          )
        }),
      ),
    ),
    #("prev", json.nullable(operation.prev, json.string)),
    #("sig", json.string(operation.sig)),
  ])
}

/// Reads the JSON form. Only `plc_operation`; the legacy `create` and
/// tombstones are refused.
pub fn decoder() -> Decoder(Operation) {
  use kind <- decode.field("type", decode.string)
  use rotation_keys <- decode.field("rotationKeys", decode.list(decode.string))
  use verification_methods <- decode.field(
    "verificationMethods",
    decode.dict(decode.string, decode.string),
  )
  use also_known_as <- decode.field("alsoKnownAs", decode.list(decode.string))
  use services <- decode.field(
    "services",
    decode.dict(decode.string, {
      use kind <- decode.field("type", decode.string)
      use endpoint <- decode.field("endpoint", decode.string)
      decode.success(Service(kind:, endpoint:))
    }),
  )
  use prev <- decode.field("prev", decode.optional(decode.string))
  use sig <- decode.field("sig", decode.string)
  let operation =
    Operation(
      rotation_keys:,
      verification_methods: dict.to_list(verification_methods),
      also_known_as:,
      services: dict.to_list(services),
      prev:,
      sig:,
    )
  case kind {
    "plc_operation" -> decode.success(operation)
    _ -> decode.failure(operation, "plc_operation")
  }
}

/// Sends an operation to a PLC directory: `POST <directory>/<did>`.
pub fn post(
  directory: String,
  did: String,
  operation: Operation,
) -> Result(Nil, String) {
  use req <- result.try(
    request.to(directory <> "/" <> did)
    |> result.replace_error("The PLC directory address is not a URL"),
  )
  let req =
    req
    |> request.set_method(http.Post)
    |> request.set_header("content-type", "application/json")
    |> request.set_body(json.to_string(to_json(operation)))
  case httpc.configure() |> httpc.timeout(10_000) |> httpc.dispatch(req) {
    Ok(response) if response.status >= 200 && response.status < 300 -> Ok(Nil)
    Ok(_) -> Error("The PLC directory refused the operation")
    Error(_) -> Error("The PLC directory could not be reached")
  }
}

fn fields(operation: Operation) -> List(#(String, cbor.Value)) {
  [
    #("type", cbor.Text("plc_operation")),
    #("rotationKeys", cbor.Array(list.map(operation.rotation_keys, cbor.Text))),
    #(
      "verificationMethods",
      cbor.object(
        list.map(operation.verification_methods, fn(method) {
          #(method.0, cbor.Text(method.1))
        }),
      ),
    ),
    #("alsoKnownAs", cbor.Array(list.map(operation.also_known_as, cbor.Text))),
    #(
      "services",
      cbor.object(
        list.map(operation.services, fn(service) {
          #(
            service.0,
            cbor.object([
              #("type", cbor.Text({ service.1 }.kind)),
              #("endpoint", cbor.Text({ service.1 }.endpoint)),
            ]),
          )
        }),
      ),
    ),
    #("prev", case operation.prev {
      Some(prev) -> cbor.Text(prev)
      None -> cbor.Null
    }),
  ]
}

/// Strict: the text must be exactly what encoding the bytes gives back.
fn decode_signature(text: String) -> Result(BitArray, Nil) {
  use bytes <- result.try(bit_array.base64_url_decode(text))
  case bit_array.base64_url_encode(bytes, False) == text {
    True -> Ok(bytes)
    False -> Error(Nil)
  }
}

fn guard(
  condition: Bool,
  message: String,
  next: fn() -> Result(Nil, String),
) -> Result(Nil, String) {
  case condition {
    True -> next()
    False -> Error(message)
  }
}
