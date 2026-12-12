import client
import gleam/bit_array
import gleam/crypto
import gleam/dynamic/decode
import gleam/http/request
import gleam/httpc
import gleam/json
import gleam/list
import gleam/string
import rookery
import rookery/base32
import rookery/config.{Config}
import rookery/keys
import rookery/plc
import rookery/plc_standin
import support
import wisp/simulate

fn operation() -> #(keys.PrivateKey, keys.PrivateKey, plc.Operation) {
  let rotation = keys.generate(keys.Secp256k1)
  let signing = keys.generate(keys.Secp256k1)
  let assert Ok(op) =
    plc.genesis(
      rotation_key: rotation,
      signing_key: keys.public(signing),
      handle: "acme.vindor.test",
      endpoint: "https://pds.example.test",
    )
  #(rotation, signing, op)
}

pub fn genesis_follows_the_spec_test() {
  let #(rotation, signing, op) = operation()
  assert op.rotation_keys == [keys.to_did_key(keys.public(rotation))]
  assert op.verification_methods
    == [#("atproto", keys.to_did_key(keys.public(signing)))]
  assert op.also_known_as == ["at://acme.vindor.test"]
  assert op.services
    == [
      #(
        "atproto_pds",
        plc.Service("AtprotoPersonalDataServer", "https://pds.example.test"),
      ),
    ]

  // The signature: 64 bytes, base64url without padding, over the DAG-CBOR
  // of the operation without `sig`.
  assert string.length(op.sig) == 86
  assert !string.contains(op.sig, "=")
  let assert Ok(signature) = bit_array.base64_url_decode(op.sig)
  let assert Ok(unsigned) = plc.unsigned_bytes(op)
  assert keys.verify(keys.public(rotation), message: unsigned, signature:)

  // The DID: base32 of the SHA-256 of the signed operation, 24 characters.
  let assert Ok(signed) = plc.signed_bytes(op)
  let expected =
    "did:plc:"
    <> string.slice(
      base32.encode(crypto.hash(crypto.Sha256, signed), base32.Standard),
      0,
      24,
    )
  let assert Ok(did) = plc.did(op)
  assert did == expected
  assert string.length(did) == 32
  assert string.to_graphemes(string.drop_start(did, 8))
    |> list.all(fn(c) { string.contains("abcdefghijklmnopqrstuvwxyz234567", c) })
  assert plc.check_genesis(did, op) == Ok(Nil)
}

pub fn json_round_trip_keeps_the_did_test() {
  let #(_, _, op) = operation()
  let assert Ok(did) = plc.did(op)
  let assert Ok(back) =
    json.parse(json.to_string(plc.to_json(op)), plc.decoder())
  assert back == op
  assert plc.did(back) == Ok(did)
}

pub fn changed_operations_are_refused_test() {
  let #(_, _, op) = operation()
  let assert Ok(did) = plc.did(op)
  let changed = plc.Operation(..op, also_known_as: ["at://evil.vindor.test"])
  let assert Error(_) = plc.check_genesis(did, changed)
  let assert Ok(changed_did) = plc.did(changed)
  let assert Error("The signature is not by a rotation key") =
    plc.check_genesis(changed_did, changed)
  let assert Error("The operation does not make this DID") =
    plc.check_genesis("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", op)
  let padded = plc.Operation(..op, sig: op.sig <> "==")
  let assert Error(_) = plc.check_genesis(did, padded)
  let assert Error(_) =
    plc.check_genesis(did, plc.Operation(..op, rotation_keys: []))
}

pub fn the_stand_in_stores_and_serves_test() {
  let ctx = support.context()
  let #(_, signing, op) = operation()
  let assert Ok(did) = plc.did(op)

  let response = client.get(ctx, "/plc/" <> did)
  assert response.status == 404

  let response = client.post(ctx, "/plc/" <> did, plc.to_json(op))
  assert response.status == 200
  let response = client.post(ctx, "/plc/" <> did, plc.to_json(op))
  assert response.status == 409

  let response = client.get(ctx, "/plc/" <> did)
  assert response.status == 200
  let body = simulate.read_body(response)
  let assert Ok(#(id, aka, method, service)) = json.parse(body, document())
  assert id == did
  assert aka == ["at://acme.vindor.test"]
  assert method
    == #(
      did <> "#atproto",
      "Multikey",
      did,
      string.drop_start(keys.to_did_key(keys.public(signing)), 8),
    )
  assert service
    == #(
      "#atproto_pds",
      "AtprotoPersonalDataServer",
      "https://pds.example.test",
    )
  assert string.contains(body, "https://www.w3.org/ns/did/v1")
  assert string.contains(body, "https://w3id.org/security/multikey/v1")
}

pub fn the_stand_in_refuses_bad_operations_test() {
  let ctx = support.context()
  let #(_, _, op) = operation()
  let assert Ok(did) = plc.did(op)
  let forged = plc.Operation(..op, also_known_as: ["at://evil.vindor.test"])
  let response = client.post(ctx, "/plc/" <> did, plc.to_json(forged))
  assert response.status == 400
  let response = client.post(ctx, "/plc/" <> did, json.object([]))
  assert response.status == 400
  assert plc_standin.find(ctx.db, did) == Error(Nil)
}

/// A second rookery whose PLC setting points at the first one's stand-in:
/// the operation travels over real HTTP.
pub fn a_directory_over_http_test() {
  use base, directory <- support.serve
  let b =
    support.context_with(
      Config(
        ..support.config(),
        public_url: "http://b.localhost:2583",
        plc: config.Directory(base <> "/plc"),
      ),
    )
  let session = client.create_account(b, "bravo")

  // The directory holds it, not the server that made it.
  assert result_is_ok(plc_standin.find(directory.db, session.did))
  assert plc_standin.find(b.db, session.did) == Error(Nil)
  assert client.get(b, "/plc/" <> session.did).status == 404

  let assert Ok(req) = request.to(base <> "/plc/" <> session.did)
  let assert Ok(response) = httpc.send(req)
  assert response.status == 200
  let assert Ok(#(id, aka, _, service)) = json.parse(response.body, document())
  assert id == session.did
  assert aka == ["at://bravo.vindor.test"]
  assert service.2 == "http://b.localhost:2583"
}

pub fn a_directory_that_refuses_stops_the_account_test() {
  use base, _ <- support.serve
  let b =
    support.context_with(
      // Not a PLC directory: every POST there is answered 404.
      Config(..support.config(), plc: config.Directory(base <> "/nothing")),
    )
  let response =
    client.post(
      b,
      "/xrpc/com.atproto.server.createAccount",
      json.object([
        #("email", json.string("c@example.com")),
        #("handle", json.string("charlie.vindor.test")),
        #("password", json.string("correct horse")),
      ]),
    )
  assert response.status == 500
  // Nothing is left behind, so the handle can be tried again.
  let response =
    client.get(
      b,
      "/xrpc/com.atproto.identity.resolveHandle?handle=charlie.vindor.test",
    )
  assert response.status == 400
}

pub fn the_rotation_key_is_kept_sealed_test() {
  let config = support.config()
  let assert Ok(first) = rookery.open(config)
  let assert Ok(again) = rookery.open(config)
  assert keys.public(first.rotation_key) == keys.public(again.rotation_key)
  assert keys.curve(keys.public(first.rotation_key)) == keys.Secp256k1
  let assert Error(_) = rookery.open(Config(..config, secret: "another secret"))
}

fn result_is_ok(result: Result(a, b)) -> Bool {
  case result {
    Ok(_) -> True
    Error(_) -> False
  }
}

fn document() -> decode.Decoder(
  #(
    String,
    List(String),
    #(String, String, String, String),
    #(String, String, String),
  ),
) {
  use id <- decode.field("id", decode.string)
  use aka <- decode.field("alsoKnownAs", decode.list(decode.string))
  use methods <- decode.field(
    "verificationMethod",
    decode.list({
      use id <- decode.field("id", decode.string)
      use kind <- decode.field("type", decode.string)
      use controller <- decode.field("controller", decode.string)
      use key <- decode.field("publicKeyMultibase", decode.string)
      decode.success(#(id, kind, controller, key))
    }),
  )
  use services <- decode.field(
    "service",
    decode.list({
      use id <- decode.field("id", decode.string)
      use kind <- decode.field("type", decode.string)
      use endpoint <- decode.field("serviceEndpoint", decode.string)
      decode.success(#(id, kind, endpoint))
    }),
  )
  case methods, services {
    [method], [service] -> decode.success(#(id, aka, method, service))
    _, _ ->
      decode.failure(#(id, aka, #("", "", "", ""), #("", "", "")), "one each")
  }
}
