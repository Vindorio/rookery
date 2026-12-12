//// DID documents: what resolving a DID gives. Rookery renders them from a
//// PLC operation, the way the PLC directory does: rotation keys are left
//// out, each verification method becomes a `Multikey` whose
//// `publicKeyMultibase` is its `did:key` without the prefix, and each
//// service gets the id `#<name>`.

import gleam/json.{type Json}
import gleam/list
import gleam/option.{None}
import rookery/keys
import rookery/plc

pub fn from_operation(did: String, operation: plc.Operation) -> Json {
  json.object([
    #("@context", json.array(contexts(operation), json.string)),
    #("id", json.string(did)),
    #("alsoKnownAs", json.array(operation.also_known_as, json.string)),
    #(
      "verificationMethod",
      json.array(operation.verification_methods, fn(method) {
        json.object([
          #("id", json.string(did <> "#" <> method.0)),
          #("type", json.string("Multikey")),
          #("controller", json.string(did)),
          #("publicKeyMultibase", json.string(multibase(method.1))),
        ])
      }),
    ),
    #(
      "service",
      json.array(operation.services, fn(service) {
        json.object([
          #("id", json.string("#" <> service.0)),
          #("type", json.string({ service.1 }.kind)),
          #("serviceEndpoint", json.string({ service.1 }.endpoint)),
        ])
      }),
    ),
  ])
}

/// The document of a rookery account, which has the shape its genesis
/// operation gave it.
pub fn for_account(
  did did: String,
  handle handle: String,
  signing_key signing_key: String,
  endpoint endpoint: String,
) -> Json {
  from_operation(
    did,
    plc.Operation(
      rotation_keys: [],
      verification_methods: [#("atproto", signing_key)],
      also_known_as: ["at://" <> handle],
      services: [
        #("atproto_pds", plc.Service("AtprotoPersonalDataServer", endpoint)),
      ],
      prev: None,
      sig: "",
    ),
  )
}

fn multibase(did_key: String) -> String {
  case did_key {
    "did:key:" <> rest -> rest
    other -> other
  }
}

/// The W3C contexts, plus one for each curve the keys use.
fn contexts(operation: plc.Operation) -> List(String) {
  let suites =
    operation.verification_methods
    |> list.filter_map(fn(method) { keys.from_did_key(method.1) })
    |> list.map(fn(key) {
      case keys.curve(key) {
        keys.Secp256k1 -> "https://w3id.org/security/suites/secp256k1-2019/v1"
        keys.P256 -> "https://w3id.org/security/suites/ecdsa-2019/v1"
      }
    })
    |> list.unique
  [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/multikey/v1",
    ..suites
  ]
}
