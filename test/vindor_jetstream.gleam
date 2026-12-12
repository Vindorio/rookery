//// A copy of the Jetstream decoder in Vindor's server
//// (`vindor/server/src/vindor/atproto/jetstream.gleam`, the `Event` type and
//// `decoder` with its helpers), unchanged apart from this note and dropped
//// functions rookery's tests do not need. Rookery's Jetstream-shaped stream
//// must parse with it, because Vindor will read rookery with that code.

import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/json
import gleam/option.{type Option, None, Some}
import gleam/string

pub type Operation {
  Create
  Update
  Delete
}

pub type Event {
  Commit(
    did: String,
    time_us: Int,
    operation: Operation,
    collection: String,
    rkey: String,
    cid: Option(String),
    /// Untrusted: validate on read with `vindor/atproto/teaming`.
    record: Option(Dynamic),
  )
  Account(did: String, time_us: Int, active: Bool, status: Option(String))
  Identity(did: String, time_us: Int, handle: Option(String))
}

pub fn parse(raw: String) -> Result(Event, json.DecodeError) {
  json.parse(raw, decoder())
}

pub fn decoder() -> decode.Decoder(Event) {
  use did <- decode.field("did", decode.string)
  use time_us <- decode.field("time_us", decode.int)
  use kind <- decode.field("kind", decode.string)
  case kind {
    "commit" -> decode.at(["commit"], commit_decoder(did, time_us))
    "account" -> decode.at(["account"], account_decoder(did, time_us))
    "identity" -> decode.at(["identity"], identity_decoder(did, time_us))
    other ->
      decode.failure(Identity(did, time_us, None), "known kind, got " <> other)
  }
}

fn commit_decoder(did: String, time_us: Int) -> decode.Decoder(Event) {
  use op <- decode.field("operation", decode.string)
  use collection <- decode.field("collection", decode.string)
  use rkey <- decode.field("rkey", decode.string)
  use cid <- decode.optional_field("cid", None, decode.map(decode.string, Some))
  use record <- decode.optional_field(
    "record",
    None,
    decode.map(decode.dynamic, Some),
  )
  let make = fn(operation) {
    Commit(did:, time_us:, operation:, collection:, rkey:, cid:, record:)
  }
  case string.lowercase(op) {
    "create" -> decode.success(make(Create))
    "update" -> decode.success(make(Update))
    "delete" -> decode.success(make(Delete))
    _ -> decode.failure(make(Delete), "create|update|delete")
  }
}

fn account_decoder(did: String, time_us: Int) -> decode.Decoder(Event) {
  use active <- decode.field("active", decode.bool)
  use status <- decode.optional_field(
    "status",
    None,
    decode.map(decode.string, Some),
  )
  decode.success(Account(did:, time_us:, active:, status:))
}

fn identity_decoder(did: String, time_us: Int) -> decode.Decoder(Event) {
  use handle <- decode.optional_field(
    "handle",
    None,
    decode.map(decode.string, Some),
  )
  decode.success(Identity(did:, time_us:, handle:))
}
