//// Records as JSON. Repositories hold DAG-CBOR; XRPC answers and the
//// Jetstream-shaped stream speak JSON. The atproto data model maps one to
//// the other: bytes are `{"$bytes": "<base64, no padding>"}` and links are
//// `{"$link": "<cid>"}`. Everything else maps directly. JSON numbers must be
//// whole: the data model has no floats.

import gleam/bit_array
import gleam/dict
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode.{type Decoder}
import gleam/json.{type Json}
import gleam/list
import gleam/result
import rookery/cbor
import rookery/cid

pub fn to_json(value: cbor.Value) -> Json {
  case value {
    cbor.Null -> json.null()
    cbor.Boolean(b) -> json.bool(b)
    cbor.Integer(n) -> json.int(n)
    cbor.Text(text) -> json.string(text)
    cbor.Bytes(bytes) ->
      json.object([
        #("$bytes", json.string(bit_array.base64_encode(bytes, False))),
      ])
    cbor.Link(link) ->
      json.object([#("$link", json.string(cid.to_string(link)))])
    cbor.Array(items) -> json.preprocessed_array(list.map(items, to_json))
    cbor.Map(fields) ->
      dict.to_list(fields)
      |> list.map(fn(field) { #(field.0, to_json(field.1)) })
      |> json.object
  }
}

/// JSON text to a value.
pub fn parse(text: String) -> Result(cbor.Value, Nil) {
  json.parse(text, decoder()) |> result.replace_error(Nil)
}

/// A value already parsed as JSON, such as a request body from
/// `wisp.require_json`.
pub fn from_dynamic(data: Dynamic) -> Result(cbor.Value, Nil) {
  decode.run(data, decoder()) |> result.replace_error(Nil)
}

pub fn decoder() -> Decoder(cbor.Value) {
  use <- decode.recursive
  decode.one_of(decode.map(decode.string, cbor.Text), [
    decode.map(decode.bool, cbor.Boolean),
    decode.map(decode.int, cbor.Integer),
    null(),
    decode.map(decode.list(decoder()), cbor.Array),
    decode.then(decode.dict(decode.string, decoder()), object),
  ])
}

fn null() -> Decoder(cbor.Value) {
  decode.optional(decode.failure(cbor.Null, "null"))
  |> decode.map(fn(_) { cbor.Null })
}

/// An object, unless it is the JSON form of bytes or a link.
fn object(fields: dict.Dict(String, cbor.Value)) -> Decoder(cbor.Value) {
  case dict.to_list(fields) {
    [#("$bytes", cbor.Text(text))] ->
      case bit_array.base64_decode(text) {
        Ok(bytes) -> decode.success(cbor.Bytes(bytes))
        Error(Nil) -> decode.failure(cbor.Null, "base64 in $bytes")
      }
    [#("$link", cbor.Text(text))] ->
      case cid.parse(text) {
        Ok(link) -> decode.success(cbor.Link(link))
        Error(Nil) -> decode.failure(cbor.Null, "a CID in $link")
      }
    _ -> decode.success(cbor.Map(fields))
  }
}
