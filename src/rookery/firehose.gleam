//// Firehose frames: how `com.atproto.sync.subscribeRepos` sends an event.
////
//// Each WebSocket message is one binary frame of two DAG-CBOR objects back
//// to back: a header that says what follows (`{op: 1, t: "#commit"}`) and
//// the body. An error is the header `{op: -1}` and `{error, message}`, and
//// the server closes the connection after it. Field names follow the
//// `com.atproto.sync.subscribeRepos` lexicon.

import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import rookery/cbor
import rookery/events.{type Event}

pub fn frame(event: Event) -> Result(BitArray, cbor.EncodeError) {
  let #(kind, body) = body(event)
  join(cbor.object([#("op", cbor.Integer(1)), #("t", cbor.Text(kind))]), body)
}

/// An error frame, such as `FutureCursor`.
pub fn error_frame(
  name: String,
  message: String,
) -> Result(BitArray, cbor.EncodeError) {
  join(
    cbor.object([#("op", cbor.Integer(-1))]),
    cbor.object([
      #("error", cbor.Text(name)),
      #("message", cbor.Text(message)),
    ]),
  )
}

fn join(
  header: cbor.Value,
  body: cbor.Value,
) -> Result(BitArray, cbor.EncodeError) {
  use header <- result.try(cbor.encode(header))
  use body <- result.map(cbor.encode(body))
  <<header:bits, body:bits>>
}

fn body(event: Event) -> #(String, cbor.Value) {
  let seq = #("seq", cbor.Integer(event.seq))
  let time = #("time", cbor.Text(events.datetime(event.time_us)))
  case event.body {
    events.Commit(commit:, rev:, since:, ops:, blocks:, prev_data:) -> #(
      "#commit",
      cbor.object([
        seq,
        time,
        #("rebase", cbor.Boolean(False)),
        #("tooBig", cbor.Boolean(False)),
        #("repo", cbor.Text(event.did)),
        #("commit", cbor.Link(commit)),
        #("rev", cbor.Text(rev)),
        #("since", nullable(since, cbor.Text)),
        #("blocks", cbor.Bytes(blocks)),
        #("ops", cbor.Array(list.map(ops, op))),
        #("blobs", cbor.Array([])),
        ..optional("prevData", prev_data, cbor.Link)
      ]),
    )
    events.Identity(handle:) -> #(
      "#identity",
      cbor.object([
        seq,
        time,
        #("did", cbor.Text(event.did)),
        ..optional("handle", handle, cbor.Text)
      ]),
    )
    events.Account(active:, status:) -> #(
      "#account",
      cbor.object([
        seq,
        time,
        #("did", cbor.Text(event.did)),
        #("active", cbor.Boolean(active)),
        ..optional("status", status, cbor.Text)
      ]),
    )
  }
}

/// `cid` is always there (null for a delete); `prev` only when there was a
/// record before.
fn op(op: events.Op) -> cbor.Value {
  cbor.object([
    #("action", cbor.Text(events.action_name(op.action))),
    #("path", cbor.Text(op.path)),
    #("cid", nullable(op.cid, cbor.Link)),
    ..optional("prev", op.prev, cbor.Link)
  ])
}

fn nullable(value: Option(a), wrap: fn(a) -> cbor.Value) -> cbor.Value {
  case value {
    Some(value) -> wrap(value)
    None -> cbor.Null
  }
}

fn optional(
  key: String,
  value: Option(a),
  wrap: fn(a) -> cbor.Value,
) -> List(#(String, cbor.Value)) {
  case value {
    Some(value) -> [#(key, wrap(value))]
    None -> []
  }
}
