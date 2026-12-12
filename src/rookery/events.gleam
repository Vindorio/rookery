//// The event log: every change to a repository or an account, in order.
//// The firehose (`com.atproto.sync.subscribeRepos`) and the
//// Jetstream-shaped stream both read it.
////
//// It is append-only. A commit's event is written in the same transaction
//// as the commit (see `rookery/repo`), so there is no commit without its
//// event and no event without its commit.
////
//// Each event has two numbers a reader can resume from:
////
//// - `seq`, counting up from 1: the firehose cursor.
//// - `time_us`, microseconds since 1970: the Jetstream cursor. It is the
////   writer's clock, raised when needed so that it always goes up. A commit
////   with several operations takes one microsecond per operation, from
////   `time_us` to `last_us`, because the Jetstream-shaped stream sends each
////   operation as its own message and a client resumes from any of them.

import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import rookery/cbor
import rookery/cid.{type Cid}
import sqlight.{type Connection}

pub type Event {
  Event(seq: Int, time_us: Int, did: String, body: Body)
}

pub type Body {
  /// A repository moved to a new commit.
  Commit(
    commit: Cid,
    rev: String,
    /// The revision before this one, if there was one.
    since: Option(String),
    ops: List(Op),
    /// A CAR file of the blocks this commit added, rooted at the commit.
    blocks: BitArray,
    /// The tree root of the commit before this one.
    prev_data: Option(Cid),
  )
  /// An account's handle changed, or should be looked up again.
  Identity(handle: Option(String))
  /// An account was activated or deactivated.
  Account(active: Bool, status: Option(String))
}

pub type Op {
  /// `cid` is the new record (none for a delete). `prev` is the record that
  /// was there before (none for a create).
  Op(action: Action, path: String, cid: Option(Cid), prev: Option(Cid))
}

pub type Action {
  Create
  Update
  Delete
}

pub const schema =
  "
create table if not exists events (
  seq integer primary key autoincrement,
  time_us integer not null,
  last_us integer not null,
  did text not null,
  body blob not null
) strict;

create index if not exists events_by_time on events (last_us);
"

/// Appends an event and gives it back with its numbers. Run it inside the
/// transaction that makes the change it reports.
pub fn append(
  conn: Connection,
  did did: String,
  body body: Body,
  now micros: Int,
) -> Result(Event, sqlight.Error) {
  let span = case body {
    Commit(ops:, ..) -> int.max(list.length(ops), 1)
    _ -> 1
  }
  // A body holds no integers, the one thing encoding can refuse.
  let assert Ok(stored) = cbor.encode(encode_body(body))
  // One statement, so the time is read and written atomically.
  use rows <- result.try(
    sqlight.query(
      "insert into events (time_us, last_us, did, body)
     select t, t + ?, ?, ? from
       (select max(?, coalesce(max(last_us), 0) + 1) as t from events)
     returning seq, time_us",
      on: conn,
      with: [
        sqlight.int(span - 1),
        sqlight.text(did),
        sqlight.blob(stored),
        sqlight.int(micros),
      ],
      expecting: {
        use seq <- decode.field(0, decode.int)
        use time_us <- decode.field(1, decode.int)
        decode.success(#(seq, time_us))
      },
    ),
  )
  case rows {
    [#(seq, time_us)] -> Ok(Event(seq:, time_us:, did:, body:))
    _ -> Error(sqlight.SqlightError(sqlight.GenericError, "no event", -1))
  }
}

/// An `#identity` event: tell readers to look the account's handle up again.
pub fn append_identity(
  conn: Connection,
  did did: String,
  handle handle: Option(String),
  now micros: Int,
) -> Result(Event, sqlight.Error) {
  append(conn, did:, body: Identity(handle:), now: micros)
}

/// An `#account` event: the account became active or stopped being active.
/// `status` says why it is not active (`deactivated`, `takendown`, ...).
pub fn append_account(
  conn: Connection,
  did did: String,
  active active: Bool,
  status status: Option(String),
  now micros: Int,
) -> Result(Event, sqlight.Error) {
  append(conn, did:, body: Account(active:, status:), now: micros)
}

/// Up to `limit` events after sequence number `seq`, oldest first.
pub fn after_seq(
  conn: Connection,
  seq: Int,
  limit: Int,
) -> Result(List(Event), sqlight.Error) {
  select(conn, "where seq > ? order by seq limit ?", [
    sqlight.int(seq),
    sqlight.int(limit),
  ])
}

/// Up to `limit` events with any part later than `time_us`, oldest first.
/// The first may have operations at or before `time_us`; the reader skips
/// those.
pub fn after_time(
  conn: Connection,
  time_us: Int,
  limit: Int,
) -> Result(List(Event), sqlight.Error) {
  select(conn, "where last_us > ? order by seq limit ?", [
    sqlight.int(time_us),
    sqlight.int(limit),
  ])
}

/// The newest sequence number and the newest microsecond used, or zeros
/// when there are no events.
pub fn latest(conn: Connection) -> Result(#(Int, Int), sqlight.Error) {
  use rows <- result.map(
    sqlight.query(
      "select coalesce(max(seq), 0), coalesce(max(last_us), 0) from events",
      on: conn,
      with: [],
      expecting: {
        use seq <- decode.field(0, decode.int)
        use time_us <- decode.field(1, decode.int)
        decode.success(#(seq, time_us))
      },
    ),
  )
  result.unwrap(list.first(rows), #(0, 0))
}

/// The last microsecond an event uses: one per operation of a commit.
pub fn last_us(event: Event) -> Int {
  case event.body {
    Commit(ops:, ..) -> event.time_us + int.max(list.length(ops), 1) - 1
    _ -> event.time_us
  }
}

/// How many events there are.
pub fn count(conn: Connection) -> Result(Int, sqlight.Error) {
  use rows <- result.map(sqlight.query(
    "select count(*) from events",
    on: conn,
    with: [],
    expecting: decode.at([0], decode.int),
  ))
  result.unwrap(list.first(rows), 0)
}

/// An instant as atproto writes it: `2026-12-12T09:30:00.123Z`.
@external(erlang, "rookery_ffi", "datetime")
pub fn datetime(micros: Int) -> String

/// The operation's collection and record key.
pub fn split_path(path: String) -> #(String, String) {
  case string.split_once(path, "/") {
    Ok(parts) -> parts
    Error(Nil) -> #(path, "")
  }
}

fn select(
  conn: Connection,
  where: String,
  values: List(sqlight.Value),
) -> Result(List(Event), sqlight.Error) {
  use rows <- result.map(
    sqlight.query(
      "select seq, time_us, did, body from events " <> where,
      on: conn,
      with: values,
      expecting: {
        use seq <- decode.field(0, decode.int)
        use time_us <- decode.field(1, decode.int)
        use did <- decode.field(2, decode.string)
        use body <- decode.field(3, decode.bit_array)
        decode.success(#(seq, time_us, did, body))
      },
    ),
  )
  list.filter_map(rows, fn(row) {
    let #(seq, time_us, did, stored) = row
    use body <- result.map(decode_body(stored))
    Event(seq:, time_us:, did:, body:)
  })
}

// --- how an event is stored ---------------------------------------------------

// The body is DAG-CBOR: a map with a `kind` and the fields of that kind.

fn encode_body(body: Body) -> cbor.Value {
  case body {
    Commit(commit:, rev:, since:, ops:, blocks:, prev_data:) ->
      cbor.object([
        #("kind", cbor.Text("commit")),
        #("commit", cbor.Link(commit)),
        #("rev", cbor.Text(rev)),
        #("since", nullable(since, cbor.Text)),
        #("ops", cbor.Array(list.map(ops, encode_op))),
        #("blocks", cbor.Bytes(blocks)),
        #("prevData", nullable(prev_data, cbor.Link)),
      ])
    Identity(handle:) ->
      cbor.object([
        #("kind", cbor.Text("identity")),
        #("handle", nullable(handle, cbor.Text)),
      ])
    Account(active:, status:) ->
      cbor.object([
        #("kind", cbor.Text("account")),
        #("active", cbor.Boolean(active)),
        #("status", nullable(status, cbor.Text)),
      ])
  }
}

fn encode_op(op: Op) -> cbor.Value {
  cbor.object([
    #("action", cbor.Text(action_name(op.action))),
    #("path", cbor.Text(op.path)),
    #("cid", nullable(op.cid, cbor.Link)),
    #("prev", nullable(op.prev, cbor.Link)),
  ])
}

pub fn action_name(action: Action) -> String {
  case action {
    Create -> "create"
    Update -> "update"
    Delete -> "delete"
  }
}

fn nullable(value: Option(a), wrap: fn(a) -> cbor.Value) -> cbor.Value {
  case value {
    Some(value) -> wrap(value)
    None -> cbor.Null
  }
}

fn decode_body(stored: BitArray) -> Result(Body, Nil) {
  use value <- result.try(cbor.decode(stored) |> result.replace_error(Nil))
  use fields <- result.try(case value {
    cbor.Map(fields) -> Ok(fields)
    _ -> Error(Nil)
  })
  case dict.get(fields, "kind") {
    Ok(cbor.Text("commit")) -> decode_commit(fields)
    Ok(cbor.Text("identity")) ->
      Ok(Identity(handle: optional_text(fields, "handle")))
    Ok(cbor.Text("account")) ->
      case dict.get(fields, "active") {
        Ok(cbor.Boolean(active)) ->
          Ok(Account(active:, status: optional_text(fields, "status")))
        _ -> Error(Nil)
      }
    _ -> Error(Nil)
  }
}

fn decode_commit(fields: Dict(String, cbor.Value)) -> Result(Body, Nil) {
  case
    dict.get(fields, "commit"),
    dict.get(fields, "rev"),
    dict.get(fields, "ops"),
    dict.get(fields, "blocks")
  {
    Ok(cbor.Link(commit)),
      Ok(cbor.Text(rev)),
      Ok(cbor.Array(ops)),
      Ok(cbor.Bytes(blocks))
    -> {
      use ops <- result.map(list.try_map(ops, decode_op))
      Commit(
        commit:,
        rev:,
        since: optional_text(fields, "since"),
        ops:,
        blocks:,
        prev_data: optional_link(fields, "prevData"),
      )
    }
    _, _, _, _ -> Error(Nil)
  }
}

fn decode_op(value: cbor.Value) -> Result(Op, Nil) {
  case value {
    cbor.Map(fields) -> {
      use action <- result.try(case dict.get(fields, "action") {
        Ok(cbor.Text("create")) -> Ok(Create)
        Ok(cbor.Text("update")) -> Ok(Update)
        Ok(cbor.Text("delete")) -> Ok(Delete)
        _ -> Error(Nil)
      })
      case dict.get(fields, "path") {
        Ok(cbor.Text(path)) ->
          Ok(Op(
            action:,
            path:,
            cid: optional_link(fields, "cid"),
            prev: optional_link(fields, "prev"),
          ))
        _ -> Error(Nil)
      }
    }
    _ -> Error(Nil)
  }
}

fn optional_text(
  fields: Dict(String, cbor.Value),
  key: String,
) -> Option(String) {
  case dict.get(fields, key) {
    Ok(cbor.Text(text)) -> Some(text)
    _ -> None
  }
}

fn optional_link(fields: Dict(String, cbor.Value), key: String) -> Option(Cid) {
  case dict.get(fields, key) {
    Ok(cbor.Link(link)) -> Some(link)
    _ -> None
  }
}
