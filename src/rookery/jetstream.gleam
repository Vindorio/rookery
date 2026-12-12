//// Jetstream-shaped messages: the event log as the JSON that Bluesky's
//// Jetstream sends, so a reader written for Jetstream (Vindor's is one)
//// reads rookery without changes.
////
//// Each operation of a commit is its own message, with the record as
//// atproto JSON:
////
////     {"did": "...", "time_us": 1765531800000000, "kind": "commit",
////      "commit": {"rev": "...", "operation": "create",
////                 "collection": "...", "rkey": "...",
////                 "record": {...}, "cid": "..."}}
////
//// A delete has no `record` or `cid`. Identity and account events are
//// `{"did", "time_us", "kind": "identity", "identity": {"did", "handle",
//// "seq", "time"}}` and the same with `"account": {"active", "did", "seq",
//// "time", "status"}`.
////
//// `time_us` is the cursor: a client that reconnects with the last
//// `time_us` it saw gets every later message once.

import gleam/dict.{type Dict}
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import rookery/atjson
import rookery/car
import rookery/cbor
import rookery/cid.{type Cid}
import rookery/events.{type Event}

/// What a client asked for. An empty list means everything.
pub type Filter {
  Filter(
    /// NSIDs, or prefixes ending in `.*` such as `io.vindor.teaming.*`.
    /// Only commits are filtered by collection.
    collections: List(String),
    dids: List(String),
  )
}

/// The messages for one event that come after `after` (a `time_us`) and
/// pass the filter, oldest first, each with its `time_us`.
pub fn messages(
  event: Event,
  after after: Int,
  filter filter: Filter,
) -> List(#(Int, String)) {
  case wanted(filter.dids, event.did) {
    False -> []
    True -> {
      let all = case event.body {
        events.Commit(rev:, ops:, blocks:, ..) ->
          commit_messages(event, rev, ops, blocks, filter)
        events.Identity(handle:) -> [
          #(event.time_us, identity(event, handle)),
        ]
        events.Account(active:, status:) -> [
          #(event.time_us, account(event, active, status)),
        ]
      }
      list.filter(all, fn(message) { message.0 > after })
      |> list.map(fn(message) { #(message.0, json.to_string(message.1)) })
    }
  }
}

fn commit_messages(
  event: Event,
  rev: String,
  ops: List(events.Op),
  blocks: BitArray,
  filter: Filter,
) -> List(#(Int, Json)) {
  let records = case car.decode(blocks) {
    Ok(#(_, blocks)) -> dict.from_list(blocks)
    Error(Nil) -> dict.new()
  }
  list.index_map(ops, fn(op, i) {
    let #(collection, rkey) = events.split_path(op.path)
    #(event.time_us + i, collection, rkey, op)
  })
  |> list.filter(fn(entry) { collection_wanted(filter.collections, entry.1) })
  |> list.map(fn(entry) {
    let #(time_us, collection, rkey, op) = entry
    let commit =
      json.object([
        #("rev", json.string(rev)),
        #("operation", json.string(events.action_name(op.action))),
        #("collection", json.string(collection)),
        #("rkey", json.string(rkey)),
        ..record_fields(op.cid, records)
      ])
    #(time_us, envelope(event.did, time_us, "commit", commit))
  })
}

fn record_fields(
  link: Option(Cid),
  records: Dict(Cid, BitArray),
) -> List(#(String, Json)) {
  case link {
    None -> []
    Some(link) -> {
      let record =
        dict.get(records, link)
        |> result.try(fn(block) {
          cbor.decode(block) |> result.replace_error(Nil)
        })
      let cid_field = #("cid", json.string(cid.to_string(link)))
      case record {
        Ok(value) -> [#("record", atjson.to_json(value)), cid_field]
        Error(Nil) -> [cid_field]
      }
    }
  }
}

fn identity(event: Event, handle: Option(String)) -> Json {
  let fields = [
    #("did", json.string(event.did)),
    #("seq", json.int(event.seq)),
    #("time", json.string(events.datetime(event.time_us))),
  ]
  let fields = case handle {
    Some(handle) -> [#("handle", json.string(handle)), ..fields]
    None -> fields
  }
  envelope(event.did, event.time_us, "identity", json.object(fields))
}

fn account(event: Event, active: Bool, status: Option(String)) -> Json {
  let fields = [
    #("active", json.bool(active)),
    #("did", json.string(event.did)),
    #("seq", json.int(event.seq)),
    #("time", json.string(events.datetime(event.time_us))),
  ]
  let fields = case status {
    Some(status) -> list.append(fields, [#("status", json.string(status))])
    None -> fields
  }
  envelope(event.did, event.time_us, "account", json.object(fields))
}

fn envelope(did: String, time_us: Int, kind: String, inner: Json) -> Json {
  json.object([
    #("did", json.string(did)),
    #("time_us", json.int(time_us)),
    #("kind", json.string(kind)),
    #(kind, inner),
  ])
}

fn wanted(list: List(String), item: String) -> Bool {
  list == [] || list.contains(list, item)
}

fn collection_wanted(wanted: List(String), collection: String) -> Bool {
  wanted == []
  || list.any(wanted, fn(pattern) {
    case string.ends_with(pattern, "*") {
      True -> string.starts_with(collection, string.drop_end(pattern, 1))
      False -> pattern == collection
    }
  })
}
