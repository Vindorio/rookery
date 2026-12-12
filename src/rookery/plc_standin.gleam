//// The stand-in PLC directory, for tests and local runs: when
//// `ROOKERY_PLC_URL` is not set, rookery keeps identities in its own table
//// and answers `POST /plc/<did>` and `GET /plc/<did>` itself, so nothing
//// ever reaches the public directory, where the first identity made is
//// permanent.
////
//// It holds genesis operations only, checked as the real directory checks
//// them.

import gleam/dynamic/decode
import gleam/json
import gleam/result
import rookery/clock
import rookery/plc
import rookery/sql
import sqlight.{type Connection}

pub type Error {
  /// The operation is not valid; the text says why.
  Invalid(String)
  /// The DID already has an operation.
  Exists
  Database(sqlight.Error)
}

const schema =
  "
create table if not exists plc_operations (
  did text primary key,
  operation text not null,
  created_at integer not null
) strict;
"

pub fn setup(conn: Connection) -> Result(Nil, sqlight.Error) {
  sql.exec(conn, schema)
}

/// Stores a checked genesis operation.
pub fn store(
  conn: Connection,
  did: String,
  operation: plc.Operation,
) -> Result(Nil, Error) {
  use _ <- result.try(
    plc.check_genesis(did, operation) |> result.map_error(Invalid),
  )
  case find(conn, did) {
    Ok(_) -> Error(Exists)
    Error(Nil) ->
      sql.run(
        conn,
        "insert into plc_operations (did, operation, created_at) values (?, ?, ?)",
        [
          sqlight.text(did),
          sqlight.text(json.to_string(plc.to_json(operation))),
          sqlight.int(clock.now_micros()),
        ],
      )
      |> result.map_error(Database)
  }
}

/// The operation that made `did`.
pub fn find(conn: Connection, did: String) -> Result(plc.Operation, Nil) {
  use text <- result.try(sql.one(
    conn,
    "select operation from plc_operations where did = ?",
    [sqlight.text(did)],
    decode.at([0], decode.string),
  ))
  json.parse(text, plc.decoder()) |> result.replace_error(Nil)
}
