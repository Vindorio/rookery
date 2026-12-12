//// Small helpers over `sqlight` for the account tables, so each module's
//// queries read as one line each.

import gleam/dynamic/decode.{type Decoder}
import gleam/result
import sqlight.{type Connection}

/// Runs statements that return nothing, such as a schema.
pub fn exec(
  conn: Connection,
  statements: String,
) -> Result(Nil, sqlight.Error) {
  sqlight.exec(statements, conn)
}

/// One statement whose rows, if any, are not wanted.
pub fn run(
  conn: Connection,
  statement: String,
  values: List(sqlight.Value),
) -> Result(Nil, sqlight.Error) {
  sqlight.query(
    statement,
    on: conn,
    with: values,
    expecting: decode.success(Nil),
  )
  |> result.replace(Nil)
}

/// How many rows a statement changed: tells whether an update or delete
/// found its row.
pub fn changed(
  conn: Connection,
  statement: String,
  values: List(sqlight.Value),
) -> Result(Int, sqlight.Error) {
  use _ <- result.try(run(conn, statement, values))
  use rows <- result.map(
    rows(conn, "select changes()", [], {
      use n <- decode.field(0, decode.int)
      decode.success(n)
    }),
  )
  case rows {
    [n, ..] -> n
    [] -> 0
  }
}

pub fn rows(
  conn: Connection,
  statement: String,
  values: List(sqlight.Value),
  decoder: Decoder(a),
) -> Result(List(a), sqlight.Error) {
  sqlight.query(statement, on: conn, with: values, expecting: decoder)
}

/// The first row, or `Error(Nil)` when there is none or the query fails.
pub fn one(
  conn: Connection,
  statement: String,
  values: List(sqlight.Value),
  decoder: Decoder(a),
) -> Result(a, Nil) {
  case rows(conn, statement, values, decoder) {
    Ok([row, ..]) -> Ok(row)
    _ -> Error(Nil)
  }
}
