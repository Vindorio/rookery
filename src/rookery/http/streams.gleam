//// WebSocket streams (T376): `com.atproto.sync.subscribeRepos` and the
//// Jetstream-shaped JSON stream. Wisp cannot upgrade a connection, so the
//// server offers every request here before wisp sees it. Answer
//// `Ok(response)` to take the request and `Error(Nil)` to pass it on.
////
//// - `GET /xrpc/com.atproto.sync.subscribeRepos?cursor=<seq>`: binary
////   firehose frames (`rookery/firehose`).
//// - `GET /subscribe?wantedCollections=...&wantedDids=...&cursor=<time_us>`:
////   Jetstream's JSON messages (`rookery/jetstream`).
////
//// Each subscriber reads the event log on a SQLite connection of its own,
//// so it only ever sees committed events. It first sends every event after
//// its cursor, then looks for new ones every `poll_ms`. With no cursor it
//// starts at the newest event and sends only what comes after.

import gleam/bytes_tree
import gleam/erlang/process.{type Subject}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/list
import gleam/option.{Some}
import gleam/result
import mist.{type Connection, type ResponseData, type WebsocketConnection}
import rookery/context.{type Context}
import rookery/events
import rookery/firehose
import rookery/jetstream
import sqlight

/// How often a subscriber looks for new events.
const poll_ms = 100

/// The most events read from the log at once.
const batch = 200

pub fn upgrade(
  req: Request(Connection),
  ctx: Context,
) -> Result(Response(ResponseData), Nil) {
  case request.path_segments(req) {
    ["xrpc", "com.atproto.sync.subscribeRepos"] -> Ok(subscribe_repos(req, ctx))
    ["subscribe"] -> Ok(subscribe(req, ctx))
    _ -> Error(Nil)
  }
}

type Feed {
  /// `com.atproto.sync.subscribeRepos`: the cursor is a `seq`.
  Firehose
  /// The Jetstream-shaped stream: the cursor is a `time_us`.
  Jetstream(filter: jetstream.Filter)
}

type State {
  State(
    db: sqlight.Connection,
    feed: Feed,
    cursor: Int,
    /// Set when the client asked for a cursor past the newest event: the
    /// first thing sent is an error, and then the connection closes.
    refuse: Result(String, Nil),
    wake: Subject(Wake),
  )
}

type Wake {
  Wake
}

fn subscribe_repos(
  req: Request(Connection),
  ctx: Context,
) -> Response(ResponseData) {
  let query = query(req)
  use cursor <- cursor_param(query)
  use db <- reader(ctx)
  use #(latest, _) <- latest(db)
  let #(cursor, refuse) = case cursor {
    Error(Nil) -> #(latest, Error(Nil))
    Ok(cursor) if cursor > latest -> #(
      cursor,
      Ok("Cursor in the future: the newest event is " <> int.to_string(latest)),
    )
    Ok(cursor) -> #(cursor, Error(Nil))
  }
  serve(req, db, Firehose, cursor, refuse)
}

fn subscribe(req: Request(Connection), ctx: Context) -> Response(ResponseData) {
  let query = query(req)
  use cursor <- cursor_param(query)
  use db <- reader(ctx)
  use #(_, latest) <- latest(db)
  // As Jetstream does, a cursor in the future means "from now on".
  let cursor = case cursor {
    Ok(cursor) -> int.min(cursor, latest)
    Error(Nil) -> latest
  }
  let filter =
    jetstream.Filter(
      collections: values(query, "wantedCollections"),
      dids: values(query, "wantedDids"),
    )
  serve(req, db, Jetstream(filter), cursor, Error(Nil))
}

fn serve(
  req: Request(Connection),
  db: sqlight.Connection,
  feed: Feed,
  cursor: Int,
  refuse: Result(String, Nil),
) -> Response(ResponseData) {
  mist.websocket(
    request: req,
    on_init: fn(_conn) {
      let wake = process.new_subject()
      process.send(wake, Wake)
      let selector = process.new_selector() |> process.select(wake)
      #(State(db:, feed:, cursor:, refuse:, wake:), Some(selector))
    },
    handler: handle,
    on_close: fn(state) {
      let _ = sqlight.close(state.db)
      Nil
    },
  )
}

fn handle(
  state: State,
  message: mist.WebsocketMessage(Wake),
  conn: WebsocketConnection,
) -> mist.Next(State, Wake) {
  case message {
    mist.Custom(Wake) -> wake(state, conn)
    mist.Text(_) | mist.Binary(_) -> mist.continue(state)
    mist.Closed | mist.Shutdown -> mist.stop()
  }
}

/// Sends what is new since the cursor, then waits: briefly if the batch was
/// full and there may be more, `poll_ms` otherwise.
fn wake(state: State, conn: WebsocketConnection) -> mist.Next(State, Wake) {
  case state.refuse {
    Ok(message) -> {
      let _ = case firehose.error_frame("FutureCursor", message) {
        Ok(frame) -> mist.send_binary_frame(conn, frame)
        Error(_) -> Ok(Nil)
      }
      mist.stop()
    }
    Error(Nil) ->
      case read(state) {
        Error(_) -> mist.stop_abnormal("could not read the event log")
        Ok(found) ->
          case send_all(state, conn, found) {
            Error(Nil) -> mist.stop()
            Ok(state) -> {
              let delay = case list.length(found) == batch {
                True -> 0
                False -> poll_ms
              }
              process.send_after(state.wake, delay, Wake)
              mist.continue(state)
            }
          }
      }
  }
}

fn read(state: State) -> Result(List(events.Event), sqlight.Error) {
  case state.feed {
    Firehose -> events.after_seq(state.db, state.cursor, batch)
    Jetstream(_) -> events.after_time(state.db, state.cursor, batch)
  }
}

/// Sends each event and moves the cursor past it. An error when the client
/// has gone.
fn send_all(
  state: State,
  conn: WebsocketConnection,
  found: List(events.Event),
) -> Result(State, Nil) {
  list.try_fold(found, state, fn(state, event) {
    case state.feed {
      Firehose -> {
        use frame <- result.try(
          firehose.frame(event) |> result.replace_error(Nil),
        )
        use _ <- result.map(
          mist.send_binary_frame(conn, frame) |> result.replace_error(Nil),
        )
        State(..state, cursor: event.seq)
      }
      Jetstream(filter) -> {
        let messages = jetstream.messages(event, after: state.cursor, filter:)
        use _ <- result.map(
          list.try_each(messages, fn(message) {
            mist.send_text_frame(conn, message.1) |> result.replace_error(Nil)
          }),
        )
        State(..state, cursor: events.last_us(event))
      }
    }
  })
}

// --- request helpers ----------------------------------------------------------

fn query(req: Request(Connection)) -> List(#(String, String)) {
  request.get_query(req) |> result.unwrap([])
}

fn values(query: List(#(String, String)), name: String) -> List(String) {
  list.filter_map(query, fn(pair) {
    case pair {
      #(key, value) if key == name && value != "" -> Ok(value)
      _ -> Error(Nil)
    }
  })
}

fn cursor_param(
  query: List(#(String, String)),
  next: fn(Result(Int, Nil)) -> Response(ResponseData),
) -> Response(ResponseData) {
  case list.key_find(query, "cursor") {
    Error(Nil) | Ok("") -> next(Error(Nil))
    Ok(text) ->
      case int.parse(text) {
        Ok(cursor) if cursor >= 0 -> next(Ok(cursor))
        _ -> bad_request("cursor must be a whole number")
      }
  }
}

/// A connection of the subscriber's own to the database file.
fn reader(
  ctx: Context,
  next: fn(sqlight.Connection) -> Response(ResponseData),
) -> Response(ResponseData) {
  let opened =
    sqlight.open(ctx.db_path)
    |> result.try(fn(db) {
      sqlight.exec("pragma busy_timeout = 5000;", db) |> result.replace(db)
    })
  case opened {
    Ok(db) -> next(db)
    Error(_) -> unavailable()
  }
}

fn latest(
  db: sqlight.Connection,
  next: fn(#(Int, Int)) -> Response(ResponseData),
) -> Response(ResponseData) {
  case events.latest(db) {
    Ok(latest) -> next(latest)
    Error(_) -> {
      let _ = sqlight.close(db)
      unavailable()
    }
  }
}

fn bad_request(message: String) -> Response(ResponseData) {
  plain(400, "{\"error\":\"InvalidRequest\",\"message\":\"" <> message <> "\"}")
}

fn unavailable() -> Response(ResponseData) {
  plain(
    503,
    "{\"error\":\"InternalServerError\",\"message\":\"The event log cannot be read\"}",
  )
}

fn plain(status: Int, body: String) -> Response(ResponseData) {
  response.new(status)
  |> response.set_header("content-type", "application/json")
  |> response.set_body(mist.Bytes(bytes_tree.from_string(body)))
}
