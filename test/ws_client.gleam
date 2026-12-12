//// A WebSocket client for tests (stratus). Each frame the server sends
//// arrives in the test process's inbox; `close` hangs up.
////
////     let #(client, inbox) = ws_client.open(base <> "/subscribe")
////     let assert Ok(ws_client.Text(json)) = process.receive(inbox, 1000)

import gleam/erlang/process.{type Subject}
import gleam/http/request
import stratus

pub type Frame {
  Text(String)
  Binary(BitArray)
  /// The server closed the connection.
  Closed
}

pub type Client =
  Subject(stratus.InternalMessage(Hangup))

pub type Hangup {
  Hangup
}

/// Connects to `url` (`http://host:port/path?query`).
pub fn open(url: String) -> #(Client, Subject(Frame)) {
  let inbox = process.new_subject()
  let assert Ok(req) = request.to(url)
  let assert Ok(started) =
    stratus.new(req, Nil)
    |> stratus.on_message(fn(state, message, conn) {
      case message {
        stratus.Text(text) -> {
          process.send(inbox, Text(text))
          stratus.continue(state)
        }
        stratus.Binary(bytes) -> {
          process.send(inbox, Binary(bytes))
          stratus.continue(state)
        }
        stratus.User(Hangup) -> {
          let _ = stratus.close(conn, stratus.Normal(<<>>))
          stratus.stop()
        }
      }
    })
    |> stratus.on_close(fn(_, _) { process.send(inbox, Closed) })
    |> stratus.start
  #(started.data, inbox)
}

pub fn close(client: Client) -> Nil {
  process.send(client, stratus.to_user_message(Hangup))
}

/// Every frame that arrives within `ms` of the one before.
pub fn drain(inbox: Subject(Frame), ms: Int) -> List(Frame) {
  case process.receive(inbox, ms) {
    Ok(frame) -> [frame, ..drain(inbox, ms)]
    Error(Nil) -> []
  }
}
