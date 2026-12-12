//// WebSocket streams (T376): `com.atproto.sync.subscribeRepos` and the
//// Jetstream-shaped JSON stream. Wisp cannot upgrade a connection, so the
//// server offers every request here before wisp sees it. Answer
//// `Ok(response)` to take the request and `Error(Nil)` to pass it on.

import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import mist.{type Connection, type ResponseData}
import rookery/context.{type Context}

pub fn upgrade(
  _req: Request(Connection),
  _ctx: Context,
) -> Result(Response(ResponseData), Nil) {
  Error(Nil)
}
