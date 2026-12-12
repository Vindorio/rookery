//// Records and sync over plain HTTP (T376): `com.atproto.repo.*` and
//// `com.atproto.sync.*` apart from the WebSocket streams, which are in
//// `rookery/http/streams`.
////
//// The router offers each request here after `rookery/http/accounts`.
//// Answer `Ok(response)` for the paths this module owns and `Error(Nil)`
//// for everything else.

import rookery/context.{type Context}
import wisp.{type Request, type Response}

pub fn route(
  _req: Request,
  _segments: List(String),
  _ctx: Context,
) -> Result(Response, Nil) {
  Error(Nil)
}
