//// Accounts, identity and sessions (T375): `com.atproto.server.*`,
//// `com.atproto.identity.*` and `/.well-known/atproto-did`.
////
//// The router offers every request here first. Answer `Ok(response)` for
//// the paths this module owns and `Error(Nil)` for everything else.

import rookery/context.{type Context}
import wisp.{type Request, type Response}

pub fn route(
  _req: Request,
  _segments: List(String),
  _ctx: Context,
) -> Result(Response, Nil) {
  Error(Nil)
}
