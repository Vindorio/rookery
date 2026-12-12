//// Every plain HTTP request. Each epic's endpoints live in their own module
//// under `rookery/http/`; this file only hands requests to them in turn.

import gleam/json
import gleam/result
import rookery/context.{type Context}
import rookery/http/accounts
import rookery/http/oauth
import rookery/http/records
import rookery/http/writes
import rookery/xrpc
import wisp.{type Request, type Response}

pub fn handle(req: Request, ctx: Context) -> Response {
  use <- wisp.log_request(req)
  use <- wisp.rescue_crashes
  use req <- wisp.handle_head(req)
  let segments = wisp.path_segments(req)
  accounts.route(req, segments, ctx)
  |> result.lazy_or(fn() { oauth.route(req, segments, ctx) })
  |> result.lazy_or(fn() { records.route(req, segments, ctx) })
  |> result.lazy_or(fn() { writes.route(req, segments, ctx) })
  |> result.lazy_unwrap(fn() { fallback(segments) })
}

fn fallback(segments: List(String)) -> Response {
  case segments {
    [] -> wisp.ok() |> wisp.string_body(banner)
    ["xrpc", "_health"] ->
      xrpc.json(json.object([#("version", json.string(version))]))
    ["xrpc", method] -> xrpc.not_implemented(method)
    _ -> wisp.not_found()
  }
}

pub const version = "0.1.0"

const banner =
  "This is a rookery server: an AT Protocol personal data server.

Most of its endpoints are under /xrpc/. Source: Apache-2.0.
"
