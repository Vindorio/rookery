//// Calling rookery's account endpoints from tests through `wisp/simulate`.

import gleam/dynamic/decode
import gleam/http
import gleam/json.{type Json}
import rookery/context.{type Context}
import rookery/router
import wisp.{type Response}
import wisp/simulate

pub fn get(ctx: Context, path: String) -> Response {
  router.handle(simulate.request(http.Get, path), ctx)
}

pub fn get_with(ctx: Context, path: String, token: String) -> Response {
  simulate.request(http.Get, path)
  |> simulate.header("authorization", "Bearer " <> token)
  |> router.handle(ctx)
}

pub fn post(ctx: Context, path: String, body: Json) -> Response {
  simulate.request(http.Post, path)
  |> simulate.json_body(body)
  |> router.handle(ctx)
}

pub fn post_with(
  ctx: Context,
  path: String,
  token: String,
  body: Json,
) -> Response {
  simulate.request(http.Post, path)
  |> simulate.header("authorization", "Bearer " <> token)
  |> simulate.json_body(body)
  |> router.handle(ctx)
}

/// A text field of a JSON response.
pub fn field(response: Response, name: String) -> String {
  let assert Ok(value) =
    json.parse(simulate.read_body(response), decode.at([name], decode.string))
  value
}

/// The `error` name of an XRPC error response.
pub fn error(response: Response) -> String {
  field(response, "error")
}

pub type Session {
  Session(did: String, handle: String, access: String, refresh: String)
}

/// Makes an account `<name>.vindor.test` with the password `correct horse`.
pub fn create_account(ctx: Context, name: String) -> Session {
  let response =
    post(
      ctx,
      "/xrpc/com.atproto.server.createAccount",
      json.object([
        #("email", json.string(name <> "@example.com")),
        #("handle", json.string(name <> ".vindor.test")),
        #("password", json.string("correct horse")),
      ]),
    )
  let assert 200 = response.status
  Session(
    did: field(response, "did"),
    handle: field(response, "handle"),
    access: field(response, "accessJwt"),
    refresh: field(response, "refreshJwt"),
  )
}
