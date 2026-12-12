//// The sign-in flow for tests: Vindor's client starts it (`oauth.begin`),
//// a browser signs in and allows the app on the authorize page, and the
//// redirect's `code` and `iss` come back. Plus raw requests to the token
//// endpoint with Vindor's DPoP proofs, for what Vindor's client never does.

import browser
import gleam/http
import gleam/http/request
import gleam/http/response.{type Response}
import gleam/httpc
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import vindor/atproto/dpop
import vindor/atproto/identity
import vindor/atproto/oauth

/// Vindor's development client, as `oauth.config` makes it.
pub fn vindor() -> oauth.Config {
  oauth.config(None, 8000, oauth.default_scope())
}

/// Signs in as `handle` (password `correct horse`) and allows the app.
/// Answers the pending sign-in, and the `code` and `iss` of the redirect.
pub fn approve(
  base: String,
  config: oauth.Config,
  handle: String,
) -> #(oauth.Pending, String, String) {
  identity.use_server(base)
  let assert Ok(#(url, pending)) = oauth.begin(config, handle, "/")
  let #(b, page) = browser.get(browser.new(), url)
  let sign_in = browser.form(page.body, "/oauth/authorize/sign-in")
  let #(b, signed_in) =
    browser.post(
      b,
      base <> sign_in.action,
      browser.fill(sign_in, [#("password", "correct horse")]),
    )
  let assert Ok(back) = browser.header(signed_in, "location")
  let #(b, consent) = browser.get(b, base <> back)
  let form = browser.form(consent.body, "/oauth/authorize/consent")
  let #(_, done) =
    browser.post(
      b,
      base <> form.action,
      browser.fill(form, [#("decision", "approve")]),
    )
  let assert 303 = done.status
  let assert Ok(location) = browser.header(done, "location")
  let assert Ok(parsed) = uri.parse(location)
  let assert Some(query) = parsed.query
  let assert Ok(params) = uri.parse_query(query)
  let assert Ok(code) = list.key_find(params, "code")
  let assert Ok(iss) = list.key_find(params, "iss")
  #(pending, code, iss)
}

/// A form POST to the token endpoint with a DPoP proof from `key`, retried
/// once with the server's nonce as Vindor does. Answers the response and
/// the latest nonce.
pub fn token_request(
  base: String,
  key: dpop.Key,
  nonce: Option(String),
  fields: List(#(String, String)),
) -> #(Response(String), Option(String)) {
  form_request(base <> "/oauth/token", key, nonce, fields)
}

pub fn form_request(
  url: String,
  key: dpop.Key,
  nonce: Option(String),
  fields: List(#(String, String)),
) -> #(Response(String), Option(String)) {
  let send = fn(nonce) {
    let assert Ok(req) = request.to(url)
    req
    |> request.set_method(http.Post)
    |> request.set_header("content-type", "application/x-www-form-urlencoded")
    |> request.set_header(
      "dpop",
      dpop.proof(
        key,
        method: "POST",
        url:,
        nonce:,
        access_token: None,
        now: now(),
      ),
    )
    |> request.set_body(uri.query_to_string(fields))
    |> send
  }
  let first = send(nonce)
  let fresh = case response.get_header(first, "dpop-nonce") {
    Ok(n) -> Some(n)
    Error(Nil) -> nonce
  }
  case first.status == 400 && string.contains(first.body, "use_dpop_nonce") {
    True -> #(send(fresh), fresh)
    False -> #(first, fresh)
  }
}

pub fn send(req: request.Request(String)) -> Response(String) {
  let assert Ok(resp) =
    httpc.configure()
    |> httpc.follow_redirects(False)
    |> httpc.dispatch(req)
  resp
}

pub fn now() -> Int {
  system_time(Second)
}

@external(erlang, "os", "system_time")
fn system_time(unit: Unit) -> Int

type Unit {
  Second
}
