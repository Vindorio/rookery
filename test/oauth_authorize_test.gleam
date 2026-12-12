//// Sign-in for apps, step 2: pushed authorization requests and the
//// authorize page, driven with Vindor's own client code where it fits.

import browser
import client as rookery_client
import gleam/dynamic/decode
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/httpc
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import gleam/uri
import rookery/config.{Config}
import rookery/context.{type Context}
import rookery/router
import support
import vindor/atproto/dpop
import vindor/atproto/identity
import vindor/atproto/oauth
import wisp.{type Response}
import wisp/simulate

const redirect = "http://127.0.0.1:8000/oauth/callback"

/// Vindor's development client, as `oauth.config` makes it.
fn vindor() -> oauth.Config {
  oauth.config(None, 8000, oauth.default_scope())
}

fn now() -> Int {
  system_time(Second)
}

@external(erlang, "os", "system_time")
fn system_time(unit: Unit) -> Int

type Unit {
  Second
}

// --- PAR through wisp/simulate -------------------------------------------------

fn par_fields(challenge: String) -> List(#(String, String)) {
  let config = vindor()
  [
    #("client_id", config.client_id),
    #("response_type", "code"),
    #("redirect_uri", config.redirect_uri),
    #("scope", config.scope),
    #("state", "state-123"),
    #("code_challenge", challenge),
    #("code_challenge_method", "S256"),
  ]
}

fn challenge() -> String {
  dpop.pkce().1
}

/// A PAR request through `wisp/simulate`, with a DPoP proof from `key`.
fn par(
  ctx: Context,
  key: dpop.Key,
  nonce: option.Option(String),
  fields: List(#(String, String)),
) -> Response {
  let url = ctx.config.public_url <> "/oauth/par"
  simulate.request(http.Post, "/oauth/par")
  |> simulate.form_body(fields)
  |> simulate.header(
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
  |> router.handle(ctx)
}

fn error_of(response: Response) -> String {
  let assert Ok(error) =
    json.parse(
      simulate.read_body(response),
      decode.at(["error"], decode.string),
    )
  error
}

fn nonce_of(response: Response) -> String {
  let assert Ok(nonce) = response.get_header(response, "dpop-nonce")
  nonce
}

pub fn par_needs_a_nonce_test() {
  let ctx = support.context()
  let key = dpop.generate()
  // Without a proof, then without a nonce: the second answer has one.
  let response =
    simulate.request(http.Post, "/oauth/par")
    |> simulate.form_body(par_fields(challenge()))
    |> router.handle(ctx)
  assert response.status == 400
  assert error_of(response) == "invalid_dpop_proof"
  let first = par(ctx, key, None, par_fields(challenge()))
  assert first.status == 400
  assert error_of(first) == "use_dpop_nonce"
  let second = par(ctx, key, Some(nonce_of(first)), par_fields(challenge()))
  assert second.status == 201
  let assert Ok(#(request_uri, expires_in)) =
    json.parse(simulate.read_body(second), {
      use uri <- decode.field("request_uri", decode.string)
      use expires <- decode.field("expires_in", decode.int)
      decode.success(#(uri, expires))
    })
  assert string.starts_with(request_uri, "urn:ietf:params:oauth:request_uri:")
  assert expires_in == 300
  assert response.get_header(second, "cache-control") == Ok("no-store")
}

pub fn par_refusals_test() {
  let ctx = support.context()
  let key = dpop.generate()
  let nonce = nonce_of(par(ctx, key, None, []))
  let refused = fn(changes: List(#(String, String)), expected: String) {
    let fields =
      list.fold(changes, par_fields(challenge()), fn(fields, change) {
        [change, ..list.filter(fields, fn(f) { f.0 != change.0 })]
      })
      |> list.filter(fn(f) { f.1 != "" })
    let response = par(ctx, key, Some(nonce), fields)
    assert response.status == 400
    assert error_of(response) == expected
  }
  refused([#("redirect_uri", "https://evil.example.com/cb")], "invalid_request")
  refused([#("state", "")], "invalid_request")
  refused([#("code_challenge_method", "plain")], "invalid_request")
  refused([#("code_challenge", "short")], "invalid_request")
  refused([#("scope", "atproto repo:*")], "invalid_scope")
  refused([#("scope", "repo:io.vindor.teaming.profile")], "invalid_scope")
  refused([#("response_type", "token")], "unsupported_response_type")
  refused([#("client_id", "http://localhost:1234")], "invalid_client")
  refused(
    [#("client_id", "https://app.example.com/oauth/client-metadata.json")],
    "invalid_client",
  )
  refused([#("request", "eyJ...")], "request_not_supported")
}

pub fn par_replays_test() {
  let ctx = support.context()
  let key = dpop.generate()
  let nonce = nonce_of(par(ctx, key, None, []))
  // The same proof twice is a replay.
  let proof =
    dpop.proof(
      key,
      method: "POST",
      url: ctx.config.public_url <> "/oauth/par",
      nonce: Some(nonce),
      access_token: None,
      now: now(),
    )
  let send = fn(fields) {
    simulate.request(http.Post, "/oauth/par")
    |> simulate.form_body(fields)
    |> simulate.header("dpop", proof)
    |> router.handle(ctx)
  }
  assert send(par_fields(challenge())).status == 201
  let again = send(par_fields(challenge()))
  assert again.status == 400
  assert error_of(again) == "invalid_dpop_proof"
  // A code_challenge is good for one request.
  let used = challenge()
  assert par(ctx, key, Some(nonce), par_fields(used)).status == 201
  let reused = par(ctx, key, Some(nonce), par_fields(used))
  assert reused.status == 400
  assert error_of(reused) == "invalid_request"
}

// --- the authorize page, through a real server ---------------------------------

/// Starts Vindor's sign-in for `handle` against a real rookery, and opens
/// the authorize page in a new browser.
fn begin(
  base: String,
  handle: String,
) -> #(oauth.Pending, browser.Browser, browser.Page) {
  identity.use_server(base)
  let assert Ok(#(url, pending)) = oauth.begin(vindor(), handle, "/")
  assert string.starts_with(url, base <> "/oauth/authorize?")
  let #(b, page) = browser.get(browser.new(), url)
  assert page.status == 200
  #(pending, b, page)
}

fn query_of(location: String) -> List(#(String, String)) {
  let assert Ok(parsed) = uri.parse(location)
  let assert Some(query) = parsed.query
  let assert Ok(params) = uri.parse_query(query)
  params
}

pub fn sign_in_and_approve_test() {
  use base, ctx <- support.serve_public
  let _ = rookery_client.create_account(ctx, "acme")
  let #(pending, b, page) = begin(base, "acme.vindor.test")
  // The app asked for this account: the page says so, and offers no new one.
  assert string.contains(page.body, "acme.vindor.test")
  assert !string.contains(page.body, "/oauth/authorize/create")
  assert browser.header(page, "content-security-policy") |> result.is_ok
  assert browser.header(page, "cache-control") == Ok("no-store")
  // Not `no-referrer`: with it a real browser posts the forms with
  // `Origin: null`, which the page refuses.
  assert browser.header(page, "referrer-policy") == Ok("same-origin")
  let assert [device_cookie] = browser.set_cookies(page)
  assert string.contains(device_cookie, "HttpOnly")
  assert string.contains(device_cookie, "SameSite=Lax")
  assert !string.contains(device_cookie, "Secure")
  let sign_in = browser.form(page.body, "/oauth/authorize/sign-in")
  // The identifier is filled in from the login hint.
  assert list.key_find(sign_in.fields, "identifier") == Ok("acme.vindor.test")
  // A wrong password, then the right one.
  let #(b, wrong) =
    browser.post(
      b,
      base <> sign_in.action,
      browser.fill(sign_in, [#("password", "wrong horse")]),
    )
  assert wrong.status == 400
  assert string.contains(wrong.body, "do not match")
  let #(b, signed_in) =
    browser.post(
      b,
      base <> sign_in.action,
      browser.fill(sign_in, [#("password", "correct horse")]),
    )
  assert signed_in.status == 303
  let assert Ok(back) = browser.header(signed_in, "location")
  let #(b, consent) = browser.get(b, base <> back)
  assert consent.status == 200
  assert string.contains(consent.body, "Allow")
  assert string.contains(
    consent.body,
    "Create, change and delete your profile records (io.vindor.teaming.profile).",
  )
  assert string.contains(
    consent.body,
    "your looking for records (io.vindor.teaming.lookingFor)",
  )
  let form = browser.form(consent.body, "/oauth/authorize/consent")
  let #(_, done) =
    browser.post(
      b,
      base <> form.action,
      browser.fill(form, [#("decision", "approve")]),
    )
  assert done.status == 303
  let assert Ok(location) = browser.header(done, "location")
  assert string.starts_with(location, redirect <> "?")
  let params = query_of(location)
  assert list.key_find(params, "state") == Ok(pending.state)
  assert list.key_find(params, "iss") == Ok(base)
  let assert Ok(code) = list.key_find(params, "code")
  assert string.length(code) >= 43
  // The request worked once.
  let #(_, again) =
    browser.post(
      b,
      base <> form.action,
      browser.fill(form, [#("decision", "approve")]),
    )
  assert again.status == 400
  let _ = ctx
}

pub fn deny_test() {
  use base, ctx <- support.serve_public
  let _ = rookery_client.create_account(ctx, "acme")
  let #(pending, b, page) = begin(base, "acme.vindor.test")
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
      browser.fill(form, [#("decision", "deny")]),
    )
  assert done.status == 303
  let assert Ok(location) = browser.header(done, "location")
  let params = query_of(location)
  assert list.key_find(params, "error") == Ok("access_denied")
  assert list.key_find(params, "state") == Ok(pending.state)
  assert list.key_find(params, "iss") == Ok(base)
  assert list.key_find(params, "code") == Error(Nil)
}

pub fn create_account_test() {
  use base, ctx <- support.serve_public
  // An app that names no account: the page offers a new one.
  identity.use_server(base)
  let key = dpop.generate()
  let config = vindor()
  let fields = par_fields(challenge())
  let post = fn(nonce) {
    let assert Ok(req) = request.to(base <> "/oauth/par")
    req
    |> request.set_method(http.Post)
    |> request.set_header("content-type", "application/x-www-form-urlencoded")
    |> request.set_header(
      "dpop",
      dpop.proof(
        key,
        method: "POST",
        url: base <> "/oauth/par",
        nonce:,
        access_token: None,
        now: now(),
      ),
    )
    |> request.set_body(uri.query_to_string(fields))
    |> httpc_send
  }
  let first = post(None)
  let assert Ok(nonce) = response.get_header(first, "dpop-nonce")
  let second = post(Some(nonce))
  assert second.status == 201
  let assert Ok(request_uri) =
    json.parse(second.body, decode.at(["request_uri"], decode.string))
  let url =
    base
    <> "/oauth/authorize?"
    <> uri.query_to_string([
      #("client_id", config.client_id),
      #("request_uri", request_uri),
    ])
  let #(b, page) = browser.get(browser.new(), url)
  assert string.contains(
    page.body,
    "A <strong>development app on this computer",
  )
  let create = browser.form(page.body, "/oauth/authorize/create")
  // A taken handle, then a good one.
  let _ = rookery_client.create_account(ctx, "taken")
  let #(b, taken) =
    browser.post(
      b,
      base <> create.action,
      browser.fill(create, [
        #("email", "new@example.com"),
        #("handle", "taken"),
        #("new-password", "a long password"),
      ]),
    )
  assert taken.status == 400
  assert string.contains(taken.body, "That handle is taken.")
  let #(b, made) =
    browser.post(
      b,
      base <> create.action,
      browser.fill(create, [
        #("email", "new@example.com"),
        #("handle", "newco"),
        #("new-password", "a long password"),
      ]),
    )
  assert made.status == 303
  let assert Ok(back) = browser.header(made, "location")
  let #(_, consent) = browser.get(b, base <> back)
  assert string.contains(consent.body, "newco.vindor.test")
  // Another browser cannot use the same link.
  let #(_, stolen) = browser.get(browser.new(), url)
  assert stolen.status == 400
  assert string.contains(stolen.body, "another browser")
}

pub fn forms_need_their_token_test() {
  use base, ctx <- support.serve_public
  let _ = rookery_client.create_account(ctx, "acme")
  let #(_, b, page) = begin(base, "acme.vindor.test")
  let sign_in = browser.form(page.body, "/oauth/authorize/sign-in")
  let fields = browser.fill(sign_in, [#("password", "correct horse")])
  // A wrong CSRF token; no device cookie; another site's Origin.
  let #(_, bad) =
    browser.post(
      b,
      base <> sign_in.action,
      browser.fill(sign_in, [
        #("password", "correct horse"),
        #("csrf", "forged"),
      ]),
    )
  assert bad.status == 400
  let #(_, no_cookie) =
    browser.post(browser.new(), base <> sign_in.action, fields)
  assert no_cookie.status == 400
  let assert Ok(req) = request.to(base <> sign_in.action)
  let cross =
    req
    |> request.set_method(http.Post)
    |> request.set_header("content-type", "application/x-www-form-urlencoded")
    |> request.set_header("origin", "https://evil.example.com")
    |> request.set_header(
      "cookie",
      b.cookies
        |> list.map(fn(c) { c.0 <> "=" <> c.1 })
        |> string.join("; "),
    )
    |> request.set_body(uri.query_to_string(fields))
    |> httpc_send
  assert cross.status == 400
  assert string.contains(cross.body, "another site")
}

pub fn secure_cookies_test() {
  // With an https public URL, the cookies are Secure.
  let ctx =
    support.context_with(
      Config(..support.config(), public_url: "https://pds.example.com"),
    )
  let key = dpop.generate()
  let first = par(ctx, key, None, par_fields(challenge()))
  let second = par(ctx, key, Some(nonce_of(first)), par_fields(challenge()))
  let assert Ok(request_uri) =
    json.parse(
      simulate.read_body(second),
      decode.at(["request_uri"], decode.string),
    )
  let page =
    simulate.request(
      http.Get,
      "/oauth/authorize?"
        <> uri.query_to_string([
        #("client_id", vindor().client_id),
        #("request_uri", request_uri),
      ]),
    )
    |> router.handle(ctx)
  assert page.status == 200
  let assert Ok(cookie) = response.get_header(page, "set-cookie")
  assert string.contains(cookie, "; Secure")
  // An unknown request is a plain page, not a redirect.
  let unknown =
    simulate.request(
      http.Get,
      "/oauth/authorize?client_id=x&request_uri=urn:ietf:params:oauth:request_uri:req-nope",
    )
    |> router.handle(ctx)
  assert unknown.status == 400
}

fn httpc_send(req: request.Request(String)) -> response.Response(String) {
  let assert Ok(resp) =
    httpc.configure()
    |> httpc.follow_redirects(False)
    |> httpc.dispatch(req)
  resp
}

pub fn prompt_create_opens_on_the_new_account_form_test() {
  let ctx = support.context()
  let page = fn(extra) {
    let key = dpop.generate()
    let fields = list.append(par_fields(challenge()), extra)
    let first = par(ctx, key, None, fields)
    let second = par(ctx, key, Some(nonce_of(first)), fields)
    let assert Ok(request_uri) =
      json.parse(
        simulate.read_body(second),
        decode.at(["request_uri"], decode.string),
      )
    let response =
      simulate.request(
        http.Get,
        "/oauth/authorize?"
          <> uri.query_to_string([
          #("client_id", vindor().client_id),
          #("request_uri", request_uri),
        ]),
      )
      |> router.handle(ctx)
    assert response.status == 200
    simulate.read_body(response)
  }
  let position = fn(body, text) {
    case string.split_once(body, text) {
      Ok(#(before, _)) -> string.length(before)
      Error(Nil) -> -1
    }
  }
  let create = page([#("prompt", "create")])
  assert string.contains(create, "<title>Create an account")
  assert position(create, "/oauth/authorize/create")
    < position(create, "/oauth/authorize/sign-in")
  assert string.contains(create, "Already have an account? Sign in")
  let plain = page([])
  assert position(plain, "/oauth/authorize/sign-in")
    < position(plain, "/oauth/authorize/create")
}
