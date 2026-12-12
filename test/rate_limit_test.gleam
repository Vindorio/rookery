//// Rate limits on password sign-in, account creation and password reset
//// requests, per address and per account.

import browser
import client as rookery_client
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/int
import gleam/json
import gleam/string
import oauth_flow
import rookery/config.{Config}
import rookery/context.{type Context, Context}
import rookery/rate_limit.{Limit, Limits, Rule}
import rookery/router
import support
import vindor/atproto/identity
import vindor/atproto/oauth
import wisp.{type Response}
import wisp/simulate

/// A context whose limits are `ip` and `account` attempts a minute, for
/// every action.
fn limited(ctx: Context, ip: Int, account: Int) -> Context {
  let rule = Rule(per_ip: Limit(ip, 1000), per_account: Limit(account, 1000))
  Context(..ctx, limiter: rate_limit.new(Limits(rule, rule, rule)))
}

pub fn counts_test() {
  let limiter =
    rate_limit.new(Limits(
      sign_in: Rule(Limit(2, 3), Limit(100, 100)),
      create_account: rate_limit.defaults.create_account,
      password_reset: rate_limit.defaults.password_reset,
    ))
  let hit = fn(ip, now) {
    rate_limit.hit(limiter, rate_limit.SignIn, ip:, account: "a", now:)
  }
  let start = 1_800_000_000
  assert hit("1.2.3.4", start) == Ok(Nil)
  assert hit("1.2.3.4", start + 1) == Ok(Nil)
  let assert Error(wait) = hit("1.2.3.4", start + 2)
  assert wait > 0 && wait <= 60
  // Another address has its own count; another action too.
  assert hit("5.6.7.8", start + 2) == Ok(Nil)
  assert rate_limit.hit(
      limiter,
      rate_limit.PasswordReset,
      ip: "1.2.3.4",
      account: "a",
      now: start + 2,
    )
    == Ok(Nil)
  // A new minute, but the hour has had three attempts already: the wait is
  // until the hour ends.
  let assert Error(hour_wait) = hit("1.2.3.4", start + 61)
  assert hour_wait == 3600 - 61
}

fn sign_in(ctx: Context, ip: String, identifier: String) -> Response {
  simulate.request(http.Post, "/xrpc/com.atproto.server.createSession")
  |> simulate.header(rate_limit.client_ip_header, ip)
  |> simulate.json_body(
    json.object([
      #("identifier", json.string(identifier)),
      #("password", json.string("wrong horse")),
    ]),
  )
  |> router.handle(ctx)
}

pub fn create_session_test() {
  let ctx = limited(support.context(), 3, 2)
  let _ = rookery_client.create_account(ctx, "acme")
  // Per account: two attempts a minute, from any address, by handle or email.
  assert sign_in(ctx, "10.0.0.1", "acme.vindor.test").status == 401
  assert sign_in(ctx, "10.0.0.2", "acme@example.com").status == 401
  let blocked = sign_in(ctx, "10.0.0.3", "acme")
  assert blocked.status == 429
  assert rookery_client.error(blocked) == "RateLimitExceeded"
  let assert Ok(wait) = response.get_header(blocked, "retry-after")
  let assert Ok(seconds) = int.parse(wait)
  assert seconds > 0 && seconds <= 60
  // Per address: three attempts a minute, whatever the account.
  assert sign_in(ctx, "10.0.0.9", "one.vindor.test").status == 401
  assert sign_in(ctx, "10.0.0.9", "two.vindor.test").status == 401
  assert sign_in(ctx, "10.0.0.9", "three.vindor.test").status == 401
  assert sign_in(ctx, "10.0.0.9", "four.vindor.test").status == 429
}

pub fn create_account_and_reset_test() {
  let ctx = limited(support.context(), 2, 100)
  let create = fn(name) {
    simulate.request(http.Post, "/xrpc/com.atproto.server.createAccount")
    |> simulate.header(rate_limit.client_ip_header, "10.0.0.1")
    |> simulate.json_body(
      json.object([
        #("email", json.string(name <> "@example.com")),
        #("handle", json.string(name <> ".vindor.test")),
        #("password", json.string("correct horse")),
      ]),
    )
    |> router.handle(ctx)
  }
  assert create("one").status == 200
  assert create("two").status == 200
  assert create("three").status == 429
  let reset = fn() {
    simulate.request(http.Post, "/xrpc/com.atproto.server.requestPasswordReset")
    |> simulate.header(rate_limit.client_ip_header, "10.0.0.5")
    |> simulate.json_body(
      json.object([#("email", json.string("one@example.com"))]),
    )
    |> router.handle(ctx)
  }
  assert reset().status == 200
  assert reset().status == 200
  assert reset().status == 429
}

pub fn authorize_page_test() {
  use base, ctx <- support.serve_public_with(limited(_, 100, 2))
  let _ = rookery_client.create_account(ctx, "acme")
  identity.use_server(base)
  let assert Ok(#(url, _)) =
    oauth.begin(oauth_flow.vindor(), "acme.vindor.test", "/")
  let #(b, page) = browser.get(browser.new(), url)
  let form = browser.form(page.body, "/oauth/authorize/sign-in")
  let try_password = fn(b, password) {
    browser.post(
      b,
      base <> form.action,
      browser.fill(form, [#("password", password)]),
    )
  }
  let #(b, first) = try_password(b, "wrong one")
  assert first.status == 400
  let #(b, second) = try_password(b, "wrong two")
  assert second.status == 400
  // Even the right password waits now.
  let #(_, third) = try_password(b, "correct horse")
  assert third.status == 429
  assert string.contains(third.body, "Too many attempts")
}

pub fn client_address_test() {
  // The server sets the address itself; a client's own header is ignored.
  let ctx = limited(support.context(), 2, 100)
  use base, _ <- support.serve_context(ctx)
  let post = fn(forged, forwarded) {
    let assert Ok(req) =
      request.to(base <> "/xrpc/com.atproto.server.createSession")
    req
    |> request.set_method(http.Post)
    |> request.set_header("content-type", "application/json")
    |> request.set_header(rate_limit.client_ip_header, forged)
    |> request.set_header("x-forwarded-for", forwarded)
    |> request.set_body(
      json.to_string(
        json.object([
          #("identifier", json.string(forged <> ".vindor.test")),
          #("password", json.string("wrong horse")),
        ]),
      ),
    )
    |> oauth_flow.send
  }
  assert post("a", "1.1.1.1").status == 401
  assert post("b", "2.2.2.2").status == 401
  assert post("c", "3.3.3.3").status == 429
  // Behind a trusted proxy, the last X-Forwarded-For entry is the client.
  let proxied =
    limited(
      support.context_with(Config(..support.config(), trust_proxy: True)),
      2,
      100,
    )
  use base, _ <- support.serve_context(proxied)
  let post = fn(name, forwarded) {
    let assert Ok(req) =
      request.to(base <> "/xrpc/com.atproto.server.createSession")
    req
    |> request.set_method(http.Post)
    |> request.set_header("content-type", "application/json")
    |> request.set_header("x-forwarded-for", forwarded)
    |> request.set_body(
      json.to_string(
        json.object([
          #("identifier", json.string(name <> ".vindor.test")),
          #("password", json.string("wrong horse")),
        ]),
      ),
    )
    |> oauth_flow.send
  }
  assert post("a", "9.9.9.9, 1.1.1.1").status == 401
  assert post("b", "9.9.9.9, 1.1.1.1").status == 401
  assert post("c", "9.9.9.9, 1.1.1.1").status == 429
  assert post("d", "9.9.9.9, 2.2.2.2").status == 401
}
