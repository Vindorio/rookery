//// The authorize page (T377): where a person signs in, or creates an
//// account, and then allows or denies the app that sent them.
////
//// - `GET /oauth/authorize?client_id=...&request_uri=...` shows the page.
//// - `POST /oauth/authorize/sign-in`, `/create`, `/consent` and
////   `/sign-out` are its forms. Each answers with a redirect back to the
////   page (Post/Redirect/Get), or the page again with a message, or, once
////   the person decides, a redirect to the app with `code`, `state` and
////   `iss` (or `error=access_denied`).
////
//// Two cookies, both `HttpOnly`, `SameSite=Lax`, on `/oauth`, and `Secure`
//// when the public URL is https:
////
//// - `rookery-device`: an id for this browser. A request is tied to the
////   first browser that opens it; another browser cannot use it.
//// - `rookery-session`: the account this browser signed in as, for seven
////   days, so the next app's sign-in needs only a click.
////
//// Every form carries a CSRF token, an HMAC of the device id and the
//// request, compared in constant time; a POST whose `Origin` is not this
//// server is refused as well. Pages are never cached or framed.

import gleam/bit_array
import gleam/crypto
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import rookery/accounts.{type Account}
import rookery/clock
import rookery/context.{type Context}
import rookery/handle
import rookery/http/sessions
import rookery/oauth/client
import rookery/oauth/pages
import rookery/oauth/scope
import rookery/oauth/store
import rookery/password
import rookery/rate_limit
import rookery/writer
import wisp.{type Request, type Response}

pub const request_uri_prefix = "urn:ietf:params:oauth:request_uri:req-"

const device_cookie = "rookery-device"

const session_cookie = "rookery-session"

pub fn route(
  req: Request,
  segments: List(String),
  ctx: Context,
) -> Result(Response, Nil) {
  case segments, req.method {
    ["oauth", "authorize"], http.Get -> Ok(page(req, ctx))
    ["oauth", "authorize", "sign-in"], http.Post -> Ok(sign_in(req, ctx))
    ["oauth", "authorize", "create"], http.Post -> Ok(create(req, ctx))
    ["oauth", "authorize", "consent"], http.Post -> Ok(consent(req, ctx))
    ["oauth", "authorize", "sign-out"], http.Post -> Ok(sign_out(req, ctx))
    ["oauth", "authorize"], _ -> Ok(wisp.method_not_allowed([http.Get]))
    ["oauth", "authorize", _], _ -> Ok(wisp.method_not_allowed([http.Post]))
    _, _ -> Error(Nil)
  }
}

/// A request being worked on: the stored request, and this browser's id.
type Visit {
  Visit(request: store.Request, device: String, new_device: Bool)
}

// --- the page ----------------------------------------------------------------

fn page(req: Request, ctx: Context) -> Response {
  let query = wisp.get_query(req)
  let client_id = list.key_find(query, "client_id") |> result.unwrap("")
  let request_uri = list.key_find(query, "request_uri") |> result.unwrap("")
  let device = case cookie(req, device_cookie) {
    Ok(id) -> #(id, False)
    Error(Nil) -> #(store.secret(), True)
  }
  use visit <- open(ctx, client_id, request_uri, device.0, device.1)
  case signed_in(req, ctx, visit.request) {
    Ok(account) -> show_consent(ctx, visit, account)
    Error(Nil) -> show_sign_in(ctx, visit, blank_form(), 200)
  }
}

/// Loads the request a page or form is about, and ties it to this browser.
fn open(
  ctx: Context,
  client_id: String,
  request_uri: String,
  device: String,
  new_device: Bool,
  next: fn(Visit) -> Response,
) -> Response {
  let found = case request_uri {
    "urn:ietf:params:oauth:request_uri:req-" <> id ->
      store.find_request(ctx.db, id, now())
    _ -> Error(Nil)
  }
  case found {
    Error(Nil) ->
      problem(
        "This sign-in link has expired or was already used. Sign-in links work once, for five minutes.",
      )
    Ok(request) if request.client_id != client_id ->
      problem("This sign-in link is not for this app.")
    Ok(request) ->
      case
        writer.write(ctx.writer, fn(conn) {
          store.bind_request(conn, request.id, device)
        })
      {
        Ok(True) -> next(Visit(request:, device:, new_device:))
        Ok(False) -> problem("This sign-in link was opened in another browser.")
        Error(_) -> {
          wisp.log_error("authorize: could not store a request's browser")
          problem("Something went wrong on the server.")
        }
      }
  }
}

/// The account this browser is signed in as, if it is one the request
/// allows.
fn signed_in(
  req: Request,
  ctx: Context,
  request: store.Request,
) -> Result(Account, Nil) {
  use id <- result.try(cookie(req, session_cookie))
  use did <- result.try(store.browser(ctx.db, id, now()))
  use account <- result.try(accounts.by_did(ctx.db, did))
  case hint_allows(request.login_hint, account) {
    True -> Ok(account)
    False -> Error(Nil)
  }
}

/// With a `login_hint`, only that account may sign in, as the spec asks.
fn hint_allows(hint: Option(String), account: Account) -> Bool {
  case hint {
    None -> True
    Some(hint) ->
      hint == account.did || handle.normalize(hint) == account.handle
  }
}

type Form {
  Form(
    identifier: String,
    email: String,
    handle: String,
    sign_in_error: Option(String),
    create_error: Option(String),
  )
}

fn blank_form() -> Form {
  Form("", "", "", None, None)
}

fn show_sign_in(
  ctx: Context,
  visit: Visit,
  form: Form,
  status: Int,
) -> Response {
  let identifier = case form.identifier, visit.request.login_hint {
    "", Some(hint) -> hint
    typed, _ -> typed
  }
  pages.sign_in(pages.SignIn(
    app: app(visit.request.client_id),
    hidden: hidden(ctx, visit),
    hint: visit.request.login_hint,
    identifier:,
    email: form.email,
    handle: form.handle,
    handle_domain: ctx.config.handle_domain,
    sign_in_error: form.sign_in_error,
    create_error: form.create_error,
    can_create: visit.request.login_hint == None,
    create_first: visit.request.login_hint == None
      && visit.request.prompt == Some("create"),
  ))
  |> html(ctx, visit, status)
}

fn show_consent(ctx: Context, visit: Visit, account: Account) -> Response {
  pages.consent(pages.Consent(
    app: app(visit.request.client_id),
    hidden: hidden(ctx, visit),
    handle: account.handle,
    may: scope.describe(scope.names(visit.request.scope)),
  ))
  |> html(ctx, visit, 200)
}

fn app(client_id: String) -> pages.App {
  case string.starts_with(client_id, client.loopback_origin) {
    True -> pages.Development
    False ->
      case uri.parse(client_id) {
        Ok(uri.Uri(host: Some(host), ..)) -> pages.Website(host:, client_id:)
        _ -> pages.Website(host: client_id, client_id:)
      }
  }
}

fn hidden(ctx: Context, visit: Visit) -> pages.Hidden {
  pages.Hidden(
    request_uri: request_uri_prefix <> visit.request.id,
    client_id: visit.request.client_id,
    csrf: csrf_token(ctx, visit.device, visit.request.id),
  )
}

// --- the forms -----------------------------------------------------------------

/// A form post from the page: the request it is about, from the browser it
/// is tied to, with a good CSRF token.
fn form(
  req: Request,
  ctx: Context,
  next: fn(Visit, List(#(String, String))) -> Response,
) -> Response {
  use data <- wisp.require_form(req)
  let values = data.values
  let field = fn(name) { list.key_find(values, name) |> result.unwrap("") }
  case same_origin(req, ctx), cookie(req, device_cookie) {
    False, _ -> problem("This form was sent from another site.")
    True, Error(Nil) ->
      problem(
        "This browser did not keep the sign-in cookie. Allow cookies for this site.",
      )
    True, Ok(device) -> {
      use visit <- open(
        ctx,
        field("client_id"),
        field("request_uri"),
        device,
        False,
      )
      let expected = csrf_token(ctx, device, visit.request.id)
      case password.equal(<<field("csrf"):utf8>>, <<expected:utf8>>) {
        True -> next(visit, values)
        False -> problem("This form has expired. Open the sign-in link again.")
      }
    }
  }
}

fn sign_in(req: Request, ctx: Context) -> Response {
  use visit, values <- form(req, ctx)
  let field = fn(name) { list.key_find(values, name) |> result.unwrap("") }
  let identifier = string.trim(field("identifier"))
  let again_with = fn(status, message) {
    show_sign_in(
      ctx,
      visit,
      Form(..blank_form(), identifier:, sign_in_error: Some(message)),
      status,
    )
  }
  let again = again_with(400, _)
  let limit =
    rate_limit.hit(
      ctx.limiter,
      rate_limit.SignIn,
      ip: rate_limit.client_ip(req),
      account: sessions.sign_in_key(ctx, identifier),
      now: now(),
    )
  use <- too_many(limit, fn() { again_with(429, too_many_message) })
  case sessions.check_password(ctx, identifier, field("password")) {
    Error(Nil) -> again("That email or handle and password do not match.")
    Ok(account) ->
      case hint_allows(visit.request.login_hint, account) {
        False ->
          again("The app asked for another account. Sign in with that one.")
        True -> signed_in_as(req, ctx, visit, account)
      }
  }
}

fn create(req: Request, ctx: Context) -> Response {
  use visit, values <- form(req, ctx)
  let field = fn(name) { list.key_find(values, name) |> result.unwrap("") }
  let email = string.trim(field("email"))
  let typed = string.trim(field("handle"))
  let again_with = fn(status, message) {
    show_sign_in(
      ctx,
      visit,
      Form(..blank_form(), email:, handle: typed, create_error: Some(message)),
      status,
    )
  }
  let again = again_with(400, _)
  case visit.request.login_hint {
    Some(_) -> again("The app asked for an account that already exists.")
    None -> {
      let limit =
        rate_limit.hit(
          ctx.limiter,
          rate_limit.CreateAccount,
          ip: rate_limit.client_ip(req),
          account: accounts.normalize_email(email),
          now: now(),
        )
      use <- too_many(limit, fn() { again_with(429, too_many_message) })
      let new =
        accounts.NewAccount(
          email:,
          handle: sessions.full_handle(ctx, typed),
          password: field("new-password"),
        )
      case accounts.create(ctx, new, clock.now_micros()) {
        Ok(account) -> signed_in_as(req, ctx, visit, account)
        Error(error) -> again(create_problem(error))
      }
    }
  }
}

const too_many_message = "Too many attempts. Wait a few minutes and try again."

/// The page again, with 429, when an attempt is over a rate limit.
fn too_many(
  limit: Result(Nil, Int),
  page: fn() -> Response,
  next: fn() -> Response,
) -> Response {
  case limit {
    Ok(Nil) -> next()
    Error(wait) ->
      page() |> response.set_header("retry-after", int.to_string(wait))
  }
}

fn create_problem(error: accounts.CreateError) -> String {
  case error {
    accounts.BadHandle(handle.InvalidHandle(message)) ->
      "That handle cannot be used: " <> message
    accounts.BadHandle(handle.UnsupportedDomain) ->
      "Handles on this server end with its own domain."
    accounts.BadHandle(handle.Reserved) -> "That handle is reserved."
    accounts.HandleTaken -> "That handle is taken."
    accounts.BadEmail -> "That email address is not valid."
    accounts.EmailTaken -> "That email address already has an account."
    accounts.BadPassword -> "A password must be 8 to 256 characters long."
    accounts.PlcRefused(message) -> {
      wisp.log_warning("authorize: PLC directory: " <> message)
      "The account could not be made. Try again later."
    }
    accounts.Failed(message) -> {
      wisp.log_error("authorize: " <> message)
      "The account could not be made. Try again later."
    }
  }
}

/// Signs this browser in as `account` and goes back to the page.
fn signed_in_as(
  req: Request,
  ctx: Context,
  visit: Visit,
  account: Account,
) -> Response {
  let opened =
    writer.write(ctx.writer, fn(conn) {
      store.open_browser(conn, account.did, now())
    })
  case opened {
    Error(_) -> {
      wisp.log_error("authorize: could not store a browser session")
      problem("Something went wrong on the server.")
    }
    Ok(id) -> {
      // Any earlier session of this browser ends.
      case cookie(req, session_cookie) {
        Ok(old) -> {
          let _ =
            writer.write(ctx.writer, fn(conn) { store.close_browser(conn, old) })
          Nil
        }
        Error(Nil) -> Nil
      }
      back_to_page(visit)
      |> set_cookie(ctx, session_cookie, id, store.browser_lifetime)
    }
  }
}

fn sign_out(req: Request, ctx: Context) -> Response {
  use visit, _ <- form(req, ctx)
  case cookie(req, session_cookie) {
    Ok(id) -> {
      let _ =
        writer.write(ctx.writer, fn(conn) { store.close_browser(conn, id) })
      Nil
    }
    Error(Nil) -> Nil
  }
  back_to_page(visit) |> set_cookie(ctx, session_cookie, "", 0)
}

type Decision {
  Approved(store.Request, code: String)
  Denied(store.Request)
}

fn consent(req: Request, ctx: Context) -> Response {
  use visit, values <- form(req, ctx)
  case signed_in(req, ctx, visit.request) {
    Error(Nil) -> show_sign_in(ctx, visit, blank_form(), 401)
    Ok(account) -> {
      let approve = list.key_find(values, "decision") == Ok("approve")
      let decided = {
        use conn <- writer.transaction(ctx.writer)
        let now = now()
        use request <- result.try(
          store.take_request(conn, visit.request.id, visit.device, now)
          |> result.replace_error(Nil),
        )
        case approve {
          False -> Ok(Denied(request))
          True ->
            store.issue_code(conn, request, account.did, now)
            |> result.map(Approved(request, _))
            |> result.replace_error(Nil)
        }
      }
      case decided {
        Ok(Approved(request, code)) ->
          back_to_app(request, [
            #("code", code),
            #("state", request.state),
            #("iss", ctx.config.public_url),
          ])
        Ok(Denied(request)) ->
          back_to_app(request, [
            #("error", "access_denied"),
            #("error_description", "The account holder denied access"),
            #("state", request.state),
            #("iss", ctx.config.public_url),
          ])
        Error(Nil) ->
          problem(
            "This sign-in link has expired or was already used. Sign-in links work once, for five minutes.",
          )
      }
    }
  }
}

// --- answers -----------------------------------------------------------------

fn back_to_page(visit: Visit) -> Response {
  wisp.redirect(
    "/oauth/authorize?"
    <> uri.query_to_string([
      #("client_id", visit.request.client_id),
      #("request_uri", request_uri_prefix <> visit.request.id),
    ]),
  )
}

/// The redirect to the app's `redirect_uri`, with `params` added to its
/// query.
fn back_to_app(
  request: store.Request,
  params: List(#(String, String)),
) -> Response {
  let joiner = case string.contains(request.redirect_uri, "?") {
    True -> "&"
    False -> "?"
  }
  wisp.redirect(request.redirect_uri <> joiner <> uri.query_to_string(params))
  |> response.set_header("cache-control", "no-store")
  |> response.set_header("referrer-policy", "no-referrer")
}

fn html(body: String, ctx: Context, visit: Visit, status: Int) -> Response {
  let response = secure_html(body, status)
  case visit.new_device {
    True -> set_cookie(response, ctx, device_cookie, visit.device, 31_536_000)
    False -> response
  }
}

fn problem(message: String) -> Response {
  secure_html(pages.problem_page(message), 400)
}

/// An HTML answer that is never cached, framed or sent as a referrer.
fn secure_html(body: String, status: Int) -> Response {
  wisp.html_response(body, status)
  |> response.set_header("cache-control", "no-store")
  |> response.set_header(
    "content-security-policy",
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
  )
  |> response.set_header("x-frame-options", "DENY")
  |> response.set_header("x-content-type-options", "nosniff")
  // Not `no-referrer`: with it a browser posts this page's forms with
  // `Origin: null`, which `same_origin` rightly refuses. `same-origin` sends
  // the referrer, which holds the request URI, only back to this server.
  |> response.set_header("referrer-policy", "same-origin")
}

// --- cookies and CSRF ----------------------------------------------------------

fn cookie(req: Request, name: String) -> Result(String, Nil) {
  request.get_cookies(req)
  |> list.key_find(name)
  |> result.try(fn(value) {
    case value {
      "" -> Error(Nil)
      _ -> Ok(value)
    }
  })
}

fn set_cookie(
  response: Response,
  ctx: Context,
  name: String,
  value: String,
  max_age: Int,
) -> Response {
  let secure = case string.starts_with(ctx.config.public_url, "https://") {
    True -> "; Secure"
    False -> ""
  }
  response.prepend_header(
    response,
    "set-cookie",
    name
      <> "="
      <> value
      <> "; Path=/oauth; HttpOnly; SameSite=Lax; Max-Age="
      <> int.to_string(max_age)
      <> secure,
  )
}

fn csrf_token(ctx: Context, device: String, request_id: String) -> String {
  let key =
    crypto.hash(crypto.Sha256, <<"rookery csrf v1:", ctx.config.secret:utf8>>)
  crypto.hmac(<<device:utf8, "|", request_id:utf8>>, crypto.Sha256, key)
  |> bit_array.base64_url_encode(False)
}

/// A browser sends `Origin` with a form post; it must be this server.
fn same_origin(req: Request, ctx: Context) -> Bool {
  case request.get_header(req, "origin") {
    Error(Nil) -> True
    Ok(origin) -> origin == origin_of(ctx.config.public_url)
  }
}

fn origin_of(url: String) -> String {
  case uri.parse(url) {
    Ok(parsed) -> uri.origin(parsed) |> result.unwrap(url)
    Error(Nil) -> url
  }
}

fn now() -> Int {
  clock.now_micros() / 1_000_000
}
