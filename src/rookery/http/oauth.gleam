//// Sign-in for apps (T377): the OAuth authorization server, as atproto
//// profiles it (https://atproto.com/specs/oauth).
////
//// - `GET /.well-known/oauth-protected-resource`: this server, as a
////   resource server, names its authorization server (itself).
//// - `GET /.well-known/oauth-authorization-server`: the endpoints and what
////   they support.
////
//// - `POST /oauth/par`: an app pushes its sign-in request (PAR, RFC 9126)
////   and gets a `request_uri` for the authorize page.
//// - `/oauth/authorize`: the page where a person signs in and approves the
////   app (`rookery/http/authorize`).
//// - `POST /oauth/token`: a code, or a refresh token, for DPoP-bound tokens.
//// - `POST /oauth/revoke`: ends the session a token belongs to (RFC 7009).
////
//// These endpoints allow any origin (CORS), as the spec asks. Every answer
//// to a request with a DPoP proof carries a fresh `DPoP-Nonce`. Errors are
//// OAuth's: `{"error": "invalid_request", "error_description": "..."}`.

import gleam/bit_array
import gleam/crypto
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import rookery/accounts
import rookery/clock
import rookery/context.{type Context}
import rookery/http/authorize
import rookery/oauth/client
import rookery/oauth/dpop
import rookery/oauth/scope
import rookery/oauth/store
import rookery/password
import rookery/writer
import sqlight
import wisp.{type Request, type Response}

/// The prefix of every request URI rookery hands out.
pub const request_uri_prefix = authorize.request_uri_prefix

pub fn route(
  req: Request,
  segments: List(String),
  ctx: Context,
) -> Result(Response, Nil) {
  case segments {
    [".well-known", "oauth-protected-resource"] ->
      Ok(get(req, fn() { protected_resource(ctx) }))
    [".well-known", "oauth-authorization-server"] ->
      Ok(get(req, fn() { authorization_server(ctx) }))
    ["oauth", "par"] -> Ok(post(req, fn() { par(req, ctx) }))
    ["oauth", "token"] -> Ok(post(req, fn() { token(req, ctx) }))
    ["oauth", "revoke"] -> Ok(post(req, fn() { revoke(req, ctx) }))
    ["oauth", "authorize", ..] -> authorize.route(req, segments, ctx)
    _ -> Error(Nil)
  }
}

fn protected_resource(ctx: Context) -> Response {
  let url = ctx.config.public_url
  json.object([
    #("resource", json.string(url)),
    #("authorization_servers", json.array([url], json.string)),
    #("scopes_supported", json.array([], json.string)),
    #("bearer_methods_supported", json.array(["header"], json.string)),
    #("resource_documentation", json.string("https://atproto.com")),
  ])
  |> respond(200)
}

fn authorization_server(ctx: Context) -> Response {
  let url = ctx.config.public_url
  let strings = json.array(_, json.string)
  json.object([
    #("issuer", json.string(url)),
    #("authorization_endpoint", json.string(url <> "/oauth/authorize")),
    #("token_endpoint", json.string(url <> "/oauth/token")),
    #("revocation_endpoint", json.string(url <> "/oauth/revoke")),
    #("pushed_authorization_request_endpoint", json.string(url <> "/oauth/par")),
    #("require_pushed_authorization_requests", json.bool(True)),
    #("scopes_supported", strings(["atproto"])),
    #("response_types_supported", strings(["code"])),
    #("response_modes_supported", strings(["query"])),
    #("grant_types_supported", strings(["authorization_code", "refresh_token"])),
    #("code_challenge_methods_supported", strings(["S256"])),
    #(
      "token_endpoint_auth_methods_supported",
      strings(["none", "private_key_jwt"]),
    ),
    #("token_endpoint_auth_signing_alg_values_supported", strings(["ES256"])),
    #("dpop_signing_alg_values_supported", strings(["ES256"])),
    #("authorization_response_iss_parameter_supported", json.bool(True)),
    #("client_id_metadata_document_supported", json.bool(True)),
    #("request_parameter_supported", json.bool(False)),
    #("request_uri_parameter_supported", json.bool(True)),
    #("require_request_uri_registration", json.bool(True)),
    #("subject_types_supported", strings(["public"])),
    #("protected_resources", strings([url])),
  ])
  |> respond(200)
}

// --- PAR -----------------------------------------------------------------------

/// Checks a pushed request as the reference's `client.validateRequest` and
/// `request-manager.ts` do, and stores it for five minutes.
fn par(req: Request, ctx: Context) -> Response {
  use form <- form(req, ctx)
  use proof <- proof(req, ctx, "/oauth/par")
  use <- refuse(
    ctx,
    list.key_find(form, "request") |> result.is_ok,
    "request_not_supported",
    "Request objects are not supported: send the parameters themselves",
  )
  use <- refuse(
    ctx,
    list.key_find(form, "client_assertion") |> result.is_ok,
    "invalid_client",
    "Only public clients are supported: client authentication is not",
  )
  use client_id <- required(ctx, form, "client_id")
  use found <- given(
    ctx,
    client.find(client_id, ctx.client_fetch),
    "invalid_client",
  )
  use response_type <- required(ctx, form, "response_type")
  use <- refuse(
    ctx,
    response_type != "code",
    "unsupported_response_type",
    "response_type must be code",
  )
  use redirect_uri <- given(ctx, redirect_uri(found, form), "invalid_request")
  let requested = case list.key_find(form, "scope") {
    Ok(text) -> scope.names(text)
    Error(Nil) -> found.scope
  }
  use <- refuse(
    ctx,
    !list.contains(requested, "atproto"),
    "invalid_scope",
    "The atproto scope is required",
  )
  use <- refuse(
    ctx,
    !list.all(requested, list.contains(found.scope, _)),
    "invalid_scope",
    "A scope asked for is not declared in the client metadata",
  )
  use state <- required(ctx, form, "state")
  use challenge <- required(ctx, form, "code_challenge")
  use <- refuse(
    ctx,
    list.key_find(form, "code_challenge_method") != Ok("S256"),
    "invalid_request",
    "code_challenge_method must be S256",
  )
  use <- refuse(
    ctx,
    !is_challenge(challenge),
    "invalid_request",
    "code_challenge is not an S256 challenge",
  )
  let now = now()
  let request =
    store.Request(
      id: store.request_id(),
      client_id:,
      redirect_uri:,
      scope: string.join(scope.grant(requested), " "),
      state:,
      code_challenge: challenge,
      dpop_jkt: proof.jkt,
      login_hint: list.key_find(form, "login_hint")
        |> result.map(string.trim)
        |> option.from_result,
      device: None,
      expires_at: now + store.request_lifetime,
    )
  case
    writer.transaction(ctx.writer, fn(conn) {
      store.add_request(conn, request, now)
    })
  {
    Ok(Nil) ->
      json.object([
        #("request_uri", json.string(request_uri_prefix <> request.id)),
        #("expires_in", json.int(store.request_lifetime)),
      ])
      |> answer(ctx, 201)
    Error(store.ChallengeReused) ->
      oauth_error(
        ctx,
        400,
        "invalid_request",
        "This code_challenge was used before",
      )
    Error(store.Failed(_)) -> server_error(ctx, "could not store a request")
  }
}

/// The `redirect_uri` a request names, or the client's only one.
fn redirect_uri(
  found: client.Client,
  form: List(#(String, String)),
) -> Result(String, String) {
  case list.key_find(form, "redirect_uri"), found.redirect_uris {
    Ok(uri), _ ->
      case client.allows_redirect(found, uri) {
        True -> Ok(uri)
        False -> Error("redirect_uri is not one the client declared")
      }
    Error(Nil), [only] -> Ok(only)
    Error(Nil), _ -> Error("redirect_uri is required")
  }
}

/// An S256 challenge: the 43 base64url characters of a SHA-256.
fn is_challenge(text: String) -> Bool {
  string.length(text) == 43
  && list.all(string.to_graphemes(text), fn(c) {
    string.contains(
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
      c,
    )
  })
}

// --- tokens ------------------------------------------------------------------------

/// What a token request comes to. Failures that end the session are
/// outcomes too, so the transaction that ends it commits.
type Outcome {
  Issued(store.Session, store.Tokens)
  Refused(error: String, description: String)
  /// A code or refresh token used a second time: the session is ended.
  Replayed(description: String)
}

/// `grant_type=authorization_code` or `refresh_token`, with a DPoP proof
/// whose key the tokens are bound to. Follows the reference's
/// `token-manager.ts`: a code works once, and using it again ends the
/// session; a refresh token works once, and using an old one again ends the
/// session.
fn token(req: Request, ctx: Context) -> Response {
  use form <- form(req, ctx)
  use proof <- proof(req, ctx, "/oauth/token")
  use client_id <- required(ctx, form, "client_id")
  use grant_type <- required(ctx, form, "grant_type")
  let now = now()
  let outcome = case grant_type {
    "authorization_code" -> {
      use code <- required_field(form, "code")
      use redirect_uri <- required_field(form, "redirect_uri")
      use verifier <- required_field(form, "code_verifier")
      use conn <- writer.transaction(ctx.writer)
      exchange(conn, client_id, code, redirect_uri, verifier, proof, now)
    }
    "refresh_token" -> {
      use refresh <- required_field(form, "refresh_token")
      use conn <- writer.transaction(ctx.writer)
      refresh_tokens(conn, client_id, refresh, proof, now)
    }
    _ ->
      Ok(Refused(
        "unsupported_grant_type",
        "grant_type must be authorization_code or refresh_token",
      ))
  }
  case outcome {
    Ok(Issued(session, tokens)) ->
      json.object([
        #("access_token", json.string(tokens.access)),
        #("token_type", json.string("DPoP")),
        #("expires_in", json.int(tokens.expires_in)),
        #("refresh_token", json.string(tokens.refresh)),
        #("scope", json.string(session.scope)),
        #("sub", json.string(session.did)),
      ])
      |> answer(ctx, 200)
    Ok(Refused(error, description)) -> oauth_error(ctx, 400, error, description)
    Ok(Replayed(description)) ->
      oauth_error(ctx, 400, "invalid_grant", description)
    Error(_) -> server_error(ctx, "could not issue tokens")
  }
}

fn exchange(
  conn: sqlight.Connection,
  client_id: String,
  code: String,
  redirect_uri: String,
  verifier: String,
  proof: dpop.Proof,
  now: Int,
) -> Result(Outcome, sqlight.Error) {
  case store.by_code(conn, code) {
    Error(Nil) -> Ok(Refused("invalid_grant", "Invalid code"))
    Ok(session) if session.code_used ->
      end(conn, session, Replayed("Code replayed"))
    Ok(session) -> {
      // Any failure from here on uses the code up.
      let problem = case Nil {
        _ if session.code_expires_at <= now -> Some("Code expired")
        _ if session.client_id != client_id ->
          Some("The code was issued to another client")
        _ if session.redirect_uri != redirect_uri ->
          Some("redirect_uri does not match the request's")
        _ if session.dpop_jkt != proof.jkt ->
          Some("The DPoP key is not the one the request was made with")
        _ -> check_verifier(verifier, session.code_challenge)
      }
      case problem, accounts.by_did(conn, session.did) {
        Some(description), _ ->
          end(conn, session, Refused("invalid_grant", description))
        None, Error(Nil) ->
          end(conn, session, Refused("invalid_grant", "The account is gone"))
        None, Ok(_) ->
          case store.exchange(conn, session, now) {
            Ok(tokens) -> Ok(Issued(session, tokens))
            Error(Nil) -> Ok(Refused("invalid_grant", "Code replayed"))
          }
      }
    }
  }
}

/// PKCE: the verifier's S256 must be the challenge (RFC 7636).
fn check_verifier(verifier: String, challenge: String) -> Option(String) {
  let length = string.length(verifier)
  let shaped =
    length >= 43
    && length <= 128
    && list.all(string.to_graphemes(verifier), fn(c) {
      string.contains(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~",
        c,
      )
    })
  let computed =
    crypto.hash(crypto.Sha256, <<verifier:utf8>>)
    |> bit_array.base64_url_encode(False)
  case shaped && password.equal(<<computed:utf8>>, <<challenge:utf8>>) {
    True -> None
    False -> Some("code_verifier does not match the code_challenge")
  }
}

fn refresh_tokens(
  conn: sqlight.Connection,
  client_id: String,
  refresh: String,
  proof: dpop.Proof,
  now: Int,
) -> Result(Outcome, sqlight.Error) {
  case store.by_refresh(conn, refresh) {
    Error(Nil) ->
      case store.by_old_refresh(conn, refresh) {
        Ok(session) -> end(conn, session, Replayed("Refresh token replayed"))
        Error(Nil) -> Ok(Refused("invalid_grant", "Invalid refresh token"))
      }
    Ok(session) if session.expires_at <= now ->
      end(conn, session, Refused("invalid_grant", "Session expired"))
    Ok(session) if session.client_id != client_id ->
      Ok(Refused("invalid_grant", "The token was issued to another client"))
    Ok(session) if session.dpop_jkt != proof.jkt ->
      Ok(Refused(
        "invalid_grant",
        "The DPoP key is not the one the tokens are bound to",
      ))
    Ok(session) ->
      case accounts.by_did(conn, session.did) {
        Error(Nil) ->
          end(conn, session, Refused("invalid_grant", "The account is gone"))
        Ok(_) ->
          case store.rotate(conn, session, now) {
            Ok(tokens) -> Ok(Issued(session, tokens))
            Error(Nil) -> Ok(Refused("invalid_grant", "Invalid refresh token"))
          }
      }
  }
}

/// Ends a session, and answers `outcome`.
fn end(
  conn: sqlight.Connection,
  session: store.Session,
  outcome: Outcome,
) -> Result(Outcome, sqlight.Error) {
  store.revoke(conn, session.id) |> result.replace(outcome)
}

/// A field a grant needs; its absence is a refusal.
fn required_field(
  form: List(#(String, String)),
  name: String,
  next: fn(String) -> Result(Outcome, sqlight.Error),
) -> Result(Outcome, sqlight.Error) {
  case list.key_find(form, name) {
    Ok(value) if value != "" -> next(value)
    _ -> Ok(Refused("invalid_request", "Missing " <> name))
  }
}

/// Revocation (RFC 7009): ends the session of an access or refresh token.
/// The answer is 200 whether or not the token was known. A DPoP proof is
/// not needed; one that is sent is checked.
fn revoke(req: Request, ctx: Context) -> Response {
  use form <- form(req, ctx)
  use <- optional_proof(req, ctx, "/oauth/revoke")
  use token <- required(ctx, form, "token")
  let client_id = list.key_find(form, "client_id")
  let ended =
    writer.write(ctx.writer, fn(conn) {
      let found =
        store.by_refresh(conn, token)
        |> result.lazy_or(fn() { store.by_access(conn, token, now()) })
      case found {
        Ok(session) ->
          case client_id == Ok(session.client_id) {
            True -> store.revoke(conn, session.id)
            False -> Ok(Nil)
          }
        Error(Nil) -> Ok(Nil)
      }
    })
  case ended {
    Ok(Nil) -> wisp.ok() |> oauth_headers(ctx)
    Error(_) -> server_error(ctx, "could not revoke a token")
  }
}

fn optional_proof(
  req: Request,
  ctx: Context,
  path: String,
  next: fn() -> Response,
) -> Response {
  case request.get_header(req, "dpop") {
    Error(Nil) -> next()
    Ok(_) -> proof(req, ctx, path, fn(_) { next() })
  }
}

// --- DPoP ------------------------------------------------------------------------

pub fn nonces(ctx: Context) -> dpop.Nonces {
  dpop.nonces(ctx.config.secret)
}

/// The request's DPoP proof, checked, with its `jti` recorded so it works
/// once. `path` is the endpoint's path on this server.
fn proof(
  req: Request,
  ctx: Context,
  path: String,
  next: fn(dpop.Proof) -> Response,
) -> Response {
  case request.get_header(req, "dpop") {
    Error(Nil) ->
      oauth_error(ctx, 400, "invalid_dpop_proof", "DPoP proof required")
    Ok(header) ->
      case
        check_proof(
          ctx,
          header,
          method: http.method_to_string(req.method) |> string.uppercase,
          path:,
          access_token: None,
        )
      {
        Ok(proof) -> next(proof)
        Error(dpop.NonceNeeded(message)) ->
          oauth_error(ctx, 400, "use_dpop_nonce", message)
        Error(dpop.Invalid(message)) ->
          oauth_error(ctx, 400, "invalid_dpop_proof", message)
      }
  }
}

/// Checks a DPoP proof for a request to `path` on this server, and records
/// its `jti`: a proof seen before is refused.
pub fn check_proof(
  ctx: Context,
  header: String,
  method method: String,
  path path: String,
  access_token access_token: option.Option(String),
) -> Result(dpop.Proof, dpop.Problem) {
  let now = now()
  use proof <- result.try(dpop.check(
    header,
    method:,
    url: ctx.config.public_url <> path,
    access_token:,
    nonces: nonces(ctx),
    now:,
  ))
  // A jti is remembered for as long as its proof could be accepted.
  let until = proof.iat + dpop.max_age + 1
  case
    writer.write(ctx.writer, fn(conn) {
      store.use_jti(conn, proof.jti, until, now)
    })
  {
    Ok(Nil) -> Ok(proof)
    Error(Nil) -> Error(dpop.Invalid("DPoP proof replayed"))
  }
}

// --- helpers -----------------------------------------------------------------

/// A JSON answer with the headers every OAuth answer has.
fn answer(body: json.Json, ctx: Context, status: Int) -> Response {
  wisp.json_response(json.to_string(body), status)
  |> oauth_headers(ctx)
}

/// `Cache-Control: no-store`, CORS, and a fresh DPoP nonce.
pub fn oauth_headers(response: Response, ctx: Context) -> Response {
  response
  |> cors
  |> response.set_header("cache-control", "no-store")
  |> response.set_header("dpop-nonce", dpop.nonce(nonces(ctx), now()))
}

pub fn oauth_error(
  ctx: Context,
  status: Int,
  error: String,
  description: String,
) -> Response {
  json.object([
    #("error", json.string(error)),
    #("error_description", json.string(description)),
  ])
  |> answer(ctx, status)
}

fn server_error(ctx: Context, message: String) -> Response {
  wisp.log_error(message)
  oauth_error(ctx, 500, "server_error", "Something went wrong on the server")
}

/// The form fields of a POST, as `application/x-www-form-urlencoded`.
fn form(
  req: Request,
  ctx: Context,
  next: fn(List(#(String, String))) -> Response,
) -> Response {
  case request.get_header(req, "content-type") {
    Ok("application/x-www-form-urlencoded" <> _) -> {
      use data <- wisp.require_form(req)
      next(data.values)
    }
    _ ->
      oauth_error(
        ctx,
        400,
        "invalid_request",
        "The body must be application/x-www-form-urlencoded",
      )
  }
}

fn required(
  ctx: Context,
  form: List(#(String, String)),
  name: String,
  next: fn(String) -> Response,
) -> Response {
  case list.key_find(form, name) {
    Ok(value) if value != "" -> next(value)
    _ -> oauth_error(ctx, 400, "invalid_request", "Missing " <> name)
  }
}

fn given(
  ctx: Context,
  outcome: Result(a, String),
  error: String,
  next: fn(a) -> Response,
) -> Response {
  case outcome {
    Ok(value) -> next(value)
    Error(message) -> oauth_error(ctx, 400, error, message)
  }
}

fn refuse(
  ctx: Context,
  condition: Bool,
  error: String,
  description: String,
  next: fn() -> Response,
) -> Response {
  case condition {
    True -> oauth_error(ctx, 400, error, description)
    False -> next()
  }
}

fn now() -> Int {
  clock.now_micros() / 1_000_000
}

fn post(req: Request, next: fn() -> Response) -> Response {
  case req.method {
    http.Post -> next()
    http.Options -> preflight()
    _ -> wisp.method_not_allowed([http.Post])
  }
}

fn respond(body: json.Json, status: Int) -> Response {
  wisp.json_response(json.to_string(body), status)
  |> cors
}

/// Any origin may call these endpoints, and read the DPoP nonce.
fn cors(response: Response) -> Response {
  response
  |> response.set_header("access-control-allow-origin", "*")
  |> response.set_header("access-control-expose-headers", "DPoP-Nonce")
}

fn get(req: Request, next: fn() -> Response) -> Response {
  case req.method {
    http.Get -> next()
    http.Options -> preflight()
    _ -> wisp.method_not_allowed([http.Get])
  }
}

/// The answer to a CORS preflight.
fn preflight() -> Response {
  wisp.response(204)
  |> cors
  |> response.set_header("access-control-allow-methods", "GET, POST, OPTIONS")
  |> response.set_header(
    "access-control-allow-headers",
    "Content-Type, DPoP, Authorization",
  )
  |> response.set_header("access-control-max-age", "600")
}
