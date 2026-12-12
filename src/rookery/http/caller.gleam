//// Who is calling: the account behind a request's `Authorization` header.
////
//// - `Bearer <accessJwt>`: rookery's own session token
////   (`createSession`), with full access to the account.
//// - `DPoP <access_token>` with a `DPoP` proof header: an app signed in
////   with OAuth (T377). The proof must be signed with the key the token is
////   bound to, carry the token's hash (`ath`) and a server nonce, and be
////   used once. The app may do what its scopes grant, and no more.
////
//// Bearer errors keep the reference server's names and statuses
//// (`InvalidToken` and `ExpiredToken`, 400). DPoP errors follow the
//// reference's `auth-verifier.ts` and RFC 9449 section 9: 401 with
//// `WWW-Authenticate: DPoP error="..."` and the OAuth error code as the
//// XRPC error name (`use_dpop_nonce`, `invalid_dpop_proof`,
//// `invalid_token`). Every answer to a DPoP request carries a fresh
//// `DPoP-Nonce`.

import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/option.{Some}
import gleam/string
import rookery/accounts.{type Account}
import rookery/clock
import rookery/context.{type Context}
import rookery/jwt
import rookery/oauth/dpop
import rookery/oauth/proofs
import rookery/oauth/scope
import rookery/oauth/store
import rookery/sessions as tokens
import rookery/xrpc
import wisp.{type Request, type Response}

pub type Caller {
  /// Rookery's own session token: everything the account may do.
  Session(account: Account)
  /// An app signed in with OAuth: what its granted scopes allow.
  App(account: Account, scope: List(String))
}

pub fn account(caller: Caller) -> Account {
  caller.account
}

/// Whether the caller may do `action` to records of `collection`.
pub fn may_write(
  caller: Caller,
  action: scope.Action,
  collection: String,
) -> Bool {
  case caller {
    Session(_) -> True
    App(_, granted) -> scope.allows(granted, action, collection)
  }
}

/// 403 `ScopeMissingError` unless the caller may do each of `actions` to
/// records of `collection`, as the reference PDS answers.
pub fn require_write(
  caller: Caller,
  actions: List(scope.Action),
  collection: String,
  next: fn() -> Response,
) -> Response {
  case list_find_missing(actions, caller, collection) {
    Ok(action) ->
      xrpc.error(
        403,
        "ScopeMissingError",
        "Missing required scope \"" <> scope.needed(action, collection) <> "\"",
      )
    Error(Nil) -> next()
  }
}

fn list_find_missing(
  actions: List(scope.Action),
  caller: Caller,
  collection: String,
) -> Result(scope.Action, Nil) {
  case actions {
    [] -> Error(Nil)
    [action, ..rest] ->
      case may_write(caller, action, collection) {
        True -> list_find_missing(rest, caller, collection)
        False -> Ok(action)
      }
  }
}

/// The caller, by either kind of token. No token is 401
/// `AuthenticationRequired`.
pub fn authenticate(
  req: Request,
  ctx: Context,
  next: fn(Caller) -> Response,
) -> Response {
  case request.get_header(req, "authorization") {
    Ok("DPoP " <> token) | Ok("dpop " <> token) ->
      app(req, ctx, string.trim(token), next)
      |> response.set_header("dpop-nonce", proofs.nonce(ctx))
      |> response.set_header("access-control-expose-headers", "DPoP-Nonce")
    _ -> signed_in_account(req, ctx, fn(account) { next(Session(account)) })
  }
}

fn app(
  req: Request,
  ctx: Context,
  token: String,
  next: fn(Caller) -> Response,
) -> Response {
  case request.get_header(req, "dpop") {
    Error(Nil) -> dpop_error("invalid_dpop_proof", "DPoP proof required")
    Ok(header) -> {
      let checked =
        proofs.check(
          ctx,
          header,
          method: http.method_to_string(req.method) |> string.uppercase,
          path: req.path,
          access_token: Some(token),
        )
      case checked {
        Error(dpop.NonceNeeded(message)) ->
          dpop_error("use_dpop_nonce", message)
        Error(dpop.Invalid(message)) ->
          dpop_error("invalid_dpop_proof", message)
        Ok(proof) ->
          case store.by_access(ctx.db, token, now()) {
            Error(Nil) ->
              dpop_error("invalid_token", "Invalid or expired token")
            Ok(session) if session.dpop_jkt != proof.jkt ->
              dpop_error(
                "invalid_dpop_proof",
                "The DPoP proof is not signed with the token's key",
              )
            Ok(session) ->
              case accounts.by_did(ctx.db, session.did) {
                Ok(account) ->
                  next(App(account:, scope: scope.names(session.scope)))
                Error(Nil) ->
                  dpop_error("invalid_token", "Invalid or expired token")
              }
          }
      }
    }
  }
}

/// 401 with the `WWW-Authenticate` challenge RFC 9449 describes.
fn dpop_error(error: String, description: String) -> Response {
  let quoted = string.replace(description, "\"", "'")
  xrpc.error(401, error, description)
  |> response.set_header(
    "www-authenticate",
    "DPoP algs=\"ES256\", error=\""
      <> error
      <> "\", error_description=\""
      <> quoted
      <> "\"",
  )
  |> response.set_header(
    "access-control-expose-headers",
    "DPoP-Nonce, WWW-Authenticate",
  )
}

// --- rookery's own session tokens ------------------------------------------------

/// The account a `Bearer` access token was issued to: for endpoints that
/// take rookery's own session tokens only. No token is 401
/// `AuthenticationRequired`; a bad or expired one is 400.
pub fn signed_in_account(
  req: Request,
  ctx: Context,
  next: fn(Account) -> Response,
) -> Response {
  use token <- bearer(req)
  case tokens.check_access(issuer(ctx), token, now()) {
    Ok(did) ->
      case accounts.by_did(ctx.db, did) {
        Ok(account) -> next(account)
        Error(Nil) -> token_error(tokens.InvalidToken)
      }
    Error(error) -> token_error(error)
  }
}

pub fn bearer(req: Request, next: fn(String) -> Response) -> Response {
  case request.get_header(req, "authorization") {
    Ok("Bearer " <> token) | Ok("bearer " <> token) -> next(string.trim(token))
    _ -> xrpc.auth_required("Authorization is required")
  }
}

/// What checking session tokens needs: the signing key and the server's
/// DID.
pub fn issuer(ctx: Context) -> tokens.Issuer {
  tokens.Issuer(
    signer: jwt.signer(ctx.config.secret),
    audience: accounts.server_did(ctx.config),
  )
}

pub fn token_error(error: tokens.Error) -> Response {
  case error {
    tokens.InvalidToken ->
      xrpc.error(400, "InvalidToken", "Token could not be verified")
    tokens.ExpiredToken -> xrpc.error(400, "ExpiredToken", "Token has expired")
    tokens.Revoked -> xrpc.error(400, "ExpiredToken", "Token has been revoked")
    tokens.Database(_) -> {
      wisp.log_error("could not read a session")
      xrpc.error(
        500,
        "InternalServerError",
        "Something went wrong on the server",
      )
    }
  }
}

fn now() -> Int {
  clock.now_micros() / 1_000_000
}
