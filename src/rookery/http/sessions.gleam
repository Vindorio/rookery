//// Signing in and out, and the two email flows (T375):
//// `com.atproto.server.createSession`, `refreshSession`, `getSession`,
//// `deleteSession`, `requestEmailConfirmation`, `confirmEmail`,
//// `requestPasswordReset` and `resetPassword`.
////
//// Tokens come in `Authorization: Bearer <token>`: the access token for
//// reading the session and confirming an email, the refresh token for
//// refreshing and signing out. `getSession` also takes an app's DPoP token
//// (`rookery/http/caller`). Token errors use the reference server's
//// names and statuses: `InvalidToken` and `ExpiredToken`, 400.

import gleam/dynamic/decode
import gleam/http
import gleam/json.{type Json}
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import rookery/accounts.{type Account}
import rookery/clock
import rookery/context.{type Context}
import rookery/did_doc
import rookery/email_codes
import rookery/http/caller
import rookery/oauth/store as oauth_store
import rookery/outbox
import rookery/password
import rookery/rate_limit
import rookery/sessions as tokens
import rookery/writer
import rookery/xrpc
import sqlight
import wisp.{type Request, type Response}

pub fn route(
  req: Request,
  ctx: Context,
  method: String,
) -> Result(Response, Nil) {
  case method {
    "com.atproto.server.createSession" ->
      Ok(only(req, http.Post, fn() { create_session(req, ctx) }))
    "com.atproto.server.refreshSession" ->
      Ok(only(req, http.Post, fn() { refresh_session(req, ctx) }))
    "com.atproto.server.getSession" ->
      Ok(only(req, http.Get, fn() { get_session(req, ctx) }))
    "com.atproto.server.deleteSession" ->
      Ok(only(req, http.Post, fn() { delete_session(req, ctx) }))
    "com.atproto.server.requestEmailConfirmation" ->
      Ok(only(req, http.Post, fn() { request_email_confirmation(req, ctx) }))
    "com.atproto.server.confirmEmail" ->
      Ok(only(req, http.Post, fn() { confirm_email(req, ctx) }))
    "com.atproto.server.requestPasswordReset" ->
      Ok(only(req, http.Post, fn() { request_password_reset(req, ctx) }))
    "com.atproto.server.resetPassword" ->
      Ok(only(req, http.Post, fn() { reset_password(req, ctx) }))
    _ -> Error(Nil)
  }
}

/// The answer to `createAccount`: a new session for the new account.
pub fn signed_in(ctx: Context, account: Account) -> Response {
  use pair <- issue(ctx, account.did)
  xrpc.json(json.object(session_fields(ctx, account, pair)))
}

fn create_session(req: Request, ctx: Context) -> Response {
  use #(identifier, given) <- xrpc.body(req, {
    use identifier <- decode.field("identifier", decode.string)
    use password <- decode.field("password", decode.string)
    decode.success(#(identifier, password))
  })
  use <- limited(req, ctx, rate_limit.SignIn, sign_in_key(ctx, identifier))
  case check_password(ctx, identifier, given) {
    Ok(account) -> {
      use pair <- issue(ctx, account.did)
      xrpc.json(
        json.object([
          #("email", json.string(account.email)),
          #("emailConfirmed", json.bool(account.email_confirmed)),
          #("active", json.bool(True)),
          ..session_fields(ctx, account, pair)
        ]),
      )
    }
    Error(Nil) -> wrong_credentials()
  }
}

/// 429 `RateLimitExceeded` when this attempt is over a limit
/// (`rookery/rate_limit`), for the client's address or for `account`.
pub fn limited(
  req: Request,
  ctx: Context,
  action: rate_limit.Action,
  account: String,
  next: fn() -> Response,
) -> Response {
  case
    rate_limit.hit(
      ctx.limiter,
      action,
      ip: rate_limit.client_ip(req),
      account:,
      now: now(),
    )
  {
    Ok(Nil) -> next()
    Error(wait) -> xrpc.rate_limited(wait)
  }
}

/// Which account a sign-in attempt counts against: the account's DID when
/// `identifier` names one, so its email and its handle share one count.
pub fn sign_in_key(ctx: Context, identifier: String) -> String {
  let found = case string.contains(identifier, "@") {
    True -> accounts.by_email(ctx.db, identifier)
    False -> accounts.by_handle(ctx.db, full_handle(ctx, identifier))
  }
  case found {
    Ok(account) -> account.did
    Error(Nil) -> string.lowercase(string.trim(identifier))
  }
}

/// The account `identifier` (an email address or a handle) names, when
/// `given` is its password. An unknown account takes as long as a wrong
/// password: the password is hashed anyway.
pub fn check_password(
  ctx: Context,
  identifier: String,
  given: String,
) -> Result(Account, Nil) {
  let found = case string.contains(identifier, "@") {
    True -> accounts.by_email(ctx.db, identifier)
    False -> accounts.by_handle(ctx.db, full_handle(ctx, identifier))
  }
  case found {
    Ok(account) ->
      case password.verify(given, account.password_hash) {
        True -> Ok(account)
        False -> Error(Nil)
      }
    Error(Nil) -> {
      let _ = password.hash(given, ctx.password_iterations)
      Error(Nil)
    }
  }
}

fn refresh_session(req: Request, ctx: Context) -> Response {
  use token <- caller.bearer(req)
  let refreshed =
    writer.transaction(ctx.writer, fn(conn) {
      tokens.refresh(conn, caller.issuer(ctx), token, now())
    })
  case refreshed {
    Ok(#(did, pair)) ->
      case accounts.by_did(ctx.db, did) {
        Ok(account) ->
          xrpc.json(
            json.object([
              #("active", json.bool(True)),
              ..session_fields(ctx, account, pair)
            ]),
          )
        Error(Nil) -> caller.token_error(tokens.InvalidToken)
      }
    Error(error) -> caller.token_error(error)
  }
}

/// Takes an app's DPoP token too. An app is not told the email address: no
/// scope rookery grants covers it.
fn get_session(req: Request, ctx: Context) -> Response {
  use who <- caller.authenticate(req, ctx)
  let account = caller.account(who)
  let email = case who {
    caller.Session(_) -> [
      #("email", json.string(account.email)),
      #("emailConfirmed", json.bool(account.email_confirmed)),
    ]
    caller.App(..) -> []
  }
  xrpc.json(
    json.object([
      #("handle", json.string(account.handle)),
      #("did", json.string(account.did)),
      #("didDoc", document(ctx, account)),
      #("active", json.bool(True)),
      ..email
    ]),
  )
}

fn delete_session(req: Request, ctx: Context) -> Response {
  use token <- caller.bearer(req)
  case
    writer.write(ctx.writer, fn(conn) {
      tokens.revoke(conn, caller.issuer(ctx), token, now())
    })
  {
    Ok(_did) -> wisp.ok()
    Error(error) -> caller.token_error(error)
  }
}

fn request_email_confirmation(req: Request, ctx: Context) -> Response {
  use account <- caller.signed_in_account(req, ctx)
  case new_code(ctx, account.did, email_codes.ConfirmEmail) {
    Ok(code) -> {
      send(
        ctx,
        outbox.Email(
          to: account.email,
          subject: "Confirm your email address",
          body: "Your code to confirm this email address for "
            <> account.handle
            <> " is:\n\n    "
            <> code
            <> "\n\nIt works once, for 15 minutes.\n",
        ),
      )
      wisp.ok()
    }
    Error(_) -> server_error("could not store an email code")
  }
}

fn confirm_email(req: Request, ctx: Context) -> Response {
  use account <- caller.signed_in_account(req, ctx)
  use #(email, code) <- xrpc.body(req, {
    use email <- decode.field("email", decode.string)
    use token <- decode.field("token", decode.string)
    decode.success(#(email, token))
  })
  case accounts.normalize_email(email) == account.email {
    False ->
      xrpc.error(400, "InvalidEmail", "This is not the account's email address")
    True ->
      case
        writer.write(ctx.writer, fn(conn) {
          email_codes.take(
            conn,
            email_codes.ConfirmEmail,
            code,
            for: Some(account.did),
            now: now(),
          )
        })
      {
        Ok(_did) ->
          case
            writer.write(ctx.writer, fn(conn) {
              accounts.confirm_email(conn, account.did)
            })
          {
            Ok(Nil) -> wisp.ok()
            Error(_) -> server_error("could not confirm an email address")
          }
        Error(error) -> code_error(error)
      }
  }
}

/// Always 200, so the answer does not tell whether an address has an account.
fn request_password_reset(req: Request, ctx: Context) -> Response {
  use email <- xrpc.body(req, decode.at(["email"], decode.string))
  use <- limited(
    req,
    ctx,
    rate_limit.PasswordReset,
    accounts.normalize_email(email),
  )
  case accounts.by_email(ctx.db, email) {
    Ok(account) ->
      case new_code(ctx, account.did, email_codes.ResetPassword) {
        Ok(code) ->
          send(
            ctx,
            outbox.Email(
              to: account.email,
              subject: "Reset your password",
              body: "Someone asked to reset the password of "
                <> account.handle
                <> ". If it was you, your code is:\n\n    "
                <> code
                <> "\n\nIt works once, for 15 minutes. If it was not you, "
                <> "ignore this email: your password has not changed.\n",
            ),
          )
        Error(_) ->
          wisp.log_error("requestPasswordReset: could not store a code")
      }
    Error(Nil) -> Nil
  }
  wisp.ok()
}

fn reset_password(req: Request, ctx: Context) -> Response {
  use #(code, new_password) <- xrpc.body(req, {
    use token <- decode.field("token", decode.string)
    use password <- decode.field("password", decode.string)
    decode.success(#(token, password))
  })
  case password.is_acceptable(new_password) {
    False -> bad_password()
    True ->
      case
        writer.write(ctx.writer, fn(conn) {
          email_codes.take(
            conn,
            email_codes.ResetPassword,
            code,
            for: None,
            now: now(),
          )
        })
      {
        Ok(did) -> {
          let hash = password.hash(new_password, ctx.password_iterations)
          let changed = {
            use conn <- writer.transaction(ctx.writer)
            use _ <- result.try(accounts.set_password(conn, did, hash))
            use _ <- result.try(tokens.revoke_all(conn, did))
            // Apps signed in with the old password are signed out too.
            oauth_store.revoke_all(conn, did)
          }
          case changed {
            Ok(Nil) -> wisp.ok()
            Error(_) -> server_error("could not change a password")
          }
        }
        Error(error) -> code_error(error)
      }
  }
}

// --- helpers -----------------------------------------------------------------

fn session_fields(
  ctx: Context,
  account: Account,
  pair: tokens.Tokens,
) -> List(#(String, Json)) {
  [
    #("accessJwt", json.string(pair.access)),
    #("refreshJwt", json.string(pair.refresh)),
    #("handle", json.string(account.handle)),
    #("did", json.string(account.did)),
    #("didDoc", document(ctx, account)),
  ]
}

fn document(ctx: Context, account: Account) -> Json {
  did_doc.for_account(
    did: account.did,
    handle: account.handle,
    signing_key: account.signing_key,
    endpoint: ctx.config.public_url,
  )
}

fn issue(
  ctx: Context,
  did: String,
  next: fn(tokens.Tokens) -> Response,
) -> Response {
  case
    writer.write(ctx.writer, fn(conn) {
      tokens.issue(conn, caller.issuer(ctx), did, now())
    })
  {
    Ok(pair) -> next(pair)
    Error(_) -> server_error("could not store a session")
  }
}

/// A new email code. Asking again replaces the old code, in one step.
fn new_code(
  ctx: Context,
  did: String,
  purpose: email_codes.Purpose,
) -> Result(String, sqlight.Error) {
  use conn <- writer.transaction(ctx.writer)
  email_codes.new(conn, did, purpose, now())
}

/// A full handle from what someone typed: `acme` means `acme<domain>`.
pub fn full_handle(ctx: Context, identifier: String) -> String {
  case string.contains(identifier, ".") {
    True -> identifier
    False -> string.trim(identifier) <> ctx.config.handle_domain
  }
}

fn send(ctx: Context, email: outbox.Email) -> Nil {
  case ctx.send_email(email) {
    Ok(Nil) -> Nil
    Error(message) -> wisp.log_error("email not sent: " <> message)
  }
}

/// One message for an unknown account and a wrong password.
fn wrong_credentials() -> Response {
  xrpc.auth_required("Invalid identifier or password")
}

fn bad_password() -> Response {
  xrpc.error(
    400,
    "InvalidPassword",
    "A password must be 8 to 256 characters long",
  )
}

fn code_error(error: email_codes.Error) -> Response {
  case error {
    email_codes.WrongCode -> xrpc.error(400, "InvalidToken", "Token is invalid")
    email_codes.ExpiredCode ->
      xrpc.error(400, "ExpiredToken", "Token is expired")
  }
}

fn server_error(message: String) -> Response {
  wisp.log_error(message)
  xrpc.error(500, "InternalServerError", "Something went wrong on the server")
}

fn now() -> Int {
  clock.now_micros() / 1_000_000
}

fn only(req: Request, method: http.Method, next: fn() -> Response) -> Response {
  case req.method == method {
    True -> next()
    False ->
      xrpc.method_not_allowed(http.method_to_string(method) |> string.uppercase)
  }
}
