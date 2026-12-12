//// Accounts, identity and sessions (T375): `com.atproto.server.*`,
//// `com.atproto.identity.*` and `/.well-known/atproto-did`, plus the
//// stand-in PLC directory at `/plc/<did>` when no real one is set.
////
//// The router offers every request here first. Answer `Ok(response)` for
//// the paths this module owns and `Error(Nil)` for everything else. Session
//// and email endpoints are in `rookery/http/sessions`.

import gleam/dynamic/decode
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/json
import gleam/result
import gleam/string
import rookery/accounts
import rookery/clock
import rookery/config
import rookery/context.{type Context}
import rookery/did_doc
import rookery/handle
import rookery/http/sessions
import rookery/plc
import rookery/plc_standin
import rookery/rate_limit
import rookery/writer
import rookery/xrpc
import wisp.{type Request, type Response}

pub fn route(
  req: Request,
  segments: List(String),
  ctx: Context,
) -> Result(Response, Nil) {
  case segments {
    [".well-known", "atproto-did"] -> Ok(atproto_did(req, ctx))
    ["plc", did] ->
      case ctx.config.plc {
        config.StandIn -> Ok(standin(req, ctx, did))
        config.Directory(_) -> Error(Nil)
      }
    ["xrpc", method] -> xrpc_method(req, ctx, method)
    _ -> Error(Nil)
  }
}

fn xrpc_method(
  req: Request,
  ctx: Context,
  method: String,
) -> Result(Response, Nil) {
  case method {
    "com.atproto.server.describeServer" ->
      Ok(xrpc_only(req, http.Get, fn() { describe_server(ctx) }))
    "com.atproto.identity.resolveHandle" ->
      Ok(xrpc_only(req, http.Get, fn() { resolve_handle(req, ctx) }))
    "com.atproto.server.createAccount" ->
      Ok(xrpc_only(req, http.Post, fn() { create_account(req, ctx) }))
    _ -> sessions.route(req, ctx, method)
  }
}

/// `GET /.well-known/atproto-did` on a handle's own host: its DID, as text.
fn atproto_did(req: Request, ctx: Context) -> Response {
  let host =
    request.get_header(req, "host")
    |> result.unwrap(req.host)
  let host = case string.split_once(host, ":") {
    Ok(#(name, _port)) -> name
    Error(Nil) -> host
  }
  case accounts.by_handle(ctx.db, host) {
    Ok(account) -> text(200, account.did)
    Error(Nil) -> text(404, "No account has this handle")
  }
}

fn describe_server(ctx: Context) -> Response {
  xrpc.json(
    json.object([
      #("did", json.string(accounts.server_did(ctx.config))),
      #(
        "availableUserDomains",
        json.array([ctx.config.handle_domain], json.string),
      ),
      #("inviteCodeRequired", json.bool(False)),
      #("phoneVerificationRequired", json.bool(False)),
      #("links", json.object([])),
      #("contact", json.object([])),
    ]),
  )
}

/// Local handles only: rookery looks nothing up in DNS or elsewhere.
fn resolve_handle(req: Request, ctx: Context) -> Response {
  use handle <- xrpc.param(req, "handle")
  case accounts.by_handle(ctx.db, handle) {
    Ok(account) -> xrpc.json(json.object([#("did", json.string(account.did))]))
    Error(Nil) -> xrpc.invalid("Unable to resolve handle")
  }
}

fn create_account(req: Request, ctx: Context) -> Response {
  use new <- xrpc.body(req, {
    use email <- decode.field("email", decode.string)
    use handle <- decode.field("handle", decode.string)
    use password <- decode.field("password", decode.string)
    decode.success(accounts.NewAccount(email:, handle:, password:))
  })
  use <- sessions.limited(
    req,
    ctx,
    rate_limit.CreateAccount,
    accounts.normalize_email(new.email),
  )
  case accounts.create(ctx, new, clock.now_micros()) {
    Ok(account) -> sessions.signed_in(ctx, account)
    Error(error) -> create_error(error)
  }
}

fn create_error(error: accounts.CreateError) -> Response {
  case error {
    accounts.BadHandle(handle.InvalidHandle(message)) ->
      xrpc.error(400, "InvalidHandle", message)
    accounts.BadHandle(handle.UnsupportedDomain) ->
      xrpc.error(
        400,
        "UnsupportedDomain",
        "Handles on this server end with its handle domain",
      )
    accounts.BadHandle(handle.Reserved) ->
      xrpc.error(400, "HandleNotAvailable", "This handle is reserved")
    accounts.HandleTaken ->
      xrpc.error(400, "HandleNotAvailable", "This handle is already taken")
    accounts.BadEmail -> xrpc.invalid("This email address is not valid")
    accounts.EmailTaken -> xrpc.invalid("This email address is already in use")
    accounts.BadPassword ->
      xrpc.error(
        400,
        "InvalidPassword",
        "A password must be 8 to 256 characters long",
      )
    accounts.PlcRefused(message) -> {
      wisp.log_warning("createAccount: PLC directory: " <> message)
      xrpc.error(500, "InternalServerError", "The identity could not be made")
    }
    accounts.Failed(message) -> {
      wisp.log_error("createAccount: " <> message)
      xrpc.error(500, "InternalServerError", "The account could not be made")
    }
  }
}

/// The stand-in PLC directory: `POST` stores a genesis operation, `GET`
/// answers the DID document.
fn standin(req: Request, ctx: Context, did: String) -> Response {
  case req.method {
    http.Get ->
      case plc_standin.find(ctx.db, did) {
        Ok(operation) ->
          wisp.json_response(
            json.to_string(did_doc.from_operation(did, operation)),
            200,
          )
          |> response.set_header("content-type", "application/did+ld+json")
        Error(Nil) -> plc_error(404, "DID not registered: " <> did)
      }
    http.Post -> {
      use data <- wisp.require_json(req)
      case decode.run(data, plc.decoder()) {
        Error(_) -> plc_error(400, "Not a valid operation")
        Ok(operation) ->
          case
            writer.write(ctx.writer, fn(conn) {
              plc_standin.store(conn, did, operation)
            })
          {
            Ok(Nil) -> wisp.ok()
            Error(plc_standin.Invalid(message)) -> plc_error(400, message)
            Error(plc_standin.Exists) ->
              plc_error(409, "This DID already has an operation")
            Error(plc_standin.Database(_)) ->
              plc_error(500, "The operation could not be stored")
          }
      }
    }
    _ -> wisp.method_not_allowed([http.Get, http.Post])
  }
}

/// The directory answers errors as `{"message": "..."}`.
fn plc_error(status: Int, message: String) -> Response {
  json.object([#("message", json.string(message))])
  |> json.to_string
  |> wisp.json_response(status)
}

fn text(status: Int, body: String) -> Response {
  wisp.response(status)
  |> response.set_header("content-type", "text/plain; charset=utf-8")
  |> wisp.string_body(body)
}

/// Answers 405 unless the request uses `method`.
fn xrpc_only(
  req: Request,
  method: http.Method,
  next: fn() -> Response,
) -> Response {
  case req.method == method {
    True -> next()
    False ->
      xrpc.method_not_allowed(http.method_to_string(method) |> string.uppercase)
  }
}
