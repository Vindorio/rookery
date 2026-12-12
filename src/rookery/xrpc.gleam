//// XRPC: how every `/xrpc/<method>` endpoint answers.
////
//// Errors use the standard body `{"error": "Name", "message": "..."}`.
//// Handlers chain the helpers with `use`:
////
////     use did <- xrpc.param(req, "repo")
////     use limit <- xrpc.int_param(req, "limit", default: 50, min: 1, max: 100)
////     xrpc.json(json.object([...]))

import gleam/dynamic/decode.{type Decoder}
import gleam/http/response
import gleam/int
import gleam/json.{type Json}
import gleam/list
import gleam/result
import wisp.{type Request, type Response}

pub fn json(body: Json) -> Response {
  wisp.json_response(json.to_string(body), 200)
}

pub fn error(status: Int, name: String, message: String) -> Response {
  json.object([
    #("error", json.string(name)),
    #("message", json.string(message)),
  ])
  |> json.to_string
  |> wisp.json_response(status)
}

/// 400 InvalidRequest: the generic "your request is wrong".
pub fn invalid(message: String) -> Response {
  error(400, "InvalidRequest", message)
}

/// 401: no valid credentials, or the wrong kind.
pub fn auth_required(message: String) -> Response {
  error(401, "AuthenticationRequired", message)
}

/// 429 `RateLimitExceeded`, with how many seconds to wait.
pub fn rate_limited(wait: Int) -> Response {
  error(429, "RateLimitExceeded", "Too many attempts. Try again later.")
  |> response.set_header("retry-after", int.to_string(wait))
}

pub fn not_implemented(method: String) -> Response {
  error(501, "MethodNotImplemented", "Method not implemented: " <> method)
}

pub fn method_not_allowed(expected: String) -> Response {
  error(405, "InvalidRequest", "This method only accepts " <> expected)
}

/// A required query parameter.
pub fn param(
  req: Request,
  name: String,
  next: fn(String) -> Response,
) -> Response {
  case optional(req, name) {
    Ok(value) -> next(value)
    Error(Nil) -> invalid("Missing parameter: " <> name)
  }
}

pub fn optional(req: Request, name: String) -> Result(String, Nil) {
  list.key_find(wisp.get_query(req), name)
  |> result.try(fn(value) {
    case value {
      "" -> Error(Nil)
      _ -> Ok(value)
    }
  })
}

/// An integer query parameter, with a default and bounds. Out of bounds is
/// an error, as in the reference server.
pub fn int_param(
  req: Request,
  name: String,
  default default: Int,
  min min: Int,
  max max: Int,
  next next: fn(Int) -> Response,
) -> Response {
  case optional(req, name) {
    Error(Nil) -> next(default)
    Ok(text) ->
      case int.parse(text) {
        Ok(n) if n >= min && n <= max -> next(n)
        _ ->
          invalid(
            name
            <> " must be a whole number from "
            <> int.to_string(min)
            <> " to "
            <> int.to_string(max),
          )
      }
  }
}

/// A JSON body decoded with `decoder`. Bad JSON or the wrong shape is 400.
pub fn body(
  req: Request,
  decoder: Decoder(a),
  next: fn(a) -> Response,
) -> Response {
  use data <- wisp.require_json(req)
  case decode.run(data, decoder) {
    Ok(value) -> next(value)
    Error(_) -> invalid("The request body does not have the expected fields")
  }
}
