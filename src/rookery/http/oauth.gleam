//// Sign-in for apps (T377): the OAuth authorization server, as atproto
//// profiles it (https://atproto.com/specs/oauth).
////
//// - `GET /.well-known/oauth-protected-resource`: this server, as a
////   resource server, names its authorization server (itself).
//// - `GET /.well-known/oauth-authorization-server`: the endpoints and what
////   they support.
////
//// The metadata endpoints allow any origin (CORS), as the spec asks.

import gleam/http
import gleam/http/response
import gleam/json
import rookery/context.{type Context}
import wisp.{type Request, type Response}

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

// --- helpers -----------------------------------------------------------------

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
