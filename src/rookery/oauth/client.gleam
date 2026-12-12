//// The apps that may ask people to sign in: OAuth clients, as atproto
//// defines them (https://atproto.com/specs/oauth#clients).
////
//// A client has no account here. Its `client_id` is either
////
//// - an `https://` URL where its metadata document is served, fetched when
////   it asks for a sign-in, or
//// - the loopback form `http://localhost?redirect_uri=...&scope=...`, a
////   development app on someone's own computer, whose metadata is read from
////   the `client_id` itself.
////
//// Only public clients (`token_endpoint_auth_method: "none"`) are taken.
//// The checks follow the reference implementation's
//// `packages/oauth/oauth-provider/src/client/client-manager.ts` and
//// `packages/oauth/oauth-types/src/oauth-client-id-loopback.ts`.
////
//// Fetching a document goes through a guard: `https` only, a host that
//// resolves to public internet addresses only (the idea of Vindor's
//// `identity.allowed`), 64 KiB at most, five seconds at most, no redirects,
//// status 200 and a JSON content type.

import gleam/bit_array
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri.{type Uri}

pub type Client {
  Client(
    id: String,
    redirect_uris: List(String),
    /// The scopes it declares: it may ask for these and no others.
    scope: List(String),
    /// A development app on someone's own computer.
    loopback: Bool,
  )
}

/// Where a metadata document may be fetched from.
pub type FetchPolicy {
  /// `https` and public internet addresses only: what the server uses.
  PublicOnly
  /// Also `http` and this machine's own addresses. Tests only.
  LocalAllowed
}

/// The most a metadata document may weigh.
pub const max_document = 65_536

/// How long a fetch may take, in milliseconds.
pub const fetch_timeout = 5000

pub const loopback_origin = "http://localhost"

/// The client a `client_id` names, with its metadata. The error is safe to
/// show to the app's developer.
pub fn find(client_id: String, policy: FetchPolicy) -> Result(Client, String) {
  case string.starts_with(client_id, loopback_origin) {
    True -> loopback(client_id)
    False -> {
      use url <- result.try(check_url(client_id, policy))
      use body <- result.try(fetch(url, policy))
      from_document(client_id, body)
    }
  }
}

// --- loopback clients ----------------------------------------------------------

/// The virtual metadata of a loopback `client_id`: `http://localhost`, an
/// optional `/`, then optional `redirect_uri` (any number) and `scope` (one)
/// parameters. No port, path or fragment.
pub fn loopback(client_id: String) -> Result(Client, String) {
  use rest <- result.try(case client_id {
    "http://localhost/" <> rest | "http://localhost" <> rest -> Ok(rest)
    _ -> Error("Not a loopback client_id")
  })
  use <- refuse(string.contains(rest, "#"), "A client_id has no fragment")
  use query <- result.try(case rest {
    "" -> Ok("")
    "?" <> query -> Ok(query)
    _ -> Error("A loopback client_id has no port or path")
  })
  use params <- result.try(
    uri.parse_query(query)
    |> result.replace_error("The client_id's query is not valid"),
  )
  use scope <- result.try(
    case list.filter(params, fn(pair) { pair.0 == "scope" }) {
      [] -> Ok("atproto")
      [#(_, scope)] -> Ok(scope)
      _ -> Error("A loopback client_id has one scope parameter at most")
    },
  )
  let given =
    list.filter_map(params, fn(pair) {
      case pair {
        #("redirect_uri", value) -> Ok(value)
        _ -> Error(Nil)
      }
    })
  use redirect_uris <- result.try(case given {
    [] -> Ok(["http://127.0.0.1/", "http://[::1]/"])
    uris ->
      list.try_map(uris, fn(uri) {
        case is_loopback_redirect(uri) {
          True -> Ok(uri)
          False ->
            Error(
              "A loopback client's redirect_uri is http://127.0.0.1 or http://[::1]",
            )
        }
      })
  })
  use scope <- result.try(check_scope(scope))
  Ok(Client(id: client_id, redirect_uris:, scope:, loopback: True))
}

fn is_loopback_redirect(text: String) -> Bool {
  case uri.parse(text) {
    Ok(parsed) ->
      parsed.scheme == Some("http")
      && is_loopback_host(parsed.host)
      && parsed.userinfo == None
      && parsed.fragment == None
    Error(Nil) -> False
  }
}

fn is_loopback_host(host: Option(String)) -> Bool {
  case host {
    Some("127.0.0.1") | Some("[::1]") | Some("::1") -> True
    _ -> False
  }
}

// --- clients with a metadata document ---------------------------------------

/// The checks on an `https` `client_id` before anything is fetched. With
/// `LocalAllowed`, `http` passes too.
pub fn check_url(
  client_id: String,
  policy: FetchPolicy,
) -> Result(Uri, String) {
  use url <- result.try(
    uri.parse(client_id) |> result.replace_error("The client_id is not a URL"),
  )
  let scheme_ok = case url.scheme, policy {
    Some("https"), _ -> True
    Some("http"), LocalAllowed -> True
    _, _ -> False
  }
  use <- refuse(!scheme_ok, "A client_id is an https URL")
  use <- refuse(url.userinfo != None, "A client_id has no user name")
  use <- refuse(url.fragment != None, "A client_id has no fragment")
  use host <- result.try(option.to_result(url.host, "A client_id has a host"))
  let named =
    policy == LocalAllowed || string.contains(host, ".") && !is_address(host)
  use <- refuse(!named, "A client_id's host is a domain name")
  Ok(url)
}

/// Fetches a metadata document through the guard.
pub fn fetch(url: Uri, policy: FetchPolicy) -> Result(String, String) {
  let assert Some(host) = url.host
  let scheme = case url.scheme {
    Some("http") -> Http
    _ -> Https
  }
  let port =
    option.unwrap(url.port, case scheme {
      Http -> 80
      Https -> 443
    })
  let path = case url.path, url.query {
    "", None -> "/"
    "", Some(query) -> "/?" <> query
    path, None -> path
    path, Some(query) -> path <> "?" <> query
  }
  let host = case host {
    "[" <> rest -> string.drop_end(rest, 1)
    _ -> host
  }
  case
    ffi_fetch(
      scheme,
      host,
      port,
      path,
      policy == LocalAllowed,
      max_document,
      fetch_timeout,
    )
  {
    Error(reason) ->
      Error("The client metadata could not be fetched: " <> reason)
    Ok(#(status, _, _)) if status != 200 ->
      Error("The client metadata answered with a status other than 200")
    Ok(#(_, headers, body)) -> {
      let json_type = case list.key_find(headers, "content-type") {
        Ok(kind) ->
          string.starts_with(string.lowercase(kind), "application/json")
        Error(Nil) -> False
      }
      use <- refuse(!json_type, "The client metadata is not application/json")
      bit_array.to_string(body)
      |> result.replace_error("The client metadata is not UTF-8")
    }
  }
}

type Metadata {
  Metadata(
    client_id: String,
    redirect_uris: List(String),
    scope: Option(String),
    grant_types: List(String),
    response_types: List(String),
    token_endpoint_auth_method: Option(String),
    application_type: String,
    dpop_bound_access_tokens: Bool,
    client_uri: Option(String),
  )
}

fn metadata_decoder() -> decode.Decoder(Metadata) {
  use client_id <- decode.field("client_id", decode.string)
  use redirect_uris <- decode.field("redirect_uris", decode.list(decode.string))
  use scope <- optional_string("scope")
  use grant_types <- decode.optional_field(
    "grant_types",
    ["authorization_code"],
    decode.list(decode.string),
  )
  use response_types <- decode.optional_field(
    "response_types",
    ["code"],
    decode.list(decode.string),
  )
  use token_endpoint_auth_method <- optional_string(
    "token_endpoint_auth_method",
  )
  use application_type <- decode.optional_field(
    "application_type",
    "web",
    decode.string,
  )
  use dpop_bound_access_tokens <- decode.optional_field(
    "dpop_bound_access_tokens",
    False,
    decode.bool,
  )
  use client_uri <- optional_string("client_uri")
  decode.success(Metadata(
    client_id:,
    redirect_uris:,
    scope:,
    grant_types:,
    response_types:,
    token_endpoint_auth_method:,
    application_type:,
    dpop_bound_access_tokens:,
    client_uri:,
  ))
}

fn optional_string(
  name: String,
  next: fn(Option(String)) -> decode.Decoder(a),
) -> decode.Decoder(a) {
  decode.optional_field(name, None, decode.optional(decode.string), next)
}

/// A client from the metadata document fetched from `client_id`.
pub fn from_document(
  client_id: String,
  body: String,
) -> Result(Client, String) {
  use metadata <- result.try(
    json.parse(body, metadata_decoder())
    |> result.replace_error("The client metadata is not a valid document"),
  )
  use <- refuse(
    metadata.client_id != client_id,
    "The client metadata's client_id is not the URL it was fetched from",
  )
  use <- refuse(
    !metadata.dpop_bound_access_tokens,
    "The client metadata must set dpop_bound_access_tokens to true",
  )
  use <- refuse(
    !list.contains(metadata.grant_types, "authorization_code"),
    "The client metadata's grant_types must include authorization_code",
  )
  use <- refuse(
    !list.contains(metadata.response_types, "code"),
    "The client metadata's response_types must include code",
  )
  use _ <- result.try(case metadata.token_endpoint_auth_method {
    Some("none") -> Ok(Nil)
    Some("private_key_jwt") ->
      Error("Clients that authenticate with private_key_jwt are not supported")
    Some(other) ->
      Error("Unsupported token_endpoint_auth_method \"" <> other <> "\"")
    None -> Error("The client metadata must set token_endpoint_auth_method")
  })
  use native <- result.try(case metadata.application_type {
    "web" -> Ok(False)
    "native" -> Ok(True)
    _ -> Error("application_type is web or native")
  })
  use <- refuse(
    metadata.redirect_uris == [],
    "The client metadata needs at least one redirect URI",
  )
  use client_url <- result.try(
    uri.parse(client_id) |> result.replace_error("The client_id is not a URL"),
  )
  use _ <- result.try(
    list.try_map(metadata.redirect_uris, check_redirect(_, client_url, native)),
  )
  use _ <- result.try(case metadata.client_uri {
    None -> Ok(Nil)
    Some(text) ->
      case uri.parse(text) {
        Ok(parsed)
          if parsed.scheme == client_url.scheme
          && parsed.host == client_url.host
          && parsed.port == client_url.port
        -> Ok(Nil)
        _ -> Error("client_uri must have the same origin as the client_id")
      }
  })
  use scope <- result.try(check_scope(option.unwrap(metadata.scope, "")))
  Ok(Client(
    id: client_id,
    redirect_uris: metadata.redirect_uris,
    scope:,
    loopback: False,
  ))
}

/// One redirect URI of a metadata document, as the reference checks it.
fn check_redirect(
  text: String,
  client_url: Uri,
  native: Bool,
) -> Result(Nil, String) {
  use url <- result.try(
    uri.parse(text)
    |> result.replace_error("A redirect URI is not a URL: " <> text),
  )
  use <- refuse(url.userinfo != None, "A redirect URI has no user name")
  use <- refuse(url.fragment != None, "A redirect URI has no fragment")
  case url.scheme, url.host {
    _, Some("localhost") ->
      Error("Redirect URIs use 127.0.0.1 or [::1], not localhost")
    Some("http"), host ->
      case is_loopback_host(host) && native {
        True -> Ok(Nil)
        False -> Error("Only a native app's loopback redirect URI may use http")
      }
    Some("https"), Some(host) ->
      case is_local_name(host) {
        True -> Error("A redirect URI's host must not be a local name")
        False -> Ok(Nil)
      }
    Some(scheme), _ ->
      case string.contains(scheme, ".") && native {
        False -> Error("Unsupported redirect URI scheme \"" <> scheme <> "\"")
        True ->
          case Some(reverse_domain(scheme)) == client_url.host {
            True -> Ok(Nil)
            False ->
              Error(
                "A custom redirect scheme must be the client_id's host, reversed",
              )
          }
      }
    _, _ -> Error("A redirect URI has a scheme and a host")
  }
}

/// An IP address written as a host: digits and dots, or anything with `:`.
fn is_address(host: String) -> Bool {
  string.contains(host, ":")
  || string.starts_with(host, "[")
  || list.all(string.to_graphemes(host), fn(c) {
    string.contains("0123456789.", c)
  })
}

fn is_local_name(host: String) -> Bool {
  host == "localhost"
  || string.ends_with(host, ".localhost")
  || string.ends_with(host, ".local")
  || string.ends_with(host, ".internal")
  || !string.contains(host, ".")
}

fn reverse_domain(text: String) -> String {
  text |> string.split(".") |> list.reverse |> string.join(".")
}

/// A declared scope: one or more names, `atproto` among them, none twice.
fn check_scope(scope: String) -> Result(List(String), String) {
  let names = scope |> string.split(" ") |> list.filter(fn(s) { s != "" })
  use <- refuse(
    !list.contains(names, "atproto"),
    "The client's scope must include atproto",
  )
  use <- refuse(
    list.length(list.unique(names)) != list.length(names),
    "The client's scope names a scope twice",
  )
  Ok(names)
}

// --- redirect URIs -------------------------------------------------------------

/// Whether `redirect_uri` is one the client declared. Loopback addresses
/// match on any port (RFC 8252, section 7.3); everything else must match
/// exactly.
pub fn allows_redirect(client: Client, redirect_uri: String) -> Bool {
  list.any(client.redirect_uris, fn(declared) {
    declared == redirect_uri || same_loopback(declared, redirect_uri)
  })
}

fn same_loopback(declared: String, given: String) -> Bool {
  case uri.parse(declared), uri.parse(given) {
    Ok(a), Ok(b) ->
      a.scheme == Some("http")
      && is_loopback_host(a.host)
      && b.scheme == a.scheme
      && b.host == a.host
      && b.userinfo == None
      && b.fragment == None
      && path_or_root(a) == path_or_root(b)
      && a.query == b.query
    _, _ -> False
  }
}

fn path_or_root(url: Uri) -> String {
  case url.path {
    "" -> "/"
    path -> path
  }
}

/// Whether a host name resolves, and only to public internet addresses.
pub fn is_public_host(host: String) -> Bool {
  ffi_public_host(host)
}

fn refuse(
  condition: Bool,
  message: String,
  next: fn() -> Result(a, String),
) -> Result(a, String) {
  case condition {
    True -> Error(message)
    False -> next()
  }
}

type Scheme {
  Http
  Https
}

@external(erlang, "rookery_oauth_ffi", "public_host")
fn ffi_public_host(host: String) -> Bool

@external(erlang, "rookery_oauth_ffi", "fetch")
fn ffi_fetch(
  scheme: Scheme,
  host: String,
  port: Int,
  path: String,
  allow_private: Bool,
  max_bytes: Int,
  timeout: Int,
) -> Result(#(Int, List(#(String, String)), BitArray), String)
