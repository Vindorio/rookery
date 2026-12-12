//// Sign-in for apps, step 1: the metadata documents, and the apps (OAuth
//// clients) rookery takes, with the guarded fetch of their metadata.

import client as rookery_client
import gleam/bytes_tree
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http/request
import gleam/http/response
import gleam/int
import gleam/json
import gleam/list
import gleam/result
import gleam/string
import gleam/uri
import mist
import rookery/oauth/client.{type Client}
import support
import wisp/simulate

const vindor_scope =
  "atproto repo:io.vindor.teaming.profile repo:io.vindor.teaming.lookingFor repo:io.vindor.teaming.interest repo:io.vindor.teaming.team repo:io.vindor.teaming.membership"

// --- metadata documents --------------------------------------------------------

pub fn authorization_server_metadata_test() {
  let ctx = support.context()
  let response =
    rookery_client.get(ctx, "/.well-known/oauth-authorization-server")
  assert response.status == 200
  assert response.get_header(response, "access-control-allow-origin") == Ok("*")
  let body = simulate.read_body(response)
  let text = fn(name) {
    let assert Ok(value) = json.parse(body, decode.at([name], decode.string))
    value
  }
  let strings = fn(name) {
    let assert Ok(value) =
      json.parse(body, decode.at([name], decode.list(decode.string)))
    value
  }
  let flag = fn(name) {
    let assert Ok(value) = json.parse(body, decode.at([name], decode.bool))
    value
  }
  let url = ctx.config.public_url
  assert text("issuer") == url
  assert text("authorization_endpoint") == url <> "/oauth/authorize"
  assert text("token_endpoint") == url <> "/oauth/token"
  assert text("pushed_authorization_request_endpoint") == url <> "/oauth/par"
  assert text("revocation_endpoint") == url <> "/oauth/revoke"
  assert flag("require_pushed_authorization_requests")
  assert flag("authorization_response_iss_parameter_supported")
  assert flag("client_id_metadata_document_supported")
  assert strings("dpop_signing_alg_values_supported") == ["ES256"]
  assert strings("code_challenge_methods_supported") == ["S256"]
  assert strings("token_endpoint_auth_methods_supported")
    == ["none", "private_key_jwt"]
  assert list.contains(strings("scopes_supported"), "atproto")
  assert list.contains(strings("grant_types_supported"), "refresh_token")
  assert !list.contains(
    strings("token_endpoint_auth_signing_alg_values_supported"),
    "none",
  )
}

pub fn protected_resource_metadata_test() {
  let ctx = support.context()
  let response =
    rookery_client.get(ctx, "/.well-known/oauth-protected-resource")
  assert response.status == 200
  let assert Ok(servers) =
    json.parse(
      simulate.read_body(response),
      decode.at(["authorization_servers"], decode.list(decode.string)),
    )
  assert servers == [ctx.config.public_url]
}

// --- loopback clients ----------------------------------------------------------

/// Vindor's development client_id, built as Vindor's `oauth.config` builds it.
fn vindor_loopback(port: Int) -> String {
  "http://localhost?"
  <> uri.query_to_string([
    #("redirect_uri", "http://127.0.0.1:" <> int.to_string(port) <> "/callback"),
    #("scope", vindor_scope),
  ])
}

pub fn vindor_loopback_client_test() {
  let assert Ok(found) = client.loopback(vindor_loopback(8000))
  assert found.loopback
  assert found.redirect_uris == ["http://127.0.0.1:8000/callback"]
  assert found.scope == string.split(vindor_scope, " ")
  // Loopback redirects match on any port, and on nothing else.
  assert client.allows_redirect(found, "http://127.0.0.1:8000/callback")
  assert client.allows_redirect(found, "http://127.0.0.1:9999/callback")
  assert !client.allows_redirect(found, "http://127.0.0.1:8000/other")
  assert !client.allows_redirect(found, "http://[::1]:8000/callback")
  assert !client.allows_redirect(found, "https://127.0.0.1:8000/callback")
}

pub fn loopback_defaults_test() {
  let assert Ok(found) = client.loopback("http://localhost")
  assert found.scope == ["atproto"]
  assert found.redirect_uris == ["http://127.0.0.1/", "http://[::1]/"]
  assert client.allows_redirect(found, "http://127.0.0.1:4321/")
  let assert Ok(_) = client.loopback("http://localhost/")
}

pub fn loopback_refusals_test() {
  // A port, a path, a fragment, a localhost redirect, two scopes, no atproto.
  let assert Error(_) = client.loopback("http://localhost:8080")
  let assert Error(_) = client.loopback("http://localhost/app")
  let assert Error(_) = client.loopback("http://localhost#x")
  let assert Error(_) =
    client.loopback("http://localhost?redirect_uri=http%3A%2F%2Flocalhost%2F")
  let assert Error(_) =
    client.loopback(
      "http://localhost?redirect_uri=https%3A%2F%2Fexample.com%2F",
    )
  let assert Error(_) = client.loopback("http://localhost?scope=a&scope=b")
  let assert Error(_) = client.loopback("http://localhost?scope=transition")
}

// --- metadata documents of clients ---------------------------------------------

const app = "https://app.example.com/oauth/client-metadata.json"

/// Vindor's production client metadata, as `oauth.client_metadata` writes it.
fn vindor_document(changes: List(#(String, json.Json))) -> String {
  let fields = [
    #("client_id", json.string(app)),
    #("client_name", json.string("Vindor")),
    #("client_uri", json.string("https://app.example.com")),
    #(
      "redirect_uris",
      json.array(["https://app.example.com/oauth/callback"], json.string),
    ),
    #("scope", json.string(vindor_scope)),
    #(
      "grant_types",
      json.array(["authorization_code", "refresh_token"], json.string),
    ),
    #("response_types", json.array(["code"], json.string)),
    #("token_endpoint_auth_method", json.string("none")),
    #("application_type", json.string("web")),
    #("dpop_bound_access_tokens", json.bool(True)),
  ]
  let fields =
    list.fold(changes, fields, fn(fields, change) {
      [change, ..list.filter(fields, fn(field) { field.0 != change.0 })]
    })
  json.to_string(json.object(fields))
}

pub fn vindor_document_test() {
  let assert Ok(found) = client.from_document(app, vindor_document([]))
  assert !found.loopback
  assert client.allows_redirect(found, "https://app.example.com/oauth/callback")
  assert !client.allows_redirect(
    found,
    "https://app.example.com:8443/oauth/callback",
  )
  assert !client.allows_redirect(found, "https://app.example.com/oauth/other")
}

pub fn document_refusals_test() {
  let refused = fn(changes) {
    result.is_error(client.from_document(app, vindor_document(changes)))
  }
  assert refused([#("client_id", json.string("https://other.example.com/m"))])
  assert refused([#("dpop_bound_access_tokens", json.bool(False))])
  assert refused([
    #("token_endpoint_auth_method", json.string("private_key_jwt")),
  ])
  assert refused([
    #("token_endpoint_auth_method", json.string("client_secret_basic")),
  ])
  assert refused([#("scope", json.string("repo:io.vindor.teaming.profile"))])
  assert refused([#("redirect_uris", json.array([], json.string))])
  assert refused([
    #("redirect_uris", json.array(["http://app.example.com/cb"], json.string)),
  ])
  assert refused([
    #("redirect_uris", json.array(["http://127.0.0.1/cb"], json.string)),
  ])
  assert refused([
    #("redirect_uris", json.array(["https://localhost/cb"], json.string)),
  ])
  assert refused([#("client_uri", json.string("https://elsewhere.example.com"))])
  assert refused([#("grant_types", json.array(["implicit"], json.string))])
  let assert Error(_) = client.from_document(app, "not json")
}

pub fn native_documents_test() {
  let native = fn(redirect) {
    client.from_document(
      app,
      vindor_document([
        #("application_type", json.string("native")),
        #("client_uri", json.null()),
        #("redirect_uris", json.array([redirect], json.string)),
      ]),
    )
  }
  let assert Ok(_) = native("http://127.0.0.1/callback")
  let assert Ok(_) = native("com.example.app:/callback")
  let assert Error(_) = native("com.other.app:/callback")
}

// --- the guard -----------------------------------------------------------------

pub fn guard_test() {
  // Plain http, an IP address, user names and fragments are refused before
  // anything is fetched; so are private and loopback addresses.
  let assert Error(_) =
    client.check_url("http://app.example.com/m.json", client.PublicOnly)
  let assert Error(_) =
    client.check_url("https://127.0.0.1/m.json", client.PublicOnly)
  let assert Error(_) =
    client.check_url("https://user@app.example.com/m.json", client.PublicOnly)
  let assert Error(_) =
    client.check_url("https://app.example.com/m.json#x", client.PublicOnly)
  let assert Ok(_) = client.check_url(app, client.PublicOnly)
  assert !client.is_public_host("127.0.0.1")
  assert !client.is_public_host("10.1.2.3")
  assert !client.is_public_host("192.168.0.1")
  assert !client.is_public_host("localhost")
  assert !client.is_public_host("::1")
  assert !client.is_public_host("::ffff:127.0.0.1")
  // A name that resolves to this machine is refused at fetch time too.
  let assert Ok(url) = uri.parse("https://localhost.:1/m.json")
  let assert Error(message) = client.fetch(url, client.PublicOnly)
  assert string.contains(message, "public internet")
}

/// A local web server that answers every request with `answer(base_url)`.
fn local_server(
  answer: fn(String) -> #(Int, String, String),
  run: fn(String) -> a,
) -> a {
  let ports = process.new_subject()
  let assert Ok(_) =
    fn(req: request.Request(mist.Connection)) {
      let assert Ok(host) = request.get_header(req, "host")
      let #(status, kind, body) = answer("http://" <> host)
      response.new(status)
      |> response.set_header("content-type", kind)
      |> response.set_body(mist.Bytes(bytes_tree.from_string(body)))
    }
    |> mist.new
    |> mist.bind("127.0.0.1")
    |> mist.port(0)
    |> mist.after_start(fn(port, _, _) { process.send(ports, port) })
    |> mist.start
  let assert Ok(port) = process.receive(ports, 5000)
  run("http://127.0.0.1:" <> int.to_string(port))
}

fn fetched(
  base_url: String,
  policy: client.FetchPolicy,
) -> Result(Client, String) {
  client.find(base_url <> "/client-metadata.json", policy)
}

pub fn fetch_test() {
  let document = fn(base_url) {
    let id = base_url <> "/client-metadata.json"
    vindor_document([
      #("client_id", json.string(id)),
      #("client_uri", json.string(base_url)),
      #(
        "redirect_uris",
        json.array(["https://app.example.com/oauth/callback"], json.string),
      ),
    ])
  }
  use base_url <- local_server(fn(base_url) {
    #(200, "application/json; charset=utf-8", document(base_url))
  })
  // The server refuses its own machine; only the tests' allowance reaches it.
  let assert Error(_) = fetched(base_url, client.PublicOnly)
  let assert Ok(found) = fetched(base_url, client.LocalAllowed)
  assert found.id == base_url <> "/client-metadata.json"
  assert found.scope == string.split(vindor_scope, " ")
}

pub fn fetch_refusals_test() {
  let big = string.repeat(" ", client.max_document + 10)
  use base_url <- local_server(fn(_) { #(200, "application/json", big <> "{}") })
  let assert Error(message) = fetched(base_url, client.LocalAllowed)
  assert string.contains(message, "too large")
  use base_url <- local_server(fn(_) { #(404, "application/json", "{}") })
  let assert Error(_) = fetched(base_url, client.LocalAllowed)
  use base_url <- local_server(fn(_) { #(302, "application/json", "") })
  let assert Error(_) = fetched(base_url, client.LocalAllowed)
  use base_url <- local_server(fn(_) { #(200, "text/html", "{}") })
  let assert Error(message) = fetched(base_url, client.LocalAllowed)
  assert string.contains(message, "application/json")
}
