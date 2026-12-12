//// A stand-in for Vindor's `vindor/server/src/vindor/atproto/identity.gleam`
//// (commit a4182d4), with the same public functions `oauth` calls:
//// `resolve`, `get`, `allowed` and `trim_slash`.
////
//// Vindor's own module cannot run in a test: it resolves a handle through
//// DNS and `https://<handle>/.well-known/atproto-did`, reads the DID document
//// from `https://plc.directory`, and refuses any address that is not public
//// https. Here:
////
//// - `resolve` asks the rookery under test (`use_server`) to resolve the
////   handle (`com.atproto.identity.resolveHandle`) and reads the DID document
////   from its stand-in PLC directory (`/plc/<did>`). It reads the document as
////   Vindor's `document` does (`alsoKnownAs`, the `#atproto_pds` service) and
////   checks the handle the same way, but takes an `http` PDS address.
//// - `allowed` lets requests go to that local server only, where Vindor's
////   lets only public https addresses through.
//// - `get` and `trim_slash` are Vindor's, unchanged.

import gleam/bool
import gleam/dynamic/decode
import gleam/http/request.{type Request}
import gleam/httpc
import gleam/json
import gleam/list
import gleam/result
import gleam/string
import gleam/uri
import vindor/atproto/note as logger

pub type Identity {
  Identity(did: String, handle: String, pds: String)
}

/// Points `resolve` and `allowed` at a local rookery, for this process.
pub fn use_server(base_url: String) -> Nil {
  put(Server, base_url)
  Nil
}

fn server() -> String {
  get_key(Server)
}

type Key {
  Server
}

@external(erlang, "erlang", "put")
fn put(key: Key, value: String) -> a

@external(erlang, "erlang", "get")
fn get_key(key: Key) -> String

pub fn resolve(handle: String) -> Result(Identity, String) {
  use body <- result.try(
    get(
      server()
      <> "/xrpc/com.atproto.identity.resolveHandle?"
      <> uri.query_to_string([#("handle", handle)]),
    )
    |> result.replace_error("We couldn't find the account @" <> handle <> "."),
  )
  use did <- result.try(
    json.parse(body, decode.at(["did"], decode.string))
    |> result.replace_error("We couldn't find the account @" <> handle <> "."),
  )
  use identity <- result.try(document(did))
  case identity.handle == handle {
    True -> Ok(identity)
    False ->
      Error("The account behind @" <> handle <> " doesn't claim that handle.")
  }
}

fn document(did: String) -> Result(Identity, String) {
  let failed = "We couldn't read the account's identity document."
  use body <- result.try(
    get(server() <> "/plc/" <> did) |> result.replace_error(failed),
  )
  use #(id, names, services) <- result.try(
    json.parse(body, {
      use id <- decode.field("id", decode.string)
      use names <- decode.optional_field(
        "alsoKnownAs",
        [],
        decode.list(decode.string),
      )
      use services <- decode.optional_field(
        "service",
        [],
        decode.list({
          use id <- decode.field("id", decode.string)
          use kind <- decode.field("type", decode.string)
          use endpoint <- decode.field("serviceEndpoint", decode.string)
          decode.success(#(id, kind, endpoint))
        }),
      )
      decode.success(#(id, names, services))
    })
    |> result.replace_error(failed),
  )
  use handle <- result.try(
    list.find_map(names, fn(name) {
      case name {
        "at://" <> handle -> Ok(handle)
        _ -> Error(Nil)
      }
    })
    |> result.replace_error(failed),
  )
  use pds <- result.try(
    list.find_map(services, fn(service) {
      let #(service_id, kind, endpoint) = service
      case string.ends_with(service_id, "#atproto_pds"), kind {
        True, "AtprotoPersonalDataServer" -> Ok(endpoint)
        _, _ -> Error(Nil)
      }
    })
    |> result.replace_error(failed),
  )
  case id == did {
    True -> Ok(Identity(did:, handle:, pds: trim_slash(pds)))
    False -> Error(failed)
  }
}

pub fn trim_slash(url: String) -> String {
  case string.ends_with(url, "/") {
    True -> string.drop_end(url, 1)
    False -> url
  }
}

/// Only the local rookery under test.
pub fn allowed(req: Request(a)) -> Bool {
  string.starts_with(server(), "http://" <> req.host <> ":")
}

/// GET a URL and return the body of a 200 response.
pub fn get(url: String) -> Result(String, Nil) {
  use req <- result.try(request.to(url))
  let where = [#("host", req.host), #("path", req.path)]
  use <- bool.lazy_guard(!allowed(req), fn() {
    logger.warning("auth", "fetch refused: not a public https address", where)
    Error(Nil)
  })
  case httpc.configure() |> httpc.timeout(10_000) |> httpc.dispatch(req) {
    Ok(response) if response.status == 200 -> Ok(response.body)
    Ok(response) -> {
      logger.warning("auth", "fetch failed", [
        logger.int("status", response.status),
        ..where
      ])
      Error(Nil)
    }
    Error(e) -> {
      logger.warning("auth", "fetch failed", [
        #("error", string.inspect(e)),
        ..where
      ])
      Error(Nil)
    }
  }
}
