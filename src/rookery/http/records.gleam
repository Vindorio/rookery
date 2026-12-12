//// Records and sync over plain HTTP (T376): `com.atproto.repo.*` and
//// `com.atproto.sync.*` apart from the WebSocket streams, which are in
//// `rookery/http/streams`.
////
//// The router offers each request here after `rookery/http/accounts`.
//// Answer `Ok(response)` for the paths this module owns and `Error(Nil)`
//// for everything else.
////
//// Reads are public: anyone may read any repository, as on every PDS.
//// Writes are in `rookery/http/writes`.

import gleam/bytes_tree
import gleam/http
import gleam/json.{type Json}
import gleam/list
import gleam/option
import gleam/result
import rookery/accounts
import rookery/atjson
import rookery/cbor
import rookery/cid.{type Cid}
import rookery/context.{type Context}
import rookery/did_doc
import rookery/repo
import rookery/xrpc
import wisp.{type Request, type Response}

pub fn route(
  req: Request,
  segments: List(String),
  ctx: Context,
) -> Result(Response, Nil) {
  case segments {
    ["xrpc", "com.atproto.repo.getRecord"] -> Ok(get(req, ctx, get_record))
    ["xrpc", "com.atproto.repo.listRecords"] -> Ok(get(req, ctx, list_records))
    ["xrpc", "com.atproto.repo.describeRepo"] ->
      Ok(get(req, ctx, describe_repo))
    ["xrpc", "com.atproto.sync.getRepo"] -> Ok(get(req, ctx, get_repo))
    ["xrpc", "com.atproto.sync.getLatestCommit"] ->
      Ok(get(req, ctx, get_latest_commit))
    ["xrpc", "com.atproto.sync.listRepos"] -> Ok(get(req, ctx, list_repos))
    ["xrpc", "com.atproto.sync.listReposByCollection"] ->
      Ok(get(req, ctx, list_repos_by_collection))
    _ -> Error(Nil)
  }
}

fn get(
  req: Request,
  ctx: Context,
  handle: fn(Request, Context) -> Response,
) -> Response {
  case req.method {
    http.Get -> handle(req, ctx)
    _ -> xrpc.method_not_allowed("GET")
  }
}

/// The DID a `repo` parameter names: a DID as it is, or the DID of the
/// account with that handle.
pub fn resolve_repo(ctx: Context, identifier: String) -> Result(String, Nil) {
  case identifier {
    "did:" <> _ -> Ok(identifier)
    _ ->
      accounts.by_handle(ctx.db, identifier)
      |> result.map(fn(account) { account.did })
  }
}

/// A repository that exists, named by a `repo` parameter.
fn require_repo(
  ctx: Context,
  identifier: String,
  next: fn(String) -> Response,
) -> Response {
  let found =
    resolve_repo(ctx, identifier)
    |> result.try(fn(did) {
      repo.head(ctx.db, did) |> result.replace(did) |> result.replace_error(Nil)
    })
  case found {
    Ok(did) -> next(did)
    Error(Nil) -> xrpc.invalid("Could not find repo: " <> identifier)
  }
}

// --- com.atproto.repo ---------------------------------------------------------

fn get_record(req: Request, ctx: Context) -> Response {
  use identifier <- xrpc.param(req, "repo")
  use collection <- xrpc.param(req, "collection")
  use rkey <- xrpc.param(req, "rkey")
  use did <- require_repo(ctx, identifier)
  let uri = at_uri(did, collection, rkey)
  case repo.record(ctx.db, did:, collection:, rkey:) {
    Ok(#(link, value)) -> {
      // With `cid`, only that version of the record will do.
      let wanted = xrpc.optional(req, "cid")
      case wanted == Error(Nil) || wanted == Ok(cid.to_string(link)) {
        True -> xrpc.json(record_json(uri, link, value))
        False -> not_found(uri)
      }
    }
    Error(repo.NoSuchRecord(_)) -> not_found(uri)
    Error(error) -> failed(error)
  }
}

fn list_records(req: Request, ctx: Context) -> Response {
  use identifier <- xrpc.param(req, "repo")
  use collection <- xrpc.param(req, "collection")
  use limit <- xrpc.int_param(req, "limit", default: 50, min: 1, max: 100)
  use reverse <- bool_param(req, "reverse")
  use did <- require_repo(ctx, identifier)
  let after = option.from_result(xrpc.optional(req, "cursor"))
  case repo.records(ctx.db, did:, collection:, limit:, after:, reverse:) {
    Ok(rows) -> {
      let records =
        list.map(rows, fn(row) {
          let #(rkey, link, value) = row
          record_json(at_uri(did, collection, rkey), link, value)
        })
      let last = list.last(rows) |> result.map(fn(row) { row.0 })
      json.object([
        #("records", json.preprocessed_array(records)),
        ..cursor_field(last, list.length(rows), limit)
      ])
      |> xrpc.json
    }
    Error(error) -> failed(error)
  }
}

/// The account behind a repository: its handle, DID document and the
/// collections it holds records in. Every handle is rookery's own, so it is
/// always correct.
fn describe_repo(req: Request, ctx: Context) -> Response {
  use identifier <- xrpc.param(req, "repo")
  let account = case identifier {
    "did:" <> _ -> accounts.by_did(ctx.db, identifier)
    _ -> accounts.by_handle(ctx.db, identifier)
  }
  case account {
    Error(Nil) -> repo_not_found(identifier)
    Ok(account) ->
      case repo.collections(ctx.db, account.did) {
        Ok(collections) ->
          json.object([
            #("handle", json.string(account.handle)),
            #("did", json.string(account.did)),
            #(
              "didDoc",
              did_doc.for_account(
                did: account.did,
                handle: account.handle,
                signing_key: account.signing_key,
                endpoint: ctx.config.public_url,
              ),
            ),
            #("collections", json.array(collections, json.string)),
            #("handleIsCorrect", json.bool(True)),
          ])
          |> xrpc.json
        Error(error) -> failed(error)
      }
  }
}

fn record_json(uri: String, link: Cid, value: cbor.Value) -> Json {
  json.object([
    #("uri", json.string(uri)),
    #("cid", json.string(cid.to_string(link))),
    #("value", atjson.to_json(value)),
  ])
}

pub fn at_uri(did: String, collection: String, rkey: String) -> String {
  "at://" <> did <> "/" <> collection <> "/" <> rkey
}

fn not_found(uri: String) -> Response {
  xrpc.error(400, "RecordNotFound", "Could not locate record: " <> uri)
}

// --- com.atproto.sync ---------------------------------------------------------

fn get_repo(req: Request, ctx: Context) -> Response {
  use did <- xrpc.param(req, "did")
  case repo.export(ctx.db, did) {
    Ok(file) ->
      wisp.response(200)
      |> wisp.set_header("content-type", "application/vnd.ipld.car")
      |> wisp.set_body(wisp.Bytes(bytes_tree.from_bit_array(file)))
    Error(repo.NoSuchRepo(_)) -> repo_not_found(did)
    Error(error) -> failed(error)
  }
}

fn get_latest_commit(req: Request, ctx: Context) -> Response {
  use did <- xrpc.param(req, "did")
  case repo.head(ctx.db, did) {
    Ok(head) ->
      json.object([
        #("cid", json.string(cid.to_string(head.commit))),
        #("rev", json.string(head.rev)),
      ])
      |> xrpc.json
    Error(repo.NoSuchRepo(_)) -> repo_not_found(did)
    Error(error) -> failed(error)
  }
}

fn list_repos(req: Request, ctx: Context) -> Response {
  use limit <- xrpc.int_param(req, "limit", default: 500, min: 1, max: 1000)
  let after = option.from_result(xrpc.optional(req, "cursor"))
  case repo.heads(ctx.db, limit:, after:) {
    Ok(heads) -> {
      let repos =
        list.map(heads, fn(head) {
          json.object([
            #("did", json.string(head.did)),
            #("head", json.string(cid.to_string(head.commit))),
            #("rev", json.string(head.rev)),
            // Every repository is active until accounts can be deactivated.
            #("active", json.bool(True)),
          ])
        })
      let last = list.last(heads) |> result.map(fn(head) { head.did })
      json.object([
        #("repos", json.preprocessed_array(repos)),
        ..cursor_field(last, list.length(heads), limit)
      ])
      |> xrpc.json
    }
    Error(error) -> failed(error)
  }
}

fn list_repos_by_collection(req: Request, ctx: Context) -> Response {
  use collection <- xrpc.param(req, "collection")
  use limit <- xrpc.int_param(req, "limit", default: 500, min: 1, max: 2000)
  let after = option.from_result(xrpc.optional(req, "cursor"))
  case repo.dids_with(ctx.db, collection:, limit:, after:) {
    Ok(dids) -> {
      let repos =
        list.map(dids, fn(did) { json.object([#("did", json.string(did))]) })
      json.object([
        #("repos", json.preprocessed_array(repos)),
        ..cursor_field(list.last(dids), list.length(dids), limit)
      ])
      |> xrpc.json
    }
    Error(error) -> failed(error)
  }
}

fn repo_not_found(did: String) -> Response {
  xrpc.error(400, "RepoNotFound", "Could not find repo for DID: " <> did)
}

// --- shared -------------------------------------------------------------------

/// A cursor only when the page is full: a shorter page is the last one.
fn cursor_field(
  last: Result(String, Nil),
  count: Int,
  limit: Int,
) -> List(#(String, Json)) {
  case last {
    Ok(last) if count == limit -> [#("cursor", json.string(last))]
    _ -> []
  }
}

fn bool_param(
  req: Request,
  name: String,
  next: fn(Bool) -> Response,
) -> Response {
  case xrpc.optional(req, name) {
    Error(Nil) | Ok("false") -> next(False)
    Ok("true") -> next(True)
    Ok(_) -> xrpc.invalid(name <> " must be true or false")
  }
}

/// The store failed. The log names the kind of failure, never record data.
fn failed(error: repo.Error) -> Response {
  wisp.log_error("repository read failed: " <> describe(error))
  xrpc.error(500, "InternalServerError", "Internal Server Error")
}

fn describe(error: repo.Error) -> String {
  case error {
    repo.Database(_) -> "database"
    repo.Corrupt(what) -> "corrupt: " <> what
    repo.Encoding(_) -> "encoding"
    _ -> "unexpected"
  }
}
