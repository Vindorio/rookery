//// Record writes (T376): `com.atproto.repo.createRecord`, `putRecord`,
//// `deleteRecord` and `applyWrites`.
////
//// Each needs `Authorization: Bearer <accessJwt>`, or an app's
//// `Authorization: DPoP <token>` with its proof (`rookery/http/caller`), and
//// `repo` must name the token's own account, by DID or handle. As in the
//// reference server, an unknown account is 403 `AccountNotFound` and
//// someone else's repository is 401 `AuthenticationRequired`. An app also
//// needs the `repo:` scope for the collection and action: `create` for
//// `createRecord`, `create` and `update` for `putRecord`, `delete` for
//// `deleteRecord`, and each write's own for `applyWrites`; without it the
//// answer is 403 `ScopeMissingError`.
////
//// A record is a JSON object in the atproto data model (`rookery/atjson`):
//// whole numbers only, `$bytes` and `$link` for bytes and links. Its `$type`
//// is the collection, filled in when missing. Rookery checks records
//// against no lexicons, so `validationStatus` is `unknown`, and
//// `validate: true` is refused as the reference refuses an unknown lexicon.
////
//// Each write runs on the writer (`rookery/writer`) in one transaction, so
//// the `swapCommit` and `swapRecord` checks see the state the commit
//// changes. A mismatch is 400 `InvalidSwap`.

import gleam/bool
import gleam/dict
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode.{type Decoder}
import gleam/http
import gleam/int
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import rookery/accounts.{type Account}
import rookery/atjson
import rookery/cbor
import rookery/cid.{type Cid}
import rookery/clock
import rookery/context.{type Context}
import rookery/http/caller.{type Caller}
import rookery/http/records
import rookery/keys
import rookery/oauth/scope
import rookery/repo
import rookery/syntax
import rookery/tid
import rookery/vault
import rookery/writer
import rookery/xrpc
import sqlight.{type Connection}
import wisp.{type Request, type Response}

/// The largest request body a write takes: atproto's 1 MiB ceiling on a
/// record, with room for the fields around it. (The reference server reads
/// at most 150 KB of JSON.)
pub const max_body = 1_100_000

/// The most writes one `applyWrites` may hold, as in the reference.
pub const max_writes = 200

pub fn route(
  req: Request,
  segments: List(String),
  ctx: Context,
) -> Result(Response, Nil) {
  case segments {
    ["xrpc", "com.atproto.repo.createRecord"] -> Ok(post(req, ctx, create))
    ["xrpc", "com.atproto.repo.putRecord"] -> Ok(post(req, ctx, put))
    ["xrpc", "com.atproto.repo.deleteRecord"] -> Ok(post(req, ctx, delete))
    ["xrpc", "com.atproto.repo.applyWrites"] -> Ok(post(req, ctx, apply))
    _ -> Error(Nil)
  }
}

/// A write request: a POST from a signed-in account, with a JSON body of at
/// most `max_body` bytes.
fn post(
  req: Request,
  ctx: Context,
  handle: fn(Context, Caller, Dynamic) -> Response,
) -> Response {
  case req.method {
    http.Post -> {
      use who <- caller.authenticate(req, ctx)
      use data <- json_body(req)
      handle(ctx, who, data)
    }
    _ -> xrpc.method_not_allowed("POST")
  }
}

fn json_body(req: Request, next: fn(Dynamic) -> Response) -> Response {
  case wisp.read_body_bits(wisp.set_max_body_size(req, max_body)) {
    Error(Nil) -> xrpc.error(413, "PayloadTooLarge", "request entity too large")
    Ok(bits) ->
      case json.parse_bits(bits, decode.dynamic) {
        Ok(data) -> next(data)
        Error(_) -> xrpc.invalid("The request body is not valid JSON")
      }
  }
}

// --- the four endpoints ------------------------------------------------------

type CreateInput {
  CreateInput(
    repo: String,
    collection: String,
    rkey: Option(String),
    validate: Option(Bool),
    record: Dynamic,
    swap_commit: Option(String),
  )
}

fn create(ctx: Context, who: Caller, data: Dynamic) -> Response {
  use input <- fields(data, {
    use repo <- decode.field("repo", decode.string)
    use collection <- decode.field("collection", decode.string)
    use rkey <- optional("rkey", decode.string)
    use validate <- optional("validate", decode.bool)
    use record <- decode.field("record", decode.dynamic)
    use swap_commit <- optional("swapCommit", decode.string)
    decode.success(CreateInput(
      repo:,
      collection:,
      rkey:,
      validate:,
      record:,
      swap_commit:,
    ))
  })
  use target <- own_repo(ctx, caller.account(who), input.repo)
  use collection <- given(check_collection(input.collection))
  use <- caller.require_write(who, [scope.Create], collection)
  use rkey <- given(check_optional_rkey(input.rkey))
  use record <- given(prepare(input.record, collection, input.validate))
  use swap_commit <- given(parse_cid("swapCommit", input.swap_commit))
  let outcome = {
    use _conn, fresh <- transact(ctx, target, swap_commit)
    let rkey = option.lazy_unwrap(rkey, fn() { new_rkey(fresh, 0) })
    Ok(Commit([repo.Create(collection, rkey, record.value)], fresh, rkey))
  }
  case outcome {
    Ok(#(rkey, head)) ->
      written(target, collection, rkey, record, head, input.validate)
    Error(failure) -> failed(failure)
  }
}

type PutInput {
  PutInput(
    repo: String,
    collection: String,
    rkey: String,
    validate: Option(Bool),
    record: Dynamic,
    swap_record: Swap,
    swap_commit: Option(String),
  )
}

/// Creates the record or replaces it. The same record again is no commit,
/// as in the reference server.
fn put(ctx: Context, who: Caller, data: Dynamic) -> Response {
  use input <- fields(data, {
    use repo <- decode.field("repo", decode.string)
    use collection <- decode.field("collection", decode.string)
    use rkey <- decode.field("rkey", decode.string)
    use validate <- optional("validate", decode.bool)
    use record <- decode.field("record", decode.dynamic)
    use swap_record <- swap_record()
    use swap_commit <- optional("swapCommit", decode.string)
    decode.success(PutInput(
      repo:,
      collection:,
      rkey:,
      validate:,
      record:,
      swap_record:,
      swap_commit:,
    ))
  })
  use target <- own_repo(ctx, caller.account(who), input.repo)
  use collection <- given(check_collection(input.collection))
  use <- caller.require_write(who, [scope.Create, scope.Update], collection)
  use rkey <- given(check_rkey(input.rkey))
  use record <- given(prepare(input.record, collection, input.validate))
  use expected <- given(expected_record(input.swap_record))
  use swap_commit <- given(parse_cid("swapCommit", input.swap_commit))
  let outcome = {
    use conn, fresh <- transact(ctx, target, swap_commit)
    use current <- result.try(current(conn, target.did, collection, rkey))
    case current {
      Some(link) if link == record.cid -> Ok(NoCommit(rkey))
      _ -> {
        use _ <- result.map(check_record(current, expected))
        let write = case current {
          Some(_) -> repo.Update(collection, rkey, record.value)
          None -> repo.Create(collection, rkey, record.value)
        }
        Commit([write], fresh, rkey)
      }
    }
  }
  case outcome {
    Ok(#(rkey, head)) ->
      written(target, collection, rkey, record, head, input.validate)
    Error(failure) -> failed(failure)
  }
}

type DeleteInput {
  DeleteInput(
    repo: String,
    collection: String,
    rkey: String,
    swap_record: Swap,
    swap_commit: Option(String),
  )
}

/// Deleting a record that is not there succeeds with no commit, as in the
/// reference server: the answer is `{}`.
fn delete(ctx: Context, who: Caller, data: Dynamic) -> Response {
  use input <- fields(data, {
    use repo <- decode.field("repo", decode.string)
    use collection <- decode.field("collection", decode.string)
    use rkey <- decode.field("rkey", decode.string)
    use swap_record <- swap_record()
    use swap_commit <- optional("swapCommit", decode.string)
    decode.success(DeleteInput(
      repo:,
      collection:,
      rkey:,
      swap_record:,
      swap_commit:,
    ))
  })
  use target <- own_repo(ctx, caller.account(who), input.repo)
  use collection <- given(check_collection(input.collection))
  use <- caller.require_write(who, [scope.Delete], collection)
  use rkey <- given(check_rkey(input.rkey))
  use expected <- given(expected_record(input.swap_record))
  use swap_commit <- given(parse_cid("swapCommit", input.swap_commit))
  let outcome = {
    use conn, fresh <- transact(ctx, target, swap_commit)
    use current <- result.try(current(conn, target.did, collection, rkey))
    case current {
      None -> Ok(NoCommit(Nil))
      Some(_) -> {
        use _ <- result.map(check_record(current, expected))
        Commit([repo.Delete(collection, rkey)], fresh, Nil)
      }
    }
  }
  case outcome {
    Ok(#(Nil, head)) -> xrpc.json(json.object(commit_field(head)))
    Error(failure) -> failed(failure)
  }
}

type ApplyInput {
  ApplyInput(
    repo: String,
    validate: Option(Bool),
    writes: List(Dynamic),
    swap_commit: Option(String),
  )
}

/// One write of an `applyWrites`, checked.
type Planned {
  PlanCreate(collection: String, rkey: Option(String), record: Record)
  PlanUpdate(collection: String, rkey: String, record: Record)
  PlanDelete(collection: String, rkey: String)
}

const write_type = "com.atproto.repo.applyWrites"

/// Every write in one commit, in order, or none of them.
fn apply(ctx: Context, who: Caller, data: Dynamic) -> Response {
  use input <- fields(data, {
    use repo <- decode.field("repo", decode.string)
    use validate <- optional("validate", decode.bool)
    use writes <- decode.field("writes", decode.list(decode.dynamic))
    use swap_commit <- optional("swapCommit", decode.string)
    decode.success(ApplyInput(repo:, validate:, writes:, swap_commit:))
  })
  use target <- own_repo(ctx, caller.account(who), input.repo)
  use <- bool.guard(
    list.length(input.writes) > max_writes,
    xrpc.invalid("Too many writes. Max: " <> int.to_string(max_writes)),
  )
  use plans <- given(
    list.try_map(input.writes, fn(write) { plan(write, input.validate) }),
  )
  use <- permitted(who, plans)
  use swap_commit <- given(parse_cid("swapCommit", input.swap_commit))
  let outcome = {
    use _conn, fresh <- transact(ctx, target, swap_commit)
    let #(writes, results, fresh_keys) =
      list.fold(plans, #([], [], 0), fn(state, plan) {
        let #(writes, results, used) = state
        let #(write, result, used) =
          plan_write(target, plan, fresh, used, input.validate)
        #([write, ..writes], [result, ..results], used)
      })
    let now = fresh + int.max(fresh_keys - 1, 0)
    Ok(Commit(list.reverse(writes), now, list.reverse(results)))
  }
  case outcome {
    Ok(#(results, head)) ->
      json.object([
        #("results", json.preprocessed_array(results)),
        ..commit_field(head)
      ])
      |> xrpc.json
    Error(failure) -> failed(failure)
  }
}

/// Each write's collection and action must be in an app's scopes.
fn permitted(
  who: Caller,
  plans: List(Planned),
  next: fn() -> Response,
) -> Response {
  case plans {
    [] -> next()
    [plan, ..rest] -> {
      let #(action, collection) = case plan {
        PlanCreate(collection:, ..) -> #(scope.Create, collection)
        PlanUpdate(collection:, ..) -> #(scope.Update, collection)
        PlanDelete(collection:, ..) -> #(scope.Delete, collection)
      }
      use <- caller.require_write(who, [action], collection)
      permitted(who, rest, next)
    }
  }
}

fn plan(data: Dynamic, validate: Option(Bool)) -> Result(Planned, Response) {
  use kind <- result.try(
    decode.run(data, decode.at(["$type"], decode.string))
    |> result.replace_error(xrpc.invalid(
      "Input/writes must be objects with a $type",
    )),
  )
  case kind {
    "com.atproto.repo.applyWrites#create" -> {
      use #(collection, rkey, value) <- result.try(
        decode_as(data, {
          use collection <- decode.field("collection", decode.string)
          use rkey <- optional("rkey", decode.string)
          use value <- decode.field("value", decode.dynamic)
          decode.success(#(collection, rkey, value))
        }),
      )
      use collection <- result.try(check_collection(collection))
      use rkey <- result.try(check_optional_rkey(rkey))
      use record <- result.map(prepare(value, collection, validate))
      PlanCreate(collection, rkey, record)
    }
    "com.atproto.repo.applyWrites#update" -> {
      use #(collection, rkey, value) <- result.try(
        decode_as(data, {
          use collection <- decode.field("collection", decode.string)
          use rkey <- decode.field("rkey", decode.string)
          use value <- decode.field("value", decode.dynamic)
          decode.success(#(collection, rkey, value))
        }),
      )
      use collection <- result.try(check_collection(collection))
      use rkey <- result.try(check_rkey(rkey))
      use record <- result.map(prepare(value, collection, validate))
      PlanUpdate(collection, rkey, record)
    }
    "com.atproto.repo.applyWrites#delete" -> {
      use #(collection, rkey) <- result.try(
        decode_as(data, {
          use collection <- decode.field("collection", decode.string)
          use rkey <- decode.field("rkey", decode.string)
          decode.success(#(collection, rkey))
        }),
      )
      use collection <- result.try(check_collection(collection))
      use rkey <- result.map(check_rkey(rkey))
      PlanDelete(collection, rkey)
    }
    other -> Error(xrpc.invalid("Action not supported: " <> other))
  }
}

/// A planned write as a repository write, and its entry in `results`.
/// `used` counts the new record keys taken so far.
fn plan_write(
  target: Target,
  plan: Planned,
  fresh: Int,
  used: Int,
  validate: Option(Bool),
) -> #(repo.Write, Json, Int) {
  case plan {
    PlanCreate(collection:, rkey:, record:) -> {
      let #(rkey, used) = case rkey {
        Some(rkey) -> #(rkey, used)
        None -> #(new_rkey(fresh, used), used + 1)
      }
      #(
        repo.Create(collection, rkey, record.value),
        result_json("createResult", target, collection, rkey, record, validate),
        used,
      )
    }
    PlanUpdate(collection:, rkey:, record:) -> #(
      repo.Update(collection, rkey, record.value),
      result_json("updateResult", target, collection, rkey, record, validate),
      used,
    )
    PlanDelete(collection:, rkey:) -> #(
      repo.Delete(collection, rkey),
      json.object([#("$type", json.string(write_type <> "#deleteResult"))]),
      used,
    )
  }
}

fn result_json(
  kind: String,
  target: Target,
  collection: String,
  rkey: String,
  record: Record,
  validate: Option(Bool),
) -> Json {
  json.object([
    #("$type", json.string(write_type <> "#" <> kind)),
    #("uri", json.string(records.at_uri(target.did, collection, rkey))),
    #("cid", json.string(cid.to_string(record.cid))),
    ..validation_status(validate)
  ])
}

// --- the write itself ------------------------------------------------------

/// The repository being written: the signed-in account's own.
type Target {
  Target(did: String, key: keys.PrivateKey)
}

/// What a write decided, given the repository as it is.
type Plan(a) {
  /// These writes, as one commit made at `now` (microseconds), and then
  /// `answer`.
  Commit(writes: List(repo.Write), now: Int, answer: a)
  /// Nothing to do; just `answer`.
  NoCommit(answer: a)
}

type Failure {
  /// `swapCommit` or `swapRecord` did not match.
  SwapFailed(String)
  Store(repo.Error)
}

/// Runs `decide` on the writer, in one transaction with the commit it
/// asks for. `decide` is given the connection and `fresh`: a microsecond
/// later than the repository's last revision, from which new record keys
/// are made. Answers `decide`'s answer and the new head, if there is one.
fn transact(
  ctx: Context,
  target: Target,
  swap_commit: Option(Cid),
  decide: fn(Connection, Int) -> Result(Plan(a), Failure),
) -> Result(#(a, Option(repo.Head)), Failure) {
  use conn <- writer.transaction(ctx.writer)
  use before <- result.try(
    repo.head(conn, target.did) |> result.map_error(Store),
  )
  let last = case tid.parts(before.rev) {
    Ok(#(micros, _)) -> micros
    Error(Nil) -> 0
  }
  use plan <- result.try(decide(conn, int.max(clock.now_micros(), last + 1)))
  case plan {
    NoCommit(answer:) -> Ok(#(answer, None))
    Commit(writes:, now:, answer:) -> {
      use _ <- result.try(case swap_commit {
        Some(wanted) if wanted != before.commit ->
          Error(SwapFailed("Commit was at " <> cid.to_string(before.commit)))
        _ -> Ok(Nil)
      })
      use applied <- result.map(
        repo.apply(conn, did: target.did, key: target.key, writes:, now:)
        |> result.map_error(Store),
      )
      #(answer, Some(applied.head))
    }
  }
}

/// A new record key: a TID `offset` microseconds after `fresh`. The commit
/// that uses it has a revision at least as late, so the keys of later
/// commits never meet it.
fn new_rkey(fresh: Int, offset: Int) -> String {
  tid.from_parts(micros: fresh + offset, clock: 0)
}

/// The CID of the record at a path, if there is one.
fn current(
  conn: Connection,
  did: String,
  collection: String,
  rkey: String,
) -> Result(Option(Cid), Failure) {
  case repo.record(conn, did:, collection:, rkey:) {
    Ok(#(link, _)) -> Ok(Some(link))
    Error(repo.NoSuchRecord(_)) -> Ok(None)
    Error(error) -> Error(Store(error))
  }
}

/// What `swapRecord` asks for: a record with this CID, or no record.
type Expected {
  Anything
  Nothing
  Exactly(Cid)
}

fn check_record(
  current: Option(Cid),
  expected: Expected,
) -> Result(Nil, Failure) {
  case expected, current {
    Anything, _ | Nothing, None -> Ok(Nil)
    Exactly(wanted), Some(link) if wanted == link -> Ok(Nil)
    _, _ ->
      Error(SwapFailed(
        "Record was at "
        <> option.map(current, cid.to_string) |> option.unwrap("null"),
      ))
  }
}

// --- answers -----------------------------------------------------------------

/// The answer to `createRecord` and `putRecord`.
fn written(
  target: Target,
  collection: String,
  rkey: String,
  record: Record,
  head: Option(repo.Head),
  validate: Option(Bool),
) -> Response {
  json.object(
    list.flatten([
      [
        #("uri", json.string(records.at_uri(target.did, collection, rkey))),
        #("cid", json.string(cid.to_string(record.cid))),
      ],
      commit_field(head),
      validation_status(validate),
    ]),
  )
  |> xrpc.json
}

fn commit_field(head: Option(repo.Head)) -> List(#(String, Json)) {
  case head {
    Some(head) -> [
      #(
        "commit",
        json.object([
          #("cid", json.string(cid.to_string(head.commit))),
          #("rev", json.string(head.rev)),
        ]),
      ),
    ]
    None -> []
  }
}

/// Rookery knows no lexicons, so a record it checked is `unknown`; with
/// `validate: false` it was not checked, and the field is left out.
fn validation_status(validate: Option(Bool)) -> List(#(String, Json)) {
  case validate {
    Some(False) -> []
    _ -> [#("validationStatus", json.string("unknown"))]
  }
}

fn failed(failure: Failure) -> Response {
  case failure {
    SwapFailed(message) -> xrpc.error(400, "InvalidSwap", message)
    Store(repo.RecordExists(path)) ->
      xrpc.invalid("Record already exists: " <> path)
    Store(repo.NoSuchRecord(path)) ->
      xrpc.invalid("Could not find record: " <> path)
    Store(repo.InvalidPath(path)) ->
      xrpc.invalid("Invalid record path: " <> path)
    Store(repo.NoSuchRepo(did)) ->
      xrpc.error(400, "RepoNotFound", "Could not find repo for DID: " <> did)
    Store(repo.Encoding(_)) ->
      xrpc.invalid("The record cannot be stored as DAG-CBOR")
    Store(error) -> {
      // The kind of failure only: never record data.
      wisp.log_error("record write failed: " <> describe(error))
      xrpc.error(500, "InternalServerError", "Internal Server Error")
    }
  }
}

fn describe(error: repo.Error) -> String {
  case error {
    repo.Database(_) -> "database"
    repo.Corrupt(what) -> "corrupt: " <> what
    _ -> "unexpected"
  }
}

// --- checking the request ----------------------------------------------------

/// The repository a write names, when it is the signed-in account's own.
fn own_repo(
  ctx: Context,
  account: Account,
  identifier: String,
  next: fn(Target) -> Response,
) -> Response {
  let owner = case identifier {
    "did:" <> _ -> accounts.by_did(ctx.db, identifier)
    _ -> accounts.by_handle(ctx.db, identifier)
  }
  case owner {
    Error(Nil) -> xrpc.error(403, "AccountNotFound", "Account not found")
    Ok(owner) if owner.did != account.did ->
      xrpc.auth_required("Authentication Required")
    Ok(owner) -> {
      let vault = vault.from_secret(ctx.config.secret)
      case accounts.signing_key(ctx.db, vault, owner.did) {
        Ok(key) -> next(Target(did: owner.did, key:))
        Error(Nil) -> {
          wisp.log_error(
            "record write: the signing key of "
            <> owner.did
            <> " cannot be opened",
          )
          xrpc.error(500, "InternalServerError", "Internal Server Error")
        }
      }
    }
  }
}

/// A record ready to store: its value and its CID.
type Record {
  Record(value: cbor.Value, cid: Cid)
}

/// A record from JSON: an object in the atproto data model whose `$type` is
/// the collection (filled in when missing), as the reference checks it.
fn prepare(
  data: Dynamic,
  collection: String,
  validate: Option(Bool),
) -> Result(Record, Response) {
  use value <- result.try(
    atjson.from_dynamic(data)
    |> result.replace_error(xrpc.invalid(
      "Invalid record: atproto data has whole numbers only, and $bytes and $link must hold base64 and a CID",
    )),
  )
  use fields <- result.try(case value {
    cbor.Map(fields) -> Ok(fields)
    _ -> Error(xrpc.invalid("Input/record must be an object"))
  })
  use value <- result.try(case dict.get(fields, "$type") {
    Error(Nil) ->
      Ok(cbor.Map(dict.insert(fields, "$type", cbor.Text(collection))))
    Ok(cbor.Text(kind)) if kind == collection -> Ok(value)
    Ok(cbor.Text(kind)) ->
      Error(xrpc.invalid(
        "Invalid $type: expected " <> collection <> ", got " <> kind,
      ))
    Ok(_) -> Error(xrpc.invalid("Invalid $type: it must be text"))
  })
  use <- bool.guard(
    validate == Some(True),
    Error(xrpc.invalid("Unknown lexicon type: " <> collection)),
  )
  use block <- result.map(
    cbor.encode(value)
    |> result.replace_error(xrpc.invalid(
      "Invalid record: a number is too large for DAG-CBOR",
    )),
  )
  Record(value:, cid: cid.of_cbor(block))
}

/// A collection must be an NSID: `io.vindor.teaming.profile`.
fn check_collection(text: String) -> Result(String, Response) {
  case syntax.is_nsid(text) {
    True -> Ok(text)
    False -> Error(xrpc.invalid("Input/collection must be a valid NSID"))
  }
}

fn check_rkey(text: String) -> Result(String, Response) {
  case syntax.is_record_key(text) {
    True -> Ok(text)
    False -> Error(xrpc.invalid("Input/rkey must be a valid record key"))
  }
}

fn check_optional_rkey(
  rkey: Option(String),
) -> Result(Option(String), Response) {
  case rkey {
    Some(text) -> check_rkey(text) |> result.map(Some)
    None -> Ok(None)
  }
}

fn parse_cid(
  name: String,
  text: Option(String),
) -> Result(Option(Cid), Response) {
  case text {
    None -> Ok(None)
    Some(text) ->
      cid.parse(text)
      |> result.map(Some)
      |> result.replace_error(xrpc.invalid("Input/" <> name <> " must be a CID"))
  }
}

/// `swapRecord` as sent: left out, `null` (there must be no record), or a
/// CID.
type Swap {
  NoSwap
  SwapNull
  SwapText(String)
}

fn swap_record(next: fn(Swap) -> Decoder(a)) -> Decoder(a) {
  decode.optional_field(
    "swapRecord",
    NoSwap,
    decode.optional(decode.string)
      |> decode.map(fn(text) {
        case text {
          Some(text) -> SwapText(text)
          None -> SwapNull
        }
      }),
    next,
  )
}

fn expected_record(swap: Swap) -> Result(Expected, Response) {
  case swap {
    NoSwap -> Ok(Anything)
    SwapNull -> Ok(Nothing)
    SwapText(text) ->
      parse_cid("swapRecord", Some(text))
      |> result.map(fn(link) {
        case link {
          Some(link) -> Exactly(link)
          None -> Anything
        }
      })
  }
}

// --- small helpers -------------------------------------------------------------

fn decode_as(data: Dynamic, decoder: Decoder(a)) -> Result(a, Response) {
  decode.run(data, decoder) |> result.map_error(decode_error)
}

/// The body decoded, or 400 naming the first field that is wrong.
fn fields(
  data: Dynamic,
  decoder: Decoder(a),
  next: fn(a) -> Response,
) -> Response {
  case decode.run(data, decoder) {
    Ok(value) -> next(value)
    Error(errors) -> decode_error(errors)
  }
}

fn decode_error(errors: List(decode.DecodeError)) -> Response {
  case errors {
    [decode.DecodeError(found: "Nothing", path:, ..), ..] ->
      xrpc.invalid(
        "Input must have the property \"" <> string.join(path, "/") <> "\"",
      )
    [decode.DecodeError(expected:, path:, ..), ..] ->
      xrpc.invalid(
        "Input/"
        <> string.join(path, "/")
        <> " must be "
        <> describe_type(expected),
      )
    [] -> xrpc.invalid("The request body does not have the expected fields")
  }
}

fn describe_type(expected: String) -> String {
  case expected {
    "String" -> "a string"
    "Bool" -> "a boolean"
    "List" -> "an array"
    other -> other
  }
}

/// An optional field, which may also be `null`.
fn optional(
  name: String,
  decoder: Decoder(a),
  next: fn(Option(a)) -> Decoder(b),
) -> Decoder(b) {
  decode.optional_field(name, None, decode.optional(decoder), next)
}

fn given(outcome: Result(a, Response), next: fn(a) -> Response) -> Response {
  case outcome {
    Ok(value) -> next(value)
    Error(response) -> response
  }
}
