//// Record writes: `createRecord`, `putRecord`, `deleteRecord`,
//// `applyWrites` and `describeRepo`, the account events, the one writer,
//// and the epic's "done when".

import atproto_repo/key as their_key
import atproto_repo/proof
import client.{type Session}
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/json.{type Json}
import gleam/list
import gleam/option.{None, Some}
import gleam/order
import gleam/result
import gleam/set
import gleam/string
import rookery/accounts
import rookery/cid
import rookery/clock
import rookery/context.{type Context}
import rookery/events
import rookery/repo
import rookery/sql
import rookery/syntax
import rookery/writer
import sqlight
import support
import vindor_jetstream as vindor
import wisp.{type Response}
import wisp/simulate
import ws_client

const notes = "io.vindor.test.note"

const profile = "io.vindor.teaming.profile"

fn call(
  ctx: Context,
  session: Session,
  method: String,
  body: Json,
) -> Response {
  client.post_with(
    ctx,
    "/xrpc/com.atproto.repo." <> method,
    session.access,
    body,
  )
}

fn note(text: String) -> Json {
  json.object([#("$type", json.string(notes)), #("text", json.string(text))])
}

fn create(
  ctx: Context,
  session: Session,
  rkey: String,
  text: String,
) -> Response {
  call(
    ctx,
    session,
    "createRecord",
    json.object([
      #("repo", json.string(session.did)),
      #("collection", json.string(notes)),
      #("rkey", json.string(rkey)),
      #("record", note(text)),
    ]),
  )
}

fn read(response: Response, decoder: decode.Decoder(a)) -> a {
  let assert Ok(value) = json.parse(simulate.read_body(response), decoder)
  value
}

fn commit_of(response: Response) -> #(String, String) {
  read(response, {
    use link <- decode.subfield(["commit", "cid"], decode.string)
    use rev <- decode.subfield(["commit", "rev"], decode.string)
    decode.success(#(link, rev))
  })
}

fn has_commit(response: Response) -> Bool {
  read(
    response,
    decode.optional_field("commit", False, decode.success(True), decode.success),
  )
}

fn text_of(ctx: Context, did: String, rkey: String) -> Result(String, Nil) {
  let response =
    client.get(
      ctx,
      "/xrpc/com.atproto.repo.getRecord?repo="
        <> did
        <> "&collection="
        <> notes
        <> "&rkey="
        <> rkey,
    )
  case response.status {
    200 -> Ok(read(response, decode.at(["value", "text"], decode.string)))
    _ -> Error(Nil)
  }
}

fn event_count(ctx: Context) -> Int {
  let assert Ok(n) = events.count(ctx.db)
  n
}

fn head(ctx: Context, did: String) -> repo.Head {
  let assert Ok(head) = repo.head(ctx.db, did)
  head
}

// --- createRecord ------------------------------------------------------------

pub fn create_record_answers_uri_cid_and_commit_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  let response =
    call(
      ctx,
      acme,
      "createRecord",
      json.object([
        #("repo", json.string(acme.did)),
        #("collection", json.string(notes)),
        // No $type: it is the collection.
        #("record", json.object([#("text", json.string("hello"))])),
      ]),
    )
  assert response.status == 200
  let #(uri, link, status) =
    read(response, {
      use uri <- decode.field("uri", decode.string)
      use link <- decode.field("cid", decode.string)
      use status <- decode.field("validationStatus", decode.string)
      decode.success(#(uri, link, status))
    })
  assert status == "unknown"
  let assert ["at:", "", did, collection, rkey] = string.split(uri, "/")
  assert did == acme.did
  assert collection == notes
  assert syntax.is_record_key(rkey) && string.length(rkey) == 13
  let head = head(ctx, acme.did)
  assert commit_of(response) == #(cid.to_string(head.commit), head.rev)
  // The key is a TID no later than the commit's revision.
  assert string.compare(rkey, head.rev) != order.Gt

  let assert Ok(#(stored, _)) =
    repo.record(ctx.db, did: acme.did, collection: notes, rkey:)
  assert cid.to_string(stored) == link
  let assert Ok(text) = text_of(ctx, acme.did, rkey)
  assert text == "hello"
  let response =
    client.get(
      ctx,
      "/xrpc/com.atproto.repo.getRecord?repo=acme.vindor.test&collection="
        <> notes
        <> "&rkey="
        <> rkey,
    )
  assert read(response, decode.at(["value", "$type"], decode.string)) == notes
}

pub fn a_taken_rkey_is_refused_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  assert create(ctx, acme, "one", "first").status == 200
  let response = create(ctx, acme, "one", "second")
  assert response.status == 400
  assert client.error(response) == "InvalidRequest"
  assert text_of(ctx, acme.did, "one") == Ok("first")
}

// --- putRecord ---------------------------------------------------------------

fn put(
  ctx: Context,
  session: Session,
  rkey: String,
  text: String,
  extra: List(#(String, Json)),
) -> Response {
  call(
    ctx,
    session,
    "putRecord",
    json.object([
      #("repo", json.string(session.did)),
      #("collection", json.string(notes)),
      #("rkey", json.string(rkey)),
      #("record", note(text)),
      ..extra
    ]),
  )
}

pub fn put_record_creates_and_replaces_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  let first = put(ctx, acme, "self", "one", [])
  assert first.status == 200
  let first_cid = client.field(first, "cid")
  assert text_of(ctx, acme.did, "self") == Ok("one")

  let second = put(ctx, acme, "self", "two", [])
  assert second.status == 200
  assert text_of(ctx, acme.did, "self") == Ok("two")
  assert commit_of(second) != commit_of(first)

  // The same record again changes nothing: no commit, no event.
  let events_before = event_count(ctx)
  let head_before = head(ctx, acme.did)
  let again = put(ctx, acme, "self", "two", [])
  assert again.status == 200
  assert !has_commit(again)
  assert client.field(again, "cid") == client.field(second, "cid")
  assert event_count(ctx) == events_before
  assert head(ctx, acme.did) == head_before

  // swapRecord: the record must be the one named, or absent for null.
  let stale =
    put(ctx, acme, "self", "three", [#("swapRecord", json.string(first_cid))])
  assert stale.status == 400
  assert client.error(stale) == "InvalidSwap"
  let none = put(ctx, acme, "self", "three", [#("swapRecord", json.null())])
  assert client.error(none) == "InvalidSwap"
  let right =
    put(ctx, acme, "self", "three", [
      #("swapRecord", json.string(client.field(second, "cid"))),
    ])
  assert right.status == 200
  let fresh = put(ctx, acme, "other", "new", [#("swapRecord", json.null())])
  assert fresh.status == 200
  assert text_of(ctx, acme.did, "self") == Ok("three")
}

pub fn swap_commit_must_be_the_head_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  let old = head(ctx, acme.did)
  assert create(ctx, acme, "a", "a").status == 200
  let stale =
    put(ctx, acme, "b", "b", [
      #("swapCommit", json.string(cid.to_string(old.commit))),
    ])
  assert stale.status == 400
  assert client.error(stale) == "InvalidSwap"
  assert text_of(ctx, acme.did, "b") == Error(Nil)
  let now = head(ctx, acme.did)
  let current =
    put(ctx, acme, "b", "b", [
      #("swapCommit", json.string(cid.to_string(now.commit))),
    ])
  assert current.status == 200
  let bad = put(ctx, acme, "c", "c", [#("swapCommit", json.string("nope"))])
  assert client.error(bad) == "InvalidRequest"
}

// --- deleteRecord ------------------------------------------------------------

fn delete(
  ctx: Context,
  session: Session,
  rkey: String,
  extra: List(#(String, Json)),
) -> Response {
  call(
    ctx,
    session,
    "deleteRecord",
    json.object([
      #("repo", json.string(session.did)),
      #("collection", json.string(notes)),
      #("rkey", json.string(rkey)),
      ..extra
    ]),
  )
}

pub fn delete_record_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  let created = create(ctx, acme, "gone", "soon")
  let wrong =
    delete(ctx, acme, "gone", [
      #("swapRecord", json.string(cid.to_string(head(ctx, acme.did).data))),
    ])
  assert client.error(wrong) == "InvalidSwap"

  let deleted =
    delete(ctx, acme, "gone", [
      #("swapRecord", json.string(client.field(created, "cid"))),
    ])
  assert deleted.status == 200
  let head = head(ctx, acme.did)
  assert commit_of(deleted) == #(cid.to_string(head.commit), head.rev)
  assert text_of(ctx, acme.did, "gone") == Error(Nil)

  // A record that is not there: success, no commit, no event, as the
  // reference server answers.
  let events_before = event_count(ctx)
  let again = delete(ctx, acme, "gone", [])
  assert again.status == 200
  assert simulate.read_body(again) == "{}"
  assert event_count(ctx) == events_before
}

// --- applyWrites -------------------------------------------------------------

pub fn apply_writes_is_one_commit_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  assert create(ctx, acme, "old", "old").status == 200
  assert create(ctx, acme, "doomed", "doomed").status == 200
  let events_before = event_count(ctx)
  let write = fn(kind, fields) {
    json.object([
      #("$type", json.string("com.atproto.repo.applyWrites#" <> kind)),
      #("collection", json.string(notes)),
      ..fields
    ])
  }
  let response =
    call(
      ctx,
      acme,
      "applyWrites",
      json.object([
        #("repo", json.string(acme.did)),
        #(
          "writes",
          json.preprocessed_array([
            write("create", [#("value", note("first new"))]),
            write("create", [#("value", note("second new"))]),
            write("create", [
              #("rkey", json.string("named")),
              #("value", note("named")),
            ]),
            write("update", [
              #("rkey", json.string("old")),
              #("value", note("updated")),
            ]),
            write("delete", [#("rkey", json.string("doomed"))]),
          ]),
        ),
      ]),
    )
  assert response.status == 200
  assert event_count(ctx) == events_before + 1
  let head = head(ctx, acme.did)
  assert commit_of(response) == #(cid.to_string(head.commit), head.rev)
  let results =
    read(
      response,
      decode.at(
        ["results"],
        decode.list({
          use kind <- decode.field("$type", decode.string)
          use uri <- decode.optional_field("uri", "", decode.string)
          decode.success(#(kind, uri))
        }),
      ),
    )
  let kinds = list.map(results, fn(r) { r.0 })
  assert kinds
    == [
      "com.atproto.repo.applyWrites#createResult",
      "com.atproto.repo.applyWrites#createResult",
      "com.atproto.repo.applyWrites#createResult",
      "com.atproto.repo.applyWrites#updateResult",
      "com.atproto.repo.applyWrites#deleteResult",
    ]
  let assert [#(_, first), #(_, second), #(_, named), ..] = results
  let rkey = fn(uri) {
    string.split(uri, "/") |> list.last |> result.unwrap("")
  }
  assert rkey(first) != rkey(second)
  assert text_of(ctx, acme.did, rkey(first)) == Ok("first new")
  assert text_of(ctx, acme.did, rkey(second)) == Ok("second new")
  assert rkey(named) == "named"
  assert text_of(ctx, acme.did, "old") == Ok("updated")
  assert text_of(ctx, acme.did, "doomed") == Error(Nil)

  // One bad write and none of them happen.
  let failed =
    call(
      ctx,
      acme,
      "applyWrites",
      json.object([
        #("repo", json.string(acme.did)),
        #(
          "writes",
          json.preprocessed_array([
            write("create", [
              #("rkey", json.string("never")),
              #("value", note("x")),
            ]),
            write("update", [
              #("rkey", json.string("missing")),
              #("value", note("x")),
            ]),
          ]),
        ),
      ]),
    )
  assert failed.status == 400
  assert text_of(ctx, acme.did, "never") == Error(Nil)
  let unknown =
    call(
      ctx,
      acme,
      "applyWrites",
      json.object([
        #("repo", json.string(acme.did)),
        #("writes", json.preprocessed_array([write("upsert", [])])),
      ]),
    )
  assert client.error(unknown) == "InvalidRequest"
  assert event_count(ctx) == events_before + 1
}

// --- who may write -----------------------------------------------------------

pub fn only_the_owner_writes_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  let bravo = client.create_account(ctx, "bravo")
  let body =
    json.object([
      #("repo", json.string(acme.did)),
      #("collection", json.string(notes)),
      #("record", note("hi")),
    ])
  let response = call(ctx, bravo, "createRecord", body)
  assert response.status == 401
  assert client.error(response) == "AuthenticationRequired"
  let by_handle =
    call(
      ctx,
      bravo,
      "putRecord",
      json.object([
        #("repo", json.string("acme.vindor.test")),
        #("collection", json.string(notes)),
        #("rkey", json.string("x")),
        #("record", note("hi")),
      ]),
    )
  assert by_handle.status == 401

  let anonymous = client.post(ctx, "/xrpc/com.atproto.repo.createRecord", body)
  assert anonymous.status == 401
  assert client.error(anonymous) == "AuthenticationRequired"
  let refresh_token =
    client.post_with(
      ctx,
      "/xrpc/com.atproto.repo.createRecord",
      acme.refresh,
      body,
    )
  assert client.error(refresh_token) == "InvalidToken"
  let nobody =
    call(
      ctx,
      acme,
      "createRecord",
      json.object([
        #("repo", json.string("did:plc:nobodyhere")),
        #("collection", json.string(notes)),
        #("record", note("hi")),
      ]),
    )
  assert nobody.status == 403
  assert client.error(nobody) == "AccountNotFound"

  // The owner, by handle.
  let mine =
    call(
      ctx,
      acme,
      "createRecord",
      json.object([
        #("repo", json.string("acme.vindor.test")),
        #("collection", json.string(notes)),
        #("rkey", json.string("mine")),
        #("record", note("mine")),
      ]),
    )
  assert mine.status == 200
  let get = client.get(ctx, "/xrpc/com.atproto.repo.createRecord")
  assert get.status == 405
}

// --- what a record may be ----------------------------------------------------

pub fn records_must_be_atproto_data_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  let attempt = fn(fields: List(#(String, Json))) {
    call(
      ctx,
      acme,
      "createRecord",
      json.object([
        #("repo", json.string(acme.did)),
        #("collection", json.string(notes)),
        ..fields
      ]),
    )
  }
  let refused = fn(fields) {
    let response = attempt(fields)
    response.status == 400 && client.error(response) == "InvalidRequest"
  }
  // No floats in the data model.
  assert refused([
    #("record", json.object([#("weight", json.float(1.5))])),
  ])
  assert refused([#("record", json.string("not an object"))])
  assert refused([#("record", json.array([1, 2], json.int))])
  assert refused([
    #("record", json.object([#("$type", json.string("io.vindor.other"))])),
  ])
  assert refused([#("record", note("x")), #("validate", json.bool(True))])
  assert refused([#("record", note("x")), #("rkey", json.string("a/b"))])
  assert refused([#("record", note("x")), #("rkey", json.string(".."))])
  assert refused([])
  let bad_collection =
    call(
      ctx,
      acme,
      "createRecord",
      json.object([
        #("repo", json.string(acme.did)),
        #("collection", json.string("notes")),
        #("record", note("x")),
      ]),
    )
  assert client.error(bad_collection) == "InvalidRequest"

  // validate: false is not checked, and says nothing about it.
  let unchecked =
    attempt([#("record", note("x")), #("validate", json.bool(False))])
  assert unchecked.status == 200
  assert read(
      unchecked,
      decode.optional_field(
        "validationStatus",
        "",
        decode.string,
        decode.success,
      ),
    )
    == ""

  // Bytes and links come back as they went in.
  let link = client.field(unchecked, "cid")
  let mixed =
    attempt([
      #("rkey", json.string("mixed")),
      #(
        "record",
        json.object([
          #("bytes", json.object([#("$bytes", json.string("AQIDBA"))])),
          #("link", json.object([#("$link", json.string(link))])),
          #("list", json.preprocessed_array([json.int(-7), json.null()])),
        ]),
      ),
    ])
  assert mixed.status == 200
  let response =
    client.get(
      ctx,
      "/xrpc/com.atproto.repo.getRecord?repo="
        <> acme.did
        <> "&collection="
        <> notes
        <> "&rkey=mixed",
    )
  assert read(response, decode.at(["value", "link", "$link"], decode.string))
    == link
  assert read(response, decode.at(["value", "bytes", "$bytes"], decode.string))
    == "AQIDBA"
}

pub fn a_body_over_the_limit_is_refused_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  let big = string.repeat("x", 1_200_000)
  let response =
    call(
      ctx,
      acme,
      "createRecord",
      json.object([
        #("repo", json.string(acme.did)),
        #("collection", json.string(notes)),
        #("record", json.object([#("text", json.string(big))])),
      ]),
    )
  assert response.status == 413
  assert client.error(response) == "PayloadTooLarge"
}

// --- Vindor's own requests ---------------------------------------------------

/// The record `vindor/atproto/repo.profile_record` builds.
fn vindor_profile(name: String) -> Json {
  json.object([
    #("$type", json.string(profile)),
    #("name", json.string(name)),
    #("capabilities", json.string("Cleaning and grounds work")),
    #("naics", json.array(["561720", "561730"], json.string)),
    #("certifications", json.array(["8a"], json.string)),
    #("states", json.array(["VA", "MD"], json.string)),
    #("firstContract", json.bool(False)),
    #("createdAt", json.string("2026-12-12T10:00:00.000Z")),
  ])
}

pub fn vindor_requests_are_accepted_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  // `repo.put`, `repo.create` and `repo.delete` send exactly these fields.
  let put =
    call(
      ctx,
      acme,
      "putRecord",
      json.object([
        #("repo", json.string(acme.did)),
        #("collection", json.string(profile)),
        #("rkey", json.string("self")),
        #("record", vindor_profile("Acme Services")),
      ]),
    )
  assert put.status == 200
  assert client.field(put, "uri")
    == "at://" <> acme.did <> "/" <> profile <> "/self"
  let created =
    call(
      ctx,
      acme,
      "createRecord",
      json.object([
        #("repo", json.string(acme.did)),
        #("collection", json.string("io.vindor.teaming.lookingFor")),
        #(
          "record",
          json.object([
            #("$type", json.string("io.vindor.teaming.lookingFor")),
            #("offering", json.string("sub")),
            #("seeking", json.string("prime")),
            #("notice", json.object([#("noticeId", json.string("abc123"))])),
            #("summary", json.string("Janitorial, two sites")),
            #("naics", json.array(["561720"], json.string)),
            #("states", json.array(["VA"], json.string)),
            #("createdAt", json.string("2026-12-12T10:00:00.000Z")),
          ]),
        ),
      ]),
    )
  assert created.status == 200
  let rkey =
    string.split(client.field(created, "uri"), "/")
    |> list.last
    |> result.unwrap("")
  let deleted =
    call(
      ctx,
      acme,
      "deleteRecord",
      json.object([
        #("repo", json.string(acme.did)),
        #("collection", json.string("io.vindor.teaming.lookingFor")),
        #("rkey", json.string(rkey)),
      ]),
    )
  assert deleted.status == 200
  assert has_commit(deleted)
}

// --- describeRepo ------------------------------------------------------------

pub fn describe_repo_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  assert create(ctx, acme, "a", "a").status == 200
  assert put(ctx, acme, "b", "b", []).status == 200
  let _ =
    call(
      ctx,
      acme,
      "putRecord",
      json.object([
        #("repo", json.string(acme.did)),
        #("collection", json.string(profile)),
        #("rkey", json.string("self")),
        #("record", vindor_profile("Acme")),
      ]),
    )
  let describe = fn(identifier) {
    client.get(ctx, "/xrpc/com.atproto.repo.describeRepo?repo=" <> identifier)
  }
  let decoder = {
    use handle <- decode.field("handle", decode.string)
    use did <- decode.field("did", decode.string)
    use doc_id <- decode.subfield(["didDoc", "id"], decode.string)
    use collections <- decode.field("collections", decode.list(decode.string))
    use correct <- decode.field("handleIsCorrect", decode.bool)
    decode.success(#(handle, did, doc_id, collections, correct))
  }
  let expected = #(
    "acme.vindor.test",
    acme.did,
    acme.did,
    [profile, notes],
    True,
  )
  assert read(describe(acme.did), decoder) == expected
  assert read(describe("acme.vindor.test"), decoder) == expected
  let missing = describe("nobody.vindor.test")
  assert missing.status == 400
  assert client.error(missing) == "RepoNotFound"
}

// --- account events ----------------------------------------------------------

pub fn a_new_account_appends_identity_account_and_commit_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  let assert Ok(log) = events.after_seq(ctx.db, 0, 10)
  let assert [identity, account, commit] = log
  assert identity.did == acme.did
  assert identity.body == events.Identity(handle: Some("acme.vindor.test"))
  assert account.body == events.Account(active: True, status: None)
  let assert events.Commit(since: None, ..) = commit.body
  assert identity.seq < account.seq && account.seq < commit.seq
}

// --- the one writer ----------------------------------------------------------

pub fn requests_cannot_write_on_the_read_connection_test() {
  let ctx = support.context()
  let assert Error(_) =
    sql.run(
      ctx.db,
      "insert into events (time_us, last_us, did, body)
       values (1, 1, 'did:x', x'')",
      [],
    )
  assert event_count(ctx) == 0
}

pub fn a_crash_in_a_write_rolls_it_back_test() {
  let ctx = support.context()
  let insert = fn(conn) {
    sql.run(
      conn,
      "insert into events (time_us, last_us, did, body)
       values (1, 1, 'did:x', x'')",
      [],
    )
  }
  let crashed =
    process.spawn_unlinked(fn() {
      writer.write(ctx.writer, fn(conn) {
        let assert Ok(_) = sqlight.exec("begin", conn)
        let assert Ok(_) = insert(conn)
        panic as "on purpose"
      })
    })
  let ended =
    process.new_selector()
    |> process.select_specific_monitor(process.monitor(crashed), fn(down) {
      down
    })
  let assert Ok(process.ProcessDown(reason: process.Abnormal(_), ..)) =
    process.selector_receive(ended, 5000)
  // Rolled back, and the writer still works.
  assert event_count(ctx) == 0
  let assert Ok(_) = writer.write(ctx.writer, insert)
  assert event_count(ctx) == 1
  // A transaction that answers Error leaves nothing behind.
  let assert Error("no") =
    writer.transaction(ctx.writer, fn(conn) {
      let assert Ok(_) = insert(conn)
      Error("no")
    })
  assert event_count(ctx) == 1
}

/// Twenty `createRecord`s at once against one repository, and five against
/// another, each from its own process.
pub fn concurrent_writes_test_() {
  Timeout(60, concurrent_writes)
}

/// What the test runner reads as "this test may take this many seconds".
pub type Slow {
  Timeout(seconds: Int, run: fn() -> Nil)
}

fn concurrent_writes() -> Nil {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  let bravo = client.create_account(ctx, "bravo")
  let events_before = event_count(ctx)
  let answers = process.new_subject()
  let jobs =
    list.append(
      list.index_map(list.repeat(acme, 20), fn(s, i) { #(s, i) }),
      list.index_map(list.repeat(bravo, 5), fn(s, i) { #(s, i) }),
    )
  list.each(jobs, fn(job) {
    let #(session, n) = job
    process.spawn(fn() {
      let response =
        call(
          ctx,
          session,
          "createRecord",
          json.object([
            #("repo", json.string(session.did)),
            #("collection", json.string(notes)),
            #("record", note("note " <> string.inspect(n))),
          ]),
        )
      process.send(answers, #(session.did, response))
    })
  })
  let responses =
    list.map(jobs, fn(_) {
      let assert Ok(answer) = process.receive(answers, 30_000)
      answer
    })
  assert list.all(responses, fn(r) { { r.1 }.status == 200 })

  // Each made exactly one commit and one event.
  let commits = list.map(responses, fn(r) { commit_of(r.1) })
  assert set.size(set.from_list(commits)) == 25
  assert event_count(ctx) == events_before + 25
  let assert Ok(log) = events.after_seq(ctx.db, 0, 100)
  let logged =
    list.filter_map(log, fn(event) {
      case event.body {
        events.Commit(commit:, rev:, ops: [_], ..) ->
          Ok(#(cid.to_string(commit), rev))
        _ -> Error(Nil)
      }
    })
  assert set.from_list(logged) == set.from_list(commits)

  // Every record is in its repository, and the repository passes the
  // outside check.
  list.each([acme, bravo], fn(session) {
    let mine = list.filter(responses, fn(r) { r.0 == session.did })
    let assert Ok(account) = accounts.by_did(ctx.db, session.did)
    let assert Ok(key) = their_key.from_did_key(account.signing_key)
    let assert Ok(file) = repo.export(ctx.db, session.did)
    let head = head(ctx, session.did)
    list.each(mine, fn(r) {
      let rkey =
        string.split(client.field(r.1, "uri"), "/")
        |> list.last
        |> result.unwrap("")
      let assert Ok(found) =
        proof.verify_record(
          car: file,
          did: session.did,
          collection: notes,
          rkey:,
          key:,
        )
      assert found.commit_rev == head.rev
    })
    let assert Ok(collection) =
      repo.records(
        ctx.db,
        did: session.did,
        collection: notes,
        limit: 100,
        after: None,
        reverse: False,
      )
    assert list.length(collection) == list.length(mine)
  })
}

// --- done when ---------------------------------------------------------------

/// The epic's "done when": a new account signs in, puts its Vindor
/// profile, and the record comes back from `getRecord`, `listRecords` and
/// `/subscribe` (read by Vindor's own decoder) within a second; another
/// account's token cannot write to that repository.
pub fn done_when_test() {
  use base, ctx <- support.serve
  let _ = client.create_account(ctx, "acme")
  let bravo = client.create_account(ctx, "bravo")
  let signed_in =
    client.post(
      ctx,
      "/xrpc/com.atproto.server.createSession",
      json.object([
        #("identifier", json.string("acme.vindor.test")),
        #("password", json.string("correct horse")),
      ]),
    )
  assert signed_in.status == 200
  let acme =
    client.Session(
      did: client.field(signed_in, "did"),
      handle: client.field(signed_in, "handle"),
      access: client.field(signed_in, "accessJwt"),
      refresh: client.field(signed_in, "refreshJwt"),
    )
  let #(stream, inbox) =
    ws_client.open(base <> "/subscribe?wantedCollections=" <> profile)

  let body =
    json.object([
      #("repo", json.string(acme.did)),
      #("collection", json.string(profile)),
      #("rkey", json.string("self")),
      #("record", vindor_profile("Acme Services")),
    ])
  let started = clock.now_micros()
  let written = call(ctx, acme, "putRecord", body)
  assert written.status == 200
  let link = client.field(written, "cid")

  // The stream has it within a second of the write.
  let assert Ok(ws_client.Text(raw)) = process.receive(inbox, 1000)
  let assert Ok(vindor.Commit(
    did:,
    operation: vindor.Create,
    collection:,
    rkey: "self",
    cid: Some(streamed),
    record: Some(record),
    ..,
  )) = vindor.parse(raw)
  assert did == acme.did
  assert collection == profile
  assert streamed == link
  assert decode.run(record, decode.at(["name"], decode.string))
    == Ok("Acme Services")
  assert clock.now_micros() - started < 1_000_000

  let response =
    client.get(
      ctx,
      "/xrpc/com.atproto.repo.getRecord?repo="
        <> acme.did
        <> "&collection="
        <> profile
        <> "&rkey=self",
    )
  assert client.field(response, "cid") == link
  assert read(response, decode.at(["value", "name"], decode.string))
    == "Acme Services"

  let response =
    client.get(
      ctx,
      "/xrpc/com.atproto.repo.listRecords?repo=acme.vindor.test&collection="
        <> profile,
    )
  assert read(
      response,
      decode.at(
        ["records"],
        decode.list({
          use uri <- decode.field("uri", decode.string)
          use cid <- decode.field("cid", decode.string)
          decode.success(#(uri, cid))
        }),
      ),
    )
    == [#("at://" <> acme.did <> "/" <> profile <> "/self", link)]

  ws_client.close(stream)

  // Another account's token cannot write to acme's repository.
  let refused = call(ctx, bravo, "putRecord", body)
  assert refused.status == 401
  assert client.error(refused) == "AuthenticationRequired"
}
