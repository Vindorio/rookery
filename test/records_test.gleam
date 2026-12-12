import atproto_repo/key as their_key
import atproto_repo/proof
import gleam/dynamic/decode
import gleam/http
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import rookery/atjson
import rookery/cbor
import rookery/cid
import rookery/context.{type Context}
import rookery/keys
import rookery/repo
import rookery/router
import support
import wisp
import wisp/simulate

const did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"

const other = "did:plc:abcdefghijklmnopqrstuvwx"

const start = 1_700_000_000_000_000

const notes = "io.vindor.test.note"

fn note(text: String) -> cbor.Value {
  cbor.object([#("$type", cbor.Text(notes)), #("text", cbor.Text(text))])
}

/// A server context with one repository holding notes `a` to `e`.
fn with_notes() -> #(Context, keys.PrivateKey) {
  let ctx = support.context()
  let db = support.writable(ctx)
  let key = keys.generate(keys.Secp256k1)
  let assert Ok(_) = repo.create(db, did:, key:, now: start)
  let writes =
    list.map(["c", "a", "e", "b", "d"], fn(rkey) {
      repo.Create(notes, rkey, note("note " <> rkey))
    })
  let assert Ok(_) = repo.apply(db, did:, key:, writes:, now: start + 1)
  #(ctx, key)
}

fn get(ctx: Context, path: String) -> wisp.Response {
  router.handle(simulate.request(http.Get, path), ctx)
}

fn body(response: wisp.Response, decoder: decode.Decoder(a)) -> a {
  let assert Ok(value) = json.parse(simulate.read_body(response), decoder)
  value
}

fn error_name(response: wisp.Response) -> String {
  body(response, decode.at(["error"], decode.string))
}

// --- getRecord ----------------------------------------------------------------

pub fn get_record_answers_uri_cid_and_value_test() {
  let #(ctx, _) = with_notes()
  let response =
    get(
      ctx,
      "/xrpc/com.atproto.repo.getRecord?repo="
        <> did
        <> "&collection="
        <> notes
        <> "&rkey=b",
    )
  assert response.status == 200
  let #(uri, link, text) =
    body(response, {
      use uri <- decode.field("uri", decode.string)
      use link <- decode.field("cid", decode.string)
      use text <- decode.subfield(["value", "text"], decode.string)
      decode.success(#(uri, link, text))
    })
  assert uri == "at://" <> did <> "/" <> notes <> "/b"
  assert text == "note b"
  let assert Ok(#(stored, _)) =
    repo.record(ctx.db, did:, collection: notes, rkey: "b")
  assert link == cid.to_string(stored)

  // The same version by CID; any other CID is not found.
  let path =
    "/xrpc/com.atproto.repo.getRecord?repo="
    <> did
    <> "&collection="
    <> notes
    <> "&rkey=b&cid="
  assert get(ctx, path <> link).status == 200
  let assert Ok(#(other_link, _)) =
    repo.record(ctx.db, did:, collection: notes, rkey: "a")
  let response = get(ctx, path <> cid.to_string(other_link))
  assert response.status == 400
  assert error_name(response) == "RecordNotFound"
}

pub fn get_record_that_is_not_there_test() {
  let #(ctx, _) = with_notes()
  let response =
    get(
      ctx,
      "/xrpc/com.atproto.repo.getRecord?repo="
        <> did
        <> "&collection="
        <> notes
        <> "&rkey=zzz",
    )
  assert response.status == 400
  assert error_name(response) == "RecordNotFound"

  let response =
    get(
      ctx,
      "/xrpc/com.atproto.repo.getRecord?repo="
        <> other
        <> "&collection="
        <> notes
        <> "&rkey=a",
    )
  assert response.status == 400
  assert error_name(response) == "InvalidRequest"

  let response =
    get(ctx, "/xrpc/com.atproto.repo.getRecord?repo=" <> did <> "&rkey=a")
  assert response.status == 400
  assert error_name(response) == "InvalidRequest"

  let response =
    router.handle(
      simulate.request(
        http.Post,
        "/xrpc/com.atproto.repo.getRecord?repo="
          <> did
          <> "&collection="
          <> notes
          <> "&rkey=a",
      ),
      ctx,
    )
  assert response.status == 405
}

pub fn record_values_come_out_as_atproto_json_test() {
  let ctx = support.context()
  let db = support.writable(ctx)
  let key = keys.generate(keys.Secp256k1)
  let assert Ok(_) = repo.create(db, did:, key:, now: start)
  let assert Ok(#(link, _)) = {
    let assert Ok(_) =
      repo.apply(
        db,
        did:,
        key:,
        writes: [repo.Create(notes, "target", note("target"))],
        now: start + 1,
      )
    repo.record(ctx.db, did:, collection: notes, rkey: "target")
  }
  let value =
    cbor.object([
      #("$type", cbor.Text(notes)),
      #("bytes", cbor.Bytes(<<1, 2, 3, 4>>)),
      #("link", cbor.Link(link)),
      #("list", cbor.Array([cbor.Integer(-7), cbor.Null, cbor.Boolean(True)])),
    ])
  let assert Ok(_) =
    repo.apply(
      db,
      did:,
      key:,
      writes: [repo.Create(notes, "mixed", value)],
      now: start + 2,
    )
  let response =
    get(
      ctx,
      "/xrpc/com.atproto.repo.getRecord?repo="
        <> did
        <> "&collection="
        <> notes
        <> "&rkey=mixed",
    )
  let #(bytes, linked, value_back) =
    body(response, {
      use bytes <- decode.subfield(["value", "bytes", "$bytes"], decode.string)
      use linked <- decode.subfield(["value", "link", "$link"], decode.string)
      use value <- decode.field("value", atjson.decoder())
      decode.success(#(bytes, linked, value))
    })
  // Base64 without padding.
  assert bytes == "AQIDBA"
  assert linked == cid.to_string(link)
  assert value_back == value
}

// --- listRecords --------------------------------------------------------------

fn list_page(
  ctx: Context,
  query: String,
) -> #(Int, List(String), Option(String)) {
  let response =
    get(
      ctx,
      "/xrpc/com.atproto.repo.listRecords?repo="
        <> did
        <> "&collection="
        <> notes
        <> query,
    )
  case response.status {
    200 -> {
      let #(rkeys, cursor) =
        body(response, {
          use uris <- decode.field(
            "records",
            decode.list(decode.at(["uri"], decode.string)),
          )
          use cursor <- decode.optional_field(
            "cursor",
            None,
            decode.map(decode.string, Some),
          )
          decode.success(#(uris, cursor))
        })
      let prefix = "at://" <> did <> "/" <> notes <> "/"
      let rkeys =
        list.map(rkeys, fn(uri) {
          assert string.starts_with(uri, prefix)
          string.drop_start(uri, string.length(prefix))
        })
      #(200, rkeys, cursor)
    }
    status -> #(status, [], None)
  }
}

pub fn list_records_pages_newest_key_first_test() {
  let #(ctx, _) = with_notes()
  assert list_page(ctx, "") == #(200, ["e", "d", "c", "b", "a"], None)
  assert list_page(ctx, "&limit=2") == #(200, ["e", "d"], Some("d"))
  assert list_page(ctx, "&limit=2&cursor=d") == #(200, ["c", "b"], Some("b"))
  assert list_page(ctx, "&limit=2&cursor=b") == #(200, ["a"], None)
  assert list_page(ctx, "&reverse=true&limit=3")
    == #(200, ["a", "b", "c"], Some("c"))
  assert list_page(ctx, "&reverse=true&limit=3&cursor=c")
    == #(200, ["d", "e"], None)
  assert list_page(ctx, "&limit=0").0 == 400
  assert list_page(ctx, "&limit=101").0 == 400
  assert list_page(ctx, "&reverse=maybe").0 == 400
  // A collection with nothing in it.
  let response =
    get(
      ctx,
      "/xrpc/com.atproto.repo.listRecords?repo="
        <> did
        <> "&collection=io.vindor.test.empty",
    )
  assert simulate.read_body(response) == "{\"records\":[]}"
}

// --- sync ---------------------------------------------------------------------

pub fn get_repo_is_a_car_file_that_passes_the_outside_check_test() {
  let #(ctx, key) = with_notes()
  let response = get(ctx, "/xrpc/com.atproto.sync.getRepo?did=" <> did)
  assert response.status == 200
  assert list.key_find(response.headers, "content-type")
    == Ok("application/vnd.ipld.car")
  let file = simulate.read_body_bits(response)
  let assert Ok(public) =
    their_key.from_did_key(keys.to_did_key(keys.public(key)))
  let assert Ok(head) = repo.head(ctx.db, did)
  list.each(["a", "b", "c", "d", "e"], fn(rkey) {
    let assert Ok(found) =
      proof.verify_record(
        car: file,
        did:,
        collection: notes,
        rkey:,
        key: public,
      )
    assert found.commit_rev == head.rev
  })

  let response = get(ctx, "/xrpc/com.atproto.sync.getRepo?did=" <> other)
  assert response.status == 400
  assert error_name(response) == "RepoNotFound"
}

pub fn get_latest_commit_test() {
  let #(ctx, _) = with_notes()
  let assert Ok(head) = repo.head(ctx.db, did)
  let response = get(ctx, "/xrpc/com.atproto.sync.getLatestCommit?did=" <> did)
  assert body(response, {
      use link <- decode.field("cid", decode.string)
      use rev <- decode.field("rev", decode.string)
      decode.success(#(link, rev))
    })
    == #(cid.to_string(head.commit), head.rev)
  let response =
    get(ctx, "/xrpc/com.atproto.sync.getLatestCommit?did=" <> other)
  assert response.status == 400
  assert error_name(response) == "RepoNotFound"
}

pub fn list_repos_and_repos_by_collection_test() {
  let #(ctx, key) = with_notes()
  let db = support.writable(ctx)
  let assert Ok(_) = repo.create(db, did: other, key:, now: start)
  let assert Ok(_) =
    repo.apply(
      db,
      did: other,
      key:,
      writes: [repo.Create("io.vindor.test.other", "x", note("x"))],
      now: start + 5,
    )
  let page = fn(path) {
    body(get(ctx, path), {
      use dids <- decode.field(
        "repos",
        decode.list(decode.at(["did"], decode.string)),
      )
      use cursor <- decode.optional_field(
        "cursor",
        None,
        decode.map(decode.string, Some),
      )
      decode.success(#(dids, cursor))
    })
  }
  // In DID order: `abc...` before `ewv...`.
  assert page("/xrpc/com.atproto.sync.listRepos") == #([other, did], None)
  assert page("/xrpc/com.atproto.sync.listRepos?limit=1")
    == #([other], Some(other))
  assert page("/xrpc/com.atproto.sync.listRepos?limit=1&cursor=" <> other)
    == #([did], Some(did))
  assert page("/xrpc/com.atproto.sync.listRepos?limit=1&cursor=" <> did)
    == #([], None)
  let assert Ok(head) = repo.head(ctx.db, did)
  let entry =
    body(get(ctx, "/xrpc/com.atproto.sync.listRepos?cursor=" <> other), {
      use first <- decode.field(
        "repos",
        decode.at([0], {
          use head <- decode.field("head", decode.string)
          use rev <- decode.field("rev", decode.string)
          use active <- decode.field("active", decode.bool)
          decode.success(#(head, rev, active))
        }),
      )
      decode.success(first)
    })
  assert entry == #(cid.to_string(head.commit), head.rev, True)

  assert page(
      "/xrpc/com.atproto.sync.listReposByCollection?collection=" <> notes,
    )
    == #([did], None)
  assert page(
      "/xrpc/com.atproto.sync.listReposByCollection?collection=io.vindor.test.other",
    )
    == #([other], None)
  assert get(ctx, "/xrpc/com.atproto.sync.listReposByCollection").status == 400
}

// --- atproto JSON -------------------------------------------------------------

pub fn atproto_json_round_trips_test() {
  let link = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"
  let text =
    "{\"a\":[1,-2,null,true,false,\"x\"],\"b\":{\"$bytes\":\"AAEC/w\"},\"c\":{\"$link\":\""
    <> link
    <> "\"},\"d\":{}}"
  let assert Ok(value) = atjson.parse(text)
  let assert Ok(parsed_link) = cid.parse(link)
  assert value
    == cbor.object([
      #(
        "a",
        cbor.Array([
          cbor.Integer(1),
          cbor.Integer(-2),
          cbor.Null,
          cbor.Boolean(True),
          cbor.Boolean(False),
          cbor.Text("x"),
        ]),
      ),
      #("b", cbor.Bytes(<<0, 1, 2, 255>>)),
      #("c", cbor.Link(parsed_link)),
      #("d", cbor.object([])),
    ])
  assert atjson.parse(json.to_string(atjson.to_json(value))) == Ok(value)
  // Padded base64 is read too.
  assert atjson.parse("{\"$bytes\":\"AAEC/w==\"}")
    == Ok(cbor.Bytes(<<0, 1, 2, 255>>))
  // No floats in the data model, and a `$link` must be a CID.
  assert atjson.parse("{\"n\":1.5}") == Error(Nil)
  assert atjson.parse("{\"$link\":\"not a cid\"}") == Error(Nil)
  // An object with `$link` and more is an ordinary object.
  let assert Ok(cbor.Map(_)) = atjson.parse("{\"$link\":\"x\",\"y\":1}")
}
