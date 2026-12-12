//// The two WebSocket streams against a real server: a write comes out of
//// both within one second, and a client that reconnects with its last
//// cursor gets every later event exactly once.

import events_test.{split_frame}
import gleam/dict
import gleam/erlang/process
import gleam/int
import gleam/list
import rookery/cbor
import rookery/clock
import rookery/context.{type Context}
import rookery/keys
import rookery/repo
import support
import vindor_jetstream as vindor
import ws_client

const did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"

const notes = "io.vindor.test.note"

fn note(text: String) -> cbor.Value {
  cbor.object([#("$type", cbor.Text(notes)), #("text", cbor.Text(text))])
}

fn with_repo(ctx: Context) -> keys.PrivateKey {
  let key = keys.generate(keys.Secp256k1)
  let assert Ok(_) =
    repo.create(support.writable(ctx), did:, key:, now: clock.now_micros())
  key
}

fn write(ctx: Context, key: keys.PrivateKey, writes: List(repo.Write)) -> Nil {
  let assert Ok(_) =
    support.write(ctx, fn(conn) {
      repo.apply(conn, did:, key:, writes:, now: clock.now_micros())
    })
  Nil
}

fn create(rkey: String) -> repo.Write {
  repo.Create(notes, rkey, note(rkey))
}

/// The seq and the repo of a `#commit` frame.
fn commit_frame(frame: ws_client.Frame) -> #(Int, String) {
  let assert ws_client.Binary(bytes) = frame
  let #(header, body) = split_frame(bytes)
  assert header
    == cbor.object([#("op", cbor.Integer(1)), #("t", cbor.Text("#commit"))])
  let assert cbor.Map(fields) = body
  let assert Ok(cbor.Integer(seq)) = dict.get(fields, "seq")
  let assert Ok(cbor.Text(repo)) = dict.get(fields, "repo")
  #(seq, repo)
}

/// The time_us and rkey of a Jetstream commit message.
fn jetstream_commit(frame: ws_client.Frame) -> #(Int, String) {
  let assert ws_client.Text(raw) = frame
  let assert Ok(vindor.Commit(time_us:, rkey:, did: from, ..)) =
    vindor.parse(raw)
  assert from == did
  #(time_us, rkey)
}

pub fn a_write_comes_out_of_both_streams_within_a_second_test() {
  use base, ctx <- support.serve
  let key = with_repo(ctx)
  let #(firehose, firehose_inbox) =
    ws_client.open(base <> "/xrpc/com.atproto.sync.subscribeRepos")
  let #(jetstream, jetstream_inbox) =
    ws_client.open(base <> "/subscribe?wantedCollections=io.vindor.test.*")
  write(ctx, key, [create("hello")])

  let assert Ok(frame) = process.receive(firehose_inbox, 1000)
  assert commit_frame(frame) == #(2, did)
  let assert Ok(frame) = process.receive(jetstream_inbox, 1000)
  assert jetstream_commit(frame).1 == "hello"
  ws_client.close(firehose)
  ws_client.close(jetstream)
}

pub fn a_firehose_client_that_reconnects_misses_nothing_test() {
  use base, ctx <- support.serve
  let key = with_repo(ctx)
  let url = base <> "/xrpc/com.atproto.sync.subscribeRepos"
  let #(client, inbox) = ws_client.open(url)
  write(ctx, key, [create("a")])
  write(ctx, key, [create("b")])
  let seen = list.map(ws_client.drain(inbox, 500), commit_frame)
  assert list.map(seen, fn(s) { s.0 }) == [2, 3]
  ws_client.close(client)

  // Written while the client is away.
  write(ctx, key, [create("c")])
  write(ctx, key, [create("d"), create("e")])

  let #(client, inbox) = ws_client.open(url <> "?cursor=3")
  write(ctx, key, [create("f")])
  let later = list.map(ws_client.drain(inbox, 500), commit_frame)
  assert list.map(later, fn(s) { s.0 }) == [4, 5, 6]
  ws_client.close(client)

  // From the start: every commit, the repository's first one included.
  let #(client, inbox) = ws_client.open(url <> "?cursor=0")
  let everything = list.map(ws_client.drain(inbox, 500), commit_frame)
  assert list.map(everything, fn(s) { s.0 }) == [1, 2, 3, 4, 5, 6]
  ws_client.close(client)
}

pub fn a_jetstream_client_that_reconnects_misses_nothing_test() {
  use base, ctx <- support.serve
  let key = with_repo(ctx)
  let url = base <> "/subscribe?wantedCollections=" <> notes
  let #(client, inbox) = ws_client.open(url)
  write(ctx, key, [create("a")])
  write(ctx, key, [create("b"), create("c"), create("d")])
  let seen = list.map(ws_client.drain(inbox, 500), jetstream_commit)
  assert list.map(seen, fn(s) { s.1 }) == ["a", "b", "c", "d"]
  ws_client.close(client)

  // The client stopped reading after "b", in the middle of a commit.
  let assert [_, #(cursor, "b"), ..] = seen
  write(ctx, key, [create("e")])
  let #(client, inbox) =
    ws_client.open(url <> "&cursor=" <> int.to_string(cursor))
  write(ctx, key, [create("f")])
  let later = list.map(ws_client.drain(inbox, 500), jetstream_commit)
  assert list.map(later, fn(s) { s.1 }) == ["c", "d", "e", "f"]
  // Every time_us is later than the one before.
  let times = list.map(list.append(list.take(seen, 2), later), fn(s) { s.0 })
  assert list.sort(list.unique(times), int.compare) == times
  ws_client.close(client)
}

pub fn a_cursor_in_the_future_is_refused_test() {
  use base, ctx <- support.serve
  let _ = with_repo(ctx)
  let #(_, inbox) =
    ws_client.open(base <> "/xrpc/com.atproto.sync.subscribeRepos?cursor=99")
  let assert Ok(ws_client.Binary(frame)) = process.receive(inbox, 1000)
  let #(header, body) = split_frame(frame)
  assert header == cbor.object([#("op", cbor.Integer(-1))])
  let assert cbor.Map(fields) = body
  assert dict.get(fields, "error") == Ok(cbor.Text("FutureCursor"))
  assert process.receive(inbox, 1000) == Ok(ws_client.Closed)
}

pub fn jetstream_filters_by_did_test() {
  use base, ctx <- support.serve
  let key = with_repo(ctx)
  let #(mine, mine_inbox) =
    ws_client.open(base <> "/subscribe?wantedDids=" <> did)
  let #(theirs, theirs_inbox) =
    ws_client.open(base <> "/subscribe?wantedDids=did:plc:someoneelse")
  write(ctx, key, [create("x")])
  let assert Ok(frame) = process.receive(mine_inbox, 1000)
  assert jetstream_commit(frame).1 == "x"
  assert process.receive(theirs_inbox, 300) == Error(Nil)
  ws_client.close(mine)
  ws_client.close(theirs)
}
