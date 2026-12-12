import gleam/bit_array
import gleam/dict
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import rookery/car
import rookery/cbor
import rookery/cid
import rookery/events
import rookery/firehose
import rookery/jetstream
import rookery/keys
import rookery/repo
import sqlight
import vindor_jetstream as vindor

const did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"

const start = 1_700_000_000_000_000

const notes = "io.vindor.test.note"

fn fresh() -> #(sqlight.Connection, keys.PrivateKey) {
  let assert Ok(conn) = repo.open(":memory:")
  let key = keys.generate(keys.Secp256k1)
  let assert Ok(_) = repo.create(conn, did:, key:, now: start)
  #(conn, key)
}

fn note(text: String) -> cbor.Value {
  cbor.object([#("$type", cbor.Text(notes)), #("text", cbor.Text(text))])
}

fn all(conn: sqlight.Connection) -> List(events.Event) {
  let assert Ok(found) = events.after_seq(conn, 0, 1000)
  found
}

fn last(conn: sqlight.Connection) -> events.Event {
  let assert Ok(event) = list.last(all(conn))
  event
}

// --- one commit, one event ------------------------------------------------------

pub fn each_commit_gives_exactly_one_event_test() {
  let #(conn, key) = fresh()
  // Making the repository is the first commit.
  assert events.count(conn) == Ok(1)
  let assert [first] = all(conn)
  let assert events.Commit(since: None, ops: [], prev_data: None, ..) =
    first.body
  assert first.seq == 1

  let assert Ok(applied) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [repo.Create(notes, "one", note("hello"))],
      now: start + 10,
    )
  assert events.count(conn) == Ok(2)
  let event = last(conn)
  assert event.seq == 2
  assert event.did == did
  let assert events.Commit(commit:, rev:, since:, ops:, blocks:, prev_data:) =
    event.body
  assert commit == applied.head.commit
  assert rev == applied.head.rev
  let assert events.Commit(rev: first_rev, ..) = first.body
  assert since == Some(first_rev)
  let assert Ok(empty_tree) =
    cid.parse("bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm")
  assert prev_data == Some(empty_tree)
  let assert Ok(#(record, _)) =
    repo.record(conn, did:, collection: notes, rkey: "one")
  assert ops == [events.Op(events.Create, notes <> "/one", Some(record), None)]
  // The blocks are a CAR file of exactly what the commit added.
  assert car.decode(blocks) == Ok(#(applied.head.commit, applied.blocks))
}

pub fn a_failed_batch_gives_no_event_test() {
  let #(conn, key) = fresh()
  let assert Ok(_) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [repo.Create(notes, "one", note("kept"))],
      now: start + 1,
    )
  assert events.count(conn) == Ok(2)
  let assert Error(repo.NoSuchRecord(_)) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [
        repo.Create(notes, "two", note("lost")),
        repo.Delete(notes, "missing"),
      ],
      now: start + 2,
    )
  let assert Error(repo.RepoExists(_)) =
    repo.create(conn, did:, key:, now: start + 3)
  assert events.count(conn) == Ok(2)
  // And the next commit's event follows on with no gap.
  let assert Ok(_) = repo.apply(conn, did:, key:, writes: [], now: start + 4)
  assert last(conn).seq == 3
}

pub fn ops_say_what_happened_to_each_path_test() {
  let #(conn, key) = fresh()
  let assert Ok(_) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [
        repo.Create(notes, "a", note("a")),
        repo.Create(notes, "b", note("b")),
      ],
      now: start + 1,
    )
  let assert Ok(#(a, _)) = repo.record(conn, did:, collection: notes, rkey: "a")
  let assert Ok(#(b, _)) = repo.record(conn, did:, collection: notes, rkey: "b")
  let assert Ok(_) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [
        repo.Update(notes, "a", note("a2")),
        repo.Delete(notes, "b"),
        // Made and removed in the same batch: nothing happened to it.
        repo.Create(notes, "c", note("c")),
        repo.Delete(notes, "c"),
        repo.Create(notes, "d", note("d")),
        repo.Update(notes, "d", note("d2")),
      ],
      now: start + 2,
    )
  let assert Ok(#(a2, _)) =
    repo.record(conn, did:, collection: notes, rkey: "a")
  let assert Ok(#(d2, _)) =
    repo.record(conn, did:, collection: notes, rkey: "d")
  let assert events.Commit(ops:, ..) = last(conn).body
  assert ops
    == [
      events.Op(events.Update, notes <> "/a", Some(a2), Some(a)),
      events.Op(events.Delete, notes <> "/b", None, Some(b)),
      events.Op(events.Create, notes <> "/d", Some(d2), None),
    ]
}

pub fn times_always_go_up_one_per_operation_test() {
  let #(conn, key) = fresh()
  let write = fn(writes, now) {
    let assert Ok(_) = repo.apply(conn, did:, key:, writes:, now:)
    last(conn)
  }
  let three =
    write(
      [
        repo.Create(notes, "a", note("a")),
        repo.Create(notes, "b", note("b")),
        repo.Create(notes, "c", note("c")),
      ],
      start + 100,
    )
  assert three.time_us == start + 100
  assert events.last_us(three) == start + 102
  // A clock that went backwards, or did not move, still moves the time on.
  let next = write([repo.Delete(notes, "a")], start)
  assert next.time_us == start + 103
  let assert Ok(identity) =
    events.append_identity(
      conn,
      did:,
      handle: Some("acme.vindor.test"),
      now: start,
    )
  assert identity.time_us == start + 104
  assert events.latest(conn) == Ok(#(4, start + 104))
  // Reading by time: everything with a part after the cursor.
  let assert Ok(found) = events.after_time(conn, start + 101, 10)
  assert list.map(found, fn(e) { e.seq }) == [2, 3, 4]
}

pub fn identity_and_account_events_test() {
  let #(conn, _) = fresh()
  let assert Ok(_) =
    events.append_identity(
      conn,
      did:,
      handle: Some("acme.vindor.test"),
      now: start + 1,
    )
  let assert Ok(_) =
    events.append_account(conn, did:, active: True, status: None, now: start)
  let assert Ok(_) =
    events.append_account(
      conn,
      did:,
      active: False,
      status: Some("deactivated"),
      now: start,
    )
  let assert [_, identity, active, inactive] = all(conn)
  assert identity.body == events.Identity(Some("acme.vindor.test"))
  assert active.body == events.Account(True, None)
  assert inactive.body == events.Account(False, Some("deactivated"))
}

// --- firehose frames ------------------------------------------------------------

/// A frame is two DAG-CBOR objects back to back. The strict decoder refuses
/// a cut-short object, so the header ends at the first prefix that decodes.
pub fn split_frame(frame: BitArray) -> #(cbor.Value, cbor.Value) {
  split_at(frame, 1)
}

fn split_at(frame: BitArray, n: Int) -> #(cbor.Value, cbor.Value) {
  let assert Ok(head) = bit_array.slice(frame, 0, n)
  let assert Ok(tail) =
    bit_array.slice(frame, n, bit_array.byte_size(frame) - n)
  case cbor.decode(head) {
    Ok(header) -> {
      let assert Ok(body) = cbor.decode(tail)
      #(header, body)
    }
    Error(_) -> split_at(frame, n + 1)
  }
}

fn field(value: cbor.Value, key: String) -> cbor.Value {
  let assert cbor.Map(fields) = value
  let assert Ok(found) = dict.get(fields, key)
  found
}

fn keys_of(value: cbor.Value) -> List(String) {
  let assert cbor.Map(fields) = value
  dict.keys(fields) |> list.sort(string.compare)
}

pub fn a_commit_frame_has_the_lexicon_fields_test() {
  let #(conn, key) = fresh()
  let assert [first] = all(conn)
  let assert Ok(frame) = firehose.frame(first)
  let #(header, body) = split_frame(frame)
  assert header
    == cbor.object([#("op", cbor.Integer(1)), #("t", cbor.Text("#commit"))])
  assert keys_of(body)
    == [
      "blobs", "blocks", "commit", "ops", "rebase", "repo", "rev", "seq",
      "since", "time", "tooBig",
    ]
  assert field(body, "since") == cbor.Null
  assert field(body, "seq") == cbor.Integer(1)
  assert field(body, "time") == cbor.Text("2023-11-14T22:13:20.000Z")

  let assert Ok(applied) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [repo.Create(notes, "one", note("x"))],
      now: start + 1,
    )
  let assert Ok(_) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [repo.Delete(notes, "one")],
      now: start + 2,
    )
  let assert [_, created, deleted] = all(conn)
  let assert Ok(frame) = firehose.frame(created)
  let #(_, body) = split_frame(frame)
  assert list.contains(keys_of(body), "prevData")
  assert field(body, "repo") == cbor.Text(did)
  assert field(body, "commit") == cbor.Link(applied.head.commit)
  assert field(body, "rev") == cbor.Text(applied.head.rev)
  assert field(body, "rebase") == cbor.Boolean(False)
  assert field(body, "tooBig") == cbor.Boolean(False)
  assert field(body, "blobs") == cbor.Array([])
  let assert cbor.Bytes(blocks) = field(body, "blocks")
  assert car.decode(blocks) == Ok(#(applied.head.commit, applied.blocks))
  let assert cbor.Array([op]) = field(body, "ops")
  assert keys_of(op) == ["action", "cid", "path"]
  assert field(op, "action") == cbor.Text("create")
  assert field(op, "path") == cbor.Text(notes <> "/one")

  let assert Ok(frame) = firehose.frame(deleted)
  let #(_, body) = split_frame(frame)
  let assert cbor.Array([op]) = field(body, "ops")
  assert field(op, "action") == cbor.Text("delete")
  assert field(op, "cid") == cbor.Null
  let assert cbor.Link(_) = field(op, "prev")
}

pub fn identity_account_and_error_frames_test() {
  let #(conn, _) = fresh()
  let assert Ok(identity) =
    events.append_identity(conn, did:, handle: Some("a.vindor.test"), now: 1)
  let assert Ok(account) =
    events.append_account(
      conn,
      did:,
      active: False,
      status: Some("takendown"),
      now: 1,
    )
  let assert Ok(frame) = firehose.frame(identity)
  let #(header, body) = split_frame(frame)
  assert field(header, "t") == cbor.Text("#identity")
  assert keys_of(body) == ["did", "handle", "seq", "time"]
  assert field(body, "handle") == cbor.Text("a.vindor.test")

  let assert Ok(frame) = firehose.frame(account)
  let #(header, body) = split_frame(frame)
  assert field(header, "t") == cbor.Text("#account")
  assert keys_of(body) == ["active", "did", "seq", "status", "time"]
  assert field(body, "active") == cbor.Boolean(False)

  let assert Ok(frame) = firehose.error_frame("FutureCursor", "too far")
  let #(header, body) = split_frame(frame)
  assert header == cbor.object([#("op", cbor.Integer(-1))])
  assert field(body, "error") == cbor.Text("FutureCursor")
}

// --- Jetstream messages ---------------------------------------------------------

fn everything() -> jetstream.Filter {
  jetstream.Filter(collections: [], dids: [])
}

fn parse_all(messages: List(#(Int, String))) -> List(vindor.Event) {
  list.map(messages, fn(message) {
    let assert Ok(event) = vindor.parse(message.1)
    assert event.time_us == message.0
    event
  })
}

pub fn jetstream_messages_parse_with_vindors_reader_test() {
  let #(conn, key) = fresh()
  let assert Ok(_) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [
        repo.Create("io.vindor.teaming.profile", "self", note("profile")),
        repo.Create(notes, "one", note("one")),
      ],
      now: start + 10,
    )
  let assert Ok(_) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [repo.Delete(notes, "one")],
      now: start + 20,
    )
  let assert Ok(_) =
    events.append_identity(conn, did:, handle: Some("a.vindor.test"), now: 0)
  let assert Ok(_) =
    events.append_account(conn, did:, active: True, status: None, now: 0)
  let assert [created, two, deleted, identity, account] = all(conn)
  // A commit with no operations sends nothing.
  assert jetstream.messages(created, after: 0, filter: everything()) == []

  let assert Ok(#(profile_cid, _)) =
    repo.record(
      conn,
      did:,
      collection: "io.vindor.teaming.profile",
      rkey: "self",
    )
  let assert [profile, one] =
    parse_all(jetstream.messages(two, after: 0, filter: everything()))
  let assert vindor.Commit(
    did: profile_did,
    time_us: profile_time,
    operation: vindor.Create,
    collection: "io.vindor.teaming.profile",
    rkey: "self",
    cid: Some(profile_link),
    record: Some(_),
  ) = profile
  assert profile_did == did
  assert profile_time == start + 10
  assert profile_link == cid.to_string(profile_cid)
  let assert vindor.Commit(time_us: one_time, rkey: "one", ..) = one
  assert one_time == start + 11
  // The record is the same value, as atproto JSON.
  let assert [#(_, raw), _] =
    jetstream.messages(two, after: 0, filter: everything())
  assert string.contains(raw, "\"text\":\"profile\"")
  assert string.contains(raw, "\"rev\":")

  let assert [
    vindor.Commit(operation: vindor.Delete, cid: None, record: None, ..),
  ] = parse_all(jetstream.messages(deleted, after: 0, filter: everything()))
  let assert [vindor.Identity(handle: Some("a.vindor.test"), ..)] =
    parse_all(jetstream.messages(identity, after: 0, filter: everything()))
  let assert [vindor.Account(active: True, status: None, ..)] =
    parse_all(jetstream.messages(account, after: 0, filter: everything()))
}

pub fn jetstream_filters_and_cursor_test() {
  let #(conn, key) = fresh()
  let assert Ok(_) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [
        repo.Create("io.vindor.teaming.profile", "self", note("p")),
        repo.Create(notes, "one", note("one")),
        repo.Create("io.vindor.teaming.post", "x", note("x")),
      ],
      now: start + 10,
    )
  let event = last(conn)
  let collections = fn(filter) {
    jetstream.messages(event, after: 0, filter:)
    |> parse_all
    |> list.map(fn(e) {
      let assert vindor.Commit(collection:, ..) = e
      collection
    })
  }
  assert collections(jetstream.Filter(["io.vindor.teaming.*"], []))
    == ["io.vindor.teaming.profile", "io.vindor.teaming.post"]
  assert collections(jetstream.Filter([notes], [])) == [notes]
  assert collections(jetstream.Filter([], [did])) |> list.length == 3
  assert collections(jetstream.Filter([], ["did:plc:someoneelse"])) == []
  // Resuming from the first operation's time gives the other two.
  assert jetstream.messages(event, after: start + 10, filter: everything())
    |> list.map(fn(m) { m.0 })
    == [start + 11, start + 12]
  let identity_filter = jetstream.Filter([notes], [])
  let assert Ok(identity) =
    events.append_identity(conn, did:, handle: None, now: 0)
  // Identity events are not filtered by collection.
  let assert [vindor.Identity(handle: None, ..)] =
    parse_all(jetstream.messages(identity, after: 0, filter: identity_filter))
}
