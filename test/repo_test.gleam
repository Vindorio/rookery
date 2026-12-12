import atproto_repo/car as their_car
import atproto_repo/cid as their_cid
import atproto_repo/key as their_key
import atproto_repo/proof
import dice.{type Random}
import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/string
import rookery/cbor
import rookery/cid
import rookery/keys
import rookery/mst
import rookery/repo
import rookery/tid
import sqlight

const did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"

const start = 1_700_000_000_000_000

fn fresh() -> #(sqlight.Connection, keys.PrivateKey) {
  let assert Ok(conn) = repo.open(":memory:")
  let key = keys.generate(keys.Secp256k1)
  let assert Ok(_) = repo.create(conn, did:, key:, now: start)
  #(conn, key)
}

fn note(text: String) -> cbor.Value {
  cbor.object([
    #("$type", cbor.Text("io.vindor.test.note")),
    #("text", cbor.Text(text)),
  ])
}

pub fn a_new_repository_is_empty_and_signed_test() {
  let #(conn, key) = fresh()
  let assert Ok(head) = repo.head(conn, did)
  // The root of a tree with nothing in it.
  assert cid.to_string(head.data)
    == "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"
  assert tid.parts(head.rev) == Ok(#(start, 0))
  // The commit and the one tree node.
  assert repo.block_count(conn, did) == Ok(2)
  assert repo.create(conn, did:, key:, now: start)
    == Error(repo.RepoExists(did))
  assert repo.head(conn, "did:plc:nobody")
    == Error(repo.NoSuchRepo("did:plc:nobody"))
}

pub fn a_record_goes_in_changes_and_comes_out_test() {
  let #(conn, key) = fresh()
  let write = fn(writes, at) {
    repo.apply(conn, did:, key:, writes:, now: start + at)
  }
  let assert Ok(first) =
    write([repo.Create("io.vindor.test.note", "one", note("hello"))], 1)
  let assert Ok(#(link, value)) =
    repo.record(conn, did:, collection: "io.vindor.test.note", rkey: "one")
  assert value == note("hello")
  // The commit, one new tree node, the record.
  assert list.length(first.blocks) == 3
  assert list.any(first.blocks, fn(block) { block.0 == link })

  let assert Ok(second) =
    write([repo.Update("io.vindor.test.note", "one", note("goodbye"))], 2)
  let assert Ok(#(_, value)) =
    repo.record(conn, did:, collection: "io.vindor.test.note", rkey: "one")
  assert value == note("goodbye")
  assert string.compare(first.head.rev, second.head.rev)
    == string.compare("a", "b")

  let assert Ok(third) = write([repo.Delete("io.vindor.test.note", "one")], 3)
  assert repo.record(conn, did:, collection: "io.vindor.test.note", rkey: "one")
    == Error(repo.NoSuchRecord("io.vindor.test.note/one"))
  // Empty again: the same tree as at the start, and nothing left behind.
  assert cid.to_string(third.head.data)
    == "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"
  assert repo.block_count(conn, did) == Ok(2)
}

pub fn a_write_that_cannot_happen_changes_nothing_test() {
  let #(conn, key) = fresh()
  let write = fn(writes) {
    repo.apply(conn, did:, key:, writes:, now: start + 5)
  }
  let assert Ok(_) = write([repo.Create("c.d.e", "one", note("kept"))])
  let assert Ok(before) = repo.head(conn, did)

  assert write([repo.Create("c.d.e", "one", note("again"))])
    == Error(repo.RecordExists("c.d.e/one"))
  assert write([repo.Update("c.d.e", "two", note("x"))])
    == Error(repo.NoSuchRecord("c.d.e/two"))
  assert write([repo.Delete("c.d.e", "two")])
    == Error(repo.NoSuchRecord("c.d.e/two"))
  assert write([repo.Create("c.d.e", "bad key", note("x"))])
    == Error(repo.InvalidPath("c.d.e/bad key"))
  // A batch whose last write fails: its first write does not happen either.
  assert write([
      repo.Create("c.d.e", "new", note("lost")),
      repo.Delete("c.d.e", "missing"),
    ])
    == Error(repo.NoSuchRecord("c.d.e/missing"))
  assert repo.record(conn, did:, collection: "c.d.e", rkey: "new")
    == Error(repo.NoSuchRecord("c.d.e/new"))
  assert repo.head(conn, did) == Ok(before)
  assert repo.apply(conn, did: "did:plc:nobody", key:, writes: [], now: start)
    == Error(repo.NoSuchRepo("did:plc:nobody"))
}

pub fn a_batch_is_one_commit_and_two_paths_can_share_a_record_test() {
  let #(conn, key) = fresh()
  let assert Ok(applied) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [
        repo.Create("c.d.e", "a", note("same")),
        repo.Create("c.d.e", "b", note("same")),
        repo.Create("c.d.e", "c", note("other")),
        repo.Update("c.d.e", "c", note("changed in the same batch")),
      ],
      now: start + 1,
    )
  let assert Ok(head) = repo.head(conn, did)
  assert head == applied.head
  let assert Ok(#(_, value)) =
    repo.record(conn, did:, collection: "c.d.e", rkey: "c")
  assert value == note("changed in the same batch")
  // The value c had for a moment is not stored, exported or sent; its last
  // value is. Everything in the store came with this commit.
  let name = fn(value) {
    let assert Ok(block) = cbor.encode(value)
    cid.to_string(cid.of_cbor(block))
  }
  let assert Ok(file) = repo.export(conn, did)
  let assert Ok(exported) = their_car.read(file)
  let names = dict.keys(exported.blocks) |> list.map(their_cid.to_string)
  assert list.contains(names, name(note("changed in the same batch")))
  assert list.contains(names, name(note("same")))
  assert !list.contains(names, name(note("other")))
  assert repo.block_count(conn, did) == Ok(list.length(names))
  assert list.sort(
      list.map(applied.blocks, fn(b) { cid.to_string(b.0) }),
      string.compare,
    )
    == list.sort(names, string.compare)
  // Deleting one of two paths that hold the same record keeps the record.
  let assert Ok(_) =
    repo.apply(
      conn,
      did:,
      key:,
      writes: [repo.Delete("c.d.e", "a")],
      now: start + 2,
    )
  let assert Ok(#(_, value)) =
    repo.record(conn, did:, collection: "c.d.e", rkey: "b")
  assert value == note("same")
}

pub fn the_clock_going_backwards_does_not_lower_the_revision_test() {
  let #(conn, key) = fresh()
  let assert Ok(first) =
    repo.apply(conn, did:, key:, writes: [], now: start + 100)
  let assert Ok(second) =
    repo.apply(conn, did:, key:, writes: [], now: start - 1_000_000)
  assert tid.parts(first.head.rev) == Ok(#(start + 100, 0))
  assert tid.parts(second.head.rev) == Ok(#(start + 101, 0))
}

// --- the test the epic is done by ---------------------------------------------

/// 1,000 random creates, updates and deletes in one repository. After every
/// hundredth, the repository is exported as a CAR file and another
/// implementation (atproto_repo) checks the commit's signature and the path
/// to every record, and that deleted records are gone. The store must hold
/// exactly the blocks the export holds.
pub fn a_thousand_random_writes_pass_the_outside_check_test_() {
  // Longer than the five seconds a test gets by default.
  Timeout(300, a_thousand_random_writes)
}

/// What the test runner reads as "this test may take this many seconds".
pub type Slow {
  Timeout(seconds: Int, run: fn() -> Nil)
}

fn a_thousand_random_writes() -> Nil {
  let #(conn, key) = fresh()
  let assert Ok(public) =
    their_key.from_did_key(keys.to_did_key(keys.public(key)))
  let #(model, deleted, _) =
    int.range(
      from: 1,
      to: 1001,
      with: #(dict.new(), dict.new(), dice.seed(2026)),
      run: fn(state, n) {
        let #(model, deleted, source) = state
        let #(writes, model, deleted, source) = step(model, deleted, source, n)
        let assert Ok(_) = repo.apply(conn, did:, key:, writes:, now: start + n)
        case n % 100 {
          0 -> check(conn, public, model, deleted)
          _ -> Nil
        }
        #(model, deleted, source)
      },
    )
  // The run exercised what it is meant to.
  assert dict.size(model) > 100
  assert dict.size(deleted) > 50
  let layers = dict.keys(model) |> list.map(mst.layer) |> list.fold(0, int.max)
  assert layers >= 2
  Nil
}

type Model =
  Dict(String, cbor.Value)

/// One to three writes, chosen by what the model holds.
fn step(
  model: Model,
  deleted: Dict(String, Nil),
  source: Random,
  n: Int,
) -> #(List(repo.Write), Model, Dict(String, Nil), Random) {
  let #(count, source) = dice.next(source, 3)
  int.range(
    from: 0,
    to: count + 1,
    with: #([], model, deleted, source),
    run: fn(state, i) {
      let #(writes, model, deleted, source) = state
      let #(kind, source) = dice.next(source, 10)
      let #(collection, source) = dice.next(source, 3)
      let #(key, source) = dice.next(source, 700)
      let collection = "io.vindor.test.c" <> int.to_string(collection)
      let rkey = "k" <> int.to_string(key)
      let path = collection <> "/" <> rkey
      let value = note(int.to_string(n) <> "." <> int.to_string(i))
      let write = case dict.has_key(model, path), kind {
        False, _ -> repo.Create(collection, rkey, value)
        True, k if k < 5 -> repo.Update(collection, rkey, value)
        True, _ -> repo.Delete(collection, rkey)
      }
      let #(model, deleted) = case write {
        repo.Delete(..) -> #(
          dict.delete(model, path),
          dict.insert(deleted, path, Nil),
        )
        _ -> #(dict.insert(model, path, value), dict.delete(deleted, path))
      }
      #(list.append(writes, [write]), model, deleted, source)
    },
  )
}

fn check(
  conn: sqlight.Connection,
  public: their_key.PublicKey,
  model: Model,
  deleted: Dict(String, Nil),
) -> Nil {
  let assert Ok(file) = repo.export(conn, did)
  let assert Ok(head) = repo.head(conn, did)
  dict.each(model, fn(path, value) {
    let assert [collection, rkey] = string.split(path, "/")
    let assert Ok(found) =
      proof.verify_record(car: file, did:, collection:, rkey:, key: public)
    assert found.commit_rev == head.rev
    // The same record: their decoding of it, encoded again by us.
    let assert Ok(ours) = cbor.encode(value)
    assert their_cid.to_string(found.record_cid)
      == cid.to_string(cid.of_cbor(ours))
    // And the store answers with the same value.
    let assert Ok(#(_, stored)) = repo.record(conn, did:, collection:, rkey:)
    assert stored == value
  })
  dict.each(deleted, fn(path, _) {
    let assert [collection, rkey] = string.split(path, "/")
    assert proof.verify_record(car: file, did:, collection:, rkey:, key: public)
      == Error(proof.RecordNotInTree)
  })
  // Nothing in the store but what the export carries.
  let assert Ok(stored) = repo.block_count(conn, did)
  assert stored == car_block_count(file)
}

fn car_block_count(file: BitArray) -> Int {
  let assert Ok(car) = their_car.read(file)
  dict.size(car.blocks)
}
