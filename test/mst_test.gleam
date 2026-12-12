import atproto_repo/key as their_key
import atproto_repo/proof
import dice
import gleam/bit_array
import gleam/dict
import gleam/int
import gleam/list
import gleam/string
import rookery/car
import rookery/cbor
import rookery/cid.{type Cid}
import rookery/commit
import rookery/keys
import rookery/mst
import rookery/tid

const did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"

fn leaf() -> Cid {
  let assert Ok(leaf) =
    cid.parse("bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454")
  leaf
}

fn root_of(rkeys: List(String)) -> String {
  let records =
    list.map(rkeys, fn(rkey) { #("com.example.record/" <> rkey, leaf()) })
  let assert Ok(tree) = mst.build(records)
  cid.to_string(tree.root)
}

pub fn a_path_lives_on_the_layer_its_hash_gives_test() {
  // The examples in the repository spec.
  assert mst.layer("2653ae71") == 0
  assert mst.layer("blue") == 1
  assert mst.layer("app.bsky.feed.post/454397e440ec") == 4
  assert mst.layer("app.bsky.feed.post/9adeb165882c") == 8
}

pub fn known_trees_have_their_known_roots_test() {
  // The trees the reference implementation tests itself against.
  assert root_of([])
    == "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"
  assert root_of(["3jqfcqzm3fo2j"])
    == "bafyreibj4lsc3aqnrvphp5xmrnfoorvru4wynt6lwidqbm2623a6tatzdu"
  // One path on layer 2: the root holds it, with nothing above or below.
  assert root_of(["3jqfcqzm3fx2j"])
    == "bafyreih7wfei65pxzhauoibu3ls7jgmkju4bspy4t2ha2qdjnzqvoy33ai"
  // Four paths on layer 0 and one on layer 1.
  assert root_of([
      "3jqfcqzm3fp2j", "3jqfcqzm3fr2j", "3jqfcqzm3fs2j", "3jqfcqzm3ft2j",
      "3jqfcqzm4fc2j",
    ])
    == "bafyreicmahysq4n6wfuxo522m6dpiy7z7qzym3dzs756t5n7nfdgccwq7m"
}

pub fn the_top_of_the_tree_goes_when_its_only_path_goes_test() {
  let with_layer_one = [
    "3jqfcqzm3fn2j", "3jqfcqzm3fo2j", "3jqfcqzm3fp2j", "3jqfcqzm3fs2j",
    "3jqfcqzm3ft2j", "3jqfcqzm3fu2j",
  ]
  assert root_of(with_layer_one)
    == "bafyreifnqrwbk6ffmyaz5qtujqrzf5qmxf7cbxvgzktl4e3gabuxbtatv4"
  assert root_of(list.filter(with_layer_one, fn(k) { k != "3jqfcqzm3fs2j" }))
    == "bafyreie4kjuxbwkhzg2i5dljaswcroeih4dgiqq6pazcmunwt2byd725vi"
}

pub fn a_path_two_layers_up_splits_the_layers_below_test() {
  let layer_one = [
    "3jqfcqzm3fo2j", "3jqfcqzm3fp2j", "3jqfcqzm3fr2j", "3jqfcqzm3fs2j",
    "3jqfcqzm3ft2j", "3jqfcqzm3fz2j", "3jqfcqzm4fc2j", "3jqfcqzm4fd2j",
    "3jqfcqzm4ff2j", "3jqfcqzm4fg2j", "3jqfcqzm4fh2j",
  ]
  assert root_of(layer_one)
    == "bafyreiettyludka6fpgp33stwxfuwhkzlur6chs4d2v4nkmq2j3ogpdjem"
  assert root_of(["3jqfcqzm3fx2j", ..layer_one])
    == "bafyreid2x5eqs4w4qxvc5jiwda4cien3gw2q6cshofxwnvv7iucrmfohpm"
}

pub fn a_layer_with_no_paths_still_has_a_node_test() {
  // Layer 0 only, then a path on layer 2 between them, then one on layer 1.
  assert root_of(["3jqfcqzm3ft2j", "3jqfcqzm3fz2j"])
    == "bafyreidfcktqnfmykz2ps3dbul35pepleq7kvv526g47xahuz3rqtptmky"
  assert root_of(["3jqfcqzm3ft2j", "3jqfcqzm3fx2j", "3jqfcqzm3fz2j"])
    == "bafyreiavxaxdz7o7rbvr3zg2liox2yww46t7g6hkehx4i4h3lwudly7dhy"
  assert root_of([
      "3jqfcqzm3ft2j", "3jqfcqzm3fx2j", "3jqfcqzm3fz2j", "3jqfcqzm4fd2j",
    ])
    == "bafyreig4jv3vuajbsybhyvb7gggvpwh2zszwfyttjrj6qwvcsp24h6popu"
}

pub fn the_order_records_are_given_in_does_not_matter_test() {
  let rkeys = [
    "3jqfcqzm3fp2j",
    "3jqfcqzm3fr2j",
    "3jqfcqzm3fs2j",
    "3jqfcqzm3ft2j",
  ]
  assert root_of(rkeys) == root_of(list.reverse(rkeys))
}

pub fn bad_paths_and_repeats_are_refused_test() {
  list.each(
    [
      "",
      "nocollection",
      "/rkey",
      "collection/",
      "a/b/c",
      "a b/c",
      "a/b c",
      "a/é",
      "a/" <> string.repeat("k", 1024),
    ],
    fn(path) {
      assert !mst.is_valid_path(path)
      assert mst.build([#(path, leaf())]) == Error(mst.InvalidPath(path))
    },
  )
  assert mst.is_valid_path("io.vindor.teaming.profile/self")
  assert mst.is_valid_path("a/b:c~d_e-f.g")
  assert mst.build([#("a/b", leaf()), #("a/b", leaf())])
    == Error(mst.DuplicatePath("a/b"))
}

pub fn the_outside_library_finds_every_record_in_a_signed_repository_test() {
  // 400 records with random keys, so several layers. For each one, the
  // other implementation checks the commit's signature and walks the tree
  // from the commit to the record.
  let key = keys.generate(keys.Secp256k1)
  let assert Ok(public) =
    their_key.from_did_key(keys.to_did_key(keys.public(key)))
  let #(records, _) =
    int.range(
      from: 0,
      to: 400,
      with: #(dict.new(), dice.seed(11)),
      run: fn(acc, n) {
        let #(records, source) = acc
        let #(a, source) = dice.next(source, 1_000_000)
        let #(collection, source) = dice.next(source, 3)
        let path =
          "io.vindor.test.c"
          <> int.to_string(collection)
          <> "/"
          <> int.to_string(a)
        let assert Ok(block) =
          cbor.encode(cbor.object([#("n", cbor.Integer(n))]))
        #(dict.insert(records, path, block), source)
      },
    )
  let entries =
    dict.to_list(records) |> list.map(fn(r) { #(r.0, cid.of_cbor(r.1)) })
  let assert Ok(tree) = mst.build(entries)
  let top =
    list.fold(entries, 0, fn(top, entry) { int.max(top, mst.layer(entry.0)) })
  assert top >= 2
  let rev = tid.from_parts(micros: 1_700_000_000_000_000, clock: 1)
  let assert Ok(head) = commit.sign(did:, rev:, data: tree.root, key:)
  let record_blocks =
    dict.values(records) |> list.map(fn(block) { #(cid.of_cbor(block), block) })
  let assert Ok(file) =
    car.encode(
      root: head.cid,
      blocks: list.flatten([
        [#(head.cid, head.block)],
        tree.blocks,
        record_blocks,
      ]),
    )
  list.each(entries, fn(entry) {
    let assert [collection, rkey] = string.split(entry.0, "/")
    let assert Ok(found) =
      proof.verify_record(car: file, did:, collection:, rkey:, key: public)
    assert found.commit_rev == rev
    assert bit_array.base16_encode(their_cid_bytes(found))
      == bit_array.base16_encode(cid.to_bytes(entry.1))
  })
  // A record that is not there, another repository's DID, another key.
  assert proof.verify_record(
      car: file,
      did:,
      collection: "io.vindor.test.c0",
      rkey: "absent",
      key: public,
    )
    == Error(proof.RecordNotInTree)
  let assert [first, ..] = entries
  let assert [collection, rkey] = string.split(first.0, "/")
  let assert Error(_) =
    proof.verify_record(
      car: file,
      did: "did:plc:other",
      collection:,
      rkey:,
      key: public,
    )
  let assert Ok(stranger) =
    their_key.from_did_key(
      keys.to_did_key(keys.public(keys.generate(keys.Secp256k1))),
    )
  let assert Error(proof.BadSignature(_)) =
    proof.verify_record(car: file, did:, collection:, rkey:, key: stranger)
}

fn their_cid_bytes(found: proof.VerifiedRecord) -> BitArray {
  their_cid_to_bytes(found.record_cid)
}

@external(erlang, "atproto_repo@cid", "to_bytes")
fn their_cid_to_bytes(cid: a) -> BitArray

pub fn our_own_check_of_a_commit_agrees_test() {
  let key = keys.generate(keys.Secp256k1)
  let assert Ok(tree) = mst.build([])
  let assert Ok(head) =
    commit.sign(did:, rev: "3jzfcijpj2z2a", data: tree.root, key:)
  let assert Ok(read) = commit.verify(head.block, keys.public(key))
  assert read == head
  // Another key, and a block with one byte changed.
  assert commit.verify(head.block, keys.public(keys.generate(keys.Secp256k1)))
    == Error(Nil)
  let size = bit_array.byte_size(head.block) - 1
  let assert <<start:bytes-size(size), last>> = head.block
  let flipped = { last + 1 } % 256
  let changed = <<start:bits, flipped>>
  assert commit.verify(changed, keys.public(key)) == Error(Nil)
}
