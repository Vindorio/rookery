import atproto_repo/cid as their_cid
import atproto_repo/dag_cbor as theirs
import dice.{type Random}
import gleam/bit_array
import gleam/dict
import gleam/int
import gleam/list
import gleam/string
import rookery/base32
import rookery/base58
import rookery/cbor
import rookery/cid
import rookery/tid
import rookery/varint

// --- base32, base58, varint -------------------------------------------------

pub fn base32_matches_the_rfc_test() {
  // RFC 4648 test vectors, lower case, no padding.
  assert base32.encode(<<"":utf8>>, base32.Standard) == ""
  assert base32.encode(<<"f":utf8>>, base32.Standard) == "my"
  assert base32.encode(<<"fo":utf8>>, base32.Standard) == "mzxq"
  assert base32.encode(<<"foo":utf8>>, base32.Standard) == "mzxw6"
  assert base32.encode(<<"foob":utf8>>, base32.Standard) == "mzxw6yq"
  assert base32.encode(<<"fooba":utf8>>, base32.Standard) == "mzxw6ytb"
  assert base32.encode(<<"foobar":utf8>>, base32.Standard) == "mzxw6ytboi"
  assert base32.decode("mzxw6ytboi", base32.Standard) == Ok(<<"foobar":utf8>>)
  assert base32.decode("mzxw6yq", base32.Standard) == Ok(<<"foob":utf8>>)
}

pub fn base32_refuses_what_it_would_not_write_test() {
  // An upper-case letter, a character outside the alphabet, a length no
  // whole number of bytes gives, and leftover bits that are not zero.
  assert base32.decode("MZXQ", base32.Standard) == Error(Nil)
  assert base32.decode("mz1q", base32.Standard) == Error(Nil)
  assert base32.decode("m", base32.Standard) == Error(Nil)
  assert base32.decode("mz", base32.Standard) == Error(Nil)
}

pub fn base58_matches_known_values_test() {
  assert base58.encode(<<"Hello World!":utf8>>) == "2NEpo7TZRRrLZSi2U"
  assert base58.decode("2NEpo7TZRRrLZSi2U") == Ok(<<"Hello World!":utf8>>)
  // Leading zero bytes become leading ones.
  assert base58.encode(<<0, 0, 40, 127, 180, 205>>) == "11233QC4"
  assert base58.decode("11233QC4") == Ok(<<0, 0, 40, 127, 180, 205>>)
  assert base58.decode("0OIl") == Error(Nil)
}

pub fn varint_round_trips_test() {
  assert varint.encode(0) == <<0>>
  assert varint.encode(127) == <<127>>
  assert varint.encode(128) == <<128, 1>>
  assert varint.encode(300) == <<172, 2>>
  list.each([0, 1, 127, 128, 255, 300, 16_384, 1_000_000], fn(n) {
    assert varint.take(<<varint.encode(n):bits, 9>>) == Ok(#(n, <<9>>))
  })
  assert varint.take(<<128>>) == Error(Nil)
}

// --- CIDs -------------------------------------------------------------------

pub fn the_empty_tree_node_has_its_well_known_cid_test() {
  // {"e": [], "l": null}: the root of every empty repository.
  let assert Ok(block) =
    cbor.encode(cbor.object([#("e", cbor.Array([])), #("l", cbor.Null)]))
  assert block == <<0xA2, 0x61, 0x65, 0x80, 0x61, 0x6C, 0xF6>>
  let link = cid.of_cbor(block)
  assert cid.to_string(link)
    == "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"
  assert cid.parse(cid.to_string(link)) == Ok(link)
  assert cid.from_bytes(cid.to_bytes(link)) == Ok(link)
  assert cid.matches(link, block)
  assert !cid.matches(link, <<block:bits, 0>>)
}

pub fn a_cid_agrees_with_the_outside_library_test() {
  list.each([<<>>, <<1, 2, 3>>, <<"hello":utf8>>], fn(block) {
    assert cid.to_string(cid.of_cbor(block))
      == their_cid.to_string(their_cid.for_block(their_cid.DagCbor, block))
    assert cid.to_string(cid.of_raw(block))
      == their_cid.to_string(their_cid.for_block(their_cid.Raw, block))
  })
}

pub fn a_cid_that_is_not_ours_is_refused_test() {
  // CIDv0, another hash, a cut-off digest, trailing bytes.
  assert cid.parse("QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG")
    == Error(Nil)
  assert cid.from_bytes(<<1, 0x71, 0x13, 0x20, 0:size(256)>>) == Error(Nil)
  assert cid.from_bytes(<<1, 0x71, 0x12, 0x20, 0:size(248)>>) == Error(Nil)
  assert cid.from_bytes(<<1, 0x71, 0x12, 0x20, 0:size(264)>>) == Error(Nil)
}

// --- DAG-CBOR ---------------------------------------------------------------

pub fn numbers_take_the_fewest_bytes_test() {
  assert cbor.encode(cbor.Integer(0)) == Ok(<<0x00>>)
  assert cbor.encode(cbor.Integer(23)) == Ok(<<0x17>>)
  assert cbor.encode(cbor.Integer(24)) == Ok(<<0x18, 24>>)
  assert cbor.encode(cbor.Integer(255)) == Ok(<<0x18, 255>>)
  assert cbor.encode(cbor.Integer(256)) == Ok(<<0x19, 1, 0>>)
  assert cbor.encode(cbor.Integer(65_536)) == Ok(<<0x1A, 0, 1, 0, 0>>)
  assert cbor.encode(cbor.Integer(4_294_967_296))
    == Ok(<<0x1B, 0, 0, 0, 1, 0, 0, 0, 0>>)
  assert cbor.encode(cbor.Integer(-1)) == Ok(<<0x20>>)
  assert cbor.encode(cbor.Integer(-25)) == Ok(<<0x38, 24>>)
  assert cbor.encode(cbor.Integer(18_446_744_073_709_551_616))
    == Error(cbor.IntegerOutOfRange(18_446_744_073_709_551_616))
}

pub fn the_largest_numbers_round_trip_test() {
  list.each(
    [
      18_446_744_073_709_551_615, -18_446_744_073_709_551_616,
      9_007_199_254_740_992, -9_007_199_254_740_993, 4_294_967_295,
      -4_294_967_297,
    ],
    fn(n) {
      let assert Ok(bytes) = cbor.encode(cbor.Integer(n))
      assert cbor.decode(bytes) == Ok(cbor.Integer(n))
    },
  )
  assert cbor.encode(cbor.Integer(-18_446_744_073_709_551_617))
    == Error(cbor.IntegerOutOfRange(-18_446_744_073_709_551_617))
}

pub fn map_keys_sort_by_length_then_bytes_test() {
  let value =
    cbor.object([
      #("bb", cbor.Integer(1)),
      #("a", cbor.Integer(2)),
      #("c", cbor.Integer(3)),
      #("aaa", cbor.Integer(4)),
    ])
  assert cbor.encode(value)
    == Ok(<<
      0xA4, 0x61, "a":utf8, 2, 0x61, "c":utf8, 3, 0x62, "bb":utf8, 1, 0x63,
      "aaa":utf8, 4,
    >>)
}

pub fn decoding_refuses_every_other_way_to_write_a_value_test() {
  // A number in more bytes than it needs.
  assert cbor.decode(<<0x18, 5>>) == Error(cbor.NotShortestForm)
  assert cbor.decode(<<0x19, 0, 200>>) == Error(cbor.NotShortestForm)
  // A length in more bytes than it needs.
  assert cbor.decode(<<0x58, 1, 7>>) == Error(cbor.NotShortestForm)
  // Indefinite-length array.
  assert cbor.decode(<<0x9F, 1, 0xFF>>) == Error(cbor.IndefiniteLength)
  // A float, a half float, undefined.
  assert cbor.decode(<<0xFB, 0:size(64)>>) == Error(cbor.Unsupported(0xFB))
  assert cbor.decode(<<0xF9, 0, 0>>) == Error(cbor.Unsupported(0xF9))
  assert cbor.decode(<<0xF7>>) == Error(cbor.Unsupported(0xF7))
  // Keys out of order, and the same key twice.
  assert cbor.decode(<<0xA2, 0x61, "b":utf8, 1, 0x61, "a":utf8, 2>>)
    == Error(cbor.KeysNotSorted)
  assert cbor.decode(<<0xA2, 0x62, "aa":utf8, 1, 0x61, "b":utf8, 2>>)
    == Error(cbor.KeysNotSorted)
  assert cbor.decode(<<0xA2, 0x61, "a":utf8, 1, 0x61, "a":utf8, 2>>)
    == Error(cbor.KeysNotSorted)
  // A key that is not text.
  assert cbor.decode(<<0xA1, 1, 2>>) == Error(cbor.KeyNotText)
  // Text that is not UTF-8.
  assert cbor.decode(<<0x62, 0xFF, 0xFE>>) == Error(cbor.InvalidText)
  // A tag that is not the link tag, and a link that holds no CID.
  assert cbor.decode(<<0xC1, 1>>) == Error(cbor.UnknownTag(1))
  assert cbor.decode(<<0xD8, 42, 0x42, 0, 1>>) == Error(cbor.InvalidLink)
  assert cbor.decode(<<0xD8, 42, 1>>) == Error(cbor.InvalidLink)
  // Too short, and too long.
  assert cbor.decode(<<>>) == Error(cbor.UnexpectedEnd)
  assert cbor.decode(<<0x62, "a":utf8>>) == Error(cbor.UnexpectedEnd)
  assert cbor.decode(<<0x82, 1>>) == Error(cbor.UnexpectedEnd)
  assert cbor.decode(<<1, 2>>) == Error(cbor.TrailingBytes(1))
}

pub fn an_empty_key_and_nesting_decode_test() {
  let value =
    cbor.object([
      #("", cbor.Null),
      #("list", cbor.Array([cbor.Boolean(True), cbor.Bytes(<<1, 2>>)])),
      #("link", cbor.Link(cid.of_cbor(<<0xF6>>))),
      #("text", cbor.Text("héllo ✓")),
      #("deep", cbor.object([#("n", cbor.Integer(-300))])),
    ])
  let assert Ok(bytes) = cbor.encode(value)
  assert cbor.decode(bytes) == Ok(value)
}

pub fn nesting_past_the_limit_is_refused_test() {
  // 200 arrays, each holding the next.
  let bytes = bit_array.concat(list.repeat(<<0x81>>, 200))
  assert cbor.decode(<<bytes:bits, 0>>) == Error(cbor.TooDeep)
}

pub fn random_values_agree_with_the_outside_library_test() {
  // 300 random values: our bytes equal theirs, their decoder reads ours
  // back to the same value, and ours reads theirs.
  int.range(from: 0, to: 300, with: dice.seed(7), run: fn(source, _) {
    let #(value, source) = random_value(source, 0)
    let assert Ok(ours) = cbor.encode(value)
    let assert Ok(their_bytes) = theirs.encode(to_theirs(value))
    assert ours == their_bytes
    assert theirs.decode(ours) == Ok(to_theirs(value))
    assert cbor.decode(their_bytes) == Ok(value)
    source
  })
}

fn random_value(source: Random, depth: Int) -> #(cbor.Value, Random) {
  let kinds = case depth > 3 {
    True -> 6
    False -> 8
  }
  let #(kind, source) = dice.next(source, kinds)
  case kind {
    0 -> #(cbor.Null, source)
    1 -> {
      let #(n, source) = dice.next(source, 2)
      #(cbor.Boolean(n == 1), source)
    }
    2 -> {
      // Sizes around every boundary of the number encoding, inside the
      // 53 bits the outside library accepts (what JavaScript can hold).
      let #(bits, source) = dice.next(source, 52)
      let #(n, source) = dice.next(source, 1000)
      let #(sign, source) = dice.next(source, 2)
      let value = int.bitwise_shift_left(1, bits) + n - 500
      #(cbor.Integer(value * { 1 - 2 * sign }), source)
    }
    3 -> {
      let #(text, source) = random_text(source)
      #(cbor.Text(text), source)
    }
    4 -> {
      let #(length, source) = dice.next(source, 40)
      let #(byte, source) = dice.next(source, 256)
      #(cbor.Bytes(bit_array.concat(list.repeat(<<byte>>, length))), source)
    }
    5 -> {
      let #(n, source) = dice.next(source, 1000)
      #(cbor.Link(cid.of_cbor(<<n:size(16)>>)), source)
    }
    6 -> {
      let #(length, source) = dice.next(source, 5)
      let #(items, source) =
        list.fold(list.repeat(Nil, length), #([], source), fn(acc, _) {
          let #(item, source) = random_value(acc.1, depth + 1)
          #([item, ..acc.0], source)
        })
      #(cbor.Array(items), source)
    }
    _ -> {
      let #(length, source) = dice.next(source, 6)
      let #(fields, source) =
        list.fold(list.repeat(Nil, length), #([], source), fn(acc, _) {
          let #(key, source) = random_text(acc.1)
          let #(item, source) = random_value(source, depth + 1)
          #([#(key, item), ..acc.0], source)
        })
      #(cbor.Map(dict.from_list(fields)), source)
    }
  }
}

fn random_text(source: Random) -> #(String, Random) {
  let #(length, source) = dice.next(source, 30)
  let #(pick, source) = dice.next(source, 5)
  let letter = case pick {
    0 -> "a"
    1 -> "é"
    2 -> "✓"
    3 -> "z"
    _ -> "$"
  }
  #(string.repeat(letter, length), source)
}

fn to_theirs(value: cbor.Value) -> theirs.Value {
  case value {
    cbor.Null -> theirs.Null
    cbor.Boolean(b) -> theirs.Boolean(b)
    cbor.Integer(n) -> theirs.Integer(n)
    cbor.Text(text) -> theirs.Text(text)
    cbor.Bytes(bytes) -> theirs.Bytes(bytes)
    cbor.Array(items) -> theirs.Array(list.map(items, to_theirs))
    cbor.Map(fields) ->
      theirs.Map(dict.map_values(fields, fn(_, v) { to_theirs(v) }))
    cbor.Link(link) -> {
      let assert Ok(link) = their_cid.from_bytes(cid.to_bytes(link))
      theirs.Link(link)
    }
  }
}

// --- TIDs -------------------------------------------------------------------

pub fn tid_syntax_follows_the_spec_examples_test() {
  list.each(
    ["3jzfcijpj2z2a", "7777777777777", "3zzzzzzzzzzzz", "2222222222222"],
    fn(tid) {
      assert tid.is_valid(tid)
    },
  )
  list.each(
    [
      "3jzfcijpj2z21", "0000000000000", "3jzfcijpj2z2aa", "3jzfcijpj2z2",
      "3jzf-cij-pj2z-2a", "zzzzzzzzzzzzz", "kjzfcijpj2z2a", "",
    ],
    fn(tid) {
      assert !tid.is_valid(tid)
    },
  )
}

pub fn a_tid_round_trips_and_sorts_by_time_test() {
  let early = tid.from_parts(micros: 1_700_000_000_000_000, clock: 5)
  let late = tid.from_parts(micros: 1_700_000_000_000_001, clock: 0)
  assert tid.parts(early) == Ok(#(1_700_000_000_000_000, 5))
  assert string.length(early) == 13
  assert string.compare(early, late) == order_lt()
  assert tid.from_parts(micros: 0, clock: 0) == "2222222222222"
}

pub fn the_next_tid_is_always_later_test() {
  let now = 1_700_000_000_000_000
  let first = tid.from_parts(micros: now, clock: 1)
  // The clock has not moved, and then it has gone back a second.
  let second = tid.next(after: first, now: now, clock: 1)
  let third = tid.next(after: second, now: now - 1_000_000, clock: 1)
  assert tid.parts(second) == Ok(#(now + 1, 1))
  assert tid.parts(third) == Ok(#(now + 2, 1))
  // With nothing before it, it is just now.
  assert tid.next(after: "", now: now, clock: 1) == first
}

fn order_lt() {
  string.compare("a", "b")
}
