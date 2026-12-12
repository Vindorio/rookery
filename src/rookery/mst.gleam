//// The Merkle search tree: the index of a repository. It maps each record's
//// path (`collection/rkey`) to the CID of the record, and its root CID is
//// what a commit signs.
////
//// The shape of the tree depends only on the set of paths: a path's layer
//// comes from the hash of the path, a node holds the paths of one layer in
//// order, and between two neighbours hangs the subtree of everything that
//// sorts between them. So rookery never edits a tree. It builds the tree
//// for the whole set of records on every write. A node that did not change
//// encodes to the same bytes, and so keeps its CID.

import gleam/bit_array
import gleam/crypto
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/order
import gleam/result
import rookery/cbor
import rookery/cid.{type Cid}

pub type Tree {
  /// `blocks` holds every node of the tree, the root included.
  Tree(root: Cid, blocks: List(#(Cid, BitArray)))
}

pub type Error {
  InvalidPath(String)
  DuplicatePath(String)
  Encoding(cbor.EncodeError)
}

type Leaf {
  Leaf(path: BitArray, value: Cid, layer: Int)
}

type Entry {
  Entry(path: BitArray, value: Cid, right: Option(Cid))
}

type Blocks =
  List(#(Cid, BitArray))

/// The layer a path lives on: the number of leading zero bits of its
/// SHA-256, counted in pairs. One path in four is on layer 1 or above.
pub fn layer(path: String) -> Int {
  count_pairs(crypto.hash(crypto.Sha256, bit_array.from_string(path)), 0)
}

fn count_pairs(bits: BitArray, count: Int) -> Int {
  case bits {
    <<0:size(2), rest:bits>> -> count_pairs(rest, count + 1)
    _ -> count
  }
}

/// A path is `collection/rkey`: two parts, neither empty, of letters, digits
/// and `_ ~ - : .`, and at most 1024 bytes in all.
pub fn is_valid_path(path: String) -> Bool {
  let bytes = bit_array.from_string(path)
  bit_array.byte_size(bytes) <= 1024 && parts(bytes, 0, 1)
}

fn parts(bytes: BitArray, length: Int, part: Int) -> Bool {
  case bytes {
    <<>> -> part == 2 && length > 0
    <<47, rest:bytes>> -> part == 1 && length > 0 && parts(rest, 0, 2)
    <<byte, rest:bytes>> -> allowed(byte) && parts(rest, length + 1, part)
    _ -> False
  }
}

fn allowed(byte: Int) -> Bool {
  { byte >= 97 && byte <= 122 }
  || { byte >= 65 && byte <= 90 }
  || { byte >= 48 && byte <= 58 }
  || byte == 95
  || byte == 126
  || byte == 45
  || byte == 46
}

/// Builds the tree for a set of records, given as path and record CID.
pub fn build(records: List(#(String, Cid))) -> Result(Tree, Error) {
  use _ <- result.try(
    list.try_each(records, fn(record) {
      case is_valid_path(record.0) {
        True -> Ok(Nil)
        False -> Error(InvalidPath(record.0))
      }
    }),
  )
  let leaves =
    records
    |> list.map(fn(record) {
      Leaf(bit_array.from_string(record.0), record.1, layer(record.0))
    })
    |> list.sort(fn(a, b) { bit_array.compare(a.path, b.path) })
  use _ <- result.try(no_duplicates(leaves))
  let top = list.fold(leaves, 0, fn(top, leaf) { int.max(top, leaf.layer) })
  use #(root, blocks) <- result.try(node(leaves, top, []))
  case root {
    Some(root) -> Ok(Tree(root, blocks))
    // No records: the tree is one node with nothing in it.
    None -> {
      use #(root, block) <- result.map(encode_node(None, []))
      Tree(root, [#(root, block)])
    }
  }
}

fn no_duplicates(leaves: List(Leaf)) -> Result(Nil, Error) {
  case leaves {
    [a, b, ..] if a.path == b.path ->
      Error(DuplicatePath(bit_array.to_string(a.path) |> result.unwrap("")))
    [_, ..rest] -> no_duplicates(rest)
    [] -> Ok(Nil)
  }
}

/// The node for a run of leaves that all belong at `layer` or below it.
/// Leaves of this layer become its entries. Each run of lower leaves between
/// them becomes a subtree, one layer down. No leaves, no node.
fn node(
  leaves: List(Leaf),
  layer: Int,
  blocks: Blocks,
) -> Result(#(Option(Cid), Blocks), Error) {
  case leaves {
    [] -> Ok(#(None, blocks))
    _ -> {
      let #(before, rest) = list.split_while(leaves, fn(l) { l.layer < layer })
      use #(left, blocks) <- result.try(node(before, layer - 1, blocks))
      use #(entries, blocks) <- result.try(entries(rest, layer, blocks, []))
      use #(link, block) <- result.map(encode_node(left, entries))
      #(Some(link), [#(link, block), ..blocks])
    }
  }
}

fn entries(
  leaves: List(Leaf),
  layer: Int,
  blocks: Blocks,
  done: List(Entry),
) -> Result(#(List(Entry), Blocks), Error) {
  case leaves {
    [] -> Ok(#(list.reverse(done), blocks))
    [leaf, ..rest] -> {
      let #(after, rest) = list.split_while(rest, fn(l) { l.layer < layer })
      use #(right, blocks) <- result.try(node(after, layer - 1, blocks))
      let entry = Entry(leaf.path, leaf.value, right)
      entries(rest, layer, blocks, [entry, ..done])
    }
  }
}

/// A node on the wire: `l` is the subtree left of the first entry, and each
/// entry holds its path (as the number of bytes it shares with the entry
/// before it, `p`, and the rest, `k`), its record `v`, and the subtree to
/// its right `t`.
fn encode_node(
  left: Option(Cid),
  entries: List(Entry),
) -> Result(#(Cid, BitArray), Error) {
  let #(_, items) =
    list.map_fold(entries, <<>>, fn(previous, entry) {
      let shared = shared_prefix(previous, entry.path, 0)
      let rest = case entry.path {
        <<_:bytes-size(shared), rest:bytes>> -> rest
        _ -> entry.path
      }
      let item =
        cbor.object([
          #("k", cbor.Bytes(rest)),
          #("p", cbor.Integer(shared)),
          #("t", link_or_null(entry.right)),
          #("v", cbor.Link(entry.value)),
        ])
      #(entry.path, item)
    })
  cbor.object([#("e", cbor.Array(items)), #("l", link_or_null(left))])
  |> cbor.encode
  |> result.map(fn(block) { #(cid.of_cbor(block), block) })
  |> result.map_error(Encoding)
}

fn link_or_null(link: Option(Cid)) -> cbor.Value {
  case link {
    Some(link) -> cbor.Link(link)
    None -> cbor.Null
  }
}

fn shared_prefix(a: BitArray, b: BitArray, count: Int) -> Int {
  case a, b {
    <<x, a:bytes>>, <<y, b:bytes>> if x == y -> shared_prefix(a, b, count + 1)
    _, _ -> count
  }
}

/// Paths in the order the tree keeps them: byte by byte.
pub fn compare_paths(a: String, b: String) -> order.Order {
  bit_array.compare(bit_array.from_string(a), bit_array.from_string(b))
}
