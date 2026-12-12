//// CAR files (version 1): how a repository, or a part of one, travels. A
//// header that names the root, then every block with its CID in front.
//// Rookery writes them for `getRepo` and the firehose, and reads its own
//// back when the Jetstream-shaped stream needs a record from a commit.

import gleam/bit_array
import gleam/dict
import gleam/list
import gleam/result
import rookery/cbor
import rookery/cid.{type Cid}
import rookery/varint

/// A CAR file with one root. For a repository the root is the commit, and
/// the commit's block comes first.
pub fn encode(
  root root: Cid,
  blocks blocks: List(#(Cid, BitArray)),
) -> Result(BitArray, cbor.EncodeError) {
  use header <- result.map(
    cbor.encode(
      cbor.object([
        #("roots", cbor.Array([cbor.Link(root)])),
        #("version", cbor.Integer(1)),
      ]),
    ),
  )
  let sections =
    list.map(blocks, fn(block) {
      let name = cid.to_bytes(block.0)
      let size = bit_array.byte_size(name) + bit_array.byte_size(block.1)
      <<varint.encode(size):bits, name:bits, block.1:bits>>
    })
  bit_array.concat([
    varint.encode(bit_array.byte_size(header)),
    header,
    ..sections
  ])
}

/// Reads a CAR file with one root: the root and every block, in order. An
/// error for anything else, or for a block whose bytes do not match its CID.
pub fn decode(file: BitArray) -> Result(#(Cid, List(#(Cid, BitArray))), Nil) {
  use #(size, rest) <- result.try(varint.take(file))
  use #(header, rest) <- result.try(split(rest, size))
  use root <- result.try(case cbor.decode(header) {
    Ok(cbor.Map(fields)) ->
      case dict.get(fields, "version"), dict.get(fields, "roots") {
        Ok(cbor.Integer(1)), Ok(cbor.Array([cbor.Link(root)])) -> Ok(root)
        _, _ -> Error(Nil)
      }
    _ -> Error(Nil)
  })
  use blocks <- result.map(sections(rest, []))
  #(root, blocks)
}

fn sections(
  bytes: BitArray,
  blocks: List(#(Cid, BitArray)),
) -> Result(List(#(Cid, BitArray)), Nil) {
  case bytes {
    <<>> -> Ok(list.reverse(blocks))
    _ -> {
      use #(size, rest) <- result.try(varint.take(bytes))
      use #(section, rest) <- result.try(split(rest, size))
      use #(name, block) <- result.try(cid.take(section))
      case cid.matches(name, block) {
        True -> sections(rest, [#(name, block), ..blocks])
        False -> Error(Nil)
      }
    }
  }
}

fn split(bytes: BitArray, size: Int) -> Result(#(BitArray, BitArray), Nil) {
  case bytes {
    <<front:bytes-size(size), rest:bytes>> -> Ok(#(front, rest))
    _ -> Error(Nil)
  }
}
