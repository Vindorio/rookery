//// CAR files (version 1): how a repository, or a part of one, travels. A
//// header that names the root, then every block with its CID in front.

import gleam/bit_array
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
