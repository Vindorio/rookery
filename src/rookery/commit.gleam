//// A commit: the signed statement "this is the repository of this DID, at
//// this revision, with this tree". Version 3 of the repository format.

import gleam/dict
import gleam/result
import rookery/cbor
import rookery/cid.{type Cid}
import rookery/keys

pub type Commit {
  Commit(
    /// The CID of the signed commit: the head of the repository.
    cid: Cid,
    /// The signed commit, as stored and sent.
    block: BitArray,
    did: String,
    /// A TID. Each commit of a repository has a later one than the last.
    rev: String,
    /// The root of the tree.
    data: Cid,
  )
}

/// Signs a commit. The signature covers the DAG-CBOR of the commit without
/// its `sig` field.
pub fn sign(
  did did: String,
  rev rev: String,
  data data: Cid,
  key key: keys.PrivateKey,
) -> Result(Commit, cbor.EncodeError) {
  let fields = [
    #("did", cbor.Text(did)),
    #("version", cbor.Integer(3)),
    #("data", cbor.Link(data)),
    #("rev", cbor.Text(rev)),
    // Version 3 keeps the field and leaves it empty.
    #("prev", cbor.Null),
  ]
  use unsigned <- result.try(cbor.encode(cbor.object(fields)))
  let signature = keys.sign(key, unsigned)
  use block <- result.map(
    cbor.encode(cbor.object([#("sig", cbor.Bytes(signature)), ..fields])),
  )
  Commit(cid: cid.of_cbor(block), block:, did:, rev:, data:)
}

/// Reads a signed commit and checks its signature. An error for a block
/// that is not a version 3 commit signed by this key.
pub fn verify(block: BitArray, key: keys.PublicKey) -> Result(Commit, Nil) {
  use value <- result.try(cbor.decode(block) |> result.replace_error(Nil))
  use fields <- result.try(case value {
    cbor.Map(fields) -> Ok(fields)
    _ -> Error(Nil)
  })
  case
    dict.get(fields, "did"),
    dict.get(fields, "version"),
    dict.get(fields, "data"),
    dict.get(fields, "rev"),
    dict.get(fields, "sig")
  {
    Ok(cbor.Text(did)),
      Ok(cbor.Integer(3)),
      Ok(cbor.Link(data)),
      Ok(cbor.Text(rev)),
      Ok(cbor.Bytes(signature))
    -> {
      use unsigned <- result.try(
        cbor.encode(cbor.Map(dict.delete(fields, "sig")))
        |> result.replace_error(Nil),
      )
      case keys.verify(key, message: unsigned, signature:) {
        True -> Ok(Commit(cid: cid.of_cbor(block), block:, did:, rev:, data:))
        False -> Error(Nil)
      }
    }
    _, _, _, _, _ -> Error(Nil)
  }
}
