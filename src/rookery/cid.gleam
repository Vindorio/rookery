//// Content identifiers, in the one form atproto allows: CIDv1, SHA-256,
//// holding either DAG-CBOR (records, tree nodes, commits) or raw bytes (blobs).

import gleam/bit_array
import gleam/crypto
import gleam/result
import rookery/base32

pub type Codec {
  DagCbor
  Raw
}

pub opaque type Cid {
  Cid(codec: Codec, digest: BitArray)
}

/// The CID of a DAG-CBOR block.
pub fn of_cbor(block: BitArray) -> Cid {
  Cid(DagCbor, crypto.hash(crypto.Sha256, block))
}

/// The CID of raw bytes.
pub fn of_raw(bytes: BitArray) -> Cid {
  Cid(Raw, crypto.hash(crypto.Sha256, bytes))
}

pub fn codec(cid: Cid) -> Codec {
  cid.codec
}

/// The 36 bytes of the binary form: version 1, the codec, SHA-256, 32 bytes.
pub fn to_bytes(cid: Cid) -> BitArray {
  let code = case cid.codec {
    DagCbor -> 0x71
    Raw -> 0x55
  }
  <<1, code, 0x12, 0x20, cid.digest:bits>>
}

/// Reads a CID that is exactly these bytes.
pub fn from_bytes(bytes: BitArray) -> Result(Cid, Nil) {
  case take(bytes) {
    Ok(#(cid, <<>>)) -> Ok(cid)
    _ -> Error(Nil)
  }
}

/// Reads a CID from the front, and gives back what follows it.
pub fn take(bytes: BitArray) -> Result(#(Cid, BitArray), Nil) {
  case bytes {
    <<1, 0x71, 0x12, 0x20, digest:bytes-size(32), rest:bytes>> ->
      Ok(#(Cid(DagCbor, digest), rest))
    <<1, 0x55, 0x12, 0x20, digest:bytes-size(32), rest:bytes>> ->
      Ok(#(Cid(Raw, digest), rest))
    _ -> Error(Nil)
  }
}

/// The text form: `b` and then base32.
pub fn to_string(cid: Cid) -> String {
  "b" <> base32.encode(to_bytes(cid), base32.Standard)
}

pub fn parse(text: String) -> Result(Cid, Nil) {
  case text {
    "b" <> body ->
      base32.decode(body, base32.Standard) |> result.try(from_bytes)
    _ -> Error(Nil)
  }
}

/// True when `block` is what this CID names.
pub fn matches(cid: Cid, block: BitArray) -> Bool {
  bit_array.byte_size(cid.digest) == 32
  && crypto.hash(crypto.Sha256, block) == cid.digest
}
