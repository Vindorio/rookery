//// Signing keys. Every repository has one, and its commits are signed with it.
////
//// atproto allows two curves, secp256k1 ("K-256") and P-256. Rookery makes
//// secp256k1 keys for its own accounts, as the reference server does, and
//// checks signatures on both. A signature is 64 bytes, r then s, with s in
//// the lower half of its range: the other half is refused, so one message
//// and key never have two signatures that both pass.

import gleam/bit_array
import gleam/result
import rookery/base58
import rookery/varint

pub type Curve {
  Secp256k1
  P256
}

/// The bytes are secret. There is no function that turns one into text.
pub opaque type PrivateKey {
  PrivateKey(curve: Curve, bytes: BitArray, public: PublicKey)
}

/// The compressed point: 33 bytes.
pub opaque type PublicKey {
  PublicKey(curve: Curve, compressed: BitArray)
}

pub fn generate(curve: Curve) -> PrivateKey {
  let #(private, public) = ffi_generate(curve)
  PrivateKey(curve, private, PublicKey(curve, public))
}

/// A private key from its 32 bytes, as stored.
pub fn from_bytes(curve: Curve, bytes: BitArray) -> Result(PrivateKey, Nil) {
  use public <- result.map(ffi_public(curve, bytes))
  PrivateKey(curve, bytes, PublicKey(curve, public))
}

/// The 32 secret bytes, for storing sealed.
pub fn to_bytes(key: PrivateKey) -> BitArray {
  key.bytes
}

pub fn public(key: PrivateKey) -> PublicKey {
  key.public
}

pub fn curve(key: PublicKey) -> Curve {
  key.curve
}

/// Signs the SHA-256 of `message`. 64 bytes, low s.
pub fn sign(key: PrivateKey, message: BitArray) -> BitArray {
  ffi_sign(key.curve, key.bytes, message)
}

/// True when `signature` is this key's signature of `message`, in the one
/// form atproto accepts.
pub fn verify(
  key: PublicKey,
  message message: BitArray,
  signature signature: BitArray,
) -> Bool {
  ffi_verify(key.curve, key.compressed, message, signature)
}

/// The `did:key` form: how a key is written in a DID document and in a PLC
/// operation.
pub fn to_did_key(key: PublicKey) -> String {
  let code = case key.curve {
    Secp256k1 -> 0xE7
    P256 -> 0x1200
  }
  "did:key:z"
  <> base58.encode(<<varint.encode(code):bits, key.compressed:bits>>)
}

pub fn from_did_key(text: String) -> Result(PublicKey, Nil) {
  case text {
    "did:key:z" <> body -> {
      use bytes <- result.try(base58.decode(body))
      use #(code, point) <- result.try(varint.take(bytes))
      use curve <- result.try(case code {
        0xE7 -> Ok(Secp256k1)
        0x1200 -> Ok(P256)
        _ -> Error(Nil)
      })
      case point {
        <<2, _:bytes-size(32)>> | <<3, _:bytes-size(32)>> ->
          Ok(PublicKey(curve, point))
        _ -> Error(Nil)
      }
    }
    _ -> Error(Nil)
  }
}

/// The 33 bytes of the compressed point.
pub fn compressed(key: PublicKey) -> BitArray {
  key.compressed
}

/// A public key from its compressed point.
pub fn from_compressed(
  curve: Curve,
  point: BitArray,
) -> Result(PublicKey, Nil) {
  case bit_array.byte_size(point), point {
    33, <<2, _:bytes>> | 33, <<3, _:bytes>> -> Ok(PublicKey(curve, point))
    _, _ -> Error(Nil)
  }
}

@external(erlang, "rookery_ffi", "generate_key")
fn ffi_generate(curve: Curve) -> #(BitArray, BitArray)

@external(erlang, "rookery_ffi", "public_key")
fn ffi_public(curve: Curve, private: BitArray) -> Result(BitArray, Nil)

@external(erlang, "rookery_ffi", "sign")
fn ffi_sign(curve: Curve, private: BitArray, message: BitArray) -> BitArray

@external(erlang, "rookery_ffi", "verify")
fn ffi_verify(
  curve: Curve,
  public: BitArray,
  message: BitArray,
  signature: BitArray,
) -> Bool
