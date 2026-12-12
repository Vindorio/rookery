import atproto_repo/key as their_key
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/string
import rookery/keys

const half_order_k256 =
  0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0

const half_order_p256 =
  0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8

pub fn a_signature_verifies_and_only_for_its_message_and_key_test() {
  list.each([keys.Secp256k1, keys.P256], fn(curve) {
    let key = keys.generate(curve)
    let other = keys.generate(curve)
    let signature = keys.sign(key, <<"hello":utf8>>)
    assert bit_array.byte_size(signature) == 64
    assert keys.verify(keys.public(key), <<"hello":utf8>>, signature)
    assert !keys.verify(keys.public(key), <<"hellp":utf8>>, signature)
    assert !keys.verify(keys.public(other), <<"hello":utf8>>, signature)
    assert !keys.verify(keys.public(key), <<"hello":utf8>>, <<
      signature:bits,
      0,
    >>)
    assert !keys.verify(keys.public(key), <<"hello":utf8>>, <<0:size(512)>>)
  })
}

pub fn every_signature_is_low_s_and_the_twin_is_refused_test() {
  // 200 signatures per curve: s is always in the lower half, and the same
  // signature with s swapped for its twin (valid arithmetic) does not pass.
  list.each(
    [
      #(keys.Secp256k1, half_order_k256),
      #(keys.P256, half_order_p256),
    ],
    fn(pair) {
      let #(curve, half) = pair
      let key = keys.generate(curve)
      int.range(from: 0, to: 200, with: Nil, run: fn(_, n) {
        let message = <<"message ":utf8, n:size(16)>>
        let assert <<r:size(256), s:size(256)>> = keys.sign(key, message)
        assert s <= half
        let twin = half * 2 + 1 - s
        assert !keys.verify(keys.public(key), message, <<
          r:size(256),
          twin:size(256),
        >>)
        Nil
      })
    },
  )
}

pub fn the_outside_library_accepts_our_keys_and_signatures_test() {
  // A different implementation reads the did:key and checks the signature.
  list.each([keys.Secp256k1, keys.P256], fn(curve) {
    int.range(from: 0, to: 50, with: Nil, run: fn(_, n) {
      let key = keys.generate(curve)
      let message = <<"commit ":utf8, n:size(16)>>
      let did_key = keys.to_did_key(keys.public(key))
      let assert Ok(theirs) = their_key.from_did_key(did_key)
      assert their_key.to_did_key(theirs) == did_key
      assert their_key.verify(theirs, message, keys.sign(key, message))
        == Ok(Nil)
      Nil
    })
  })
}

pub fn a_did_key_round_trips_test() {
  let k256 = keys.public(keys.generate(keys.Secp256k1))
  let p256 = keys.public(keys.generate(keys.P256))
  assert string.starts_with(keys.to_did_key(k256), "did:key:zQ3s")
  assert string.starts_with(keys.to_did_key(p256), "did:key:zDn")
  assert keys.from_did_key(keys.to_did_key(k256)) == Ok(k256)
  assert keys.from_did_key(keys.to_did_key(p256)) == Ok(p256)
  // An Ed25519 key, which atproto does not use, and text that is no key.
  assert keys.from_did_key(
      "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    )
    == Error(Nil)
  assert keys.from_did_key("did:web:example.com") == Error(Nil)
  assert keys.from_did_key("did:key:z") == Error(Nil)
}

pub fn a_stored_private_key_comes_back_the_same_test() {
  list.each([keys.Secp256k1, keys.P256], fn(curve) {
    let key = keys.generate(curve)
    let bytes = keys.to_bytes(key)
    assert bit_array.byte_size(bytes) == 32
    let assert Ok(again) = keys.from_bytes(curve, bytes)
    assert keys.public(again) == keys.public(key)
    let signature = keys.sign(again, <<"x":utf8>>)
    assert keys.verify(keys.public(key), <<"x":utf8>>, signature)
  })
  // Zero and a wrong length are not private keys.
  assert keys.from_bytes(keys.Secp256k1, <<0:size(256)>>) == Error(Nil)
  assert keys.from_bytes(keys.Secp256k1, <<1, 2, 3>>) == Error(Nil)
}

pub fn a_made_up_point_verifies_nothing_test() {
  // Whether or not x = 5 has a point on the curve, it is nobody's key.
  let assert Ok(bad) = keys.from_compressed(keys.Secp256k1, <<2, 5:size(256)>>)
  let signature = keys.sign(keys.generate(keys.Secp256k1), <<"m":utf8>>)
  assert !keys.verify(bad, <<"m":utf8>>, signature)
}
