//// Sealing secrets at rest: account signing keys and the server's rotation
//// key. They are stored in SQLite sealed with AES-256-GCM under a key
//// derived from `ROOKERY_SECRET_KEY`, so a copy of the database alone is not
//// enough to sign as an account.

import gleam/bit_array
import gleam/crypto
import gleam/result

pub opaque type Vault {
  Vault(key: BitArray)
}

pub fn from_secret(secret: String) -> Vault {
  Vault(crypto.hash(crypto.Sha256, <<"rookery vault v1:", secret:utf8>>))
}

pub fn seal(vault: Vault, plain: BitArray) -> String {
  "v1." <> bit_array.base64_url_encode(ffi_seal(vault.key, plain), False)
}

/// Fails for anything not sealed with this vault's key.
pub fn open(vault: Vault, sealed: String) -> Result(BitArray, Nil) {
  case sealed {
    "v1." <> encoded -> {
      use bytes <- result.try(bit_array.base64_url_decode(encoded))
      ffi_unseal(vault.key, bytes)
    }
    _ -> Error(Nil)
  }
}

@external(erlang, "rookery_accounts_ffi", "seal")
fn ffi_seal(key: BitArray, plain: BitArray) -> BitArray

@external(erlang, "rookery_accounts_ffi", "unseal")
fn ffi_unseal(key: BitArray, sealed: BitArray) -> Result(BitArray, Nil)
