//// The server's rotation key: it signs every account's PLC operations, so
//// the server can update an identity later. It is a secp256k1 key, made the
//// first time the server opens its database and stored there sealed.

import gleam/dynamic/decode
import gleam/result
import rookery/keys
import rookery/sql
import rookery/vault.{type Vault}
import sqlight.{type Connection}

const schema =
  "
create table if not exists server_keys (
  name text primary key,
  sealed text not null
) strict;
"

/// The rotation key, made and stored when there is none. Fails when the
/// stored key cannot be opened, which means `ROOKERY_SECRET_KEY` changed.
pub fn rotation_key(
  conn: Connection,
  vault: Vault,
) -> Result(keys.PrivateKey, String) {
  use _ <- result.try(
    sql.exec(conn, schema)
    |> result.replace_error("could not make the server key table"),
  )
  case
    sql.one(
      conn,
      "select sealed from server_keys where name = 'rotation'",
      [],
      decode.at([0], decode.string),
    )
  {
    Ok(sealed) ->
      vault.open(vault, sealed)
      |> result.try(keys.from_bytes(keys.Secp256k1, _))
      |> result.replace_error(
        "the stored rotation key cannot be opened: was ROOKERY_SECRET_KEY changed?",
      )
    Error(Nil) -> {
      let key = keys.generate(keys.Secp256k1)
      use _ <- result.map(
        sql.run(
          conn,
          "insert into server_keys (name, sealed) values ('rotation', ?)",
          [sqlight.text(vault.seal(vault, keys.to_bytes(key)))],
        )
        |> result.replace_error("could not store the rotation key"),
      )
      key
    }
  }
}
