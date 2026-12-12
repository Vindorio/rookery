//// Single-use codes sent by email: one to confirm an address, one to reset
//// a password. A code is ten random letters and digits (`ABCDE-23456`),
//// lasts 15 minutes and works once. Only its SHA-256 is stored, and asking
//// for a new code replaces the old one.
////
//// Times are seconds since 1970.

import gleam/bit_array
import gleam/crypto
import gleam/dynamic/decode
import gleam/option.{type Option, Some}
import gleam/result
import gleam/string
import rookery/base32
import rookery/sql
import sqlight.{type Connection}

pub type Purpose {
  ConfirmEmail
  ResetPassword
}

pub type Error {
  /// No such code, or not for this account.
  WrongCode
  ExpiredCode
}

pub const lifetime = 900

const schema =
  "
create table if not exists email_codes (
  code_hash text primary key,
  did text not null,
  purpose text not null,
  expires_at integer not null
) strict;

create index if not exists email_codes_by_did on email_codes (did, purpose);
"

pub fn setup(conn: Connection) -> Result(Nil, sqlight.Error) {
  sql.exec(conn, schema)
}

/// A new code for `did`. Any earlier code for the same purpose stops working.
pub fn new(
  conn: Connection,
  did: String,
  purpose: Purpose,
  now: Int,
) -> Result(String, sqlight.Error) {
  let letters =
    crypto.strong_random_bytes(8)
    |> base32.encode(base32.Standard)
    |> string.uppercase
    |> string.slice(0, 10)
  let code = string.slice(letters, 0, 5) <> "-" <> string.slice(letters, 5, 5)
  use _ <- result.try(
    sql.run(conn, "delete from email_codes where did = ? and purpose = ?", [
      sqlight.text(did),
      sqlight.text(name(purpose)),
    ]),
  )
  use _ <- result.map(
    sql.run(
      conn,
      "insert into email_codes (code_hash, did, purpose, expires_at)
       values (?, ?, ?, ?)",
      [
        sqlight.text(digest(code)),
        sqlight.text(did),
        sqlight.text(name(purpose)),
        sqlight.int(now + lifetime),
      ],
    ),
  )
  code
}

/// Uses a code: answers the DID it was made for and deletes it. With
/// `for: Some(did)` a code made for another account is wrong, and is left
/// alone.
pub fn take(
  conn: Connection,
  purpose: Purpose,
  code: String,
  for owner: Option(String),
  now now: Int,
) -> Result(String, Error) {
  let hash = digest(code)
  use #(did, expires_at) <- result.try(
    sql.one(
      conn,
      "select did, expires_at from email_codes
       where code_hash = ? and purpose = ?",
      [sqlight.text(hash), sqlight.text(name(purpose))],
      {
        use did <- decode.field(0, decode.string)
        use expires_at <- decode.field(1, decode.int)
        decode.success(#(did, expires_at))
      },
    )
    |> result.replace_error(WrongCode),
  )
  use _ <- result.try(case owner {
    Some(owner) if owner != did -> Error(WrongCode)
    _ -> Ok(Nil)
  })
  let deleted =
    sql.changed(conn, "delete from email_codes where code_hash = ?", [
      sqlight.text(hash),
    ])
  case deleted, expires_at > now {
    Ok(1), True -> Ok(did)
    Ok(1), False -> Error(ExpiredCode)
    _, _ -> Error(WrongCode)
  }
}

fn name(purpose: Purpose) -> String {
  case purpose {
    ConfirmEmail -> "confirm_email"
    ResetPassword -> "reset_password"
  }
}

/// Codes are read in capitals, with or without the hyphen and spaces.
fn digest(code: String) -> String {
  let normal =
    code
    |> string.uppercase
    |> string.replace("-", "")
    |> string.replace(" ", "")
  crypto.hash(crypto.Sha256, <<normal:utf8>>)
  |> bit_array.base16_encode
}
