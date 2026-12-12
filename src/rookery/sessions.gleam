//// Sign-in sessions: a pair of tokens, as the reference server issues them.
////
//// - The access token (`com.atproto.access`) lasts about two hours and is
////   checked by its signature alone.
//// - The refresh token (`com.atproto.refresh`) lasts 90 days and carries an
////   id stored here. Refreshing issues a new pair and deletes the old id, so
////   a refresh token works once; signing out deletes it too.
////
//// Times are seconds since 1970, as in the tokens.

import gleam/bit_array
import gleam/crypto
import gleam/dynamic/decode
import gleam/option.{None, Some}
import gleam/result
import rookery/jwt
import rookery/sql
import sqlight.{type Connection}

pub const access_scope = "com.atproto.access"

pub const refresh_scope = "com.atproto.refresh"

pub const access_lifetime = 7200

pub const refresh_lifetime = 7_776_000

pub type Tokens {
  Tokens(access: String, refresh: String)
}

pub type Error {
  /// Not a token of this server, or the wrong kind.
  InvalidToken
  ExpiredToken
  /// A refresh token that was already used or signed out.
  Revoked
  Database(sqlight.Error)
}

/// What checking a token needs: the signing key and the server's DID.
pub type Issuer {
  Issuer(signer: jwt.Signer, audience: String)
}

const schema =
  "
create table if not exists refresh_tokens (
  id text primary key,
  did text not null,
  expires_at integer not null
) strict;

create index if not exists refresh_tokens_by_did on refresh_tokens (did);
"

pub fn setup(conn: Connection) -> Result(Nil, sqlight.Error) {
  sql.exec(conn, schema)
}

/// A new pair of tokens for `did`.
pub fn issue(
  conn: Connection,
  issuer: Issuer,
  did: String,
  now: Int,
) -> Result(Tokens, Error) {
  let id = bit_array.base64_url_encode(crypto.strong_random_bytes(16), False)
  let expires_at = now + refresh_lifetime
  use _ <- result.try(
    sql.run(conn, "delete from refresh_tokens where expires_at <= ?", [
      sqlight.int(now),
    ])
    |> result.map_error(Database),
  )
  use _ <- result.map(
    sql.run(
      conn,
      "insert into refresh_tokens (id, did, expires_at) values (?, ?, ?)",
      [sqlight.text(id), sqlight.text(did), sqlight.int(expires_at)],
    )
    |> result.map_error(Database),
  )
  let access =
    jwt.sign(
      issuer.signer,
      "at+jwt",
      jwt.Claims(
        scope: access_scope,
        subject: did,
        audience: issuer.audience,
        issued_at: now,
        expires_at: now + access_lifetime,
        id: None,
      ),
    )
  let refresh =
    jwt.sign(
      issuer.signer,
      "refresh+jwt",
      jwt.Claims(
        scope: refresh_scope,
        subject: did,
        audience: issuer.audience,
        issued_at: now,
        expires_at:,
        id: Some(id),
      ),
    )
  Tokens(access:, refresh:)
}

/// The DID an access token was issued to.
pub fn check_access(
  issuer: Issuer,
  token: String,
  now: Int,
) -> Result(String, Error) {
  use claims <- result.map(check(issuer, token, access_scope, now))
  claims.subject
}

/// Uses a refresh token: it stops working, and a new pair is issued.
pub fn refresh(
  conn: Connection,
  issuer: Issuer,
  token: String,
  now: Int,
) -> Result(#(String, Tokens), Error) {
  use #(did, id) <- result.try(check_refresh(issuer, token, now))
  use _ <- result.try(take(conn, id))
  use tokens <- result.map(issue(conn, issuer, did, now))
  #(did, tokens)
}

/// Signs out: the refresh token stops working. Answers the DID.
pub fn revoke(
  conn: Connection,
  issuer: Issuer,
  token: String,
  now: Int,
) -> Result(String, Error) {
  use #(did, id) <- result.try(check_refresh(issuer, token, now))
  use _ <- result.map(take(conn, id))
  did
}

/// Ends every session of an account, as after a password reset.
pub fn revoke_all(conn: Connection, did: String) -> Result(Nil, sqlight.Error) {
  sql.run(conn, "delete from refresh_tokens where did = ?", [sqlight.text(did)])
}

fn check_refresh(
  issuer: Issuer,
  token: String,
  now: Int,
) -> Result(#(String, String), Error) {
  use claims <- result.try(check(issuer, token, refresh_scope, now))
  case claims.id {
    Some(id) -> Ok(#(claims.subject, id))
    None -> Error(InvalidToken)
  }
}

/// Deletes a stored refresh id. Of two uses at once, only one finds it.
fn take(conn: Connection, id: String) -> Result(Nil, Error) {
  use changed <- result.try(
    sql.changed(conn, "delete from refresh_tokens where id = ?", [
      sqlight.text(id),
    ])
    |> result.map_error(Database),
  )
  case changed {
    1 -> Ok(Nil)
    _ -> Error(Revoked)
  }
}

fn check(
  issuer: Issuer,
  token: String,
  scope: String,
  now: Int,
) -> Result(jwt.Claims, Error) {
  case jwt.verify(issuer.signer, token, now) {
    Ok(claims) if claims.scope == scope && claims.audience == issuer.audience ->
      Ok(claims)
    Ok(_) -> Error(InvalidToken)
    Error(jwt.Expired) -> Error(ExpiredToken)
    Error(jwt.Invalid) -> Error(InvalidToken)
  }
}

/// How many refresh tokens an account has that still work: for tests.
pub fn count(conn: Connection, did: String) -> Int {
  sql.one(
    conn,
    "select count(*) from refresh_tokens where did = ?",
    [sqlight.text(did)],
    decode.at([0], decode.int),
  )
  |> result.unwrap(0)
}
