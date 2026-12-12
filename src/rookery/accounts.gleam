//// Accounts: a business's handle, email, password and signing key, and the
//// identity and repository made with them.
////
//// Email addresses and password hashes never leave this table, and the
//// signing key is stored sealed (see `rookery/vault`). Emails are stored and
//// compared in lower case.

import gleam/dynamic/decode
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import rookery/config
import rookery/context.{type Context}
import rookery/email_codes
import rookery/events
import rookery/handle
import rookery/keys
import rookery/password
import rookery/plc
import rookery/plc_standin
import rookery/repo
import rookery/sessions
import rookery/sql
import rookery/vault
import rookery/writer
import sqlight.{type Connection}

pub type Account {
  Account(
    did: String,
    handle: String,
    email: String,
    password_hash: String,
    /// The public half of the signing key, as a `did:key`.
    signing_key: String,
    email_confirmed: Bool,
    /// Microseconds since 1970.
    created_at: Int,
  )
}

pub type NewAccount {
  NewAccount(email: String, handle: String, password: String)
}

pub type CreateError {
  BadHandle(handle.Problem)
  HandleTaken
  BadEmail
  EmailTaken
  BadPassword
  /// The PLC directory did not take the identity. Safe to show.
  PlcRefused(String)
  /// Something on the server failed. Safe to log, not to show.
  Failed(String)
}

const schema =
  "
create table if not exists accounts (
  did text primary key,
  handle text not null unique,
  email text not null unique,
  password_hash text not null,
  signing_key_sealed text not null,
  signing_key text not null,
  email_confirmed integer not null default 0,
  created_at integer not null
) strict;
"

/// Makes every table accounts need: this one, sessions, email codes and the
/// stand-in PLC directory.
pub fn setup(conn: Connection) -> Result(Nil, String) {
  {
    use _ <- result.try(sql.exec(conn, schema))
    use _ <- result.try(sessions.setup(conn))
    use _ <- result.try(email_codes.setup(conn))
    plc_standin.setup(conn)
  }
  |> result.replace_error("could not make the account tables")
}

/// Makes an account: checks the handle, email and password, makes a
/// signing key, registers the identity with the PLC directory and makes an
/// empty repository. `now` is microseconds since 1970.
///
/// The account row goes in first, so two sign-ups for one handle cannot
/// both reach the PLC directory. The repository and the account's
/// `#identity` and `#account` events then go in together, in one
/// transaction.
pub fn create(
  ctx: Context,
  new: NewAccount,
  now: Int,
) -> Result(Account, CreateError) {
  use handle <- result.try(
    handle.check(new.handle, ctx.config.handle_domain)
    |> result.map_error(BadHandle),
  )
  let email = normalize_email(new.email)
  use <- check(is_email(email), BadEmail)
  use <- check(password.is_acceptable(new.password), BadPassword)
  use <- check(result.is_error(by_handle(ctx.db, handle)), HandleTaken)
  use <- check(result.is_error(by_email(ctx.db, email)), EmailTaken)
  let key = keys.generate(keys.Secp256k1)
  use operation <- result.try(
    plc.genesis(
      rotation_key: ctx.rotation_key,
      signing_key: keys.public(key),
      handle:,
      endpoint: ctx.config.public_url,
    )
    |> result.replace_error(Failed("could not encode the PLC operation")),
  )
  use did <- result.try(
    plc.did(operation)
    |> result.replace_error(Failed("could not encode the PLC operation")),
  )
  let account =
    Account(
      did:,
      handle:,
      email:,
      password_hash: password.hash(new.password, ctx.password_iterations),
      signing_key: keys.to_did_key(keys.public(key)),
      email_confirmed: False,
      created_at: now,
    )
  let sealed =
    vault.seal(vault.from_secret(ctx.config.secret), keys.to_bytes(key))
  use _ <- result.try(
    writer.write(ctx.writer, fn(conn) { insert(conn, account, sealed) }),
  )
  let made = {
    use _ <- result.try(register(ctx, did, operation))
    use conn <- writer.transaction(ctx.writer)
    open_repository(conn, account, key)
  }
  case made {
    Ok(_) -> Ok(account)
    Error(error) -> {
      let _ = writer.write(ctx.writer, fn(conn) { remove(conn, did) })
      Error(error)
    }
  }
}

/// The new account's events, in the reference server's order, and its
/// first commit.
fn open_repository(
  conn: Connection,
  account: Account,
  key: keys.PrivateKey,
) -> Result(Nil, CreateError) {
  let now = account.created_at
  let did = account.did
  use _ <- result.try(
    events.append_identity(conn, did:, handle: Some(account.handle), now:)
    |> result.replace_error(Failed("could not log the new identity")),
  )
  use _ <- result.try(
    events.append_account(conn, did:, active: True, status: None, now:)
    |> result.replace_error(Failed("could not log the new account")),
  )
  repo.create(conn, did:, key:, now:)
  |> result.replace(Nil)
  |> result.replace_error(Failed("could not make the repository"))
}

pub fn by_did(conn: Connection, did: String) -> Result(Account, Nil) {
  find(conn, "did = ?", did)
}

pub fn by_handle(conn: Connection, handle: String) -> Result(Account, Nil) {
  find(conn, "handle = ?", handle.normalize(handle))
}

pub fn by_email(conn: Connection, email: String) -> Result(Account, Nil) {
  find(conn, "email = ?", normalize_email(email))
}

/// The account's signing key, unsealed.
pub fn signing_key(
  conn: Connection,
  vault: vault.Vault,
  did: String,
) -> Result(keys.PrivateKey, Nil) {
  use sealed <- result.try(sql.one(
    conn,
    "select signing_key_sealed from accounts where did = ?",
    [sqlight.text(did)],
    decode.at([0], decode.string),
  ))
  use bytes <- result.try(vault.open(vault, sealed))
  keys.from_bytes(keys.Secp256k1, bytes)
}

pub fn set_password(
  conn: Connection,
  did: String,
  hash: String,
) -> Result(Nil, sqlight.Error) {
  sql.run(conn, "update accounts set password_hash = ? where did = ?", [
    sqlight.text(hash),
    sqlight.text(did),
  ])
}

pub fn confirm_email(
  conn: Connection,
  did: String,
) -> Result(Nil, sqlight.Error) {
  sql.run(conn, "update accounts set email_confirmed = 1 where did = ?", [
    sqlight.text(did),
  ])
}

pub fn normalize_email(email: String) -> String {
  email |> string.trim |> string.lowercase
}

/// A plain shape check: one `@`, something before it, and a domain with a
/// dot that is not at either end. Whether mail arrives is what the
/// confirmation code is for.
pub fn is_email(email: String) -> Bool {
  case string.split(email, "@") {
    [local, domain] ->
      local != ""
      && string.contains(domain, ".")
      && !string.starts_with(domain, ".")
      && !string.ends_with(domain, ".")
      && !string.contains(email, " ")
      && string.length(email) <= 254
    _ -> False
  }
}

/// The server's own DID, the audience of its tokens and the `did` of
/// `describeServer`.
pub fn server_did(config: config.Config) -> String {
  "did:web:" <> config.hostname(config)
}

fn register(
  ctx: Context,
  did: String,
  operation: plc.Operation,
) -> Result(Nil, CreateError) {
  case ctx.config.plc {
    config.StandIn ->
      writer.write(ctx.writer, fn(conn) {
        plc_standin.store(conn, did, operation)
      })
      |> result.map_error(fn(error) {
        case error {
          plc_standin.Invalid(message) -> PlcRefused(message)
          plc_standin.Exists -> PlcRefused("The DID already exists")
          plc_standin.Database(_) -> Failed("could not store the PLC operation")
        }
      })
    config.Directory(url) ->
      plc.post(url, did, operation) |> result.map_error(PlcRefused)
  }
}

fn insert(
  conn: Connection,
  account: Account,
  sealed: String,
) -> Result(Nil, CreateError) {
  sql.run(
    conn,
    "insert into accounts (did, handle, email, password_hash,
       signing_key_sealed, signing_key, email_confirmed, created_at)
     values (?, ?, ?, ?, ?, ?, 0, ?)",
    [
      sqlight.text(account.did),
      sqlight.text(account.handle),
      sqlight.text(account.email),
      sqlight.text(account.password_hash),
      sqlight.text(sealed),
      sqlight.text(account.signing_key),
      sqlight.int(account.created_at),
    ],
  )
  |> result.map_error(fn(error) {
    // Two sign-ups for the same name at once: the unique columns decide.
    case string.contains(error.message, "accounts.handle") {
      True -> HandleTaken
      False ->
        case string.contains(error.message, "accounts.email") {
          True -> EmailTaken
          False -> Failed("could not store the account")
        }
    }
  })
}

fn remove(conn: Connection, did: String) -> Result(Nil, sqlight.Error) {
  sql.run(conn, "delete from accounts where did = ?", [sqlight.text(did)])
}

fn find(
  conn: Connection,
  condition: String,
  value: String,
) -> Result(Account, Nil) {
  sql.one(
    conn,
    "select did, handle, email, password_hash, signing_key, email_confirmed,
       created_at from accounts where " <> condition,
    [sqlight.text(value)],
    {
      use did <- decode.field(0, decode.string)
      use handle <- decode.field(1, decode.string)
      use email <- decode.field(2, decode.string)
      use password_hash <- decode.field(3, decode.string)
      use signing_key <- decode.field(4, decode.string)
      use email_confirmed <- decode.field(5, sqlight.decode_bool())
      use created_at <- decode.field(6, decode.int)
      decode.success(Account(
        did:,
        handle:,
        email:,
        password_hash:,
        signing_key:,
        email_confirmed:,
        created_at:,
      ))
    },
  )
}

fn check(
  condition: Bool,
  error: CreateError,
  next: fn() -> Result(a, CreateError),
) -> Result(a, CreateError) {
  case condition {
    True -> next()
    False -> Error(error)
  }
}
