//// What sign-in for apps keeps in the database: pushed authorization
//// requests, the codes and tokens of each app's session, the DPoP proof
//// ids already seen, and which browsers are signed in to the authorize
//// page.
////
//// Every secret is random (`crypto.strong_random_bytes`), handed out once,
//// and stored only as its SHA-256: codes, access and refresh tokens, and
//// browser session ids. A request URI is an id, not a secret: it appears in
//// the browser's address bar, and only the browser it was first opened in
//// may use it.
////
//// Functions that change rows take a connection from the writer
//// (`rookery/writer`). Times are seconds since 1970.

import gleam/bit_array
import gleam/crypto
import gleam/dynamic/decode
import gleam/option.{type Option}
import gleam/result
import rookery/sql
import sqlight.{type Connection}

/// How long a request URI works: five minutes, as in the reference.
pub const request_lifetime = 300

/// How long a code works once issued.
pub const code_lifetime = 60

/// How long a `code_challenge` may not be used again: a day, as the spec
/// suggests.
pub const challenge_memory = 86_400

/// How long an app's session lasts, refreshes included: two weeks, the
/// spec's ceiling for public clients.
pub const session_lifetime = 1_209_600

/// How long an access token works. Each is checked against the database,
/// so it stops working when its session is revoked; the spec asks for less
/// than 30 minutes.
pub const access_lifetime = 900

/// How long a browser stays signed in to the authorize page.
pub const browser_lifetime = 604_800

const schema =
  "
create table if not exists oauth_requests (
  id text primary key,
  client_id text not null,
  redirect_uri text not null,
  scope text not null,
  state text not null,
  code_challenge text not null,
  dpop_jkt text not null,
  login_hint text,
  prompt text,
  device text,
  expires_at integer not null
) strict;

create table if not exists oauth_challenges (
  challenge text primary key,
  expires_at integer not null
) strict;

create table if not exists oauth_sessions (
  id text primary key,
  did text not null,
  client_id text not null,
  scope text not null,
  dpop_jkt text not null,
  redirect_uri text not null,
  code_challenge text not null,
  code_hash text not null unique,
  code_expires_at integer not null,
  code_used integer not null default 0,
  access_hash text unique,
  access_expires_at integer not null default 0,
  refresh_hash text unique,
  previous_refresh_hash text,
  created_at integer not null,
  expires_at integer not null
) strict;

create index if not exists oauth_sessions_by_did on oauth_sessions (did);
create index if not exists oauth_sessions_by_previous
  on oauth_sessions (previous_refresh_hash);

create table if not exists oauth_jtis (
  jti text primary key,
  expires_at integer not null
) strict;

create table if not exists oauth_browsers (
  id_hash text primary key,
  did text not null,
  expires_at integer not null
) strict;
"

pub fn setup(conn: Connection) -> Result(Nil, sqlight.Error) {
  sql.exec(conn, schema)
}

/// A random secret: 32 bytes, base64url.
pub fn secret() -> String {
  bit_array.base64_url_encode(crypto.strong_random_bytes(32), False)
}

/// How a secret is stored.
pub fn digest(secret: String) -> String {
  crypto.hash(crypto.Sha256, <<secret:utf8>>)
  |> bit_array.base16_encode
}

// --- requests ------------------------------------------------------------------

pub type Request {
  Request(
    id: String,
    client_id: String,
    redirect_uri: String,
    /// The scopes that will be granted: those asked for that rookery
    /// understands.
    scope: String,
    state: String,
    code_challenge: String,
    dpop_jkt: String,
    login_hint: Option(String),
    /// `prompt` from the app: `create` opens the page on the new-account form.
    prompt: Option(String),
    /// The browser the request was first opened in.
    device: Option(String),
    expires_at: Int,
  )
}

pub type AddError {
  /// This `code_challenge` was used in the last day.
  ChallengeReused
  Failed(sqlight.Error)
}

/// Stores a pushed request. `request.id` should come from `request_id()`.
pub fn add_request(
  conn: Connection,
  request: Request,
  now: Int,
) -> Result(Nil, AddError) {
  use _ <- result.try(
    sql.run(conn, "delete from oauth_requests where expires_at <= ?", [
      sqlight.int(now),
    ])
    |> result.map_error(Failed),
  )
  use _ <- result.try(
    sql.run(conn, "delete from oauth_challenges where expires_at <= ?", [
      sqlight.int(now),
    ])
    |> result.map_error(Failed),
  )
  use _ <- result.try(
    sql.run(
      conn,
      "insert into oauth_challenges (challenge, expires_at) values (?, ?)",
      [
        sqlight.text(request.code_challenge),
        sqlight.int(now + challenge_memory),
      ],
    )
    |> result.map_error(fn(error) {
      case error.code {
        sqlight.ConstraintPrimarykey | sqlight.ConstraintUnique ->
          ChallengeReused
        _ -> Failed(error)
      }
    }),
  )
  sql.run(
    conn,
    "insert into oauth_requests (id, client_id, redirect_uri, scope, state,
       code_challenge, dpop_jkt, login_hint, prompt, device, expires_at)
     values (?, ?, ?, ?, ?, ?, ?, ?, ?, null, ?)",
    [
      sqlight.text(request.id),
      sqlight.text(request.client_id),
      sqlight.text(request.redirect_uri),
      sqlight.text(request.scope),
      sqlight.text(request.state),
      sqlight.text(request.code_challenge),
      sqlight.text(request.dpop_jkt),
      sqlight.nullable(sqlight.text, request.login_hint),
      sqlight.nullable(sqlight.text, request.prompt),
      sqlight.int(request.expires_at),
    ],
  )
  |> result.map_error(Failed)
}

/// A new request id: 16 random bytes.
pub fn request_id() -> String {
  bit_array.base64_url_encode(crypto.strong_random_bytes(16), False)
}

/// A request that has not expired.
pub fn find_request(
  conn: Connection,
  id: String,
  now: Int,
) -> Result(Request, Nil) {
  sql.one(conn, "select " <> request_columns <> " from oauth_requests
     where id = ? and expires_at > ?", [sqlight.text(id), sqlight.int(now)], request_decoder())
}

/// Ties a request to the browser that opened it first. Answers whether it
/// is now that browser's.
pub fn bind_request(
  conn: Connection,
  id: String,
  device: String,
) -> Result(Bool, sqlight.Error) {
  use _ <- result.try(
    sql.run(
      conn,
      "update oauth_requests set device = ? where id = ? and device is null",
      [sqlight.text(device), sqlight.text(id)],
    ),
  )
  sql.rows(
    conn,
    "select device from oauth_requests where id = ?",
    [sqlight.text(id)],
    decode.at([0], decode.optional(decode.string)),
  )
  |> result.map(fn(rows) { rows == [option.Some(device)] })
}

/// Uses up a request, once: of two attempts, only one finds it.
pub fn take_request(
  conn: Connection,
  id: String,
  device: String,
  now: Int,
) -> Result(Request, Nil) {
  sql.one(
    conn,
    "delete from oauth_requests where id = ? and device = ? and expires_at > ?
     returning " <> request_columns,
    [sqlight.text(id), sqlight.text(device), sqlight.int(now)],
    request_decoder(),
  )
}

const request_columns =
  "id, client_id, redirect_uri, scope, state,
  code_challenge, dpop_jkt, login_hint, prompt, device, expires_at"

fn request_decoder() -> decode.Decoder(Request) {
  use id <- decode.field(0, decode.string)
  use client_id <- decode.field(1, decode.string)
  use redirect_uri <- decode.field(2, decode.string)
  use scope <- decode.field(3, decode.string)
  use state <- decode.field(4, decode.string)
  use code_challenge <- decode.field(5, decode.string)
  use dpop_jkt <- decode.field(6, decode.string)
  use login_hint <- decode.field(7, decode.optional(decode.string))
  use prompt <- decode.field(8, decode.optional(decode.string))
  use device <- decode.field(9, decode.optional(decode.string))
  use expires_at <- decode.field(10, decode.int)
  decode.success(Request(
    id:,
    client_id:,
    redirect_uri:,
    scope:,
    state:,
    code_challenge:,
    dpop_jkt:,
    login_hint:,
    prompt:,
    device:,
    expires_at:,
  ))
}

// --- codes ---------------------------------------------------------------------

/// Starts an app's session for `did` from an approved request, and answers
/// its code. The tokens come when the app exchanges the code.
pub fn issue_code(
  conn: Connection,
  request: Request,
  did: String,
  now: Int,
) -> Result(String, sqlight.Error) {
  let code = secret()
  use _ <- result.try(
    sql.run(conn, "delete from oauth_sessions where expires_at <= ?", [
      sqlight.int(now),
    ]),
  )
  use _ <- result.map(
    sql.run(
      conn,
      "insert into oauth_sessions (id, did, client_id, scope, dpop_jkt,
       redirect_uri, code_challenge, code_hash, code_expires_at, created_at,
       expires_at)
     values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      [
        sqlight.text(request_id()),
        sqlight.text(did),
        sqlight.text(request.client_id),
        sqlight.text(request.scope),
        sqlight.text(request.dpop_jkt),
        sqlight.text(request.redirect_uri),
        sqlight.text(request.code_challenge),
        sqlight.text(digest(code)),
        sqlight.int(now + code_lifetime),
        sqlight.int(now),
        sqlight.int(now + session_lifetime),
      ],
    ),
  )
  code
}

// --- an app's session: tokens ----------------------------------------------------

pub type Session {
  Session(
    id: String,
    did: String,
    client_id: String,
    scope: String,
    dpop_jkt: String,
    redirect_uri: String,
    code_challenge: String,
    code_expires_at: Int,
    code_used: Bool,
    created_at: Int,
    expires_at: Int,
    access_expires_at: Int,
  )
}

pub type Tokens {
  Tokens(access: String, refresh: String, expires_in: Int)
}

/// The session a code was issued for, used or not.
pub fn by_code(conn: Connection, code: String) -> Result(Session, Nil) {
  find_session(conn, "code_hash = ?", digest(code))
}

/// The session a refresh token belongs to now.
pub fn by_refresh(conn: Connection, token: String) -> Result(Session, Nil) {
  find_session(conn, "refresh_hash = ?", digest(token))
}

/// The session whose refresh token was this one before its last refresh:
/// a refresh token used twice.
pub fn by_old_refresh(conn: Connection, token: String) -> Result(Session, Nil) {
  find_session(conn, "previous_refresh_hash = ?", digest(token))
}

/// The session an access token belongs to, while the token works.
pub fn by_access(
  conn: Connection,
  token: String,
  now: Int,
) -> Result(Session, Nil) {
  use session <- result.try(find_session(conn, "access_hash = ?", digest(token)))
  case session.access_expires_at > now && session.expires_at > now {
    True -> Ok(session)
    False -> Error(Nil)
  }
}

/// The first tokens of a session, for its code, which then stops working.
/// Of two exchanges at once, only one gets tokens.
pub fn exchange(
  conn: Connection,
  session: Session,
  now: Int,
) -> Result(Tokens, Nil) {
  new_tokens(conn, session, "code_used = 0", now)
}

/// New tokens for a session; the old refresh token stops working, and is
/// remembered so that using it again ends the session.
pub fn rotate(
  conn: Connection,
  session: Session,
  now: Int,
) -> Result(Tokens, Nil) {
  new_tokens(conn, session, "code_used = 1", now)
}

fn new_tokens(
  conn: Connection,
  session: Session,
  condition: String,
  now: Int,
) -> Result(Tokens, Nil) {
  let access = secret()
  let refresh = secret()
  let access_expires_at = int_min(now + access_lifetime, session.expires_at)
  let changed =
    sql.changed(conn, "update oauth_sessions set code_used = 1, access_hash = ?,
         access_expires_at = ?, previous_refresh_hash = refresh_hash,
         refresh_hash = ?
       where id = ? and " <> condition, [
      sqlight.text(digest(access)),
      sqlight.int(access_expires_at),
      sqlight.text(digest(refresh)),
      sqlight.text(session.id),
    ])
  case changed {
    Ok(1) -> Ok(Tokens(access:, refresh:, expires_in: access_expires_at - now))
    _ -> Error(Nil)
  }
}

fn int_min(a: Int, b: Int) -> Int {
  case a < b {
    True -> a
    False -> b
  }
}

/// Ends a session: its tokens stop working.
pub fn revoke(
  conn: Connection,
  session_id: String,
) -> Result(Nil, sqlight.Error) {
  sql.run(conn, "delete from oauth_sessions where id = ?", [
    sqlight.text(session_id),
  ])
}

/// Ends every app session of an account, as after a password reset.
pub fn revoke_all(conn: Connection, did: String) -> Result(Nil, sqlight.Error) {
  sql.run(conn, "delete from oauth_sessions where did = ?", [sqlight.text(did)])
}

/// The app sessions an account has: for tests.
pub fn count_sessions(conn: Connection, did: String) -> Int {
  sql.one(
    conn,
    "select count(*) from oauth_sessions where did = ?",
    [sqlight.text(did)],
    decode.at([0], decode.int),
  )
  |> result.unwrap(0)
}

fn find_session(
  conn: Connection,
  condition: String,
  value: String,
) -> Result(Session, Nil) {
  sql.one(
    conn,
    "select id, did, client_id, scope, dpop_jkt, redirect_uri, code_challenge,
       code_expires_at, code_used, created_at, expires_at, access_expires_at
     from oauth_sessions where " <> condition,
    [sqlight.text(value)],
    {
      use id <- decode.field(0, decode.string)
      use did <- decode.field(1, decode.string)
      use client_id <- decode.field(2, decode.string)
      use scope <- decode.field(3, decode.string)
      use dpop_jkt <- decode.field(4, decode.string)
      use redirect_uri <- decode.field(5, decode.string)
      use code_challenge <- decode.field(6, decode.string)
      use code_expires_at <- decode.field(7, decode.int)
      use code_used <- decode.field(8, sqlight.decode_bool())
      use created_at <- decode.field(9, decode.int)
      use expires_at <- decode.field(10, decode.int)
      use access_expires_at <- decode.field(11, decode.int)
      decode.success(Session(
        id:,
        did:,
        client_id:,
        scope:,
        dpop_jkt:,
        redirect_uri:,
        code_challenge:,
        code_expires_at:,
        code_used:,
        created_at:,
        expires_at:,
        access_expires_at:,
      ))
    },
  )
}

// --- DPoP proof ids ------------------------------------------------------------

/// Records a DPoP proof's `jti` until `expires_at`. A `jti` already seen is
/// an error: the proof is a replay.
pub fn use_jti(
  conn: Connection,
  jti: String,
  expires_at: Int,
  now: Int,
) -> Result(Nil, Nil) {
  let _ =
    sql.run(conn, "delete from oauth_jtis where expires_at <= ?", [
      sqlight.int(now),
    ])
  sql.run(conn, "insert into oauth_jtis (jti, expires_at) values (?, ?)", [
    sqlight.text(jti),
    sqlight.int(expires_at),
  ])
  |> result.replace_error(Nil)
}

// --- browsers signed in to the authorize page ----------------------------------

/// Signs a browser in as `did`: answers the cookie value.
pub fn open_browser(
  conn: Connection,
  did: String,
  now: Int,
) -> Result(String, sqlight.Error) {
  let id = secret()
  use _ <- result.try(
    sql.run(conn, "delete from oauth_browsers where expires_at <= ?", [
      sqlight.int(now),
    ]),
  )
  use _ <- result.map(
    sql.run(
      conn,
      "insert into oauth_browsers (id_hash, did, expires_at) values (?, ?, ?)",
      [
        sqlight.text(digest(id)),
        sqlight.text(did),
        sqlight.int(now + browser_lifetime),
      ],
    ),
  )
  id
}

/// The account a browser is signed in as.
pub fn browser(conn: Connection, id: String, now: Int) -> Result(String, Nil) {
  sql.one(
    conn,
    "select did from oauth_browsers where id_hash = ? and expires_at > ?",
    [sqlight.text(digest(id)), sqlight.int(now)],
    decode.at([0], decode.string),
  )
}

pub fn close_browser(
  conn: Connection,
  id: String,
) -> Result(Nil, sqlight.Error) {
  sql.run(conn, "delete from oauth_browsers where id_hash = ?", [
    sqlight.text(digest(id)),
  ])
}
