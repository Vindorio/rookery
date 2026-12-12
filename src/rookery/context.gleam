//// What every request handler is given.
////
//// Builders: add the fields your epic needs (a vault, the server's rotation
//// key, the event hub) at the end, with a comment. Merges resolve by keeping
//// both sets of fields.

import rookery/config.{type Config}
import rookery/keys
import rookery/oauth/client
import rookery/outbox
import rookery/rate_limit
import rookery/writer.{type Writer}
import sqlight.{type Connection}

pub type Context {
  Context(
    config: Config,
    /// For reading only: it refuses writes, and sees only committed data.
    /// Every write goes through `writer`.
    db: Connection,
    /// The SQLite file `db` is open on. The streams (T376) read the event
    /// log on connections of their own, so they never see a write that is
    /// still in progress on `db`.
    db_path: String,
    // Accounts (T375): the server's rotation key, which signs PLC
    // operations; the PBKDF2 iteration count for new password hashes
    // (`password.iterations`, fewer in tests); and how email leaves.
    rotation_key: keys.PrivateKey,
    password_iterations: Int,
    send_email: outbox.Mailer,
    // Records (T376): the one process that writes to the database, on a
    // connection of its own (see `rookery/writer`).
    writer: Writer,
    // Sign-in for apps (T377): where client metadata documents may be
    // fetched from (`client.LocalAllowed` only in tests).
    client_fetch: client.FetchPolicy,
    // ... and the counters behind the rate limits on sign-in, sign-up and
    // password reset requests (lower limits in tests).
    limiter: rate_limit.Limiter,
  )
}
