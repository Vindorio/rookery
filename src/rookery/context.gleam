//// What every request handler is given.
////
//// Builders: add the fields your epic needs (a vault, the server's rotation
//// key, the event hub) at the end, with a comment. Merges resolve by keeping
//// both sets of fields.

import rookery/config.{type Config}
import rookery/keys
import rookery/outbox
import sqlight.{type Connection}

pub type Context {
  Context(
    config: Config,
    db: Connection,
    // Accounts (T375): the server's rotation key, which signs PLC
    // operations; the PBKDF2 iteration count for new password hashes
    // (`password.iterations`, fewer in tests); and how email leaves.
    rotation_key: keys.PrivateKey,
    password_iterations: Int,
    send_email: outbox.Mailer,
  )
}
