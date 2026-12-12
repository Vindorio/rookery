//// What every request handler is given.
////
//// Builders: add the fields your epic needs (a vault, the server's rotation
//// key, the event hub) at the end, with a comment. Merges resolve by keeping
//// both sets of fields.

import rookery/config.{type Config}
import sqlight.{type Connection}

pub type Context {
  Context(
    config: Config,
    db: Connection,
    /// The SQLite file `db` is open on. The streams (T376) read the event
    /// log on connections of their own, so they never see a write that is
    /// still in progress on `db`.
    db_path: String,
  )
}
