//// What every request handler is given.
////
//// Builders: add the fields your epic needs (a vault, the server's rotation
//// key, the event hub) at the end, with a comment. Merges resolve by keeping
//// both sets of fields.

import rookery/config.{type Config}
import sqlight.{type Connection}

pub type Context {
  Context(config: Config, db: Connection)
}
