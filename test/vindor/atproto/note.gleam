//// From Vindor's `vindor/server/src/vindor/atproto/note.gleam` (commit
//// a4182d4): the log functions `oauth` calls, unchanged. The clock helpers
//// are left out.

import gleam/int
import gleam/list
import gleam/string
import wisp

pub type Field =
  #(String, String)

pub fn int(name: String, value: Int) -> Field {
  #(name, int.to_string(value))
}

pub fn info(area: String, message: String, fields: List(Field)) -> Nil {
  wisp.log_info(line(area, message, fields))
}

pub fn warning(area: String, message: String, fields: List(Field)) -> Nil {
  wisp.log_warning(line(area, message, fields))
}

/// `area: message key=value key="two words"`.
pub fn line(area: String, message: String, fields: List(Field)) -> String {
  let pairs =
    list.map(fields, fn(field) {
      let #(key, value) = field
      key <> "=" <> quote(value)
    })
  string.join([area <> ": " <> message, ..pairs], " ")
}

fn quote(value: String) -> String {
  case string.contains(value, " ") || value == "" {
    True -> "\"" <> string.replace(value, "\"", "'") <> "\""
    False -> value
  }
}
