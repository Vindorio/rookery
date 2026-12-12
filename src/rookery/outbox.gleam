//// Outgoing email. Rookery sends two kinds: an email confirmation code and
//// a password reset code.
////
//// For now every email is written as a file to `<data_dir>/outbox/`, and
//// never to the log, since it holds an address and a code. A `Mailer` is
//// the hook a later epic can point at a real email service: the context
//// carries one, and nothing else in rookery knows how mail leaves.

import gleam/int
import gleam/result
import gleam/string
import rookery/clock
import simplifile

pub type Email {
  Email(to: String, subject: String, body: String)
}

/// Sends one email. The error is safe to log: it names no address.
pub type Mailer =
  fn(Email) -> Result(Nil, String)

/// Writes each email to `<data_dir>/outbox/<time>-<n>.eml`.
pub fn to_folder(data_dir: String) -> Mailer {
  fn(email: Email) {
    let folder = folder(data_dir)
    use _ <- result.try(
      simplifile.create_directory_all(folder)
      |> result.replace_error("could not make the outbox folder"),
    )
    let name =
      int.to_string(clock.now_micros())
      <> "-"
      <> int.to_string(unique())
      <> ".eml"
    simplifile.write(folder <> "/" <> name, render(email))
    |> result.replace_error("could not write to the outbox folder")
  }
}

pub fn folder(data_dir: String) -> String {
  data_dir <> "/outbox"
}

/// The email as a plain message: headers, a blank line, the body.
pub fn render(email: Email) -> String {
  string.join(
    [
      "To: " <> email.to,
      "Subject: " <> email.subject,
      "Content-Type: text/plain; charset=utf-8",
      "",
      email.body,
    ],
    "\r\n",
  )
}

@external(erlang, "erlang", "unique_integer")
fn unique_integer(options: List(Positive)) -> Int

type Positive {
  Positive
}

fn unique() -> Int {
  unique_integer([Positive])
}
