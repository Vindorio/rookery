//// Rate limits on what guesses passwords or sends email: password sign-in
//// (`createSession` and the authorize page), account creation, and
//// password reset requests.
////
//// Each attempt counts against the client's IP address and against the
//// account it names, in a one-minute and a one-hour window. Past any limit
//// the answer is 429 `RateLimitExceeded` until that window ends. Attempts
//// count whether or not they succeed.
////
//// | Action | Per IP address | Per account |
//// |---|---|---|
//// | Password sign-in | 10 a minute, 100 an hour | 10 a minute, 50 an hour |
//// | Account creation | 5 a minute, 20 an hour | 5 a minute, 20 an hour (per email address) |
//// | Password reset request | 5 a minute, 20 an hour | 3 a minute, 10 an hour |
////
//// The counters live in memory (an ETS table), so a restart clears them.
//// Tests make a limiter with lower limits.

import gleam/http/request
import gleam/int
import gleam/list
import gleam/result
import wisp.{type Request}

pub type Limit {
  Limit(per_minute: Int, per_hour: Int)
}

pub type Rule {
  Rule(per_ip: Limit, per_account: Limit)
}

pub type Limits {
  Limits(sign_in: Rule, create_account: Rule, password_reset: Rule)
}

pub type Action {
  SignIn
  CreateAccount
  PasswordReset
}

pub const defaults =
  Limits(
    sign_in: Rule(per_ip: Limit(10, 100), per_account: Limit(10, 50)),
    create_account: Rule(per_ip: Limit(5, 20), per_account: Limit(5, 20)),
    password_reset: Rule(per_ip: Limit(5, 20), per_account: Limit(3, 10)),
  )

pub opaque type Limiter {
  Limiter(table: Table, limits: Limits)
}

type Table

/// A limiter with empty counters. Its table lives as long as the calling
/// process.
pub fn new(limits: Limits) -> Limiter {
  Limiter(table: ffi_new(), limits:)
}

/// The header the server sets on every request to the client's address
/// (see `rookery.listen`), replacing any the client sent.
pub const client_ip_header = "x-rookery-client-ip"

/// The client's IP address, as the server found it.
pub fn client_ip(req: Request) -> String {
  request.get_header(req, client_ip_header) |> result.unwrap("unknown")
}

/// Counts an attempt at `action` from `ip` naming `account`. `Error` holds
/// how many seconds until the attempt would be allowed again.
pub fn hit(
  limiter: Limiter,
  action: Action,
  ip ip: String,
  account account: String,
  now now: Int,
) -> Result(Nil, Int) {
  let rule = case action {
    SignIn -> limiter.limits.sign_in
    CreateAccount -> limiter.limits.create_account
    PasswordReset -> limiter.limits.password_reset
  }
  let name = case action {
    SignIn -> "sign-in"
    CreateAccount -> "create-account"
    PasswordReset -> "password-reset"
  }
  let waits =
    list.flatten([
      count(limiter, name <> " ip " <> ip, rule.per_ip, now),
      count(limiter, name <> " account " <> account, rule.per_account, now),
    ])
  case list.reduce(waits, int.max) {
    Ok(wait) -> Error(wait)
    Error(Nil) -> Ok(Nil)
  }
}

/// Counts one attempt in both windows; answers the waits of those over.
fn count(limiter: Limiter, key: String, limit: Limit, now: Int) -> List(Int) {
  [#(60, limit.per_minute), #(3600, limit.per_hour)]
  |> list.filter_map(fn(window) {
    let #(seconds, most) = window
    case ffi_hit(limiter.table, key, seconds, now) > most {
      True -> Ok(seconds - now % seconds)
      False -> Error(Nil)
    }
  })
}

@external(erlang, "rookery_oauth_ffi", "limiter_new")
fn ffi_new() -> Table

@external(erlang, "rookery_oauth_ffi", "limiter_hit")
fn ffi_hit(table: Table, key: String, window: Int, now: Int) -> Int
