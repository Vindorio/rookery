//// Helpers for tests that need a server.
////
//// - `context()` gives a fresh context on a temporary data folder, for
////   calling `router.handle` with `wisp/simulate` requests.
//// - `serve(fn(base_url) { ... })` starts a real server on a free port, for
////   tests that need a socket (WebSockets, real HTTP clients);
////   `serve_public` also makes that address the server's public URL.
//// - `write(ctx, fn(conn) { ... })` writes through the context's writer:
////   `ctx.db` refuses writes.
////
//// Data folders live under `/tmp/rookery-test-<OS process id>/`; `sweep`,
//// run before the tests, deletes those of runs that have ended.

import gleam/erlang/process
import gleam/int
import gleam/list
import gleam/string
import rookery
import rookery/clock
import rookery/config.{type Config, Config}
import rookery/context.{type Context, Context}
import rookery/rate_limit
import rookery/repo
import rookery/writer
import simplifile
import sqlight.{type Connection}

pub fn config() -> Config {
  let dir = temp_dir()
  Config(
    public_url: "http://localhost:2583",
    host: "127.0.0.1",
    port: 0,
    data_dir: dir,
    secret: "test secret",
    handle_domain: ".vindor.test",
    plc: config.StandIn,
    trust_proxy: False,
  )
}

pub fn context() -> Context {
  context_with(config())
}

/// A context for `config`, with cheap password hashes and loose rate
/// limits: tests make many accounts and sign-ins from one address.
/// `rate_limit_test` sets its own limits.
pub fn context_with(config: Config) -> Context {
  let assert Ok(ctx) = rookery.open(config)
  let loose = rate_limit.Limit(1000, 10_000)
  let rule = rate_limit.Rule(loose, loose)
  Context(
    ..ctx,
    password_iterations: 1000,
    limiter: rate_limit.new(rate_limit.Limits(rule, rule, rule)),
  )
}

/// Starts a server on a free port and calls `run` with its base URL
/// (`http://127.0.0.1:<port>`) and context. The server lives until the test
/// process ends.
pub fn serve(run: fn(String, Context) -> a) -> a {
  serve_with(config(), run)
}

/// `serve` with settings of the test's choosing.
pub fn serve_with(config: Config, run: fn(String, Context) -> a) -> a {
  serve_context(context_with(config), run)
}

/// `serve` with a context of the test's making.
pub fn serve_context(ctx: Context, run: fn(String, Context) -> a) -> a {
  let ports = process.new_subject()
  let assert Ok(ctx) =
    rookery.listen(ctx, fn(port) { process.send(ports, port) })
  let assert Ok(port) = process.receive(ports, 5000)
  run("http://127.0.0.1:" <> int.to_string(port), ctx)
}

/// `serve` with a public URL that is the server's real address
/// (`http://127.0.0.1:<port>`), as an app must see it: OAuth checks the
/// issuer and each DPoP proof's URL against the public URL.
pub fn serve_public(run: fn(String, Context) -> a) -> a {
  serve_public_with(fn(ctx) { ctx }, run)
}

/// `serve_public` with the context changed by `change` first.
pub fn serve_public_with(
  change: fn(Context) -> Context,
  run: fn(String, Context) -> a,
) -> a {
  let port = free_port()
  let base = "http://127.0.0.1:" <> int.to_string(port)
  let ctx = change(context_with(Config(..config(), public_url: base, port:)))
  serve_context(ctx, fn(_, ctx) { run(base, ctx) })
}

@external(erlang, "support_ffi", "free_port")
fn free_port() -> Int

/// A connection of the test's own that may write, for tests that work
/// below the HTTP layer while nothing else writes.
pub fn writable(ctx: Context) -> Connection {
  let assert Ok(conn) = repo.open(ctx.db_path)
  conn
}

/// Runs `work` on the context's writer, as the server's own writes do.
pub fn write(ctx: Context, work: fn(Connection) -> a) -> a {
  writer.write(ctx.writer, work)
}

/// Deletes the test folders of runs that have ended. Every run keeps its
/// folders under `/tmp/rookery-test-<OS process id>/`, and the runner stops
/// the VM as soon as the last test ends, so a run cannot remove its own:
/// the next run does. Runs going on at the same time are left alone.
/// Folders named the old way, one per context, go once an hour old.
pub fn sweep() -> Nil {
  let now = clock.now_micros() / 1_000_000
  case simplifile.read_directory(root) {
    Ok(names) ->
      list.each(names, fn(name) {
        let path = root <> "/" <> name
        let ended = case string.split_once(name, prefix) {
          Ok(#("", owner)) ->
            case int.parse(owner), simplifile.file_info(path) {
              Ok(pid), _ -> !is_running(pid)
              Error(Nil), Ok(info) -> info.mtime_seconds < now - 3600
              Error(Nil), Error(_) -> False
            }
          _ -> False
        }
        case ended {
          True -> {
            let _ = simplifile.delete(path)
            Nil
          }
          False -> Nil
        }
      })
    Error(_) -> Nil
  }
}

const root = "/tmp"

const prefix = "rookery-test-"

fn temp_dir() -> String {
  // Other test runs may be going at the same time: the OS process id keeps
  // their folders apart.
  let dir =
    root
    <> "/"
    <> prefix
    <> int.to_string(os_pid())
    <> "/"
    <> int.to_string(unique())
  let assert Ok(_) = simplifile.create_directory_all(dir)
  dir
}

@external(erlang, "support_ffi", "os_pid")
fn os_pid() -> Int

@external(erlang, "support_ffi", "is_running")
fn is_running(pid: Int) -> Bool

@external(erlang, "erlang", "unique_integer")
fn unique_integer(options: List(Positive)) -> Int

type Positive {
  Positive
}

fn unique() -> Int {
  unique_integer([Positive])
}
