//// Helpers for tests that need a server.
////
//// - `context()` gives a fresh context on a temporary data folder, for
////   calling `router.handle` with `wisp/simulate` requests.
//// - `serve(fn(base_url) { ... })` starts a real server on a free port, for
////   tests that need a socket (WebSockets, real HTTP clients).

import gleam/erlang/process
import gleam/int
import rookery
import rookery/clock
import rookery/config.{type Config, Config}
import rookery/context.{type Context, Context}
import simplifile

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
  )
}

pub fn context() -> Context {
  context_with(config())
}

/// A context for `config`, with cheap password hashes: tests make many.
pub fn context_with(config: Config) -> Context {
  let assert Ok(ctx) = rookery.open(config)
  Context(..ctx, password_iterations: 1000)
}

/// Starts a server on a free port and calls `run` with its base URL
/// (`http://127.0.0.1:<port>`) and context. The server lives until the test
/// process ends.
pub fn serve(run: fn(String, Context) -> a) -> a {
  serve_with(config(), run)
}

/// `serve` with settings of the test's choosing.
pub fn serve_with(config: Config, run: fn(String, Context) -> a) -> a {
  let ports = process.new_subject()
  let assert Ok(ctx) =
    rookery.listen(context_with(config), fn(port) { process.send(ports, port) })
  let assert Ok(port) = process.receive(ports, 5000)
  run("http://127.0.0.1:" <> int.to_string(port), ctx)
}

fn temp_dir() -> String {
  // The unique numbers start again each run, and other test runs may be
  // going at the same time: the clock keeps their folders apart.
  let dir =
    "/tmp/rookery-test-"
    <> int.to_string(clock.now_micros())
    <> "-"
    <> int.to_string(unique())
  let assert Ok(_) = simplifile.create_directory_all(dir)
  dir
}

@external(erlang, "erlang", "unique_integer")
fn unique_integer(options: List(Positive)) -> Int

type Positive {
  Positive
}

fn unique() -> Int {
  unique_integer([Positive])
}
