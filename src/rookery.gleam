//// Starts the rookery server.
////
////     gleam run   # http://127.0.0.1:2583
////
//// Settings are environment variables: see `rookery/config`.

import envoy
import gleam/erlang/process
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/io
import gleam/result
import mist.{type Connection, type ResponseData}
import rookery/config.{type Config}
import rookery/context.{type Context, Context}
import rookery/http/streams
import rookery/repo
import rookery/router
import simplifile
import wisp
import wisp/wisp_mist

pub fn main() -> Nil {
  wisp.configure_logger()
  let config = case config.from_env(envoy.get) {
    Ok(config) -> config
    Error(message) -> stop(message)
  }
  case
    start(config, fn(port) {
      io.println("rookery listening on port " <> int.to_string(port))
    })
  {
    Ok(_) -> process.sleep_forever()
    Error(message) -> stop(message)
  }
}

/// Opens the data folder and starts listening. `on_listen` is told the port,
/// which matters when `config.port` is 0 (any free port, used by tests).
pub fn start(
  config: Config,
  on_listen: fn(Int) -> Nil,
) -> Result(Context, String) {
  use ctx <- result.try(open(config))
  let wisp_handler = wisp_mist.handler(router.handle(_, ctx), config.secret)
  let handler = fn(req: Request(Connection)) -> Response(ResponseData) {
    streams.upgrade(req, ctx) |> result.lazy_unwrap(fn() { wisp_handler(req) })
  }
  handler
  |> mist.new
  |> mist.bind(config.host)
  |> mist.port(config.port)
  |> mist.after_start(fn(port, _, _) { on_listen(port) })
  |> mist.start
  |> result.replace(ctx)
  |> result.replace_error(
    "could not listen on port " <> int.to_string(config.port),
  )
}

/// The context without a listener: the data folder and the database.
pub fn open(config: Config) -> Result(Context, String) {
  use _ <- result.try(
    simplifile.create_directory_all(config.data_dir)
    |> result.replace_error(
      "could not create the data folder " <> config.data_dir,
    ),
  )
  let path = config.data_dir <> "/rookery.db"
  use db <- result.try(
    repo.open(path) |> result.replace_error("could not open " <> path),
  )
  Ok(Context(config:, db:, db_path: path))
}

fn stop(message: String) -> a {
  io.println_error("rookery: " <> message)
  halt(1)
}

@external(erlang, "erlang", "halt")
fn halt(code: Int) -> a
