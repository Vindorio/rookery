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
import gleam/list
import gleam/result
import gleam/string
import mist.{type Connection, type ResponseData}
import rookery/accounts
import rookery/config.{type Config}
import rookery/context.{type Context, Context}
import rookery/http/streams
import rookery/oauth/client
import rookery/oauth/store as oauth_store
import rookery/outbox
import rookery/password
import rookery/rate_limit
import rookery/repo
import rookery/router
import rookery/server_key
import rookery/vault
import rookery/writer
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
  listen(ctx, on_listen)
}

/// Starts listening with a context already opened: `start` without `open`,
/// for tests that change the context first.
pub fn listen(
  ctx: Context,
  on_listen: fn(Int) -> Nil,
) -> Result(Context, String) {
  let config = ctx.config
  let wisp_handler = wisp_mist.handler(router.handle(_, ctx), config.secret)
  let handler = fn(req: Request(Connection)) -> Response(ResponseData) {
    let req = with_client_ip(req, config)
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

/// Puts the client's address in `rate_limit.client_ip_header`, replacing
/// any value the client sent: the connection's peer, or behind a trusted
/// proxy the last `X-Forwarded-For` entry, the one the proxy added.
fn with_client_ip(
  req: Request(Connection),
  config: Config,
) -> Request(Connection) {
  let peer = case mist.get_connection_info(req.body) {
    Ok(info) -> mist.ip_address_to_string(info.ip_address)
    Error(Nil) -> "unknown"
  }
  let forwarded = case config.trust_proxy {
    True ->
      request.get_header(req, "x-forwarded-for")
      |> result.try(fn(header) { string.split(header, ",") |> list.last })
      |> result.map(string.trim)
    False -> Error(Nil)
  }
  let ip = case forwarded {
    Ok(address) if address != "" -> address
    _ -> peer
  }
  request.set_header(req, rate_limit.client_ip_header, ip)
}

/// The context without a listener: the data folder and the database, with
/// the writer on one connection and the requests' reads on another.
pub fn open(config: Config) -> Result(Context, String) {
  use _ <- result.try(
    simplifile.create_directory_all(config.data_dir)
    |> result.replace_error(
      "could not create the data folder " <> config.data_dir,
    ),
  )
  let path = config.data_dir <> "/rookery.db"
  use conn <- result.try(
    repo.open(path) |> result.replace_error("could not open " <> path),
  )
  use _ <- result.try(accounts.setup(conn))
  use _ <- result.try(
    oauth_store.setup(conn)
    |> result.replace_error("could not make the sign-in tables"),
  )
  use rotation_key <- result.try(server_key.rotation_key(
    conn,
    vault.from_secret(config.secret),
  ))
  use db <- result.try(
    repo.open_reader(path) |> result.replace_error("could not open " <> path),
  )
  Ok(Context(
    config:,
    db:,
    db_path: path,
    rotation_key:,
    password_iterations: password.iterations,
    send_email: outbox.to_folder(config.data_dir),
    writer: writer.start(conn),
    client_fetch: client.PublicOnly,
    limiter: rate_limit.new(rate_limit.defaults),
  ))
}

fn stop(message: String) -> a {
  io.println_error("rookery: " <> message)
  halt(1)
}

@external(erlang, "erlang", "halt")
fn halt(code: Int) -> a
