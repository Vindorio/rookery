//// Settings, read from the environment. Each reader takes `env`, so tests can
//// hand it a pretend environment.
////
//// | Variable | Default | Meaning |
//// |---|---|---|
//// | `ROOKERY_PUBLIC_URL` | `http://localhost:2583` | Where the internet reaches this server; it goes into every DID document |
//// | `PORT` / `ROOKERY_PORT` | `2583` | `PORT` (set by hosts such as Railway) also means listen on every interface |
//// | `ROOKERY_HOST` | `127.0.0.1`, or `0.0.0.0` with `PORT` | Interface to listen on |
//// | `ROOKERY_DATA` | `data` | Folder for the SQLite file and the local outbox |
//// | `ROOKERY_SECRET_KEY` | none | Seals signing keys and signs tokens. Required unless the public URL is local |
//// | `ROOKERY_HANDLE_DOMAIN` | `.vindor.test` | Handles are `<name><domain>` |
//// | `ROOKERY_PLC_URL` | none: the stand-in | The PLC directory. Unset means the in-process stand-in, so nothing reaches the public directory |
//// | `ROOKERY_TRUST_PROXY` | `false` | `true` behind one reverse proxy (Railway): a client's address is the last `X-Forwarded-For` entry, for rate limits |

import gleam/int
import gleam/result
import gleam/string

pub type Env =
  fn(String) -> Result(String, Nil)

pub type Plc {
  /// The in-process directory: tests and local runs.
  StandIn
  /// A real PLC directory, such as `https://plc.directory`.
  Directory(url: String)
}

pub type Config {
  Config(
    public_url: String,
    host: String,
    port: Int,
    data_dir: String,
    secret: String,
    handle_domain: String,
    plc: Plc,
    /// A reverse proxy in front adds the client's address to
    /// `X-Forwarded-For`; without one, that header is the client's to forge.
    trust_proxy: Bool,
  )
}

pub const default_port = 2583

/// The secret used when none is set and the server is only local. Never
/// accepted with a public URL that is not local.
pub const dev_secret = "rookery-local-development-secret"

pub fn from_env(env: Env) -> Result(Config, String) {
  let public_url =
    setting(env, "ROOKERY_PUBLIC_URL")
    |> result.unwrap("http://localhost:" <> int.to_string(default_port))
    |> trim_slash
  let port_text =
    setting(env, "PORT")
    |> result.lazy_or(fn() { setting(env, "ROOKERY_PORT") })
  use port <- result.try(case port_text {
    Error(Nil) -> Ok(default_port)
    Ok(text) ->
      int.parse(text) |> result.replace_error("port is not a number: " <> text)
  })
  let host = case setting(env, "ROOKERY_HOST"), setting(env, "PORT") {
    Ok(host), _ -> host
    Error(Nil), Ok(_) -> "0.0.0.0"
    Error(Nil), Error(Nil) -> "127.0.0.1"
  }
  use secret <- result.try(case setting(env, "ROOKERY_SECRET_KEY") {
    Ok(secret) if secret != "" -> Ok(secret)
    _ ->
      case is_local(public_url) {
        True -> Ok(dev_secret)
        False ->
          Error(
            "ROOKERY_SECRET_KEY is required when ROOKERY_PUBLIC_URL is public",
          )
      }
  })
  let domain =
    setting(env, "ROOKERY_HANDLE_DOMAIN") |> result.unwrap(".vindor.test")
  let domain = case string.starts_with(domain, ".") {
    True -> domain
    False -> "." <> domain
  }
  Ok(Config(
    public_url:,
    host:,
    port:,
    data_dir: setting(env, "ROOKERY_DATA") |> result.unwrap("data"),
    secret:,
    handle_domain: string.lowercase(domain),
    plc: case setting(env, "ROOKERY_PLC_URL") {
      Ok(url) -> Directory(trim_slash(url))
      Error(Nil) -> StandIn
    },
    trust_proxy: setting(env, "ROOKERY_TRUST_PROXY") == Ok("true"),
  ))
}

/// The server's hostname, from its public URL: `localhost`, `pds.vindor.io`.
pub fn hostname(config: Config) -> String {
  let rest = case config.public_url {
    "https://" <> rest -> rest
    "http://" <> rest -> rest
    rest -> rest
  }
  let rest = case string.split_once(rest, "/") {
    Ok(#(host, _)) -> host
    Error(Nil) -> rest
  }
  case string.split_once(rest, ":") {
    Ok(#(host, _)) -> host
    Error(Nil) -> rest
  }
}

pub fn is_local(url: String) -> Bool {
  let config = Config(url, "", 0, "", "", "", StandIn, False)
  let host = hostname(config)
  host == "localhost"
  || host == "127.0.0.1"
  || host == "[::1]"
  || string.ends_with(host, ".localhost")
  || string.ends_with(host, ".test")
}

fn setting(env: Env, name: String) -> Result(String, Nil) {
  env(name)
  |> result.map(string.trim)
  |> result.try(fn(value) {
    case value {
      "" -> Error(Nil)
      _ -> Ok(value)
    }
  })
}

fn trim_slash(url: String) -> String {
  case string.ends_with(url, "/") {
    True -> string.drop_end(url, 1)
    False -> url
  }
}
