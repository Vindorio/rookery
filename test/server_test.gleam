import gleam/http
import gleam/http/request
import gleam/httpc
import gleam/string
import rookery/config
import rookery/router
import support
import wisp/simulate

pub fn health_answers_test() {
  let ctx = support.context()
  let response = router.handle(simulate.request(http.Get, "/xrpc/_health"), ctx)
  assert response.status == 200
  assert string.contains(simulate.read_body(response), "\"version\"")
}

pub fn unknown_method_is_not_implemented_test() {
  let ctx = support.context()
  let response =
    router.handle(simulate.request(http.Get, "/xrpc/com.example.nothing"), ctx)
  assert response.status == 501
  assert string.contains(simulate.read_body(response), "MethodNotImplemented")
}

pub fn a_real_server_listens_test() {
  use base, _ctx <- support.serve
  let assert Ok(req) = request.to(base <> "/xrpc/_health")
  let assert Ok(response) = httpc.send(req)
  assert response.status == 200
}

pub fn config_defaults_test() {
  let assert Ok(c) = config.from_env(fn(_) { Error(Nil) })
  assert c.port == 2583
  assert c.host == "127.0.0.1"
  assert c.plc == config.StandIn
  assert c.handle_domain == ".vindor.test"
  assert c.secret == config.dev_secret
}

pub fn a_public_url_needs_a_secret_test() {
  let env = fn(name) {
    case name {
      "ROOKERY_PUBLIC_URL" -> Ok("https://pds.example.com")
      _ -> Error(Nil)
    }
  }
  let assert Error(_) = config.from_env(env)
}

pub fn port_means_every_interface_test() {
  let env = fn(name) {
    case name {
      "PORT" -> Ok("8080")
      "ROOKERY_PLC_URL" -> Ok("https://plc.example/")
      "ROOKERY_HANDLE_DOMAIN" -> Ok("Vindor.io")
      _ -> Error(Nil)
    }
  }
  let assert Ok(c) = config.from_env(env)
  assert c.port == 8080
  assert c.host == "0.0.0.0"
  assert c.plc == config.Directory("https://plc.example")
  assert c.handle_domain == ".vindor.io"
  assert config.hostname(c) == "localhost"
}
