//// A copy of Vindor's OAuth client (`vindor/server/src/vindor/atproto/oauth.gleam`
//// at Vindor commit a4182d4), byte for byte below this note. Rookery's
//// authorization server must work with it unchanged, because Vindor will
//// sign in to rookery with this code. The modules it imports are copied or
//// stood in for next to it: `dpop` is a copy; `identity` is a stand-in
//// that resolves against a local rookery (see its note); `note` and
//// `teaming` are cut down to what this file uses.
////
//// atproto OAuth for a web app: PAR + PKCE + DPoP, as a public client.
////
//// The browser never sees a token. Sign-in produces a `Session` that the
//// server stores and uses to write records to the member's own PDS.
////
//// Spec: https://atproto.com/specs/oauth

import gleam/bool
import gleam/dynamic/decode
import gleam/float
import gleam/http
import gleam/http/request
import gleam/http/response.{type Response}
import gleam/httpc
import gleam/int
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/time/timestamp
import gleam/uri
import vindor/atproto/dpop
import vindor/atproto/identity
import vindor/atproto/note as logger
import vindor/atproto/teaming

pub type Config {
  Config(client_id: String, redirect_uri: String, scope: String)
}

/// Write access to our own record types and nothing else.
pub fn default_scope() -> String {
  ["atproto", ..list.map(teaming.collections, fn(c) { "repo:" <> c })]
  |> string.join(" ")
}

/// With a public URL (production) the client is identified by its hosted
/// metadata document. Without one this is the spec's localhost development
/// client, which needs no hosting: the redirect must use 127.0.0.1.
pub fn config(public_url: Option(String), port: Int, scope: String) -> Config {
  case public_url {
    Some(base) -> {
      let base = identity.trim_slash(base)
      Config(
        client_id: base <> "/oauth/client-metadata.json",
        redirect_uri: base <> "/oauth/callback",
        scope:,
      )
    }
    None -> {
      let redirect_uri =
        "http://127.0.0.1:" <> int.to_string(port) <> "/oauth/callback"
      Config(
        client_id: "http://localhost?"
          <> uri.query_to_string([
          #("redirect_uri", redirect_uri),
          #("scope", scope),
        ]),
        redirect_uri:,
        scope:,
      )
    }
  }
}

/// The document served at `client_id` in production.
pub fn client_metadata(config: Config) -> Json {
  json.object([
    #("client_id", json.string(config.client_id)),
    #("client_name", json.string("Vindor")),
    #(
      "client_uri",
      json.string(string.replace(
        config.client_id,
        "/oauth/client-metadata.json",
        "",
      )),
    ),
    #("redirect_uris", json.array([config.redirect_uri], json.string)),
    #("scope", json.string(config.scope)),
    #(
      "grant_types",
      json.array(["authorization_code", "refresh_token"], json.string),
    ),
    #("response_types", json.array(["code"], json.string)),
    #("token_endpoint_auth_method", json.string("none")),
    #("application_type", json.string("web")),
    #("dpop_bound_access_tokens", json.bool(True)),
  ])
}

/// A sign-in that has been sent to the authorization server and is waiting
/// for the member to come back.
pub type Pending {
  Pending(
    state: String,
    did: String,
    handle: String,
    pds: String,
    issuer: String,
    token_endpoint: String,
    verifier: String,
    key: dpop.Key,
    nonce: Option(String),
    return_to: String,
  )
}

pub type Session {
  Session(
    id: String,
    did: String,
    handle: String,
    pds: String,
    issuer: String,
    token_endpoint: String,
    access_token: String,
    refresh_token: Option(String),
    key: dpop.Key,
    /// Latest DPoP nonces from the authorization server and from the PDS.
    auth_nonce: Option(String),
    pds_nonce: Option(String),
    /// Unix seconds.
    expires_at: Int,
  )
}

type Server {
  Server(
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    par_endpoint: String,
  )
}

/// Start a sign-in for `handle`. Returns the URL to send the browser to.
pub fn begin(
  config: Config,
  handle: String,
  return_to: String,
) -> Result(#(String, Pending), String) {
  use who <- result.try(identity.resolve(handle))
  use server <- result.try(discover(who.pds))
  let key = dpop.generate()
  let state = dpop.random_token(24)
  let #(verifier, challenge) = dpop.pkce()
  use #(response, nonce) <- result.try(post_form(
    server.par_endpoint,
    [
      #("client_id", config.client_id),
      #("response_type", "code"),
      #("redirect_uri", config.redirect_uri),
      #("scope", config.scope),
      #("state", state),
      #("code_challenge", challenge),
      #("code_challenge_method", "S256"),
      #("login_hint", who.handle),
    ],
    key,
    None,
  ))
  use request_uri <- result.try(
    json.parse(response.body, decode.at(["request_uri"], decode.string))
    |> result.replace_error(
      "The sign-in server refused the request: " <> error_text(response),
    ),
  )
  Ok(#(
    server.authorization_endpoint
      <> "?"
      <> uri.query_to_string([
      #("client_id", config.client_id),
      #("request_uri", request_uri),
    ]),
    Pending(
      state:,
      did: who.did,
      handle: who.handle,
      pds: who.pds,
      issuer: server.issuer,
      token_endpoint: server.token_endpoint,
      verifier:,
      key:,
      nonce:,
      return_to:,
    ),
  ))
}

/// Finish a sign-in with the `code` and `iss` the browser came back with.
pub fn complete(
  config: Config,
  pending: Pending,
  code code: String,
  iss iss: String,
) -> Result(Session, String) {
  use Nil <- result.try(case iss == pending.issuer {
    True -> Ok(Nil)
    False -> Error("The sign-in came back from an unexpected server.")
  })
  use #(response, nonce) <- result.try(post_form(
    pending.token_endpoint,
    [
      #("grant_type", "authorization_code"),
      #("code", code),
      #("redirect_uri", config.redirect_uri),
      #("client_id", config.client_id),
      #("code_verifier", pending.verifier),
    ],
    pending.key,
    pending.nonce,
  ))
  use tokens <- result.try(tokens(response))
  // The server must be vouching for the account we started with.
  case tokens.sub == pending.did {
    False -> Error("The sign-in was for a different account.")
    True ->
      Ok(Session(
        id: dpop.random_token(32),
        did: pending.did,
        handle: pending.handle,
        pds: pending.pds,
        issuer: pending.issuer,
        token_endpoint: pending.token_endpoint,
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        key: pending.key,
        auth_nonce: nonce,
        pds_nonce: None,
        expires_at: now() + tokens.expires_in,
      ))
  }
}

/// Call an XRPC procedure on the member's PDS as the member. Returns the
/// response body and the session, which may have new tokens or nonces and
/// must be saved.
pub fn procedure(
  config: Config,
  session: Session,
  nsid: String,
  body: Json,
) -> Result(#(String, Session), String) {
  use session <- result.try(case session.expires_at - 30 < now() {
    True -> {
      let refreshed = refresh(config, session)
      case refreshed {
        Ok(_) ->
          logger.info("auth", "session refreshed", [#("did", session.did)])
        Error(reason) ->
          logger.warning("auth", "session refresh failed", [
            #("did", session.did),
            #("reason", reason),
          ])
      }
      refreshed
    }
    False -> Ok(session)
  })
  let url = session.pds <> "/xrpc/" <> nsid
  let send = fn(nonce) {
    use req <- result.try(
      request.to(url) |> result.replace_error("bad PDS url"),
    )
    req
    |> request.set_method(http.Post)
    |> request.set_header("content-type", "application/json")
    |> request.set_header("authorization", "DPoP " <> session.access_token)
    |> request.set_header(
      "dpop",
      dpop.proof(
        session.key,
        method: "POST",
        url:,
        nonce:,
        access_token: Some(session.access_token),
        now: now(),
      ),
    )
    |> request.set_body(json.to_string(body))
    |> dispatch
  }
  use first <- result.try(send(session.pds_nonce))
  let fresh = server_nonce(first, session.pds_nonce)
  use response <- result.try(
    case first.status == 401 && fresh != session.pds_nonce {
      True -> send(fresh)
      False -> Ok(first)
    },
  )
  let session = Session(..session, pds_nonce: server_nonce(response, fresh))
  case response.status {
    200 -> Ok(#(response.body, session))
    _ ->
      Error("Your account's server refused the write: " <> error_text(response))
  }
}

fn refresh(config: Config, session: Session) -> Result(Session, String) {
  use token <- result.try(option.to_result(
    session.refresh_token,
    "Your sign-in has expired.",
  ))
  use #(response, nonce) <- result.try(post_form(
    session.token_endpoint,
    [
      #("grant_type", "refresh_token"),
      #("refresh_token", token),
      #("client_id", config.client_id),
    ],
    session.key,
    session.auth_nonce,
  ))
  use tokens <- result.try(
    tokens(response)
    // The server's reason is for the log; the member is told to sign in again.
    |> result.map_error(fn(reason) {
      logger.warning("auth", "refresh token refused", [
        #("did", session.did),
        #("reason", reason),
      ])
      "Your sign-in has expired."
    }),
  )
  Ok(
    Session(
      ..session,
      access_token: tokens.access_token,
      refresh_token: option.or(tokens.refresh_token, session.refresh_token),
      auth_nonce: nonce,
      expires_at: now() + tokens.expires_in,
    ),
  )
}

// --- discovery ------------------------------------------------------------------

/// PDS → its authorization server → that server's endpoints.
fn discover(pds: String) -> Result(Server, String) {
  let found = discover_server(pds)
  case found {
    Ok(_) -> Nil
    // A fetch that failed has its own line; this one also covers metadata
    // that arrived but couldn't be used.
    Error(_) ->
      logger.warning("auth", "sign-in server discovery failed", [#("pds", pds)])
  }
  found
}

fn discover_server(pds: String) -> Result(Server, String) {
  let failed = "We couldn't reach the account's sign-in server."
  use resource <- result.try(
    identity.get(pds <> "/.well-known/oauth-protected-resource")
    |> result.replace_error(failed),
  )
  use issuer <- result.try(
    json.parse(
      resource,
      decode.at(["authorization_servers"], decode.list(decode.string)),
    )
    |> result.replace_error(failed)
    |> result.try(fn(servers) {
      case servers {
        [issuer, ..] -> Ok(identity.trim_slash(issuer))
        [] -> Error(failed)
      }
    }),
  )
  use metadata <- result.try(
    identity.get(issuer <> "/.well-known/oauth-authorization-server")
    |> result.replace_error(failed),
  )
  use server <- result.try(
    json.parse(metadata, {
      use issuer <- decode.field("issuer", decode.string)
      use authorization_endpoint <- decode.field(
        "authorization_endpoint",
        decode.string,
      )
      use token_endpoint <- decode.field("token_endpoint", decode.string)
      use par_endpoint <- decode.field(
        "pushed_authorization_request_endpoint",
        decode.string,
      )
      decode.success(Server(
        issuer:,
        authorization_endpoint:,
        token_endpoint:,
        par_endpoint:,
      ))
    })
    |> result.replace_error(failed),
  )
  case identity.trim_slash(server.issuer) == issuer {
    True -> Ok(Server(..server, issuer:))
    False -> Error(failed)
  }
}

// --- HTTP -----------------------------------------------------------------------

type Tokens {
  Tokens(
    access_token: String,
    refresh_token: Option(String),
    sub: String,
    expires_in: Int,
  )
}

fn tokens(response: Response(String)) -> Result(Tokens, String) {
  json.parse(response.body, {
    use access_token <- decode.field("access_token", decode.string)
    use refresh_token <- decode.optional_field(
      "refresh_token",
      None,
      decode.map(decode.string, Some),
    )
    use sub <- decode.field("sub", decode.string)
    use expires_in <- decode.optional_field("expires_in", 300, decode.int)
    decode.success(Tokens(access_token:, refresh_token:, sub:, expires_in:))
  })
  |> result.replace_error("Sign-in didn't complete: " <> error_text(response))
}

/// POST a form with a DPoP proof. Authorization servers hand out a nonce by
/// rejecting the first attempt, so one retry with the fresh nonce is part of
/// the protocol. Returns the response and the server's latest nonce.
fn post_form(
  url: String,
  form: List(#(String, String)),
  key: dpop.Key,
  nonce: Option(String),
) -> Result(#(Response(String), Option(String)), String) {
  let send = fn(nonce) {
    use req <- result.try(
      request.to(url) |> result.replace_error("bad server url"),
    )
    req
    |> request.set_method(http.Post)
    |> request.set_header("content-type", "application/x-www-form-urlencoded")
    |> request.set_header(
      "dpop",
      dpop.proof(
        key,
        method: "POST",
        url:,
        nonce:,
        access_token: None,
        now: now(),
      ),
    )
    |> request.set_body(uri.query_to_string(form))
    |> dispatch
  }
  use first <- result.try(send(nonce))
  let fresh = server_nonce(first, nonce)
  let wants_nonce =
    first.status >= 400
    && fresh != nonce
    && string.contains(first.body, "use_dpop_nonce")
  use response <- result.try(case wants_nonce {
    True -> send(fresh)
    False -> Ok(first)
  })
  Ok(#(response, server_nonce(response, fresh)))
}

fn dispatch(req: request.Request(String)) -> Result(Response(String), String) {
  // Host and path only: the body holds codes and tokens.
  let where = [#("host", req.host), #("path", req.path)]
  use <- bool.lazy_guard(!identity.allowed(req), fn() {
    logger.warning("auth", "request refused: not a public https address", where)
    Error("We couldn't reach the account's server.")
  })
  httpc.configure()
  |> httpc.timeout(15_000)
  |> httpc.dispatch(req)
  |> result.map_error(fn(e) {
    logger.warning("auth", "request failed", [
      #("error", string.inspect(e)),
      ..where
    ])
    "We couldn't reach the account's server."
  })
}

fn server_nonce(
  response: Response(String),
  previous: Option(String),
) -> Option(String) {
  case response.get_header(response, "dpop-nonce") {
    Ok(nonce) -> Some(nonce)
    Error(_) -> previous
  }
}

/// The server's own words for an error, for the person or the log.
fn error_text(response: Response(String)) -> String {
  let described =
    json.parse(response.body, {
      use error <- decode.optional_field("error", "", decode.string)
      use description <- decode.optional_field(
        "error_description",
        "",
        decode.string,
      )
      use message <- decode.optional_field("message", "", decode.string)
      decode.success(string.trim(error <> " " <> description <> " " <> message))
    })
  case described {
    Ok(text) if text != "" -> text
    _ -> "HTTP " <> int.to_string(response.status)
  }
}

fn now() -> Int {
  timestamp.system_time() |> timestamp.to_unix_seconds |> float.round
}
