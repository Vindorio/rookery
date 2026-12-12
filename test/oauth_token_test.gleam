//// Sign-in for apps, step 3: DPoP proofs, the token endpoint and
//// revocation.

import client as rookery_client
import gleam/bit_array
import gleam/dynamic/decode
import gleam/json
import gleam/option.{None, Some}
import gleam/string
import oauth_flow.{now, vindor}
import rookery/email_codes
import rookery/oauth/dpop as server_dpop
import rookery/oauth/store
import support
import vindor/atproto/dpop
import vindor/atproto/oauth

// --- DPoP proofs ---------------------------------------------------------------

const url = "https://pds.example.com/oauth/token"

fn nonces() -> server_dpop.Nonces {
  server_dpop.nonces("test secret")
}

fn check(
  proof: String,
  access_token: option.Option(String),
) -> Result(server_dpop.Proof, server_dpop.Problem) {
  server_dpop.check(
    proof,
    method: "POST",
    url:,
    access_token:,
    nonces: nonces(),
    now: now(),
  )
}

fn nonce() -> option.Option(String) {
  Some(server_dpop.nonce(nonces(), now()))
}

pub fn proof_test() {
  let key = dpop.generate()
  let proof = fn(nonce, token) {
    dpop.proof(
      key,
      method: "POST",
      url:,
      nonce:,
      access_token: token,
      now: now(),
    )
  }
  let assert Ok(first) = check(proof(nonce(), None), None)
  let assert Ok(second) = check(proof(nonce(), None), None)
  // One key, one thumbprint; each proof its own jti.
  assert first.jkt == second.jkt
  assert first.jti != second.jti
  assert first.jkt
    != {
      let assert Ok(other) =
        check(
          dpop.proof(
            dpop.generate(),
            method: "POST",
            url:,
            nonce: nonce(),
            access_token: None,
            now: now(),
          ),
          None,
        )
      other.jkt
    }
  // No nonce, or a made-up one, asks for the server's.
  let assert Error(server_dpop.NonceNeeded(_)) = check(proof(None, None), None)
  let assert Error(server_dpop.NonceNeeded(_)) =
    check(proof(Some("made-up"), None), None)
  // ath: the access token's hash on resource requests, and only there.
  let assert Ok(_) = check(proof(nonce(), Some("token")), Some("token"))
  let assert Error(server_dpop.Invalid(_)) =
    check(proof(nonce(), Some("token")), Some("another"))
  let assert Error(server_dpop.Invalid(_)) =
    check(proof(nonce(), None), Some("token"))
  let assert Error(server_dpop.Invalid(_)) =
    check(proof(nonce(), Some("token")), None)
}

pub fn proof_refusals_test() {
  let key = dpop.generate()
  let invalid = fn(proof) {
    case check(proof, None) {
      Error(server_dpop.Invalid(_)) -> True
      _ -> False
    }
  }
  let made = fn(method, at, time) {
    dpop.proof(
      key,
      method:,
      url: at,
      nonce: nonce(),
      access_token: None,
      now: time,
    )
  }
  assert invalid(made("GET", url, now()))
  assert invalid(made("POST", "https://pds.example.com/oauth/par", now()))
  assert invalid(made("POST", "https://other.example.com/oauth/token", now()))
  assert invalid(made("POST", url, now() - 600))
  assert invalid(made("POST", url, now() + 600))
  // The URL is compared without its query, with the default port dropped.
  let assert Ok(_) = check(made("POST", url <> "?x=1", now()), None)
  let assert Ok(_) =
    check(made("POST", "https://PDS.example.com:443/oauth/token", now()), None)
  // A changed payload, a changed signature, not a JWT.
  let assert [header, payload, signature] =
    string.split(made("POST", url, now()), ".")
  let other_payload =
    string.split(made("GET", url, now()), ".")
    |> list_at(1)
  assert invalid(header <> "." <> other_payload <> "." <> signature)
  assert invalid(header <> "." <> payload <> "." <> string.reverse(signature))
  assert invalid("not a jwt")
  // The header must say dpop+jwt and ES256, with a public key only.
  let jwk = fn(extra) {
    let #(_, x, y) = dpop.encode(key)
    json.object([
      #("kty", json.string("EC")),
      #("crv", json.string("P-256")),
      #("x", json.string(x)),
      #("y", json.string(y)),
      ..extra
    ])
  }
  let claims =
    json.object([
      #("jti", json.string("one")),
      #("htm", json.string("POST")),
      #("htu", json.string(url)),
      #("iat", json.int(now())),
      #("nonce", json.string(server_dpop.nonce(nonces(), now()))),
    ])
  let signed = fn(header) { jwt(key, header, claims) }
  let header = fn(typ, alg, extra) {
    json.object([
      #("typ", json.string(typ)),
      #("alg", json.string(alg)),
      #("jwk", jwk(extra)),
    ])
  }
  let assert Ok(_) = check(signed(header("dpop+jwt", "ES256", [])), None)
  assert invalid(signed(header("JWT", "ES256", [])))
  assert invalid(signed(header("dpop+jwt", "ES384", [])))
  let #(private, _, _) = dpop.encode(key)
  assert invalid(
    signed(header("dpop+jwt", "ES256", [#("d", json.string(private))])),
  )
}

fn list_at(items: List(String), index: Int) -> String {
  case items, index {
    [first, ..], 0 -> first
    [_, ..rest], n -> list_at(rest, n - 1)
    [], _ -> ""
  }
}

/// A JWT signed with `key`, with the header and claims given.
fn jwt(key: dpop.Key, header: json.Json, claims: json.Json) -> String {
  let part = fn(value) {
    bit_array.base64_url_encode(<<json.to_string(value):utf8>>, False)
  }
  let input = part(header) <> "." <> part(claims)
  input
  <> "."
  <> bit_array.base64_url_encode(sign(<<input:utf8>>, key.private), False)
}

@external(erlang, "vindor_atproto_ffi", "sign")
fn sign(message: BitArray, private: BitArray) -> BitArray

// --- the token endpoint --------------------------------------------------------

fn tokens_of(body: String) -> #(String, String, String, String, Int) {
  let assert Ok(fields) =
    json.parse(body, {
      use access <- decode.field("access_token", decode.string)
      use kind <- decode.field("token_type", decode.string)
      use refresh <- decode.field("refresh_token", decode.string)
      use scope <- decode.field("scope", decode.string)
      use sub <- decode.field("sub", decode.string)
      use expires_in <- decode.field("expires_in", decode.int)
      assert kind == "DPoP"
      decode.success(#(access, refresh, scope, sub, expires_in))
    })
  fields
}

fn error_of(body: String) -> String {
  let assert Ok(error) = json.parse(body, decode.at(["error"], decode.string))
  error
}

fn code_fields(
  config: oauth.Config,
  pending: oauth.Pending,
  code: String,
) -> List(#(String, String)) {
  [
    #("grant_type", "authorization_code"),
    #("code", code),
    #("redirect_uri", config.redirect_uri),
    #("client_id", config.client_id),
    #("code_verifier", pending.verifier),
  ]
}

pub fn code_exchange_test() {
  use base, ctx <- support.serve_public
  let account = rookery_client.create_account(ctx, "acme")
  let config = vindor()
  let #(pending, code, iss) =
    oauth_flow.approve(base, config, "acme.vindor.test")
  assert iss == base
  let #(response, nonce) =
    oauth_flow.token_request(
      base,
      pending.key,
      pending.nonce,
      code_fields(config, pending, code),
    )
  assert response.status == 200
  let #(access, refresh, scope, sub, expires_in) = tokens_of(response.body)
  assert sub == account.did
  assert scope == config.scope
  assert expires_in > 0 && expires_in <= store.access_lifetime
  assert access != refresh
  // The code works once; using it again ends the session it made.
  assert store.count_sessions(ctx.db, account.did) == 1
  let #(again, _) =
    oauth_flow.token_request(
      base,
      pending.key,
      nonce,
      code_fields(config, pending, code),
    )
  assert again.status == 400
  assert error_of(again.body) == "invalid_grant"
  assert store.count_sessions(ctx.db, account.did) == 0
  let #(after, _) =
    oauth_flow.token_request(base, pending.key, nonce, [
      #("grant_type", "refresh_token"),
      #("refresh_token", refresh),
      #("client_id", config.client_id),
    ])
  assert after.status == 400
}

pub fn code_checks_test() {
  use base, ctx <- support.serve_public
  let account = rookery_client.create_account(ctx, "acme")
  let config = vindor()
  let refused = fn(
    change: fn(oauth.Pending, List(#(String, String))) ->
      #(dpop.Key, List(#(String, String))),
  ) {
    let #(pending, code, _) =
      oauth_flow.approve(base, config, "acme.vindor.test")
    let #(key, fields) = change(pending, code_fields(config, pending, code))
    let #(response, _) = oauth_flow.token_request(base, key, None, fields)
    assert response.status == 400
    error_of(response.body)
  }
  let replace = fn(fields: List(#(String, String)), name, value) {
    [#(name, value), ..list_without(fields, name)]
  }
  // A wrong verifier, redirect_uri or client; another DPoP key.
  assert refused(fn(p, f) {
      #(p.key, replace(f, "code_verifier", dpop.pkce().0))
    })
    == "invalid_grant"
  assert refused(fn(p, f) {
      #(p.key, replace(f, "redirect_uri", "http://127.0.0.1:8000/other"))
    })
    == "invalid_grant"
  assert refused(fn(p, f) {
      #(p.key, replace(f, "client_id", "http://localhost"))
    })
    == "invalid_grant"
  assert refused(fn(_, f) { #(dpop.generate(), f) }) == "invalid_grant"
  assert refused(fn(p, f) { #(p.key, replace(f, "grant_type", "password")) })
    == "unsupported_grant_type"
  // Each failure used its code up.
  assert store.count_sessions(ctx.db, account.did) == 1
}

fn list_without(
  fields: List(#(String, String)),
  name: String,
) -> List(#(String, String)) {
  case fields {
    [] -> []
    [#(key, _), ..rest] if key == name -> list_without(rest, name)
    [field, ..rest] -> [field, ..list_without(rest, name)]
  }
}

pub fn refresh_test() {
  use base, ctx <- support.serve_public
  let account = rookery_client.create_account(ctx, "acme")
  let config = vindor()
  let #(pending, code, _) = oauth_flow.approve(base, config, "acme.vindor.test")
  let #(first, nonce) =
    oauth_flow.token_request(
      base,
      pending.key,
      pending.nonce,
      code_fields(config, pending, code),
    )
  let #(_, refresh, _, _, _) = tokens_of(first.body)
  let refresh_fields = fn(token) {
    [
      #("grant_type", "refresh_token"),
      #("refresh_token", token),
      #("client_id", config.client_id),
    ]
  }
  // Another key cannot refresh.
  let #(stolen, _) =
    oauth_flow.token_request(
      base,
      dpop.generate(),
      None,
      refresh_fields(refresh),
    )
  assert stolen.status == 400
  // The right key gets new tokens; the old refresh token stops working, and
  // using it again ends the session.
  let #(second, nonce) =
    oauth_flow.token_request(base, pending.key, nonce, refresh_fields(refresh))
  assert second.status == 200
  let #(_, refresh2, _, sub, _) = tokens_of(second.body)
  assert sub == account.did
  assert refresh2 != refresh
  let #(old, nonce) =
    oauth_flow.token_request(base, pending.key, nonce, refresh_fields(refresh))
  assert old.status == 400
  assert error_of(old.body) == "invalid_grant"
  let #(newer, _) =
    oauth_flow.token_request(base, pending.key, nonce, refresh_fields(refresh2))
  assert newer.status == 400
  assert store.count_sessions(ctx.db, account.did) == 0
}

pub fn revoke_test() {
  use base, ctx <- support.serve_public
  let account = rookery_client.create_account(ctx, "acme")
  let config = vindor()
  let #(pending, code, _) = oauth_flow.approve(base, config, "acme.vindor.test")
  let #(first, nonce) =
    oauth_flow.token_request(
      base,
      pending.key,
      pending.nonce,
      code_fields(config, pending, code),
    )
  let #(_, refresh, _, _, _) = tokens_of(first.body)
  // Another client's revocation does nothing; the app's own ends the session.
  let #(other, nonce) =
    oauth_flow.form_request(base <> "/oauth/revoke", pending.key, nonce, [
      #("token", refresh),
      #("client_id", "http://localhost"),
    ])
  assert other.status == 200
  assert store.count_sessions(ctx.db, account.did) == 1
  let #(revoked, nonce) =
    oauth_flow.form_request(base <> "/oauth/revoke", pending.key, nonce, [
      #("token", refresh),
      #("client_id", config.client_id),
    ])
  assert revoked.status == 200
  assert store.count_sessions(ctx.db, account.did) == 0
  let #(unknown, _) =
    oauth_flow.form_request(base <> "/oauth/revoke", pending.key, nonce, [
      #("token", "unknown"),
      #("client_id", config.client_id),
    ])
  assert unknown.status == 200
}

pub fn password_reset_ends_app_sessions_test() {
  use base, ctx <- support.serve_public
  let account = rookery_client.create_account(ctx, "acme")
  let config = vindor()
  let #(pending, code, _) = oauth_flow.approve(base, config, "acme.vindor.test")
  let #(first, _) =
    oauth_flow.token_request(
      base,
      pending.key,
      pending.nonce,
      code_fields(config, pending, code),
    )
  assert first.status == 200
  assert store.count_sessions(ctx.db, account.did) == 1
  let assert Ok(reset) =
    support.write(ctx, fn(conn) {
      email_codes.new(conn, account.did, email_codes.ResetPassword, now())
    })
  let response =
    rookery_client.post(
      ctx,
      "/xrpc/com.atproto.server.resetPassword",
      json.object([
        #("token", json.string(reset)),
        #("password", json.string("a new password")),
      ]),
    )
  assert response.status == 200
  assert store.count_sessions(ctx.db, account.did) == 0
}
