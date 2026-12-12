//// Sign-in for apps, step 4 and the epic's "done when": Vindor's own OAuth
//// client (copied unchanged into `test/vindor/atproto/`) signs in to a real
//// rookery and writes a record with DPoP, within the scopes it was granted.

import browser
import client as rookery_client
import gleam/dynamic/decode
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam/uri
import oauth_flow.{now}
import rookery/oauth/store
import support
import vindor/atproto/dpop
import vindor/atproto/identity
import vindor/atproto/oauth
import vindor/atproto/repo

const profile = "io.vindor.teaming.profile"

fn profile_record(name: String) -> json.Json {
  repo.profile_record(
    name:,
    capabilities: Some("Structural steel welding"),
    naics: ["332312"],
    states: ["va"],
    certifications: ["SDVOSB"],
    first_contract: True,
    now: "2026-12-12T12:00:00.000Z",
  )
}

/// The record at `collection/rkey`, read back with `getRecord`.
fn get_record(base: String, did: String, rkey: String) -> String {
  let assert Ok(req) =
    request.to(
      base
      <> "/xrpc/com.atproto.repo.getRecord?"
      <> uri.query_to_string([
        #("repo", did),
        #("collection", profile),
        #("rkey", rkey),
      ]),
    )
  let resp = oauth_flow.send(req)
  assert resp.status == 200
  let assert Ok(name) =
    json.parse(resp.body, decode.at(["value", "name"], decode.string))
  name
}

pub fn done_when_test() {
  use base, ctx <- support.serve_public
  let account = rookery_client.create_account(ctx, "acme")
  identity.use_server(base)
  let config = oauth_flow.vindor()

  // PAR with PKCE and DPoP. Vindor sends its first proof without a nonce;
  // rookery answers use_dpop_nonce with a DPoP-Nonce, and Vindor retries.
  let assert Ok(#(url, pending)) =
    oauth.begin(config, "acme.vindor.test", "/teaming")
  assert pending.did == account.did
  assert pending.issuer == base
  assert pending.token_endpoint == base <> "/oauth/token"
  let assert Some(_) = pending.nonce

  // The authorize page, as a browser uses it: forms and cookies.
  let #(b, page) = browser.get(browser.new(), url)
  assert page.status == 200
  let sign_in = browser.form(page.body, "/oauth/authorize/sign-in")
  let #(b, signed_in) =
    browser.post(
      b,
      base <> sign_in.action,
      browser.fill(sign_in, [
        #("identifier", "acme@example.com"),
        #("password", "correct horse"),
      ]),
    )
  assert signed_in.status == 303
  let assert Ok(back) = browser.header(signed_in, "location")
  let #(b, consent) = browser.get(b, base <> back)
  assert string.contains(consent.body, "acme.vindor.test")
  let form = browser.form(consent.body, "/oauth/authorize/consent")
  let #(_, approved) =
    browser.post(
      b,
      base <> form.action,
      browser.fill(form, [#("decision", "approve")]),
    )

  // The redirect back to Vindor, with code, state and iss.
  assert approved.status == 303
  let assert Ok(location) = browser.header(approved, "location")
  assert string.starts_with(location, config.redirect_uri <> "?")
  let assert Ok(uri.Uri(query: Some(query), ..)) = uri.parse(location)
  let assert Ok(params) = uri.parse_query(query)
  assert list.key_find(params, "state") == Ok(pending.state)
  let assert Ok(code) = list.key_find(params, "code")
  let assert Ok(iss) = list.key_find(params, "iss")

  // The token exchange.
  let assert Ok(session) = oauth.complete(config, pending, code:, iss:)
  assert session.did == account.did
  assert session.pds == base
  let assert Some(first_refresh) = session.refresh_token

  // putRecord of the profile with Authorization: DPoP. The first call has
  // no PDS nonce; rookery answers 401 use_dpop_nonce, and Vindor retries.
  let assert None = session.pds_nonce
  let assert Ok(#(written, session)) =
    repo.put(config, session, profile, "self", profile_record("Acme Welding"))
  assert written.uri == "at://" <> account.did <> "/" <> profile <> "/self"
  let assert Some(_) = session.pds_nonce
  assert get_record(base, account.did, "self") == "Acme Welding"

  // A collection outside the granted scopes is refused.
  let assert Error(refused) =
    repo.create(
      config,
      session,
      "io.vindor.test.note",
      json.object([#("text", json.string("not allowed"))]),
    )
  assert string.contains(refused, "ScopeMissingError")

  // The refresh: Vindor refreshes a session about to expire before its
  // next write. The tokens rotate, and the write goes through.
  let assert Ok(#(_, refreshed)) =
    repo.put(
      config,
      oauth.Session(..session, expires_at: 0),
      profile,
      "self",
      profile_record("Acme Welding and Fabrication"),
    )
  assert refreshed.access_token != session.access_token
  assert refreshed.refresh_token != Some(first_refresh)
  assert get_record(base, account.did, "self") == "Acme Welding and Fabrication"

  // The old access token stopped working with the refresh.
  let assert Error(_) =
    repo.put(config, session, profile, "self", profile_record("Old token"))

  // The old refresh token is refused; using it again ends the session, so
  // the new tokens stop working too.
  let #(replayed, _) =
    oauth_flow.token_request(base, session.key, refreshed.auth_nonce, [
      #("grant_type", "refresh_token"),
      #("refresh_token", first_refresh),
      #("client_id", config.client_id),
    ])
  assert replayed.status == 400
  assert string.contains(replayed.body, "invalid_grant")
  let assert Error(_) =
    repo.put(config, refreshed, profile, "self", profile_record("After replay"))
  assert get_record(base, account.did, "self") == "Acme Welding and Fabrication"
  assert store.count_sessions(ctx.db, account.did) == 0
}

// --- DPoP on resource requests -------------------------------------------------

/// A signed-in app's session, from Vindor's client.
fn signed_in(base: String, config: oauth.Config) -> oauth.Session {
  let #(pending, code, iss) =
    oauth_flow.approve(base, config, "acme.vindor.test")
  let assert Ok(session) = oauth.complete(config, pending, code:, iss:)
  session
}

/// A call to rookery with an app's token, a proof made by `proof`.
fn call(
  base: String,
  method: http.Method,
  path: String,
  authorization: String,
  proof: option.Option(String),
  body: String,
) -> response.Response(String) {
  let assert Ok(req) = request.to(base <> path)
  let req =
    req
    |> request.set_method(method)
    |> request.set_header("authorization", authorization)
    |> request.set_header("content-type", "application/json")
    |> request.set_body(body)
  case proof {
    Some(proof) -> request.set_header(req, "dpop", proof)
    None -> req
  }
  |> oauth_flow.send
}

fn error_of(resp: response.Response(String)) -> String {
  let assert Ok(error) =
    json.parse(resp.body, decode.at(["error"], decode.string))
  error
}

pub fn resource_requests_test() {
  use base, ctx <- support.serve_public
  let _ = rookery_client.create_account(ctx, "acme")
  let config = oauth_flow.vindor()
  let session = signed_in(base, config)
  let path = "/xrpc/com.atproto.server.getSession"
  let url = base <> path
  let proof = fn(key, nonce, token, method) {
    Some(dpop.proof(key, method:, url:, nonce:, access_token: token, now: now()))
  }
  let token = Some(session.access_token)
  let auth = "DPoP " <> session.access_token
  // No nonce: 401 use_dpop_nonce, with the challenge and a nonce.
  let first =
    call(base, http.Get, path, auth, proof(session.key, None, token, "GET"), "")
  assert first.status == 401
  assert error_of(first) == "use_dpop_nonce"
  let assert Ok(challenge) = response.get_header(first, "www-authenticate")
  assert string.starts_with(challenge, "DPoP ")
  assert string.contains(challenge, "error=\"use_dpop_nonce\"")
  let assert Ok(nonce) = response.get_header(first, "dpop-nonce")
  let nonce = Some(nonce)
  // With the nonce, getSession answers, without the email address.
  let ok =
    call(
      base,
      http.Get,
      path,
      auth,
      proof(session.key, nonce, token, "GET"),
      "",
    )
  assert ok.status == 200
  let assert Ok(handle) =
    json.parse(ok.body, decode.at(["handle"], decode.string))
  assert handle == "acme.vindor.test"
  assert !string.contains(ok.body, "example.com")
  // No proof; another key's proof; no ath; the wrong method; as a Bearer.
  let no_proof = call(base, http.Get, path, auth, None, "")
  assert no_proof.status == 401
  assert error_of(no_proof) == "invalid_dpop_proof"
  let other =
    call(
      base,
      http.Get,
      path,
      auth,
      proof(dpop.generate(), nonce, token, "GET"),
      "",
    )
  assert other.status == 401
  let no_ath =
    call(base, http.Get, path, auth, proof(session.key, nonce, None, "GET"), "")
  assert no_ath.status == 401
  let wrong_method =
    call(
      base,
      http.Get,
      path,
      auth,
      proof(session.key, nonce, token, "POST"),
      "",
    )
  assert wrong_method.status == 401
  let bearer =
    call(base, http.Get, path, "Bearer " <> session.access_token, None, "")
  assert bearer.status == 400
  let unknown =
    call(
      base,
      http.Get,
      path,
      "DPoP made-up",
      proof(session.key, nonce, Some("made-up"), "GET"),
      "",
    )
  assert unknown.status == 401
  assert error_of(unknown) == "invalid_token"
  // A proof works once.
  let once = proof(session.key, nonce, token, "GET")
  assert call(base, http.Get, path, auth, once, "").status == 200
  assert call(base, http.Get, path, auth, once, "").status == 401
}

pub fn scopes_on_writes_test() {
  use base, ctx <- support.serve_public
  let account = rookery_client.create_account(ctx, "acme")
  // An app that may only create and change profiles.
  let config =
    oauth.config(
      None,
      8000,
      "atproto repo:" <> profile <> "?action=create&action=update",
    )
  let session = signed_in(base, config)
  let assert Ok(#(_, session)) =
    repo.put(config, session, profile, "self", profile_record("Acme"))
  let assert Error(no_delete) = repo.delete(config, session, profile, "self")
  assert string.contains(no_delete, "ScopeMissingError")
  let writes = fn(collection, kind) {
    json.object([
      #("repo", json.string(account.did)),
      #(
        "writes",
        json.array(
          [
            json.object([
              #("$type", json.string("com.atproto.repo.applyWrites#" <> kind)),
              #("collection", json.string(collection)),
              #("rkey", json.string("self")),
              #("value", case collection == profile {
                True -> profile_record("Acme Applied")
                False -> json.object([#("name", json.string("A team"))])
              }),
            ]),
          ],
          fn(x) { x },
        ),
      ),
    ])
  }
  let assert Ok(_) =
    oauth.procedure(
      config,
      session,
      "com.atproto.repo.applyWrites",
      writes(profile, "update"),
    )
  let assert Error(other) =
    oauth.procedure(
      config,
      session,
      "com.atproto.repo.applyWrites",
      writes("io.vindor.teaming.team", "create"),
    )
  assert string.contains(other, "ScopeMissingError")
  assert get_record(base, account.did, "self") == "Acme Applied"
  // atproto alone: who you are, and no writes.
  let identity_only = oauth.config(None, 8000, "atproto")
  let session = signed_in(base, identity_only)
  let assert Error(none) =
    repo.put(identity_only, session, profile, "self", profile_record("No"))
  assert string.contains(none, "ScopeMissingError")
  // Rookery's own Bearer session tokens still write anything.
  let own =
    rookery_client.post_with(
      ctx,
      "/xrpc/com.atproto.repo.putRecord",
      account.access,
      json.object([
        #("repo", json.string(account.did)),
        #("collection", json.string("io.vindor.test.note")),
        #("rkey", json.string("one")),
        #("record", json.object([#("text", json.string("mine"))])),
      ]),
    )
  assert own.status == 200
}
