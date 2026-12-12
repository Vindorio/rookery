import client
import gleam/dynamic/decode
import gleam/http
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import rookery/accounts
import rookery/clock
import rookery/context.{type Context}
import rookery/email_codes
import rookery/jwt
import rookery/outbox
import rookery/router
import rookery/sessions
import rookery/sql
import simplifile
import support
import wisp/simulate

// --- tokens ------------------------------------------------------------------

pub fn tokens_sign_and_verify_test() {
  let signer = jwt.signer("one secret")
  let claims =
    jwt.Claims(
      scope: "com.atproto.access",
      subject: "did:plc:abc",
      audience: "did:web:localhost",
      issued_at: 1000,
      expires_at: 2000,
      id: None,
    )
  let token = jwt.sign(signer, "at+jwt", claims)
  assert jwt.verify(signer, token, 1500) == Ok(claims)
  assert jwt.verify(signer, token, 2000) == Error(jwt.Expired)
  assert jwt.verify(jwt.signer("another"), token, 1500) == Error(jwt.Invalid)
  assert jwt.verify(signer, token <> "x", 1500) == Error(jwt.Invalid)
  assert jwt.verify(signer, "not a token", 1500) == Error(jwt.Invalid)

  // A token with the claims changed and the old signature.
  let assert [header, _, signature] = string.split(token, ".")
  let forged =
    jwt.sign(signer, "at+jwt", jwt.Claims(..claims, subject: "did:plc:evil"))
  let assert [_, payload, _] = string.split(forged, ".")
  assert jwt.verify(signer, header <> "." <> payload <> "." <> signature, 1500)
    == Error(jwt.Invalid)

  let refresh = jwt.Claims(..claims, id: Some("abc"))
  assert jwt.verify(signer, jwt.sign(signer, "refresh+jwt", refresh), 1500)
    == Ok(refresh)
}

pub fn access_tokens_last_two_hours_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  let issuer = issuer(ctx)
  let now = clock.now_micros() / 1_000_000
  assert sessions.check_access(issuer, session.access, now) == Ok(session.did)
  assert sessions.check_access(issuer, session.access, now + 7300)
    == Error(sessions.ExpiredToken)
  // A refresh token is not an access token.
  assert sessions.check_access(issuer, session.refresh, now)
    == Error(sessions.InvalidToken)
  // Refresh tokens last 90 days.
  let assert Ok(claims) =
    jwt.verify(jwt.signer(ctx.config.secret), session.refresh, now)
  assert claims.expires_at - claims.issued_at == 90 * 24 * 3600
  assert claims.scope == "com.atproto.refresh"
}

// --- sessions over XRPC ------------------------------------------------------

pub fn create_session_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  let signed_in = fn(identifier) {
    let response = sign_in(ctx, identifier, "correct horse")
    assert response.status == 200
    assert client.field(response, "did") == session.did
    assert client.field(response, "handle") == "acme.vindor.test"
    assert client.field(response, "email") == "acme@example.com"
    client.field(response, "accessJwt")
  }
  let _ = signed_in("acme.vindor.test")
  let _ = signed_in("ACME.vindor.test")
  let _ = signed_in("acme")
  let access = signed_in("Acme@Example.com")
  let response =
    client.get_with(ctx, "/xrpc/com.atproto.server.getSession", access)
  assert response.status == 200
  assert client.field(response, "did") == session.did
}

pub fn wrong_credentials_get_one_answer_test() {
  let ctx = support.context()
  let _ = client.create_account(ctx, "acme")
  let wrong_password = sign_in(ctx, "acme.vindor.test", "wrong horse")
  let unknown = sign_in(ctx, "nobody.vindor.test", "correct horse")
  let unknown_email = sign_in(ctx, "nobody@example.com", "correct horse")
  assert wrong_password.status == 401
  assert client.error(wrong_password) == "AuthenticationRequired"
  assert simulate.read_body(wrong_password) == simulate.read_body(unknown)
  assert simulate.read_body(wrong_password) == simulate.read_body(unknown_email)
}

pub fn refresh_tokens_work_once_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  let first = refresh(ctx, session.refresh)
  assert first.status == 200
  let new_refresh = client.field(first, "refreshJwt")
  let new_access = client.field(first, "accessJwt")
  assert new_refresh != session.refresh
  assert client.field(first, "did") == session.did

  let again = refresh(ctx, session.refresh)
  assert again.status == 400
  assert client.error(again) == "ExpiredToken"

  assert refresh(ctx, new_refresh).status == 200
  let response =
    client.get_with(ctx, "/xrpc/com.atproto.server.getSession", new_access)
  assert response.status == 200
}

pub fn tokens_of_the_wrong_kind_are_refused_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  let response = refresh(ctx, session.access)
  assert response.status == 400
  assert client.error(response) == "InvalidToken"
  let response =
    client.get_with(ctx, "/xrpc/com.atproto.server.getSession", session.refresh)
  assert client.error(response) == "InvalidToken"
  let response =
    client.get_with(ctx, "/xrpc/com.atproto.server.getSession", "nonsense")
  assert client.error(response) == "InvalidToken"
  let response = client.get(ctx, "/xrpc/com.atproto.server.getSession")
  assert response.status == 401
  assert client.error(response) == "AuthenticationRequired"
  // A token from a server with another secret.
  let other =
    client.create_account(support.context_with(support.config()), "acme")
  let response =
    client.get_with(ctx, "/xrpc/com.atproto.server.getSession", other.access)
  assert client.error(response) == "InvalidToken"
}

pub fn delete_session_signs_out_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  assert sessions.count(ctx.db, session.did) == 1
  let response =
    client.post_with(
      ctx,
      "/xrpc/com.atproto.server.deleteSession",
      session.refresh,
      json.null(),
    )
  assert response.status == 200
  assert sessions.count(ctx.db, session.did) == 0
  assert client.error(refresh(ctx, session.refresh)) == "ExpiredToken"
}

pub fn get_session_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  let response =
    client.get_with(ctx, "/xrpc/com.atproto.server.getSession", session.access)
  assert response.status == 200
  assert client.field(response, "handle") == "acme.vindor.test"
  assert client.field(response, "email") == "acme@example.com"
  let assert Ok(False) =
    json.parse(
      simulate.read_body(response),
      decode.at(["emailConfirmed"], decode.bool),
    )
}

// --- email -------------------------------------------------------------------

pub fn email_confirmation_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  let response =
    client.post_with(
      ctx,
      "/xrpc/com.atproto.server.requestEmailConfirmation",
      session.access,
      json.null(),
    )
  assert response.status == 200
  let #(to, code) = last_email(ctx)
  assert to == "acme@example.com"

  // The code is stored hashed.
  let assert Ok(stored) =
    sql.rows(
      ctx.db,
      "select code_hash from email_codes",
      [],
      decode.at([0], decode.string),
    )
  assert stored != []
  let plain = string.replace(code, "-", "")
  assert !list.any(stored, fn(hash) {
    string.contains(string.uppercase(hash), plain)
  })

  let confirm = fn(email, token) {
    client.post_with(
      ctx,
      "/xrpc/com.atproto.server.confirmEmail",
      session.access,
      json.object([
        #("email", json.string(email)),
        #("token", json.string(token)),
      ]),
    )
  }
  assert client.error(confirm("other@example.com", code)) == "InvalidEmail"
  assert client.error(confirm("acme@example.com", "AAAAA-AAAAA"))
    == "InvalidToken"
  assert confirm("ACME@example.com", string.lowercase(code)).status == 200
  let assert Ok(account) = accounts.by_did(ctx.db, session.did)
  assert account.email_confirmed
  // Single use.
  assert client.error(confirm("acme@example.com", code)) == "InvalidToken"
}

pub fn a_code_is_only_for_its_account_test() {
  let ctx = support.context()
  let acme = client.create_account(ctx, "acme")
  let bravo = client.create_account(ctx, "bravo")
  let db = support.writable(ctx)
  let assert Ok(code) =
    email_codes.new(db, acme.did, email_codes.ConfirmEmail, 100)
  assert email_codes.take(
      db,
      email_codes.ConfirmEmail,
      code,
      for: Some(bravo.did),
      now: 100,
    )
    == Error(email_codes.WrongCode)
  // Left alone for its owner, but not usable for the other purpose.
  assert email_codes.take(
      db,
      email_codes.ResetPassword,
      code,
      for: None,
      now: 100,
    )
    == Error(email_codes.WrongCode)
  assert email_codes.take(
      db,
      email_codes.ConfirmEmail,
      code,
      for: Some(acme.did),
      now: 100,
    )
    == Ok(acme.did)
}

pub fn codes_expire_after_15_minutes_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  let db = support.writable(ctx)
  let take = fn(code, now) {
    email_codes.take(db, email_codes.ResetPassword, code, for: None, now:)
  }
  let assert Ok(code) =
    email_codes.new(db, session.did, email_codes.ResetPassword, 1000)
  assert take(code, 1000 + 899) == Ok(session.did)
  let assert Ok(code) =
    email_codes.new(db, session.did, email_codes.ResetPassword, 1000)
  assert take(code, 1000 + 900) == Error(email_codes.ExpiredCode)
  // A new code replaces the last one.
  let assert Ok(old) =
    email_codes.new(db, session.did, email_codes.ResetPassword, 1000)
  let assert Ok(new) =
    email_codes.new(db, session.did, email_codes.ResetPassword, 1000)
  assert take(old, 1001) == Error(email_codes.WrongCode)
  assert take(new, 1001) == Ok(session.did)
}

pub fn password_reset_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")

  // An unknown address gets the same answer, and no email.
  let response = request_reset(ctx, "nobody@example.com")
  assert response.status == 200
  assert outbox_files(ctx) == []

  let response = request_reset(ctx, "ACME@example.com")
  assert response.status == 200
  let #(to, code) = last_email(ctx)
  assert to == "acme@example.com"

  // Too short: refused, and the code still works afterwards.
  let response = reset(ctx, code, "short")
  assert client.error(response) == "InvalidPassword"
  assert reset(ctx, "AAAAA-AAAAA", "a new password").status == 400
  assert reset(ctx, code, "a new password").status == 200
  assert client.error(reset(ctx, code, "a third password")) == "InvalidToken"

  assert sign_in(ctx, "acme.vindor.test", "correct horse").status == 401
  assert sign_in(ctx, "acme.vindor.test", "a new password").status == 200
  // Sessions from before the reset are over.
  assert client.error(refresh(ctx, session.refresh)) == "ExpiredToken"
}

// --- done when ---------------------------------------------------------------

/// The epic's "done when": an account made over XRPC has a DID whose
/// document, from the stand-in PLC, names this server and the handle; the
/// handle resolves both ways; the password is checked; a refresh token works
/// once.
pub fn done_when_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")

  let response = client.get(ctx, "/plc/" <> session.did)
  assert response.status == 200
  let assert Ok(#(aka, endpoints)) =
    json.parse(simulate.read_body(response), {
      use aka <- decode.field("alsoKnownAs", decode.list(decode.string))
      use endpoints <- decode.field(
        "service",
        decode.list(decode.at(["serviceEndpoint"], decode.string)),
      )
      decode.success(#(aka, endpoints))
    })
  assert aka == ["at://acme.vindor.test"]
  assert endpoints == [ctx.config.public_url]

  let response =
    client.get(
      ctx,
      "/xrpc/com.atproto.identity.resolveHandle?handle=acme.vindor.test",
    )
  assert client.field(response, "did") == session.did
  let response =
    simulate.request(http.Get, "/.well-known/atproto-did")
    |> simulate.header("host", "acme.vindor.test")
    |> router.handle(ctx)
  assert simulate.read_body(response) == session.did

  assert sign_in(ctx, "acme.vindor.test", "correct horse").status == 200
  assert sign_in(ctx, "acme.vindor.test", "wrong horse").status == 401

  assert refresh(ctx, session.refresh).status == 200
  assert refresh(ctx, session.refresh).status == 400
}

// --- helpers -----------------------------------------------------------------

fn issuer(ctx: Context) -> sessions.Issuer {
  sessions.Issuer(
    signer: jwt.signer(ctx.config.secret),
    audience: accounts.server_did(ctx.config),
  )
}

fn sign_in(ctx: Context, identifier: String, password: String) {
  client.post(
    ctx,
    "/xrpc/com.atproto.server.createSession",
    json.object([
      #("identifier", json.string(identifier)),
      #("password", json.string(password)),
    ]),
  )
}

fn refresh(ctx: Context, token: String) {
  client.post_with(
    ctx,
    "/xrpc/com.atproto.server.refreshSession",
    token,
    json.null(),
  )
}

fn request_reset(ctx: Context, email: String) {
  client.post(
    ctx,
    "/xrpc/com.atproto.server.requestPasswordReset",
    json.object([#("email", json.string(email))]),
  )
}

fn reset(ctx: Context, code: String, password: String) {
  client.post(
    ctx,
    "/xrpc/com.atproto.server.resetPassword",
    json.object([
      #("token", json.string(code)),
      #("password", json.string(password)),
    ]),
  )
}

fn outbox_files(ctx: Context) -> List(String) {
  case simplifile.read_directory(outbox.folder(ctx.config.data_dir)) {
    Ok(files) -> list.sort(files, string.compare)
    Error(_) -> []
  }
}

/// The address and the code of the newest email in the outbox.
fn last_email(ctx: Context) -> #(String, String) {
  let assert Ok(name) = outbox_files(ctx) |> list.last
  let assert Ok(text) =
    simplifile.read(outbox.folder(ctx.config.data_dir) <> "/" <> name)
  let lines = string.split(text, "\r\n") |> list.flat_map(string.split(_, "\n"))
  let assert Ok("To: " <> to) = list.first(lines)
  let assert Ok(code) =
    lines
    |> list.map(string.trim)
    |> list.find(fn(line) {
      string.length(line) == 11 && string.slice(line, 5, 1) == "-"
    })
  #(to, code)
}
