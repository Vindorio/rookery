import client
import gleam/http
import gleam/http/request
import gleam/json
import gleam/string
import rookery/accounts
import rookery/handle
import rookery/keys
import rookery/password
import rookery/plc_standin
import rookery/repo
import rookery/router
import rookery/vault
import support
import wisp/simulate

// --- passwords and sealing ---------------------------------------------------

pub fn passwords_hash_and_verify_test() {
  let stored = password.hash("correct horse", 1000)
  let assert ["pbkdf2-sha256", "1000", salt, hash] = string.split(stored, "$")
  assert string.length(salt) == 22
  assert string.length(hash) == 43
  assert password.verify("correct horse", stored)
  assert !password.verify("correct horsf", stored)
  assert !password.verify("correct horse", "plain text")
  // A fresh salt each time.
  assert password.hash("correct horse", 1000) != stored
}

pub fn production_uses_600000_iterations_test() {
  assert password.iterations >= 600_000
  let ctx = support.config() |> support.context_with
  assert ctx.password_iterations == 1000
}

pub fn password_rules_test() {
  assert !password.is_acceptable("short")
  assert !password.is_acceptable("1234567")
  assert password.is_acceptable("12345678")
  assert !password.is_acceptable(string.repeat("a", 257))
}

pub fn vault_seals_and_opens_test() {
  let vault = vault.from_secret("one secret")
  let sealed = vault.seal(vault, <<"a signing key":utf8>>)
  assert !string.contains(sealed, "signing")
  assert vault.open(vault, sealed) == Ok(<<"a signing key":utf8>>)
  assert vault.open(vault.from_secret("another"), sealed) == Error(Nil)
  // A fresh nonce each time.
  assert vault.seal(vault, <<"a signing key":utf8>>) != sealed
}

// --- handles -----------------------------------------------------------------

pub fn handle_rules_test() {
  let domain = ".vindor.test"
  assert handle.check("acme.vindor.test", domain) == Ok("acme.vindor.test")
  assert handle.check(" ACME-co.Vindor.Test ", domain)
    == Ok("acme-co.vindor.test")
  assert handle.check("a1b.vindor.test", domain) == Ok("a1b.vindor.test")
  assert handle.check("acme.example.com", domain)
    == Error(handle.UnsupportedDomain)
  assert handle.check("admin.vindor.test", domain) == Error(handle.Reserved)
  assert handle.check("rookery.vindor.test", domain) == Error(handle.Reserved)
  let assert Error(handle.InvalidHandle(_)) =
    handle.check("ab.vindor.test", domain)
  let assert Error(handle.InvalidHandle(_)) =
    handle.check(string.repeat("a", 19) <> ".vindor.test", domain)
  let assert Ok(_) =
    handle.check(string.repeat("a", 18) <> ".vindor.test", domain)
  let assert Error(handle.InvalidHandle(_)) =
    handle.check("-acme.vindor.test", domain)
  let assert Error(handle.InvalidHandle(_)) =
    handle.check("acme-.vindor.test", domain)
  let assert Error(handle.InvalidHandle(_)) =
    handle.check("ac.me.vindor.test", domain)
  let assert Error(handle.InvalidHandle(_)) =
    handle.check("acmé.vindor.test", domain)
  let assert Error(handle.InvalidHandle(_)) =
    handle.check("ac_me.vindor.test", domain)
}

pub fn describe_server_test() {
  let ctx = support.context()
  let response = client.get(ctx, "/xrpc/com.atproto.server.describeServer")
  assert response.status == 200
  assert simulate.read_body(response)
    == "{\"did\":\"did:web:localhost\",\"availableUserDomains\":[\".vindor.test\"],\"inviteCodeRequired\":false,\"phoneVerificationRequired\":false,\"links\":{},\"contact\":{}}"
}

pub fn resolve_handle_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  let response =
    client.get(
      ctx,
      "/xrpc/com.atproto.identity.resolveHandle?handle=ACME.vindor.test",
    )
  assert response.status == 200
  assert client.field(response, "did") == session.did
  // Only local handles: nothing is looked up elsewhere.
  let response =
    client.get(ctx, "/xrpc/com.atproto.identity.resolveHandle?handle=bsky.app")
  assert response.status == 400
  let response = client.get(ctx, "/xrpc/com.atproto.identity.resolveHandle")
  assert response.status == 400
}

pub fn well_known_atproto_did_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  let response = well_known(ctx, "acme.vindor.test:2583")
  assert response.status == 200
  assert simulate.read_body(response) == session.did
  let assert Ok("text/plain" <> _) =
    list_header(response.headers, "content-type")
  assert well_known(ctx, "Acme.Vindor.Test").status == 200
  assert well_known(ctx, "other.vindor.test").status == 404
  assert well_known(ctx, "localhost").status == 404
}

fn well_known(ctx, host: String) {
  simulate.request(http.Get, "/.well-known/atproto-did")
  |> request.set_header("host", host)
  |> router.handle(ctx)
}

fn list_header(headers: List(#(String, String)), name: String) {
  case headers {
    [] -> Error(Nil)
    [#(key, value), ..rest] ->
      case key == name {
        True -> Ok(value)
        False -> list_header(rest, name)
      }
  }
}

// --- creating accounts -------------------------------------------------------

pub fn create_account_makes_everything_test() {
  let ctx = support.context()
  let session = client.create_account(ctx, "acme")
  assert session.handle == "acme.vindor.test"
  assert string.starts_with(session.did, "did:plc:")

  let assert Ok(account) = accounts.by_did(ctx.db, session.did)
  assert account.email == "acme@example.com"
  assert !account.email_confirmed
  assert string.starts_with(account.password_hash, "pbkdf2-sha256$1000$")
  assert password.verify("correct horse", account.password_hash)

  // The signing key is sealed, and it is the key of the DID document.
  let vault = vault.from_secret(ctx.config.secret)
  let assert Ok(key) = accounts.signing_key(ctx.db, vault, session.did)
  assert keys.to_did_key(keys.public(key)) == account.signing_key
  assert accounts.signing_key(ctx.db, vault.from_secret("wrong"), session.did)
    == Error(Nil)
  let assert Ok(operation) = plc_standin.find(ctx.db, session.did)
  assert operation.verification_methods == [#("atproto", account.signing_key)]
  assert operation.rotation_keys
    == [keys.to_did_key(keys.public(ctx.rotation_key))]

  // An empty repository, signed with that key.
  let assert Ok(head) = repo.head(ctx.db, session.did)
  assert head.did == session.did
}

pub fn create_account_answers_the_lexicon_fields_test() {
  let ctx = support.context()
  let response =
    client.post(
      ctx,
      "/xrpc/com.atproto.server.createAccount",
      new_account("Acme@Example.com", "acme.vindor.test", "correct horse"),
    )
  assert response.status == 200
  let body = simulate.read_body(response)
  assert string.contains(body, "\"accessJwt\"")
  assert string.contains(body, "\"refreshJwt\"")
  assert string.contains(body, "\"didDoc\"")
  assert string.contains(body, "\"handle\":\"acme.vindor.test\"")
  // The email is stored in lower case.
  let assert Ok(account) = accounts.by_email(ctx.db, "ACME@example.COM")
  assert account.email == "acme@example.com"
}

pub fn create_account_refusals_test() {
  let ctx = support.context()
  let _ = client.create_account(ctx, "acme")
  let refused = fn(email, handle, password) {
    let response =
      client.post(
        ctx,
        "/xrpc/com.atproto.server.createAccount",
        new_account(email, handle, password),
      )
    assert response.status == 400
    client.error(response)
  }
  assert refused("b@example.com", "b.vindor.test", "correct horse")
    == "InvalidHandle"
  assert refused("b@example.com", "bravo.example.com", "correct horse")
    == "UnsupportedDomain"
  assert refused("b@example.com", "support.vindor.test", "correct horse")
    == "HandleNotAvailable"
  assert refused("b@example.com", "ACME.vindor.test", "correct horse")
    == "HandleNotAvailable"
  assert refused("b@example.com", "bravo.vindor.test", "short")
    == "InvalidPassword"
  assert refused("not an email", "bravo.vindor.test", "correct horse")
    == "InvalidRequest"
  assert refused("ACME@example.com", "bravo.vindor.test", "correct horse")
    == "InvalidRequest"
  // Nothing was made by any of them.
  assert accounts.by_handle(ctx.db, "bravo.vindor.test") == Error(Nil)
}

pub fn create_account_error_messages_name_no_email_test() {
  let ctx = support.context()
  let _ = client.create_account(ctx, "acme")
  let response =
    client.post(
      ctx,
      "/xrpc/com.atproto.server.createAccount",
      new_account("acme@example.com", "bravo.vindor.test", "correct horse"),
    )
  assert response.status == 400
  assert !string.contains(simulate.read_body(response), "acme@example.com")
}

pub fn create_account_needs_a_body_test() {
  let ctx = support.context()
  let response =
    client.post(
      ctx,
      "/xrpc/com.atproto.server.createAccount",
      json.object([#("handle", json.string("acme.vindor.test"))]),
    )
  assert response.status == 400
  let response = client.get(ctx, "/xrpc/com.atproto.server.createAccount")
  assert response.status == 405
}

pub fn emails_look_like_emails_test() {
  assert accounts.is_email("a@example.com")
  assert !accounts.is_email("a@example")
  assert !accounts.is_email("@example.com")
  assert !accounts.is_email("a@@example.com")
  assert !accounts.is_email("a b@example.com")
  assert !accounts.is_email("a@.example.com")
}

fn new_account(email: String, handle: String, password: String) {
  json.object([
    #("email", json.string(email)),
    #("handle", json.string(handle)),
    #("password", json.string(password)),
  ])
}
