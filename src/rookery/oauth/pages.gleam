//// The authorize page's HTML: sign in or create an account, then approve
//// or deny the app. Plain server-rendered forms in one column, with labels
//// on every field, that work without JavaScript and on a phone. No outside
//// fonts, styles or scripts.
////
//// Every value from outside goes through `escape`.

import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string

/// What every form on the page carries back.
pub type Hidden {
  Hidden(request_uri: String, client_id: String, csrf: String)
}

/// The app asking, as the person should see it.
pub type App {
  /// An app with a metadata document: its host and full `client_id`.
  Website(host: String, client_id: String)
  /// A development app on the person's own computer.
  Development
}

pub type SignIn {
  SignIn(
    app: App,
    hidden: Hidden,
    /// The account the app asked for (`login_hint`), if any.
    hint: Option(String),
    identifier: String,
    email: String,
    handle: String,
    handle_domain: String,
    sign_in_error: Option(String),
    create_error: Option(String),
    /// Whether to offer a new account: not when the app asked for one
    /// that exists.
    can_create: Bool,
    /// The app asked for `prompt=create`: the new-account form comes first.
    create_first: Bool,
  )
}

pub type Consent {
  Consent(app: App, hidden: Hidden, handle: String, may: List(String))
}

pub fn sign_in(view: SignIn) -> String {
  let hint = case view.hint {
    Some(hint) ->
      "<p>The app asked to sign in as <strong>"
      <> escape(hint)
      <> "</strong>.</p>"
    None -> ""
  }
  let sign_in_heading = case view.create_first {
    True -> "Already have an account? Sign in"
    False -> "Sign in"
  }
  let sign_in_form =
    "<section aria-labelledby=\"sign-in\"><h2 id=\"sign-in\">"
    <> sign_in_heading
    <> "</h2>"
    <> problem(view.sign_in_error)
    <> "<form method=\"post\" action=\"/oauth/authorize/sign-in\">"
    <> hidden(view.hidden)
    <> field(
      "identifier",
      "Email or handle",
      "text",
      view.identifier,
      "username",
    )
    <> field("password", "Password", "password", "", "current-password")
    <> "<button type=\"submit\">Sign in</button></form></section>"
  let create = case view.can_create {
    True -> create_form(view)
    False -> ""
  }
  let #(title, forms) = case view.create_first && view.can_create {
    True -> #("Create an account", create <> sign_in_form)
    False -> #("Sign in", sign_in_form <> create)
  }
  layout(title, app_line(view.app) <> hint <> forms)
}

fn create_form(view: SignIn) -> String {
  "<section aria-labelledby=\"create\"><h2 id=\"create\">New here? Create an account</h2>"
  <> problem(view.create_error)
  <> "<form method=\"post\" action=\"/oauth/authorize/create\">"
  <> hidden(view.hidden)
  <> field("email", "Email", "email", view.email, "email")
  <> field("handle", "Handle", "text", view.handle, "username")
  <> "<p class=\"note\">Your handle ends with <strong>"
  <> escape(view.handle_domain)
  <> "</strong>: typing <em>acme</em> makes <em>acme"
  <> escape(view.handle_domain)
  <> "</em>.</p>"
  <> field("new-password", "Password", "password", "", "new-password")
  <> "<p class=\"note\">At least 8 characters.</p>"
  <> "<button type=\"submit\">Create account</button></form></section>"
}

pub fn consent(view: Consent) -> String {
  let may =
    view.may
    |> list.map(fn(line) { "<li>" <> escape(line) <> "</li>" })
    |> string.concat
  layout(
    "Allow access?",
    app_line(view.app)
      <> "<p>You are signed in as <strong>"
      <> escape(view.handle)
      <> "</strong>.</p><h2>If you allow it, the app may</h2><ul>"
      <> may
      <> "</ul><p class=\"note\">It cannot see your email address or password.</p>"
      <> "<form method=\"post\" action=\"/oauth/authorize/consent\">"
      <> hidden(view.hidden)
      <> "<button type=\"submit\" name=\"decision\" value=\"approve\">Allow</button>"
      <> "<button type=\"submit\" name=\"decision\" value=\"deny\" class=\"secondary\">Deny</button>"
      <> "</form><form method=\"post\" action=\"/oauth/authorize/sign-out\">"
      <> hidden(view.hidden)
      <> "<button type=\"submit\" class=\"link\">Use another account</button></form>",
  )
}

/// A page for what cannot go back to the app: an unknown or expired
/// request, or one opened in another browser.
pub fn problem_page(message: String) -> String {
  layout(
    "Sign-in problem",
    "<p role=\"alert\">"
      <> escape(message)
      <> "</p><p>Go back to the app and start signing in again.</p>",
  )
}

fn app_line(app: App) -> String {
  case app {
    Website(host, client_id) ->
      "<p class=\"app\"><strong>"
      <> escape(host)
      <> "</strong> wants to use your account.</p><p class=\"note\">App: <code>"
      <> escape(client_id)
      <> "</code></p>"
    Development ->
      "<p class=\"app\">A <strong>development app on this computer</strong> "
      <> "(<code>http://localhost</code>) wants to use your account.</p>"
  }
}

fn hidden(values: Hidden) -> String {
  hidden_input("request_uri", values.request_uri)
  <> hidden_input("client_id", values.client_id)
  <> hidden_input("csrf", values.csrf)
}

fn hidden_input(name: String, value: String) -> String {
  "<input type=\"hidden\" name=\""
  <> name
  <> "\" value=\""
  <> escape(value)
  <> "\">"
}

fn field(
  name: String,
  label: String,
  kind: String,
  value: String,
  autocomplete: String,
) -> String {
  "<label for=\""
  <> name
  <> "\">"
  <> label
  <> "</label><input id=\""
  <> name
  <> "\" name=\""
  <> name
  <> "\" type=\""
  <> kind
  <> "\" value=\""
  <> escape(value)
  <> "\" autocomplete=\""
  <> autocomplete
  <> "\" required>"
}

fn problem(message: Option(String)) -> String {
  case message {
    Some(message) ->
      "<p class=\"error\" role=\"alert\">" <> escape(message) <> "</p>"
    None -> ""
  }
}

fn layout(title: String, body: String) -> String {
  "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
  <> "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
  <> "<title>"
  <> escape(title)
  <> "</title><style>"
  <> style
  <> "</style></head><body><main><h1>"
  <> escape(title)
  <> "</h1>"
  <> body
  <> "</main></body></html>"
}

const style =
  "
body { font-family: system-ui, sans-serif; line-height: 1.5; margin: 0;
  background: #f6f6f4; color: #1c1c1c; }
main { max-width: 26rem; margin: 0 auto; padding: 1.5rem 1rem 3rem; }
h1 { font-size: 1.5rem; } h2 { font-size: 1.1rem; margin-top: 2rem; }
label { display: block; margin-top: 1rem; font-weight: 600; }
input { display: block; width: 100%; box-sizing: border-box; padding: .6rem;
  font-size: 1rem; border: 1px solid #888; border-radius: .3rem; }
button { display: block; width: 100%; margin-top: 1.2rem; padding: .7rem;
  font-size: 1rem; border: 0; border-radius: .3rem; background: #1d4ed8;
  color: #fff; cursor: pointer; }
button.secondary { background: #e5e5e5; color: #1c1c1c; }
button.link { background: none; color: #1d4ed8; text-decoration: underline; }
button:focus, input:focus { outline: 3px solid #f59e0b; outline-offset: 2px; }
.note { color: #555; font-size: .9rem; }
.error { color: #b91c1c; font-weight: 600; }
code { word-break: break-all; }
"

/// Text made safe to put in HTML, in an element or an attribute.
pub fn escape(text: String) -> String {
  text
  |> string.replace("&", "&amp;")
  |> string.replace("<", "&lt;")
  |> string.replace(">", "&gt;")
  |> string.replace("\"", "&quot;")
  |> string.replace("'", "&#39;")
}
