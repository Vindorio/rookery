//// A small browser for tests: real HTTP requests with a cookie jar, no
//// redirects followed, and the forms of a page read from its HTML, so the
//// authorize page can be used as a person's browser would use it.

import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/httpc
import gleam/list
import gleam/result
import gleam/string
import gleam/uri

pub type Browser {
  Browser(cookies: List(#(String, String)))
}

pub type Page {
  Page(status: Int, body: String, headers: List(#(String, String)))
}

pub type Form {
  Form(action: String, fields: List(#(String, String)))
}

pub fn new() -> Browser {
  Browser(cookies: [])
}

pub fn get(browser: Browser, url: String) -> #(Browser, Page) {
  let assert Ok(req) = request.to(url)
  send(browser, req)
}

/// Posts a form as a browser does, with the `Origin` of `url`.
pub fn post(
  browser: Browser,
  url: String,
  fields: List(#(String, String)),
) -> #(Browser, Page) {
  let assert Ok(req) = request.to(url)
  let origin = case uri.parse(url) {
    Ok(parsed) -> uri.origin(parsed) |> result.unwrap("")
    Error(Nil) -> ""
  }
  req
  |> request.set_method(http.Post)
  |> request.set_header("content-type", "application/x-www-form-urlencoded")
  |> request.set_header("origin", origin)
  |> request.set_body(uri.query_to_string(fields))
  |> send(browser, _)
}

fn send(browser: Browser, req: request.Request(String)) -> #(Browser, Page) {
  let req = case browser.cookies {
    [] -> req
    cookies ->
      request.set_header(
        req,
        "cookie",
        cookies
          |> list.map(fn(pair) { pair.0 <> "=" <> pair.1 })
          |> string.join("; "),
      )
  }
  let assert Ok(resp) =
    httpc.configure()
    |> httpc.follow_redirects(False)
    |> httpc.timeout(10_000)
    |> httpc.dispatch(req)
  let browser =
    list.fold(resp.headers, browser, fn(browser, header) {
      case header {
        #("set-cookie", value) -> keep_cookie(browser, value)
        _ -> browser
      }
    })
  #(browser, Page(status: resp.status, body: resp.body, headers: resp.headers))
}

fn keep_cookie(browser: Browser, header: String) -> Browser {
  let assert [pair, ..attributes] = string.split(header, ";")
  let assert Ok(#(name, value)) = string.split_once(string.trim(pair), "=")
  let others = list.filter(browser.cookies, fn(c) { c.0 != name })
  let removed =
    list.any(attributes, fn(a) { string.trim(a) == "Max-Age=0" }) || value == ""
  case removed {
    True -> Browser(cookies: others)
    False -> Browser(cookies: [#(name, value), ..others])
  }
}

pub fn header(page: Page, name: String) -> Result(String, Nil) {
  list.key_find(page.headers, name)
}

/// Every `set-cookie` header of a page.
pub fn set_cookies(page: Page) -> List(String) {
  list.filter_map(page.headers, fn(h) {
    case h {
      #("set-cookie", value) -> Ok(value)
      _ -> Error(Nil)
    }
  })
}

pub fn response_header(
  resp: response.Response(String),
  name: String,
) -> Result(String, Nil) {
  response.get_header(resp, name)
}

// --- forms -------------------------------------------------------------------

/// The page's forms, with each field's name and value.
pub fn forms(html: String) -> List(Form) {
  string.split(html, "<form ")
  |> list.drop(1)
  |> list.map(fn(chunk) {
    let #(tag, rest) =
      string.split_once(chunk, ">") |> result.unwrap(#(chunk, ""))
    let body =
      string.split_once(rest, "</form>")
      |> result.map(fn(p) { p.0 })
      |> result.unwrap(rest)
    let fields =
      string.split(body, "<input ")
      |> list.drop(1)
      |> list.filter_map(fn(input) {
        use name <- result.try(attribute(input, "name"))
        Ok(#(name, attribute(input, "value") |> result.unwrap("")))
      })
    Form(action: attribute(tag, "action") |> result.unwrap(""), fields:)
  })
}

/// The form that posts to `action`.
pub fn form(html: String, action: String) -> Form {
  let assert Ok(found) =
    list.find(forms(html), fn(form) { form.action == action })
  found
}

/// A form's fields with some filled in.
pub fn fill(
  form: Form,
  values: List(#(String, String)),
) -> List(#(String, String)) {
  let names = list.map(values, fn(v) { v.0 })
  list.filter(form.fields, fn(f) { !list.contains(names, f.0) })
  |> list.append(values)
}

fn attribute(tag: String, name: String) -> Result(String, Nil) {
  let tag =
    string.split_once(tag, ">")
    |> result.map(fn(p) { p.0 })
    |> result.unwrap(tag)
  use #(_, rest) <- result.try(string.split_once(tag, " " <> name <> "=\""))
  use #(value, _) <- result.try(string.split_once(rest, "\""))
  Ok(unescape(value))
}

fn unescape(text: String) -> String {
  text
  |> string.replace("&quot;", "\"")
  |> string.replace("&#39;", "'")
  |> string.replace("&lt;", "<")
  |> string.replace("&gt;", ">")
  |> string.replace("&amp;", "&")
}
