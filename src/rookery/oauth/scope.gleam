//// Scopes: what an app may do with an account
//// (https://atproto.com/specs/permission).
////
//// Rookery understands two kinds:
////
//// - `atproto`, required in every request. Alone it lets the app know which
////   account signed in, and nothing more.
//// - `repo:` scopes: writing records of one collection, or of all
////   (`repo:*`), optionally only some actions:
////   `repo:io.vindor.teaming.profile`, `repo:*?action=delete`,
////   `repo?collection=a.b.c&collection=d.e.f&action=create`.
////
//// Other scopes an app asks for are left out of the grant: the token
//// response says which scopes were granted, and the spec allows a partial
//// grant. Granting a scope rookery does not understand would be unsafe.
//// As in the reference PDS, `putRecord` needs both `create` and `update`.

import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import rookery/syntax

pub type Action {
  Create
  Update
  Delete
}

/// A `repo:` scope, read.
pub type Repo {
  Repo(collections: List(String), actions: List(Action))
}

const all_actions = [Create, Update, Delete]

/// The scope names of a space-separated scope string.
pub fn names(scope: String) -> List(String) {
  scope |> string.split(" ") |> list.filter(fn(name) { name != "" })
}

/// The scopes of `requested` that rookery grants: the ones it understands.
pub fn grant(requested: List(String)) -> List(String) {
  list.filter(requested, fn(name) {
    name == "atproto" || result.is_ok(parse_repo(name))
  })
  |> list.unique
}

/// Whether the granted scopes allow `action` on records of `collection`.
pub fn allows(
  granted: List(String),
  action: Action,
  collection: String,
) -> Bool {
  list.contains(granted, "atproto")
  && list.any(granted, fn(name) {
    case parse_repo(name) {
      Ok(repo) ->
        list.contains(repo.actions, action)
        && {
          list.contains(repo.collections, "*")
          || list.contains(repo.collections, collection)
        }
      Error(Nil) -> False
    }
  })
}

/// The scope that would allow `action` on `collection`, as the error names
/// it: `repo:io.vindor.teaming.profile?action=create`.
pub fn needed(action: Action, collection: String) -> String {
  "repo:" <> collection <> "?action=" <> action_name(action)
}

/// Reads a `repo:` scope.
pub fn parse_repo(name: String) -> Result(Repo, Nil) {
  use #(positional, query) <- result.try(case name {
    "repo:" <> rest ->
      case string.split_once(rest, "?") {
        Ok(#(collection, query)) -> Ok(#(Some(collection), query))
        Error(Nil) -> Ok(#(Some(rest), ""))
      }
    "repo?" <> query -> Ok(#(None, query))
    _ -> Error(Nil)
  })
  use params <- result.try(uri.parse_query(query))
  use _ <- result.try(
    list.try_each(params, fn(pair) {
      case pair.0 {
        "collection" | "action" -> Ok(Nil)
        _ -> Error(Nil)
      }
    }),
  )
  let values = fn(key) {
    list.filter_map(params, fn(pair) {
      case pair.0 == key {
        True -> Ok(pair.1)
        False -> Error(Nil)
      }
    })
  }
  let collections = option_list(positional) |> list.append(values("collection"))
  use <- check(collections != [])
  use <- check(list.all(collections, fn(c) { c == "*" || syntax.is_nsid(c) }))
  use actions <- result.try(list.try_map(values("action"), parse_action))
  let actions = case actions {
    [] -> all_actions
    _ -> list.unique(actions)
  }
  Ok(Repo(collections:, actions:))
}

fn option_list(value: Option(a)) -> List(a) {
  case value {
    Some(value) -> [value]
    None -> []
  }
}

fn parse_action(text: String) -> Result(Action, Nil) {
  case text {
    "create" -> Ok(Create)
    "update" -> Ok(Update)
    "delete" -> Ok(Delete)
    _ -> Error(Nil)
  }
}

fn action_name(action: Action) -> String {
  case action {
    Create -> "create"
    Update -> "update"
    Delete -> "delete"
  }
}

fn check(condition: Bool, next: fn() -> Result(a, Nil)) -> Result(a, Nil) {
  case condition {
    True -> next()
    False -> Error(Nil)
  }
}

// --- in plain words ------------------------------------------------------------

/// What the granted scopes let the app do, one sentence each, for the
/// approval screen.
pub fn describe(granted: List(String)) -> List(String) {
  list.filter_map(granted, fn(name) {
    case name {
      "atproto" -> Ok("Know which account you are: your handle and DID.")
      _ ->
        case parse_repo(name) {
          Ok(repo) -> Ok(describe_repo(repo))
          Error(Nil) -> Error(Nil)
        }
    }
  })
}

fn describe_repo(repo: Repo) -> String {
  let ordered = list.filter(all_actions, list.contains(repo.actions, _))
  let verbs = case ordered {
    [Create, Update, Delete] -> "Create, change and delete"
    [Create, Update] -> "Create and change"
    [Create, Delete] -> "Create and delete"
    [Update, Delete] -> "Change and delete"
    [Create] -> "Create"
    [Update] -> "Change"
    [Delete] -> "Delete"
    _ -> "Write"
  }
  case list.contains(repo.collections, "*") {
    True -> verbs <> " any record in your account."
    False ->
      verbs
      <> " your "
      <> string.join(list.map(repo.collections, collection_words), ", ")
      <> " records ("
      <> string.join(repo.collections, ", ")
      <> ")."
  }
}

/// `io.vindor.teaming.lookingFor` → `looking for`.
fn collection_words(nsid: String) -> String {
  string.split(nsid, ".") |> list.last |> result.unwrap(nsid) |> words
}

/// camelCase in words: `lookingFor` → `looking for`.
fn words(name: String) -> String {
  string.to_graphemes(name)
  |> list.map(fn(c) {
    case string.lowercase(c) != c {
      True -> " " <> string.lowercase(c)
      False -> c
    }
  })
  |> string.concat
  |> string.trim
}
