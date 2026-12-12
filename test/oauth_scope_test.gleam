//// Scopes: reading `repo:` scopes, what a grant keeps, what it allows, and
//// the words on the approval screen.

import rookery/oauth/scope.{Create, Delete, Update}

const profile = "io.vindor.teaming.profile"

pub fn repo_scopes_test() {
  let assert Ok(scope.Repo([c], [Create, Update, Delete])) =
    scope.parse_repo("repo:" <> profile)
  assert c == profile
  let assert Ok(scope.Repo(["*"], [Delete])) =
    scope.parse_repo("repo:*?action=delete")
  let assert Ok(scope.Repo(["a.b.c", "d.e.f"], [Create])) =
    scope.parse_repo("repo?collection=a.b.c&collection=d.e.f&action=create")
  let assert Error(Nil) = scope.parse_repo("repo:")
  let assert Error(Nil) = scope.parse_repo("repo:not-an-nsid")
  let assert Error(Nil) = scope.parse_repo("repo:a.b.*")
  let assert Error(Nil) = scope.parse_repo("repo:a.b.c?action=read")
  let assert Error(Nil) = scope.parse_repo("repo:a.b.c?other=1")
  let assert Error(Nil) = scope.parse_repo("blob:*/*")
}

pub fn grant_test() {
  // Scopes rookery does not understand are left out.
  assert scope.grant([
      "atproto",
      "repo:" <> profile,
      "transition:generic",
      "blob:*/*",
      "atproto",
    ])
    == ["atproto", "repo:" <> profile]
}

pub fn allows_test() {
  let granted = ["atproto", "repo:" <> profile]
  assert scope.allows(granted, Create, profile)
  assert scope.allows(granted, Update, profile)
  assert scope.allows(granted, Delete, profile)
  assert !scope.allows(granted, Create, "io.vindor.test.note")
  // `atproto` alone grants no writes, and repo scopes need it.
  assert !scope.allows(["atproto"], Create, profile)
  assert !scope.allows(["repo:" <> profile], Create, profile)
  let deletes = ["atproto", "repo:*?action=delete"]
  assert scope.allows(deletes, Delete, "any.thing.here")
  assert !scope.allows(deletes, Create, "any.thing.here")
  assert scope.needed(Create, profile) == "repo:" <> profile <> "?action=create"
}

pub fn describe_test() {
  assert scope.describe([
      "atproto",
      "repo:io.vindor.teaming.lookingFor",
      "repo:*?action=create&action=update",
    ])
    == [
      "Know which account you are: your handle and DID.",
      "Create, change and delete your looking for records (io.vindor.teaming.lookingFor).",
      "Create and change any record in your account.",
    ]
}
