//// A copy of Vindor's record writes (`vindor/server/src/vindor/atproto/repo.gleam`
//// at Vindor commit a4182d4), byte for byte below this note: how Vindor
//// writes to a member's own repository with `Authorization: DPoP`.
////
//// Writes to a member's own repo on their PDS, as the member.
////
//// Every call returns the session as well: it may carry refreshed tokens or
//// a new DPoP nonce, and the caller must save it.

import gleam/dynamic/decode
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import vindor/atproto/note
import vindor/atproto/oauth.{type Config, type Session}
import vindor/atproto/teaming

/// What the member's server says it stored.
pub type Written {
  Written(uri: String, cid: String)
}

/// `com.atproto.repo.putRecord`: create or replace the record at `rkey`.
pub fn put(
  config: Config,
  session: Session,
  collection: String,
  rkey: String,
  record: Json,
) -> Result(#(Written, Session), String) {
  call(config, session, "com.atproto.repo.putRecord", [
    #("repo", json.string(session.did)),
    #("collection", json.string(collection)),
    #("rkey", json.string(rkey)),
    #("record", record),
  ])
}

/// `com.atproto.repo.createRecord`: a new record with a server-chosen key.
pub fn create(
  config: Config,
  session: Session,
  collection: String,
  record: Json,
) -> Result(#(Written, Session), String) {
  call(config, session, "com.atproto.repo.createRecord", [
    #("repo", json.string(session.did)),
    #("collection", json.string(collection)),
    #("record", record),
  ])
}

/// `com.atproto.repo.deleteRecord`.
pub fn delete(
  config: Config,
  session: Session,
  collection: String,
  rkey: String,
) -> Result(Session, String) {
  oauth.procedure(
    config,
    session,
    "com.atproto.repo.deleteRecord",
    json.object([
      #("repo", json.string(session.did)),
      #("collection", json.string(collection)),
      #("rkey", json.string(rkey)),
    ]),
  )
  |> result.map(fn(done) { done.1 })
  |> logged(session, "com.atproto.repo.deleteRecord")
}

fn call(
  config: Config,
  session: Session,
  nsid: String,
  body: List(#(String, Json)),
) -> Result(#(Written, Session), String) {
  use #(response, session) <- result.try(
    oauth.procedure(config, session, nsid, json.object(body))
    |> logged(session, nsid),
  )
  let field = fn(name) {
    json.parse(response, decode.at([name], decode.string))
    |> result.unwrap("")
  }
  Ok(#(Written(uri: field("uri"), cid: field("cid")), session))
}

/// The last part of an at:// URI: the record's key.
pub fn rkey_of(uri: String) -> String {
  string.split(uri, "/") |> list.last |> result.unwrap("")
}

fn logged(
  outcome: Result(a, String),
  session: Session,
  nsid: String,
) -> Result(a, String) {
  case outcome {
    Ok(_) -> Nil
    Error(reason) ->
      note.warning("auth", "write to the member's server failed", [
        #("did", session.did),
        #("nsid", nsid),
        #("reason", reason),
      ])
  }
  outcome
}

// --- records (shapes from lexicons/io/vindor/teaming) --------------------------

/// An `io.vindor.teaming.profile` record, always at rkey `self`.
pub fn profile_record(
  name name: String,
  capabilities capabilities: Option(String),
  naics naics: List(String),
  states states: List(String),
  certifications certifications: List(String),
  first_contract first_contract: Bool,
  now now: String,
) -> Json {
  json.object(
    list.flatten([
      [
        #("$type", json.string(teaming.nsid_profile)),
        #("name", json.string(string.slice(name, 0, 64))),
      ],
      case capabilities {
        Some(text) -> [
          #("capabilities", json.string(string.slice(text, 0, 1000))),
        ]
        None -> []
      },
      [
        #(
          "naics",
          naics
            |> list.filter(fn(code) { sized(code, 2, 6) })
            |> list.take(20)
            |> json.array(json.string),
        ),
        #(
          "certifications",
          json.array(list.take(certifications, 10), json.string),
        ),
        #(
          "states",
          states
            |> list.map(string.uppercase)
            |> list.filter(fn(code) { sized(code, 2, 2) })
            |> list.take(60)
            |> json.array(json.string),
        ),
        #("firstContract", json.bool(first_contract)),
        #("createdAt", json.string(now)),
      ],
    ]),
  )
}

/// An `io.vindor.teaming.lookingFor` record on one notice: "I'm going for
/// this, as `offering`". What is sought follows from that: a prime wants
/// subs, a sub wants a prime, anyone else wants a partner.
pub fn looking_for_record(
  offering offering: String,
  summary summary: String,
  notice_id notice_id: String,
  naics naics: List(String),
  states states: List(String),
  expires_at expires_at: Option(String),
  now now: String,
) -> Json {
  let seeking = case offering {
    "prime" -> "sub"
    "sub" -> "prime"
    _ -> "partner"
  }
  json.object(
    list.flatten([
      [
        #("$type", json.string(teaming.nsid_looking_for)),
        #("offering", json.string(offering)),
        #("seeking", json.string(seeking)),
        #("notice", json.object([#("noticeId", json.string(notice_id))])),
        #("summary", json.string(string.slice(summary, 0, 1000))),
        #(
          "naics",
          naics
            |> list.filter(fn(code) { sized(code, 2, 6) })
            |> list.take(20)
            |> json.array(json.string),
        ),
        #(
          "states",
          states
            |> list.map(string.uppercase)
            |> list.filter(fn(code) { sized(code, 2, 2) })
            |> list.take(60)
            |> json.array(json.string),
        ),
      ],
      case expires_at {
        Some(at) -> [#("expiresAt", json.string(at))]
        None -> []
      },
      [#("createdAt", json.string(now))],
    ]),
  )
}

fn sized(text: String, min: Int, max: Int) -> Bool {
  let length = string.length(text)
  length >= min && length <= max
}
