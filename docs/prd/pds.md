# Rookery: an account server for Vindor's own network

**Status:** epics 1 to 4 built (2026-12-12); epic 5 (Vindor switches, in the Vindor repo) is next · **Epics:** tsk `T374` to `T378`, thread
`rookery` · **Supersedes:** the entity-only scope in `docs/plan.md` and in vindor-atproto's
`docs/prd/entities.md` ("no logins")

## Why

Vindor's members and teaming ran on other people's servers: a business signed in with an
account from another AT Protocol server (usually Bluesky's), and Vindor read everyone's
records back from a feed Bluesky runs. A small government contractor has no such account
and should not need one.

Rookery is Vindor's own account server. A business signs up on Vindor, gets an account on
rookery, and its records live in a signed repository that it owns.

## Decisions (the owner, 2026-12-12)

| Question | Decision |
|---|---|
| How to get there | Finish rookery as a standalone server first, then switch Vindor to it |
| Who can be a Vindor member | Rookery accounts only; "Sign in with Bluesky" goes |
| Identity | `did:plc`: portable, so a business can leave and keep its identity |
| Sign-in | Email and password |

## What it is

- A Gleam server on Erlang, in its own repository, Apache-2.0.
- Standard AT Protocol, so any atproto tool can resolve an account and read its repository.
- One SQLite file for everything it stores (`sqlight`, the one native dependency).
- Signatures and password hashing use Erlang's `crypto`, with no other native code.
- It does not ask any outside relay to crawl it. The data is public at rookery's own address.

## Epics

| # | Epic | tsk | State |
|---|---|---|---|
| 1 | Rookery holds signed repositories | `T374` | built 2026-12-12, in review |
| 2 | A business can create an account | `T375` | built 2026-12-12, in review |
| 3 | Records go in and come out | `T376` | built 2026-12-12, in review |
| 4 | Apps sign in with a rookery account | `T377` | built 2026-12-12, in review |
| 5 | Vindor runs on its own network (in the Vindor repo) | `T378` | planned |

### 1. Signed repositories

The data layer, with no server.

- `rookery/cbor`: DAG-CBOR, strict in both directions.
- `rookery/cid`, `rookery/tid`, `rookery/base32`, `rookery/base58`.
- `rookery/keys`: secp256k1 and P-256 signatures in the low-S form atproto requires, and the
  `did:key` form of a public key.
- `rookery/mst`: the Merkle search tree. The tree is a pure function of the set of keys, so
  rookery rebuilds it from the record index on each write and never edits it in place. A
  business's repository holds tens of records, and unchanged nodes keep their CID.
- `rookery/commit`: signed commits (version 3).
- `rookery/repo`, `rookery/car`: repositories in one SQLite file, and CAR export. A batch of
  writes is one commit and one transaction. The store keeps the current state only: blocks
  the new commit no longer reaches are removed with it.

**Checked from outside.** `atproto_repo` 0.1.0 (Hex, MIT, a different author) was evaluated
on 2026-12-12. It reads CAR files, encodes and decodes DAG-CBOR, and verifies one record's
path from a signed commit; it does not build a tree, write a CAR file, or sign. So rookery
has its own implementation of each part, and `atproto_repo` is a test dependency only:
rookery's bytes must equal its bytes, and every repository rookery builds in tests must
pass its verification.

**Done when:** a repository built by rookery, exported as a CAR file, passes
`atproto_repo`'s verification (commit signature and every record's inclusion proof) after
1,000 random writes and deletes.

**Result (2026-12-12): met.** `gleam test`, 38 tests, about 70 seconds.

- 1,000 random batches of creates, updates and deletes. At every hundredth, `atproto_repo`
  checks the signature and the path to every record, deleted records are not found, and
  the store holds exactly the blocks the export holds.
- The tree gives the root CIDs of the reference implementation's own test trees (empty,
  one path, two layers, a layer with no paths, a top layer that goes away).
- Rookery's DAG-CBOR bytes equal `atproto_repo`'s for 300 random values, and
  `atproto_repo` accepts rookery's keys and signatures on both curves.
- Not checked yet: a tool outside the BEAM (Bluesky's `goat`), which needs the HTTP
  endpoints of epics 2 and 3.

### 2. Accounts and identity

Config and HTTP server; the `did:plc` genesis operation signed by the server's rotation key
(the PLC address is a setting, and tests use a stand-in); accounts with email, handle and a
salted PBKDF2-SHA256 password hash; signing keys sealed with AES-256-GCM; handle resolution;
`createAccount`, `createSession`, `refreshSession`, `getSession`; email check and password reset.

**Result (2026-12-12): met.** The "done when" is `done_when_test` in `test/sessions_test.gleam`:
an account made with `createAccount` has a DID whose document, fetched from the stand-in PLC,
names rookery's public URL and `at://<handle>`; the handle resolves through `resolveHandle`
and `/.well-known/atproto-did`; `createSession` takes the right password and refuses a wrong
one; a used refresh token is refused the second time.

- Endpoints: `describeServer`, `resolveHandle`, `/.well-known/atproto-did`, `createAccount`,
  `createSession`, `refreshSession`, `getSession`, `deleteSession`,
  `requestEmailConfirmation`, `confirmEmail`, `requestPasswordReset`, `resetPassword`, and
  the stand-in PLC at `POST`/`GET /plc/<did>` when `ROOKERY_PLC_URL` is unset.
- The genesis operation follows the did:plc spec v0.1 as written. A test points a second
  rookery's `ROOKERY_PLC_URL` at a first one's stand-in, so the HTTP path is exercised; no
  test or code path reaches `plc.directory`.
- Keys: the server's rotation key and each account's signing key are secp256k1, sealed with
  AES-256-GCM under a key derived from `ROOKERY_SECRET_KEY`. Changing the secret stops the
  server from starting rather than making a new rotation key.
- Passwords: PBKDF2-SHA256, 600,000 iterations, 16-byte salt, compared with
  `crypto:hash_equals`. A sign-in for an unknown account hashes anyway and gets the same
  answer as a wrong password.
- Tokens: HS256 JWTs as the reference server issues them (`at+jwt` for two hours,
  `refresh+jwt` for 90 days with a stored id). Access tokens are not revoked by signing out;
  they run out within two hours.
- Email codes: ten random characters, stored as SHA-256, single use, 15 minutes. Emails go
  to `<data_dir>/outbox/` through `context.send_email`, the hook for a real email service.
- Not done here: changing a handle or moving an identity, deleting an
  account.

### 3. Records and streams

`createRecord`, `putRecord`, `deleteRecord`, `applyWrites`; `getRecord`, `listRecords`,
`describeRepo`; `getRepo`, `getLatestCommit`, `listRepos`, `listReposByCollection`; the event
log and `com.atproto.sync.subscribeRepos`; a Jetstream-shaped JSON stream of the same events.

**Result (2026-12-12): met.** The "done when" is `done_when_test` in `test/writes_test.gleam`: a
new account signs in with `createSession`, `putRecord`s `io.vindor.teaming.profile/self`, and the
record comes back from `getRecord`, `listRecords` and `/subscribe` (parsed by Vindor's own
Jetstream decoder) within a second of the write; another account's token gets 401. With
`concurrent_writes_test` (below), `gleam test` runs 117 tests in about two minutes.

- **One writer** (`rookery/writer`). Every write, to repositories and to the account tables,
  runs in one process that owns the only connection that writes, one piece of work at a time in
  the order it arrived. Requests read on a second connection that refuses writes
  (`query_only`), so they only ever see committed data. The other design, a connection per write
  with `begin immediate`, leans on SQLite's busy timeout: under load writers sleep and retry,
  and past the timeout a write fails. The queue has neither, and SQLite allows one writer
  anyway. `concurrent_writes_test` sends 20 `createRecord`s at once against one repository and
  5 against another, each from its own process: all succeed, each makes one commit and one
  event, and both repositories pass `atproto_repo`'s verification.
- `createRecord`, `putRecord`, `deleteRecord`, `applyWrites` (`rookery/http/writes`), with field
  and error names from the lexicons and behaviour checked against the reference server's code:
  an access token for the repository's own account (someone else's is 401
  `AuthenticationRequired`, an unknown one 403 `AccountNotFound`); `swapCommit` and
  `swapRecord` (`null` means "no record"), 400 `InvalidSwap`; `putRecord` of the same record
  and `deleteRecord` of a missing one succeed with no commit; `applyWrites` takes at most 200
  writes, all in one commit. A record is a JSON object in the data model (no floats); a missing
  `$type` becomes the collection and a different one is refused; `validationStatus` is
  `unknown`, and `validate: true` is refused as the reference refuses an unknown lexicon. New
  record keys are TIDs that never repeat in a repository. Bodies may be up to 1.1 MB (the
  reference reads at most 150 KB of JSON).
- `describeRepo`; `repo` takes a handle or a DID everywhere.
- `createAccount` appends `#identity` and `#account` events in the same transaction as the
  repository's first commit, in the reference's order. The account row goes in just before, on
  its own, so two sign-ups for one handle cannot both reach the PLC directory.
- Vindor's write requests (`vindor/atproto/repo.gleam`) are accepted as they are sent, but
  Vindor authenticates with OAuth and DPoP, which epic 4 added.
- `getRecord`, `listRecords` (rkey descending, `reverse=true` ascending), `getRepo`,
  `getLatestCommit`, `listRepos`, `listReposByCollection`. The CAR from `getRepo` passes
  `atproto_repo`'s verification.
- `rookery/events`: an append-only log written in the same transaction as each commit, so one
  commit is one event and a failed batch is none. `seq` is the firehose cursor; `time_us`
  always goes up, one microsecond per operation, and is the Jetstream cursor.
- `subscribeRepos` sends `#commit`, `#identity` and `#account` frames; a cursor past the newest
  event gets `FutureCursor` and the connection closes.
- `GET /subscribe` sends Jetstream's JSON with `wantedCollections` (also `prefix.*`),
  `wantedDids` and `cursor`. Vindor's own Jetstream decoder parses it unchanged.
- Each subscriber reads the log on its own SQLite connection every 100 ms; a write reaches
  both streams well within a second, and a client that reconnects with its last cursor gets
  every later event once.

### 4. Sign-in for apps

The OAuth provider: metadata documents, client metadata fetch, PAR, an authorize page with
sign-in and create-account, the token endpoint (PKCE, DPoP-bound tokens, rotating refresh
tokens, nonces), DPoP and scope checks on every write, rate limits.

**Result (2026-12-12): met.** The "done when" is `done_when_test` in `test/oauth_test.gleam`.
Vindor's own `oauth.gleam`, `dpop.gleam` and `repo.gleam` are copied unchanged into
`test/vindor/atproto/` (only `identity.gleam` is a stand-in that finds the test server). Against
a real rookery: PAR with PKCE and DPoP after a `use_dpop_nonce` retry; the authorize page signed
in and approved through forms and cookies; the redirect with `code`, `state` and `iss`; the token
exchange; a DPoP `putRecord` of `io.vindor.teaming.profile/self` (after the resource server's
own nonce retry) that comes back from `getRecord`; a write to a collection outside the scopes
refused with 403 `ScopeMissingError`; a refresh that rotates both tokens; and the old refresh
token, used again, ending the session. `gleam test` runs 155 tests in about two minutes.

- **Metadata** (`rookery/http/oauth`): `/.well-known/oauth-protected-resource` and
  `/.well-known/oauth-authorization-server` as the spec lists them.
- **Clients** (`rookery/oauth/client`): the loopback `http://localhost` client id for
  development, and `https://` client metadata documents, checked as the reference's
  `client-manager.ts` checks them. The fetch refuses non-https URLs and IP literals, resolves the
  host once, connects only to public addresses it checked (no DNS rebinding), reads at most
  64 KB and gives up after 5 seconds. Only public clients (`token_endpoint_auth_method: none`)
  are accepted; `private_key_jwt` is listed in the metadata, as the spec requires, but refused.
- **PAR and the authorize page** (`rookery/http/authorize`, `rookery/oauth/pages`): request URIs
  last 5 minutes and work once; a PKCE challenge cannot be reused for a day. A plain HTML page,
  no JavaScript: sign in with email or handle, or create an account, then a consent screen that
  says in words what the app may write. CSRF tokens bound to the browser, an `Origin` check,
  HttpOnly SameSite=Lax cookies (Secure on https), a strict CSP and `frame-ancestors 'none'`.
- **Tokens** (`rookery/oauth/store`): random opaque tokens, stored as SHA-256 hashes, bound to
  the DPoP key (`cnf.jkt`). Codes last 60 seconds, access tokens 15 minutes, a session two
  weeks (the spec's ceiling for public clients). A replayed code or refresh token ends the
  session, as in the reference's `token-manager.ts`. Revocation at `/oauth/revoke`; a password
  reset ends every app session.
- **DPoP** (`rookery/oauth/dpop`, `rookery/oauth/proofs`): ES256 proofs with `htm`, `htu`,
  `iat` within 3 minutes, `jti` used once (recorded through the writer), `ath` on resource
  requests, and nonces made from an HMAC of the minute, valid about 3 minutes, as in the
  reference's `dpop-nonce.ts`. The token endpoint answers 400 `use_dpop_nonce`; the resource
  server 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"`.
- **Scopes** (`rookery/http/caller`): record writes take rookery's own `Bearer` tokens or an
  app's DPoP token, and an app may write only collections and actions its `repo:` scopes grant
  (`putRecord` needs create and update, as in the reference PDS). `atproto` alone writes
  nothing. `getSession` takes DPoP tokens and leaves out the email address.
- **Rate limits** (`rookery/rate_limit`), counted in memory per client address and per account,
  429 `RateLimitExceeded` with `Retry-After`:

  | Action | Per address | Per account |
  |---|---|---|
  | Password sign-in (`createSession` and the authorize page) | 10 a minute, 100 an hour | 10 a minute, 50 an hour |
  | Account creation | 5 a minute, 20 an hour | 5 a minute, 20 an hour, per email |
  | Password reset request | 5 a minute, 20 an hour | 3 a minute, 10 an hour, per email |

  The client address is the connection's peer, or with `ROOKERY_TRUST_PROXY=true` the last
  `X-Forwarded-For` entry (the one Railway's proxy adds).
- Not done here: confidential clients (`private_key_jwt`), `account:`, `blob:`, `rpc:` and
  `identity:` scopes and permission sets (unknown scopes are dropped from the grant), and a page
  where a member sees and ends app sessions.

### 5. Vindor switches

In the Vindor repository: `docs/prd/own-network.md`.

## Rules

- **Public data only** in repositories. Email addresses and password hashes never leave the
  accounts table, and signing keys are sealed at rest.
- **Logs** may carry DIDs and handles, which are public. Never keys, tokens, passwords or
  email addresses.
- **The first real identity in the public PLC directory is permanent.** Tests and local runs
  use a stand-in PLC; the real one is used only once the owner says so.

## Not in this work

- Moving an account away to another server (`getRepo` in epic 3 is the first half).
- Images and files in records (blobs).
- Checking records against lexicons on write.
- Business entities (a DID per business, `T306`).
- Being crawled by an outside relay. Each commit event carries the blocks that commit
  added; the extra proof blocks a relay wants for deletions are not produced.
