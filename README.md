# rookery

An AT Protocol personal data server (PDS) written in Gleam. It holds accounts and
their signed repositories, and lets apps sign people in.

It is built for [Vindor](https://vindor.io), which uses it as its own network: a
business creates its account on rookery, and its records live in a repository it
owns and can take elsewhere.

**Status: early.** The server runs (`gleam run`, port 2583) with accounts, record reads, sync and both event streams. Record writes and sign-in for apps are next. The plan and what is done are in
[`docs/prd/pds.md`](docs/prd/pds.md).

| Part | State |
|---|---|
| Signed repositories (DAG-CBOR, CIDs, the MST, commits, CAR export) | built and tested |
| Accounts and identity (`did:plc`, handles, email and password, sessions) | built and tested |
| Record and sync endpoints, event streams | reads, sync, `subscribeRepos` and a Jetstream-shaped stream built and tested; writes next |
| Sign-in for apps (OAuth with PAR, PKCE and DPoP) | planned |

## Development

```sh
gleam test   # 101 tests, about a minute and a half: one of them makes 1,000 random commits
```

Erlang/OTP 27 or newer. Signing and hashing use Erlang's `crypto`; the one native
dependency is SQLite, through `sqlight`.

## Licence

Apache-2.0. See `LICENSE`.
