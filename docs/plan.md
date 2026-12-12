> **Superseded on 2026-12-12 by `docs/prd/pds.md`:** rookery is now a full account server with
> logins, not an entity-only server. Kept as history.

> Recovered on 2026-12-05 from the herdr-splash orchestrator chat of 2026-12-03/04, where it was
> approved on 2026-12-04 but never carried out. The plan file it lived in was later overwritten.
> It plans the vindor-atproto side (a Statusphere-style tutorial that treats rookery as a
> dependency); rookery's own docs were to follow once its code starts.

# Entities tutorial for vindor-atproto (Statusphere-style, docs only)

## Context
Charles wants the entity design written up the way atproto's Statusphere tutorial
(https://atproto.com/guides/statusphere-tutorial) is written, as the outline for his
vindor-atproto post. The first plan put it in a new `rookery` repo and used Tap for sync. He
asked to revise it so the doc lives in, and fits, **vindor-atproto**.

Review of the first plan, and what changes:
- **Right:** it follows Statusphere's parts, labels code as **real** or **planned**, and
  includes hooks for the post.
- **Wrong home:** Statusphere is an *app* tutorial. In this design vindor-atproto is the app,
  and rookery (the Gleam PDS, its own repo, decided 2026-12-03) is a dependency, the way
  Statusphere uses someone's PDS. So the tutorial lives in vindor-atproto and treats rookery as
  a black box with a small API. rookery's own docs come later, when its code starts.
- **Tap doesn't fit vindor:**
  - vindor already syncs records its own way. Jetstream feeds `ingest/jetstream_live.gleam`,
    which writes the Kafka topic `at.record.v1`. Folds (`store.gleam`, `views/teaming_board.gleam`)
    then turn it into Postgres.
  - Adding Tap would be a second sync path, against "Kafka and one database".
  - Bluesky's Jetstream won't see rookery, because the relay doesn't crawl it.
  - The revision: rookery serves a **Jetstream-shaped JSON stream** next to the standard
    `subscribeRepos`. vindor reads it with the decoder it already has
    (`src/vindor/jetstream.gleam`), into the same topic, through the same folds. No CBOR in
    vindor, no new decoder.
- **Use what exists:** `log.gleam` already defines an unused topic `gov.entity.v1`. It's the
  natural log for SAM.gov entity records that feed `entity ensure`.

## 1. Write `docs/entities-tutorial.md` in `~/github/vindor/atproto`
Same titles and pacing as Statusphere. The intro says:
- **What you'll build:** every business Vindor sees becomes an entity (a `did:plc` on rookery).
  A registry records its public award history. Members point at entities.
- **What it needs:** the repo's `mise.toml` toolchain, `docker compose` (Kafka, Postgres),
  rookery running locally, and optionally `VINDOR_SAM_KEY`.
- **How to read it:** a legend for **real** vs **planned** blocks.

Parts:
- **Part 1: Lexicons.**
  - New files under `lexicons/io/vindor/`: `entity/profile.json`, `registry/entity.json`,
    `registry/award.json` (no amounts), `registry/summary.json`.
  - A `company` (DID) field added to `teaming/profile.json`.
  - Full JSON in the style of the existing lexicons.
- **Part 2: Database.**
  - New tables in `src/vindor/db.gleam`'s migration list: `entities (uei, did, state,
    created_at)`, plus the registry view tables.
  - Written as the SQL strings `db.gleam` already uses.
- **Part 3: Creating entities.** `gleam run -- entity ensure <uei>`, a new branch in
  `src/vindor.gleam`'s `main`, next to `ingest …`.
  1. Check the UEI (`uei_did/uei.parse`, real).
  2. Look it up in SAM.gov (`uei_did/sam.entity`, real), and append the raw record to
     `gov.entity.v1`.
  3. Ask rookery to create the entity: `POST /xrpc/io.rookery.createEntity` with an admin
     token. It returns the DID (planned).
  4. Write the profile through rookery's `com.atproto.repo.putRecord` (planned).
  5. Write the registry records from the existing award views (planned).
- **Part 4: Real-time sync.**
  - rookery streams commits as Jetstream-shaped JSON.
  - A new loop `ingest/rookery_live.gleam`, a copy of `jetstream_live.gleam` pointed at
    rookery, appends them to `at.record.v1`.
  - `jetstream.collections` gains `io.vindor.entity.*` and `io.vindor.registry.*`.
  - A new fold in `store.gleam` / `views/` fills the tables.
  - A sidebar explains how this matches Statusphere's Tap step, and why vindor doesn't need Tap.
- **Part 5: Showing entities.** The `/company/<uei>` page in `src/vindor/api/pages.gleam` and
  `io.vindor.gov.getCompany`. They show the entity profile, the registry history ("no federal
  award yet" included), members who point at it, and the claimed or unclaimed state. The
  existing track-record numbers come from `companies.profile`.
- **Part 6: Claiming (past where Statusphere stops).**
  - `uei_did.check` (real).
  - rookery adds the business's rotation key (planned).
  - Account migration to the business's PDS (planned).
  - The roster record (planned).
- **Conclusion:**
  - a "built vs planned" table;
  - the PRD's open questions, plus "how Jetstream-shaped is rookery's stream";
  - links to Statusphere, `docs/prd/entities.md`, `~/github/uei_did`, and the scream post.
- **Appendix "For the post":** 5 hooks.
  - 2,601 partner-seeking conversations from the scream data: a network problem.
  - Businesses exist before anyone signs up.
  - Accounts are for people, entities are for businesses.
  - "No award yet" is a real answer.
  - Claiming keeps the DID.

Style: plain, short sentences, one fact per line, matching the repo's docs and the gudetimes.com
voice. Real code references must exist; planned blocks say "planned" in a comment on their first
line.

## 2. Line up the other docs
- **`docs/prd/entities.md`:**
  - name rookery under "Decided" (own repo `~/github/rookery`, not created yet);
  - replace "Vindor's own consumer reads `subscribeRepos`" with the Jetstream-shaped stream
    plus `rookery_live`;
  - mention `gov.entity.v1`;
  - link to the tutorial.
- **`docs/roadmap.md`:** add the tutorial link to the T306 row.
- **README layout table:** one row for `docs/entities-tutorial.md`.

## 3. Board and memory
- **T306:**
  - add the step "Tutorial: docs/entities-tutorial.md (outline for the post)" and tick it once
    written;
  - rename step `2` to "rookery (Gleam PDS, own repo): signed repo, read endpoints,
    Jetstream-shaped stream".
- **T170's post step:** note that it builds on the tutorial.
- **Memory `vindor-entities.md`:** add the name rookery, the tutorial path, and the
  Jetstream-shaped sync decision.

## Verification
- `grep` confirms every "real" reference:
  - `uei_did`: `parse`, `entity`, `check`;
  - `src/vindor/ingest/jetstream_live.gleam`, `jetstream.collections`, `log.entity_topic`;
  - `db.gleam`, `api/pages.gleam`, `companies.gleam`.
- Every planned block is marked.
- Links resolve: `docs/prd/entities.md`, `lexicons/io/vindor/teaming/profile.json`.
- No code changes in `src/`, and no commits.
