//// Repositories on disk. One SQLite file holds every account's repository:
//// its records, the blocks they and the tree are made of, and its head.
////
//// A write is a batch of creates, updates and deletes. Each batch makes
//// exactly one signed commit, and either all of it happens or none of it.
//// The store keeps the current state only: blocks that the new commit no
//// longer reaches are removed in the same transaction.
////
//// Each commit also appends its event to the event log (`rookery/events`)
//// in that transaction, so the streams see every commit exactly once.
////
//// `create` and `apply` may run inside a larger transaction, such as the
//// writer's (`rookery/writer`): then they are all or nothing within it.

import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/set
import rookery/car
import rookery/cbor
import rookery/cid.{type Cid}
import rookery/commit
import rookery/events
import rookery/keys
import rookery/mst
import rookery/tid
import sqlight.{type Connection}

pub type Write {
  /// A new record. Refused when the path is taken.
  Create(collection: String, rkey: String, record: cbor.Value)
  /// A new value for a record that exists.
  Update(collection: String, rkey: String, record: cbor.Value)
  Delete(collection: String, rkey: String)
}

pub type Error {
  NoSuchRepo(did: String)
  RepoExists(did: String)
  RecordExists(path: String)
  NoSuchRecord(path: String)
  InvalidPath(path: String)
  Encoding(cbor.EncodeError)
  Database(sqlight.Error)
  /// The file holds something this code did not write.
  Corrupt(String)
}

pub type Head {
  Head(did: String, commit: Cid, rev: String, data: Cid)
}

pub type Applied {
  /// `blocks` are the blocks this commit added: the commit first, then new
  /// tree nodes, then new records.
  Applied(head: Head, blocks: List(#(Cid, BitArray)))
}

const schema =
  "
create table if not exists repos (
  did text primary key,
  head text not null,
  rev text not null,
  data text not null
) strict;

create table if not exists records (
  did text not null,
  collection text not null,
  rkey text not null,
  cid text not null,
  primary key (did, collection, rkey)
) strict, without rowid;

create index if not exists records_by_cid on records (did, cid);
create index if not exists records_by_collection on records (collection, did);

create table if not exists blocks (
  did text not null,
  cid text not null,
  bytes blob not null,
  primary key (did, cid)
) strict, without rowid;
"

/// Opens the file, making it and its tables when they are not there.
/// `:memory:` gives a store that lasts as long as the connection.
pub fn open(path: String) -> Result(Connection, Error) {
  use conn <- result.try(sqlight.open(path) |> result.map_error(Database))
  use _ <- result.try(exec(
    conn,
    "pragma journal_mode = wal; pragma busy_timeout = 5000;",
  ))
  use _ <- result.try(exec(conn, schema))
  use _ <- result.map(exec(conn, events.schema))
  conn
}

/// Opens a connection that only reads, for request processes: it refuses
/// any write, and sees only what the writer has committed. `open` the file
/// first, so the tables and WAL mode are there.
pub fn open_reader(path: String) -> Result(Connection, Error) {
  use conn <- result.try(sqlight.open(path) |> result.map_error(Database))
  use _ <- result.map(exec(
    conn,
    "pragma busy_timeout = 5000; pragma query_only = true;",
  ))
  conn
}

/// Makes an empty repository for `did`, with its first commit.
pub fn create(
  conn: Connection,
  did did: String,
  key key: keys.PrivateKey,
  now micros: Int,
) -> Result(Applied, Error) {
  use <- transaction(conn)
  use existing <- result.try(find_head(conn, did))
  use _ <- result.try(case existing {
    [] -> Ok(Nil)
    _ -> Error(RepoExists(did))
  })
  use tree <- result.try(build(dict.new()))
  let rev = tid.from_parts(micros:, clock: 0)
  use signed <- result.try(
    commit.sign(did:, rev:, data: tree.root, key:) |> result.map_error(Encoding),
  )
  let blocks = [#(signed.cid, signed.block), ..tree.blocks]
  use _ <- result.try(put_blocks(conn, did, blocks))
  use _ <- result.try(
    run(conn, "insert into repos (did, head, rev, data) values (?, ?, ?, ?)", [
      sqlight.text(did),
      sqlight.text(cid.to_string(signed.cid)),
      sqlight.text(rev),
      sqlight.text(cid.to_string(tree.root)),
    ]),
  )
  let applied =
    Applied(Head(did:, commit: signed.cid, rev:, data: tree.root), blocks)
  use _ <- result.map(log(conn, applied, None, [], micros))
  applied
}

/// Applies a batch of writes as one commit.
pub fn apply(
  conn: Connection,
  did did: String,
  key key: keys.PrivateKey,
  writes writes: List(Write),
  now micros: Int,
) -> Result(Applied, Error) {
  use <- transaction(conn)
  use before <- result.try(head(conn, did))
  use old <- result.try(index(conn, did))
  use #(new, added) <- result.try(
    list.try_fold(writes, #(old, []), fn(state, write) {
      apply_one(state.0, state.1, write)
    }),
  )
  use old_tree <- result.try(build(old))
  use new_tree <- result.try(build(new))
  let rev = tid.next(after: before.rev, now: micros, clock: 0)
  use signed <- result.try(
    commit.sign(did:, rev:, data: new_tree.root, key:)
    |> result.map_error(Encoding),
  )

  // What the commit adds.
  let old_nodes = set.from_list(list.map(old_tree.blocks, fn(b) { b.0 }))
  let new_nodes =
    list.filter(new_tree.blocks, fn(b) { !set.contains(old_nodes, b.0) })
  // A record written and then replaced or deleted in the same batch is in
  // `added` and in no path: it is not stored.
  let still_used = set.from_list(dict.values(new))
  let added =
    list.reverse(added)
    |> list.filter(fn(block) { set.contains(still_used, block.0) })
    |> list.unique
  let blocks = list.flatten([[#(signed.cid, signed.block)], new_nodes, added])
  use _ <- result.try(put_blocks(conn, did, blocks))
  use _ <- result.try(
    list.try_each(writes, fn(write) { store_write(conn, did, new, write) }),
  )

  // What it no longer reaches: the old commit, tree nodes that are gone,
  // and the old value of each changed record unless another path has it.
  let kept_nodes = set.from_list(list.map(new_tree.blocks, fn(b) { b.0 }))
  let gone_nodes =
    list.filter(old_tree.blocks, fn(b) { !set.contains(kept_nodes, b.0) })
    |> list.map(fn(b) { b.0 })
  let gone_records =
    dict.to_list(old)
    |> list.filter(fn(entry) {
      dict.get(new, entry.0) != Ok(entry.1)
      && !set.contains(still_used, entry.1)
    })
    |> list.map(fn(entry) { entry.1 })
  use _ <- result.try(
    list.try_each(
      [before.commit, ..list.append(gone_nodes, gone_records)],
      fn(gone) {
        run(conn, "delete from blocks where did = ? and cid = ?", [
          sqlight.text(did),
          sqlight.text(cid.to_string(gone)),
        ])
      },
    ),
  )
  use _ <- result.try(
    run(conn, "update repos set head = ?, rev = ?, data = ? where did = ?", [
      sqlight.text(cid.to_string(signed.cid)),
      sqlight.text(rev),
      sqlight.text(cid.to_string(new_tree.root)),
      sqlight.text(did),
    ]),
  )
  let applied =
    Applied(Head(did:, commit: signed.cid, rev:, data: new_tree.root), blocks)
  use _ <- result.map(log(
    conn,
    applied,
    Some(before),
    operations(writes, old, new),
    micros,
  ))
  applied
}

/// Appends the commit's event to the log.
fn log(
  conn: Connection,
  applied: Applied,
  before: Option(Head),
  ops: List(events.Op),
  micros: Int,
) -> Result(Nil, Error) {
  use blocks <- result.try(
    car.encode(root: applied.head.commit, blocks: applied.blocks)
    |> result.map_error(Encoding),
  )
  let body =
    events.Commit(
      commit: applied.head.commit,
      rev: applied.head.rev,
      since: option.map(before, fn(head) { head.rev }),
      ops:,
      blocks:,
      prev_data: option.map(before, fn(head) { head.data }),
    )
  events.append(conn, did: applied.head.did, body:, now: micros)
  |> result.map_error(Database)
  |> result.replace(Nil)
}

/// What a batch did to each path it touched, in the order it first touched
/// them. A path created and deleted in the same batch did nothing.
fn operations(
  writes: List(Write),
  old: Dict(String, Cid),
  new: Dict(String, Cid),
) -> List(events.Op) {
  writes
  |> list.map(fn(write) { write.collection <> "/" <> write.rkey })
  |> list.unique
  |> list.filter_map(fn(path) {
    case dict.get(old, path), dict.get(new, path) {
      Error(Nil), Ok(now) ->
        Ok(events.Op(events.Create, path, cid: Some(now), prev: None))
      Ok(was), Ok(now) ->
        Ok(events.Op(events.Update, path, cid: Some(now), prev: Some(was)))
      Ok(was), Error(Nil) ->
        Ok(events.Op(events.Delete, path, cid: None, prev: Some(was)))
      Error(Nil), Error(Nil) -> Error(Nil)
    }
  })
}

/// One write against the index in memory. Gives the new index and the
/// record blocks added so far, newest first.
fn apply_one(
  index: Dict(String, Cid),
  added: List(#(Cid, BitArray)),
  write: Write,
) -> Result(#(Dict(String, Cid), List(#(Cid, BitArray))), Error) {
  let path = write.collection <> "/" <> write.rkey
  use _ <- result.try(case mst.is_valid_path(path) {
    True -> Ok(Nil)
    False -> Error(InvalidPath(path))
  })
  let exists = dict.has_key(index, path)
  case write {
    Create(..) if exists -> Error(RecordExists(path))
    Update(..) if !exists -> Error(NoSuchRecord(path))
    Delete(..) if !exists -> Error(NoSuchRecord(path))
    Create(record:, ..) | Update(record:, ..) -> {
      use block <- result.map(cbor.encode(record) |> result.map_error(Encoding))
      let link = cid.of_cbor(block)
      #(dict.insert(index, path, link), [#(link, block), ..added])
    }
    Delete(..) -> Ok(#(dict.delete(index, path), added))
  }
}

/// Brings one path's row in line with the final index. A path written twice
/// in a batch is stored with its last value both times.
fn store_write(
  conn: Connection,
  did: String,
  index: Dict(String, Cid),
  write: Write,
) -> Result(Nil, Error) {
  case dict.get(index, write.collection <> "/" <> write.rkey) {
    Ok(link) ->
      run(
        conn,
        "insert into records (did, collection, rkey, cid) values (?, ?, ?, ?)
         on conflict (did, collection, rkey) do update set cid = excluded.cid",
        [
          sqlight.text(did),
          sqlight.text(write.collection),
          sqlight.text(write.rkey),
          sqlight.text(cid.to_string(link)),
        ],
      )
    Error(Nil) ->
      run(
        conn,
        "delete from records where did = ? and collection = ? and rkey = ?",
        [
          sqlight.text(did),
          sqlight.text(write.collection),
          sqlight.text(write.rkey),
        ],
      )
  }
}

/// The current commit of a repository.
pub fn head(conn: Connection, did: String) -> Result(Head, Error) {
  use rows <- result.try(find_head(conn, did))
  case rows {
    [head, ..] -> Ok(head)
    [] -> Error(NoSuchRepo(did))
  }
}

fn find_head(conn: Connection, did: String) -> Result(List(Head), Error) {
  use rows <- result.try(
    sqlight.query(
      "select head, rev, data from repos where did = ?",
      on: conn,
      with: [sqlight.text(did)],
      expecting: {
        use head <- decode.field(0, decode.string)
        use rev <- decode.field(1, decode.string)
        use data <- decode.field(2, decode.string)
        decode.success(#(head, rev, data))
      },
    )
    |> result.map_error(Database),
  )
  list.try_map(rows, fn(row) {
    use commit <- result.try(parse(row.0))
    use data <- result.map(parse(row.2))
    Head(did:, commit:, rev: row.1, data:)
  })
}

/// One record: its CID and its value.
pub fn record(
  conn: Connection,
  did did: String,
  collection collection: String,
  rkey rkey: String,
) -> Result(#(Cid, cbor.Value), Error) {
  use rows <- result.try(
    sqlight.query(
      "select b.cid, b.bytes from records r
       join blocks b on b.did = r.did and b.cid = r.cid
       where r.did = ? and r.collection = ? and r.rkey = ?",
      on: conn,
      with: [sqlight.text(did), sqlight.text(collection), sqlight.text(rkey)],
      expecting: block_row(),
    )
    |> result.map_error(Database),
  )
  case rows {
    [#(link, bytes), ..] -> {
      use link <- result.try(parse(link))
      case cbor.decode(bytes) {
        Ok(value) -> Ok(#(link, value))
        Error(_) -> Error(Corrupt("record " <> cid.to_string(link)))
      }
    }
    [] -> Error(NoSuchRecord(collection <> "/" <> rkey))
  }
}

/// A page of a collection's records: key, CID and value. Newest key first,
/// or oldest first with `reverse`. `after` is the last key of the page
/// before.
pub fn records(
  conn: Connection,
  did did: String,
  collection collection: String,
  limit limit: Int,
  after after: Option(String),
  reverse reverse: Bool,
) -> Result(List(#(String, Cid, cbor.Value)), Error) {
  let #(compare, order) = case reverse {
    True -> #(">", "asc")
    False -> #("<", "desc")
  }
  let #(cursor, values) = case after {
    Some(rkey) -> #(" and r.rkey " <> compare <> " ?", [sqlight.text(rkey)])
    None -> #("", [])
  }
  use rows <- result.try(
    sqlight.query("select r.rkey, b.cid, b.bytes from records r
       join blocks b on b.did = r.did and b.cid = r.cid
       where r.did = ? and r.collection = ?" <> cursor <> " order by r.rkey " <> order <> " limit ?", on: conn, with: list.flatten(
      [
        [sqlight.text(did), sqlight.text(collection)],
        values,
        [sqlight.int(limit)],
      ],
    ), expecting: {
      use rkey <- decode.field(0, decode.string)
      use link <- decode.field(1, decode.string)
      use bytes <- decode.field(2, decode.bit_array)
      decode.success(#(rkey, link, bytes))
    })
    |> result.map_error(Database),
  )
  list.try_map(rows, fn(row) {
    let #(rkey, link, bytes) = row
    use link <- result.try(parse(link))
    case cbor.decode(bytes) {
      Ok(value) -> Ok(#(rkey, link, value))
      Error(_) -> Error(Corrupt("record " <> cid.to_string(link)))
    }
  })
}

/// A page of every repository's head, in DID order. `after` is the last DID
/// of the page before.
pub fn heads(
  conn: Connection,
  limit limit: Int,
  after after: Option(String),
) -> Result(List(Head), Error) {
  use rows <- result.try(
    sqlight.query(
      "select did, head, rev, data from repos where did > ?
       order by did limit ?",
      on: conn,
      with: [sqlight.text(option.unwrap(after, "")), sqlight.int(limit)],
      expecting: {
        use did <- decode.field(0, decode.string)
        use head <- decode.field(1, decode.string)
        use rev <- decode.field(2, decode.string)
        use data <- decode.field(3, decode.string)
        decode.success(#(did, head, rev, data))
      },
    )
    |> result.map_error(Database),
  )
  list.try_map(rows, fn(row) {
    use commit <- result.try(parse(row.1))
    use data <- result.map(parse(row.3))
    Head(did: row.0, commit:, rev: row.2, data:)
  })
}

/// A page of the DIDs whose repositories hold at least one record in
/// `collection`, in DID order.
pub fn dids_with(
  conn: Connection,
  collection collection: String,
  limit limit: Int,
  after after: Option(String),
) -> Result(List(String), Error) {
  sqlight.query(
    "select distinct did from records where collection = ? and did > ?
     order by did limit ?",
    on: conn,
    with: [
      sqlight.text(collection),
      sqlight.text(option.unwrap(after, "")),
      sqlight.int(limit),
    ],
    expecting: decode.at([0], decode.string),
  )
  |> result.map_error(Database)
}

/// The whole repository as a CAR file: the commit, the tree, every record.
pub fn export(conn: Connection, did: String) -> Result(BitArray, Error) {
  use head <- result.try(head(conn, did))
  use stored <- result.try(
    sqlight.query(
      "select cid, bytes from blocks where did = ?",
      on: conn,
      with: [sqlight.text(did)],
      expecting: block_row(),
    )
    |> result.map_error(Database),
  )
  let stored = dict.from_list(stored)
  use index <- result.try(index(conn, did))
  use tree <- result.try(build(index))
  let wanted =
    [head.commit, ..list.map(tree.blocks, fn(b) { b.0 })]
    |> list.append(list.unique(dict.values(index)))
  use blocks <- result.try(
    list.try_map(wanted, fn(link) {
      case dict.get(stored, cid.to_string(link)) {
        Ok(bytes) -> Ok(#(link, bytes))
        Error(Nil) -> Error(Corrupt("missing block " <> cid.to_string(link)))
      }
    }),
  )
  car.encode(root: head.commit, blocks:) |> result.map_error(Encoding)
}

/// The collections a repository holds at least one record in, in order.
pub fn collections(
  conn: Connection,
  did: String,
) -> Result(List(String), Error) {
  sqlight.query(
    "select distinct collection from records where did = ? order by collection",
    on: conn,
    with: [sqlight.text(did)],
    expecting: decode.at([0], decode.string),
  )
  |> result.map_error(Database)
}

/// How many blocks the store holds for a repository.
pub fn block_count(conn: Connection, did: String) -> Result(Int, Error) {
  sqlight.query(
    "select count(*) from blocks where did = ?",
    on: conn,
    with: [sqlight.text(did)],
    expecting: decode.at([0], decode.int),
  )
  |> result.map_error(Database)
  |> result.map(fn(rows) { result.unwrap(list.first(rows), 0) })
}

/// Every record of a repository: path to CID.
fn index(conn: Connection, did: String) -> Result(Dict(String, Cid), Error) {
  use rows <- result.try(
    sqlight.query(
      "select collection, rkey, cid from records where did = ?",
      on: conn,
      with: [sqlight.text(did)],
      expecting: {
        use collection <- decode.field(0, decode.string)
        use rkey <- decode.field(1, decode.string)
        use link <- decode.field(2, decode.string)
        decode.success(#(collection <> "/" <> rkey, link))
      },
    )
    |> result.map_error(Database),
  )
  use entries <- result.map(
    list.try_map(rows, fn(row) {
      use link <- result.map(parse(row.1))
      #(row.0, link)
    }),
  )
  dict.from_list(entries)
}

fn build(index: Dict(String, Cid)) -> Result(mst.Tree, Error) {
  mst.build(dict.to_list(index))
  |> result.map_error(fn(error) {
    case error {
      mst.InvalidPath(path) -> InvalidPath(path)
      mst.DuplicatePath(path) -> Corrupt("two records at " <> path)
      mst.Encoding(error) -> Encoding(error)
    }
  })
}

fn put_blocks(
  conn: Connection,
  did: String,
  blocks: List(#(Cid, BitArray)),
) -> Result(Nil, Error) {
  list.try_each(blocks, fn(block) {
    run(
      conn,
      "insert or ignore into blocks (did, cid, bytes) values (?, ?, ?)",
      [
        sqlight.text(did),
        sqlight.text(cid.to_string(block.0)),
        sqlight.blob(block.1),
      ],
    )
  })
}

fn block_row() -> decode.Decoder(#(String, BitArray)) {
  use link <- decode.field(0, decode.string)
  use bytes <- decode.field(1, decode.bit_array)
  decode.success(#(link, bytes))
}

fn parse(text: String) -> Result(Cid, Error) {
  cid.parse(text) |> result.replace_error(Corrupt("not a CID: " <> text))
}

fn run(
  conn: Connection,
  sql: String,
  values: List(sqlight.Value),
) -> Result(Nil, Error) {
  sqlight.query(sql, on: conn, with: values, expecting: decode.success(Nil))
  |> result.map(fn(_) { Nil })
  |> result.map_error(Database)
}

fn exec(conn: Connection, sql: String) -> Result(Nil, Error) {
  sqlight.exec(sql, conn) |> result.map_error(Database)
}

/// All of `work` or none of it. A savepoint, so it also works inside a
/// transaction that is already open; outside one it starts its own.
fn transaction(
  conn: Connection,
  work: fn() -> Result(a, Error),
) -> Result(a, Error) {
  use _ <- result.try(exec(conn, "savepoint repo_write"))
  case work() {
    Ok(value) -> {
      use _ <- result.map(exec(conn, "release repo_write"))
      value
    }
    Error(error) -> {
      let _ = sqlight.exec("rollback to repo_write; release repo_write", conn)
      Error(error)
    }
  }
}
