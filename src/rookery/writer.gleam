//// The one writer. Every write rookery makes, to repositories and to the
//// account tables alike, runs here.
////
//// SQLite lets one connection write at a time, and a connection shared by
//// many processes mixes their transactions: two writes at once fail with
//// "transaction within a transaction", and a read on that connection sees
//// rows another process has not committed yet. So one process owns the only
//// connection that writes and runs each piece of work in turn, in the order
//// it arrived. Request processes read on `ctx.db`, a second connection that
//// refuses writes; in WAL mode it only ever sees committed data.
////
////     writer.transaction(ctx.writer, fn(conn) {
////       use head <- result.try(repo.head(conn, did))
////       ...
////     })
////
//// Work that crashes is rolled back, and the crash is raised again in the
//// process that asked for it, as if it had happened there.

import gleam/erlang/process.{type Subject}
import sqlight.{type Connection}

pub opaque type Writer {
  Writer(jobs: Subject(Job))
}

type Job {
  Job(run: fn(Connection) -> Nil)
}

type Message {
  Run(Job)
  /// The process that started the writer is gone.
  OwnerDown
}

/// What a crash was: kept whole, so it can be raised again.
type Crash

/// How long a request waits for its turn and its work, in milliseconds.
const timeout = 60_000

/// Starts the writer on `conn`, which nothing else may use from now on. The
/// writer closes it and stops when the calling process ends.
pub fn start(conn: Connection) -> Writer {
  let owner = process.self()
  let ready = process.new_subject()
  process.spawn_unlinked(fn() {
    let jobs = process.new_subject()
    process.send(ready, jobs)
    let selector =
      process.new_selector()
      |> process.select_map(jobs, Run)
      |> process.select_specific_monitor(process.monitor(owner), fn(_) {
        OwnerDown
      })
    loop(conn, selector)
  })
  let assert Ok(jobs) = process.receive(ready, 5000)
  Writer(jobs:)
}

fn loop(conn: Connection, selector: process.Selector(Message)) -> Nil {
  case process.selector_receive_forever(selector) {
    Run(Job(run)) -> {
      run(conn)
      loop(conn, selector)
    }
    OwnerDown -> {
      let _ = sqlight.close(conn)
      Nil
    }
  }
}

/// Runs `work` on the writer's connection, after every write that asked
/// before it, and answers what it answers.
pub fn write(writer: Writer, work: fn(Connection) -> a) -> a {
  let outcome =
    process.call(writer.jobs, timeout, fn(reply) {
      Job(fn(conn) {
        let outcome = rescue(fn() { work(conn) })
        case outcome {
          Ok(_) -> Nil
          // Whatever the work began, it does not stay half done.
          Error(_) -> {
            let _ = sqlight.exec("rollback", conn)
            Nil
          }
        }
        process.send(reply, outcome)
      })
    })
  case outcome {
    Ok(value) -> value
    Error(crash) -> reraise(crash)
  }
}

/// `write` in one transaction: all of `work` when it answers `Ok`, none of
/// it when it answers `Error`.
pub fn transaction(
  writer: Writer,
  work: fn(Connection) -> Result(a, e),
) -> Result(a, e) {
  use conn <- write(writer)
  let assert Ok(_) = sqlight.exec("begin immediate", conn)
  case work(conn) {
    Ok(value) -> {
      let assert Ok(_) = sqlight.exec("commit", conn)
      Ok(value)
    }
    Error(error) -> {
      let _ = sqlight.exec("rollback", conn)
      Error(error)
    }
  }
}

@external(erlang, "rookery_writer_ffi", "rescue")
fn rescue(work: fn() -> a) -> Result(a, Crash)

@external(erlang, "rookery_writer_ffi", "reraise")
fn reraise(crash: Crash) -> a
