//// DPoP proofs as the server checks them on every request that carries
//// one: `rookery/oauth/dpop`'s checks against this server's public URL and
//// nonces, and each `jti` recorded through the writer so a proof works
//// once.

import gleam/option.{type Option}
import gleam/result
import rookery/clock
import rookery/context.{type Context}
import rookery/oauth/dpop
import rookery/oauth/store
import rookery/writer

pub fn nonces(ctx: Context) -> dpop.Nonces {
  dpop.nonces(ctx.config.secret)
}

/// The nonce to hand out now, in a `DPoP-Nonce` header.
pub fn nonce(ctx: Context) -> String {
  dpop.nonce(nonces(ctx), now())
}

/// Checks a DPoP proof for a request to `path` on this server, and records
/// its `jti`: a proof seen before is refused. `access_token` is the token
/// of a resource request.
pub fn check(
  ctx: Context,
  header: String,
  method method: String,
  path path: String,
  access_token access_token: Option(String),
) -> Result(dpop.Proof, dpop.Problem) {
  let now = now()
  use proof <- result.try(dpop.check(
    header,
    method:,
    url: ctx.config.public_url <> path,
    access_token:,
    nonces: nonces(ctx),
    now:,
  ))
  // A jti is remembered for as long as its proof could be accepted.
  let until = proof.iat + dpop.max_age + 1
  case
    writer.write(ctx.writer, fn(conn) {
      store.use_jti(conn, proof.jti, until, now)
    })
  {
    Ok(Nil) -> Ok(proof)
    Error(Nil) -> Error(dpop.Invalid("DPoP proof replayed"))
  }
}

fn now() -> Int {
  clock.now_micros() / 1_000_000
}
