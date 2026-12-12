//// TIDs: 13-character timestamps that sort in time order. A record key is
//// usually one, and so is the `rev` of every commit.
////
//// A TID is a 64-bit number: a zero bit, 53 bits of microseconds since 1970,
//// and a 10-bit clock id that keeps two writers apart.

import gleam/bit_array
import gleam/int
import gleam/result
import rookery/base32

pub fn from_parts(micros micros: Int, clock clock: Int) -> String {
  let micros = int.bitwise_and(micros, 9_007_199_254_740_991)
  let clock = int.bitwise_and(clock, 1023)
  // 65 bits, so the 64-bit number fills thirteen five-bit groups exactly.
  case
    <<0:size(2), micros:size(53), clock:size(10)>>
    |> encode_groups(<<>>)
    |> bit_array.to_string
  {
    Ok(text) -> text
    Error(Nil) -> ""
  }
}

fn encode_groups(bits: BitArray, out: BitArray) -> BitArray {
  case bits {
    <<index:size(5), rest:bits>> -> {
      // The sortable alphabet: 2 to 7, then a to z.
      let letter = case index < 6 {
        True -> 50 + index
        False -> 97 + index - 6
      }
      encode_groups(rest, <<out:bits, letter>>)
    }
    _ -> out
  }
}

/// The microseconds and clock id inside a TID.
///
/// Thirteen characters hold 65 bits, so the first one may only use four:
/// it is one of `234567abcdefghij`. That is the whole syntax rule.
pub fn parts(tid: String) -> Result(#(Int, Int), Nil) {
  let text = bit_array.from_string(tid)
  use <- guard(bit_array.byte_size(text) != 13)
  use bits <- result.try(decode_groups(text, <<>>))
  case bits {
    <<0:size(1), _top:size(1), micros:size(53), clock:size(10)>> ->
      Ok(#(micros, clock))
    _ -> Error(Nil)
  }
}

fn decode_groups(text: BitArray, out: BitArray) -> Result(BitArray, Nil) {
  case text {
    <<>> -> Ok(out)
    <<byte, rest:bytes>> -> {
      use index <- result.try(base32.index(base32.Sortable, byte))
      decode_groups(rest, <<out:bits, index:size(5)>>)
    }
    _ -> Error(Nil)
  }
}

pub fn is_valid(tid: String) -> Bool {
  result.is_ok(parts(tid))
}

/// A TID for `now` that is later than `previous`, even when the clock has
/// not moved or has gone backwards. A repository's revisions must only rise.
pub fn next(
  after previous: String,
  now micros: Int,
  clock clock: Int,
) -> String {
  let micros = case parts(previous) {
    Ok(#(last, _)) -> int.max(micros, last + 1)
    Error(Nil) -> micros
  }
  from_parts(micros, clock)
}

fn guard(when: Bool, otherwise: fn() -> Result(a, Nil)) -> Result(a, Nil) {
  case when {
    True -> Error(Nil)
    False -> otherwise()
  }
}
