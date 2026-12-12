//// A small repeatable random source for tests: the same seed gives the same
//// run, so a failure can be run again.

import gleam/int

pub type Random {
  Random(state: Int)
}

pub fn seed(seed: Int) -> Random {
  Random(int.bitwise_and(seed * 2_654_435_761 + 1, 0xFFFFFFFFFFFF))
}

/// A number from 0 up to, not including, `below`.
pub fn next(random: Random, below: Int) -> #(Int, Random) {
  let state =
    int.bitwise_and(random.state * 25_214_903_917 + 11, 0xFFFFFFFFFFFF)
  #(int.bitwise_shift_right(state, 16) % below, Random(state))
}
