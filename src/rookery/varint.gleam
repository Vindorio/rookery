//// Unsigned LEB128 numbers, as multiformats and CAR files use them.

import gleam/int

pub fn encode(number: Int) -> BitArray {
  case number < 128 {
    True -> <<number>>
    False -> {
      let low = int.bitwise_or(int.bitwise_and(number, 127), 128)
      <<low, encode(int.bitwise_shift_right(number, 7)):bits>>
    }
  }
}

/// Reads one number from the front, and gives back what follows it.
/// Nine bytes is the limit, as the multiformats spec says.
pub fn take(bytes: BitArray) -> Result(#(Int, BitArray), Nil) {
  take_loop(bytes, 0, 0)
}

fn take_loop(
  bytes: BitArray,
  shift: Int,
  number: Int,
) -> Result(#(Int, BitArray), Nil) {
  case bytes {
    _ if shift > 56 -> Error(Nil)
    <<0:size(1), low:size(7), rest:bytes>> ->
      Ok(#(number + int.bitwise_shift_left(low, shift), rest))
    <<1:size(1), low:size(7), rest:bytes>> ->
      take_loop(rest, shift + 7, number + int.bitwise_shift_left(low, shift))
    _ -> Error(Nil)
  }
}
