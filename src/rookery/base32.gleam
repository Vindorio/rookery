//// Base32 without padding, in the two alphabets atproto uses.

import gleam/bit_array
import gleam/result

pub type Alphabet {
  /// RFC 4648 in lower case: CIDs and `did:plc` identifiers.
  Standard
  /// Sorts the same way as the number it encodes: TIDs.
  Sortable
}

pub fn encode(bytes: BitArray, alphabet: Alphabet) -> String {
  encode_loop(bytes, alphabet, <<>>)
  |> bit_array.to_string
  |> result.unwrap("")
}

fn encode_loop(bits: BitArray, alphabet: Alphabet, out: BitArray) -> BitArray {
  case bits {
    <<>> -> out
    <<index:size(5), rest:bits>> -> {
      let letter = letter(alphabet, index)
      encode_loop(rest, alphabet, <<out:bits, letter>>)
    }
    _ -> {
      // One to four bits are left: fill the group with zeros on the right.
      let fill = 5 - bit_array.bit_size(bits)
      case <<bits:bits, 0:size(fill)>> {
        <<index:size(5)>> -> {
          let letter = letter(alphabet, index)
          <<out:bits, letter>>
        }
        _ -> out
      }
    }
  }
}

/// Strict: every character is in the alphabet, and the bits left over after
/// the last whole byte are zero.
pub fn decode(text: String, alphabet: Alphabet) -> Result(BitArray, Nil) {
  use bits <- result.try(
    decode_loop(bit_array.from_string(text), alphabet, <<>>),
  )
  let whole = bit_array.bit_size(bits) / 8
  let extra = bit_array.bit_size(bits) % 8
  case bits {
    <<bytes:bytes-size(whole), tail:size(extra)>> if extra < 5 && tail == 0 ->
      Ok(bytes)
    _ -> Error(Nil)
  }
}

fn decode_loop(
  text: BitArray,
  alphabet: Alphabet,
  out: BitArray,
) -> Result(BitArray, Nil) {
  case text {
    <<>> -> Ok(out)
    <<byte, rest:bytes>> -> {
      use index <- result.try(index(alphabet, byte))
      decode_loop(rest, alphabet, <<out:bits, index:size(5)>>)
    }
    _ -> Error(Nil)
  }
}

/// The byte for a five-bit value. `a` is 97 and `2` is 50.
fn letter(alphabet: Alphabet, index: Int) -> Int {
  case alphabet {
    Standard if index < 26 -> 97 + index
    Standard -> 50 + index - 26
    Sortable if index < 6 -> 50 + index
    Sortable -> 97 + index - 6
  }
}

/// The five-bit value of one character of an encoded string.
pub fn index(alphabet: Alphabet, byte: Int) -> Result(Int, Nil) {
  let lower = byte >= 97 && byte <= 122
  let digit = byte >= 50 && byte <= 55
  case alphabet {
    Standard if lower -> Ok(byte - 97)
    Standard if digit -> Ok(byte - 50 + 26)
    Sortable if digit -> Ok(byte - 50)
    Sortable if lower -> Ok(byte - 97 + 6)
    _ -> Error(Nil)
  }
}
