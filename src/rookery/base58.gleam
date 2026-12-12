//// Base58 in the Bitcoin alphabet, as `did:key` uses it.

import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/list
import gleam/result
import gleam/string

const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

pub fn encode(bytes: BitArray) -> String {
  let #(zeros, rest) = leading_zeros(bytes, 0)
  let bits = bit_array.bit_size(rest)
  let number = case rest {
    <<number:size(bits)>> -> number
    _ -> 0
  }
  string.repeat("1", zeros) <> digits(number, "")
}

fn leading_zeros(bytes: BitArray, count: Int) -> #(Int, BitArray) {
  case bytes {
    <<0, rest:bytes>> -> leading_zeros(rest, count + 1)
    _ -> #(count, bytes)
  }
}

fn digits(number: Int, out: String) -> String {
  case number {
    0 -> out
    _ -> digits(number / 58, string.slice(alphabet, number % 58, 1) <> out)
  }
}

pub fn decode(text: String) -> Result(BitArray, Nil) {
  let values = values()
  let #(ones, rest) = leading_ones(string.to_graphemes(text), 0)
  use number <- result.try(
    list.try_fold(rest, 0, fn(number, letter) {
      use value <- result.map(dict.get(values, letter))
      number * 58 + value
    }),
  )
  Ok(<<0:size({ ones * 8 }), bytes_of(number, <<>>):bits>>)
}

fn leading_ones(letters: List(String), count: Int) -> #(Int, List(String)) {
  case letters {
    ["1", ..rest] -> leading_ones(rest, count + 1)
    _ -> #(count, letters)
  }
}

fn bytes_of(number: Int, out: BitArray) -> BitArray {
  case number {
    0 -> out
    _ -> {
      let byte = number % 256
      bytes_of(number / 256, <<byte, out:bits>>)
    }
  }
}

fn values() -> Dict(String, Int) {
  string.to_graphemes(alphabet)
  |> list.index_map(fn(letter, index) { #(letter, index) })
  |> dict.from_list
}
