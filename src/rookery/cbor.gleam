//// DAG-CBOR: the one encoding atproto signs and hashes.
////
//// There is exactly one valid encoding of a value, so both directions are
//// strict. Encoding writes the shortest form and sorts map keys. Decoding
//// refuses anything else: a longer form, an unsorted or repeated key, a
//// float, an indefinite length, or a tag other than the one for links.

import gleam/bit_array
import gleam/bool
import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/order
import gleam/result
import rookery/cid.{type Cid}

pub type Value {
  Null
  Boolean(Bool)
  Integer(Int)
  Text(String)
  Bytes(BitArray)
  Array(List(Value))
  Map(Dict(String, Value))
  Link(Cid)
}

pub type EncodeError {
  /// CBOR holds integers from -2^64 to 2^64 - 1.
  IntegerOutOfRange(Int)
}

pub type DecodeError {
  UnexpectedEnd
  TrailingBytes(Int)
  /// A number or length written in more bytes than it needs.
  NotShortestForm
  IndefiniteLength
  /// A float, `undefined`, or a reserved byte. `byte` is the first byte of it.
  Unsupported(byte: Int)
  InvalidText
  KeyNotText
  /// Map keys out of order, or the same key twice.
  KeysNotSorted
  UnknownTag(Int)
  InvalidLink
  TooDeep
}

const max_integer = 18_446_744_073_709_551_615

const min_integer = -18_446_744_073_709_551_616

const max_depth = 128

/// A map from a list of fields.
pub fn object(fields: List(#(String, Value))) -> Value {
  Map(dict.from_list(fields))
}

pub fn encode(value: Value) -> Result(BitArray, EncodeError) {
  case value {
    Null -> Ok(<<0xF6>>)
    Boolean(False) -> Ok(<<0xF4>>)
    Boolean(True) -> Ok(<<0xF5>>)
    Integer(n) if n >= 0 && n <= max_integer -> Ok(head(0, n))
    Integer(n) if n < 0 && n >= min_integer -> Ok(head(1, -1 - n))
    Integer(n) -> Error(IntegerOutOfRange(n))
    Text(text) -> Ok(with_length(3, bit_array.from_string(text)))
    Bytes(bytes) -> Ok(with_length(2, bytes))
    Array(items) -> {
      use body <- result.map(encode_all(items, <<>>))
      <<head(4, list.length(items)):bits, body:bits>>
    }
    Map(fields) -> {
      let sorted =
        dict.to_list(fields)
        |> list.map(fn(field) { #(bit_array.from_string(field.0), field.1) })
        |> list.sort(fn(a, b) { compare_keys(a.0, b.0) })
      use body <- result.map(
        list.try_fold(sorted, <<>>, fn(out, field) {
          use item <- result.map(encode(field.1))
          <<out:bits, with_length(3, field.0):bits, item:bits>>
        }),
      )
      <<head(5, list.length(sorted)):bits, body:bits>>
    }
    Link(link) -> {
      let bytes = <<0, cid.to_bytes(link):bits>>
      Ok(<<0xD8, 42, with_length(2, bytes):bits>>)
    }
  }
}

fn encode_all(
  items: List(Value),
  out: BitArray,
) -> Result(BitArray, EncodeError) {
  case items {
    [] -> Ok(out)
    [item, ..rest] -> {
      use bytes <- result.try(encode(item))
      encode_all(rest, <<out:bits, bytes:bits>>)
    }
  }
}

/// Map keys sort by length first, then byte by byte.
fn compare_keys(a: BitArray, b: BitArray) -> order.Order {
  case int.compare(bit_array.byte_size(a), bit_array.byte_size(b)) {
    order.Eq -> bit_array.compare(a, b)
    other -> other
  }
}

fn with_length(major: Int, bytes: BitArray) -> BitArray {
  <<head(major, bit_array.byte_size(bytes)):bits, bytes:bits>>
}

/// The first byte of an item and its number, in the fewest bytes.
fn head(major: Int, n: Int) -> BitArray {
  case n {
    _ if n < 24 -> <<major:size(3), n:size(5)>>
    _ if n < 256 -> <<major:size(3), 24:size(5), n:size(8)>>
    _ if n < 65_536 -> <<major:size(3), 25:size(5), n:size(16)>>
    _ if n < 4_294_967_296 -> <<major:size(3), 26:size(5), n:size(32)>>
    _ -> <<major:size(3), 27:size(5), n:size(64)>>
  }
}

pub fn decode(bytes: BitArray) -> Result(Value, DecodeError) {
  use #(value, rest) <- result.try(item(bytes, 0))
  case bit_array.byte_size(rest) {
    0 -> Ok(value)
    extra -> Error(TrailingBytes(extra))
  }
}

fn item(
  bytes: BitArray,
  depth: Int,
) -> Result(#(Value, BitArray), DecodeError) {
  use <- bool.guard(depth > max_depth, Error(TooDeep))
  case bytes {
    <<0xF4, rest:bytes>> -> Ok(#(Boolean(False), rest))
    <<0xF5, rest:bytes>> -> Ok(#(Boolean(True), rest))
    <<0xF6, rest:bytes>> -> Ok(#(Null, rest))
    <<7:size(3), info:size(5), _:bytes>> -> Error(Unsupported(224 + info))
    <<major:size(3), info:size(5), rest:bytes>> -> {
      use #(n, rest) <- result.try(number(info, rest))
      case major {
        0 -> Ok(#(Integer(n), rest))
        1 -> Ok(#(Integer(-1 - n), rest))
        2 -> {
          use #(chunk, rest) <- result.map(take(rest, n))
          #(Bytes(chunk), rest)
        }
        3 -> {
          use #(chunk, rest) <- result.try(take(rest, n))
          case bit_array.to_string(chunk) {
            Ok(text) -> Ok(#(Text(text), rest))
            Error(Nil) -> Error(InvalidText)
          }
        }
        4 -> {
          use #(items, rest) <- result.map(array(rest, n, depth, []))
          #(Array(items), rest)
        }
        5 -> {
          use #(fields, rest) <- result.map(map(rest, n, depth, <<>>, []))
          #(Map(dict.from_list(fields)), rest)
        }
        _ -> link(n, rest, depth)
      }
    }
    _ -> Error(UnexpectedEnd)
  }
}

/// The number that follows the first byte, refused when it could be shorter.
fn number(info: Int, rest: BitArray) -> Result(#(Int, BitArray), DecodeError) {
  case info, rest {
    _, _ if info < 24 -> Ok(#(info, rest))
    24, <<n:size(8), rest:bytes>> -> shortest(n, 24, rest)
    25, <<n:size(16), rest:bytes>> -> shortest(n, 256, rest)
    26, <<n:size(32), rest:bytes>> -> shortest(n, 65_536, rest)
    27, <<n:size(64), rest:bytes>> -> shortest(n, 4_294_967_296, rest)
    31, _ -> Error(IndefiniteLength)
    28, _ | 29, _ | 30, _ -> Error(Unsupported(info))
    _, _ -> Error(UnexpectedEnd)
  }
}

fn shortest(
  n: Int,
  least: Int,
  rest: BitArray,
) -> Result(#(Int, BitArray), DecodeError) {
  case n >= least {
    True -> Ok(#(n, rest))
    False -> Error(NotShortestForm)
  }
}

fn take(bytes: BitArray, n: Int) -> Result(#(BitArray, BitArray), DecodeError) {
  case bytes {
    <<chunk:bytes-size(n), rest:bytes>> -> Ok(#(chunk, rest))
    _ -> Error(UnexpectedEnd)
  }
}

fn array(
  bytes: BitArray,
  left: Int,
  depth: Int,
  items: List(Value),
) -> Result(#(List(Value), BitArray), DecodeError) {
  case left {
    0 -> Ok(#(list.reverse(items), bytes))
    _ -> {
      use #(value, rest) <- result.try(item(bytes, depth + 1))
      array(rest, left - 1, depth, [value, ..items])
    }
  }
}

fn map(
  bytes: BitArray,
  left: Int,
  depth: Int,
  previous: BitArray,
  fields: List(#(String, Value)),
) -> Result(#(List(#(String, Value)), BitArray), DecodeError) {
  case left {
    0 -> Ok(#(fields, bytes))
    _ -> {
      use #(key, rest) <- result.try(item(bytes, depth + 1))
      use key <- result.try(case key {
        Text(key) -> Ok(key)
        _ -> Error(KeyNotText)
      })
      let key_bytes = bit_array.from_string(key)
      // The first key has nothing before it. An empty key can only be first.
      let in_order =
        fields == [] || compare_keys(previous, key_bytes) == order.Lt
      use <- bool.guard(!in_order, Error(KeysNotSorted))
      use #(value, rest) <- result.try(item(rest, depth + 1))
      map(rest, left - 1, depth, key_bytes, [#(key, value), ..fields])
    }
  }
}

/// Tag 42 is the only tag: a byte string holding a zero and then a CID.
fn link(
  tag: Int,
  bytes: BitArray,
  depth: Int,
) -> Result(#(Value, BitArray), DecodeError) {
  use <- bool.guard(tag != 42, Error(UnknownTag(tag)))
  use #(value, rest) <- result.try(item(bytes, depth + 1))
  case value {
    Bytes(<<0, body:bytes>>) ->
      case cid.from_bytes(body) {
        Ok(link) -> Ok(#(Link(link), rest))
        Error(Nil) -> Error(InvalidLink)
      }
    _ -> Error(InvalidLink)
  }
}
