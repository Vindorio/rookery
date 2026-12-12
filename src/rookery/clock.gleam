//// The system clock. Code that needs the time takes it as an argument, so
//// tests can choose it; this is where a running server reads it.

/// Microseconds since 1970.
@external(erlang, "rookery_ffi", "now_micros")
pub fn now_micros() -> Int
