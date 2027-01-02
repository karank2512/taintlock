//! Reading JSON-RPC lines from an MCP client or server, and deciding what a line is.

use std::cell::Cell;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use crate::lockfile::canonical_json_string;

/// One step of reading lines from a peer.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Line {
    /// A complete line, without its line ending.
    Text(String),
    Eof,
    /// The line is longer than the limit. Its content is not kept.
    TooLong,
    NotUtf8,
}

/// Splits input into lines like `AsyncBufReadExt::lines`, but holds at most `limit` bytes of a
/// line and one more, which may be the `\r` of its ending. It does not reserve more than that.
pub(super) struct BoundedLines<R> {
    reader: R,
    buf: Vec<u8>,
    limit: usize,
    /// Read an oversized line to its end before reporting it, so that the next line can be read.
    discard_oversized: bool,
    skipping: bool,
}

impl<R: AsyncBufRead + Unpin> BoundedLines<R> {
    /// Without `discard_oversized`, an oversized line is reported as soon as it passes the limit
    /// and the caller must stop reading.
    pub(super) fn new(reader: R, limit: usize, discard_oversized: bool) -> Self {
        Self {
            reader,
            buf: Vec::new(),
            limit,
            discard_oversized,
            skipping: false,
        }
    }

    /// Cancellation safe: all progress is kept in `self`, and nothing is taken from the reader
    /// before the only await returns.
    pub(super) async fn next_line(&mut self) -> std::io::Result<Line> {
        loop {
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                if std::mem::take(&mut self.skipping) {
                    return Ok(Line::TooLong);
                }
                if self.buf.is_empty() {
                    return Ok(Line::Eof);
                }
                return Ok(self.take_line());
            }

            let newline = available.iter().position(|byte| *byte == b'\n');
            let part = &available[..newline.unwrap_or(available.len())];
            let mut too_long = self.skipping;
            if !too_long {
                let max_held = self.limit.saturating_add(1);
                let needed = self.buf.len().saturating_add(part.len());
                too_long = needed > max_held;
                if !too_long {
                    if self.buf.capacity() < needed {
                        // Double the capacity as `Vec` does, but never past what may be held.
                        let doubled = self.buf.capacity().saturating_mul(2);
                        let target = needed.max(doubled).min(max_held);
                        self.buf.reserve_exact(target - self.buf.len());
                    }
                    self.buf.extend_from_slice(part);
                    too_long = self.buf.len() > self.limit && !self.buf.ends_with(b"\r");
                }
            }
            let used = part.len() + usize::from(newline.is_some());
            self.reader.consume(used);

            if too_long {
                self.buf = Vec::new();
                self.skipping = self.discard_oversized && newline.is_none();
                if !self.skipping {
                    return Ok(Line::TooLong);
                }
            } else if newline.is_some() {
                if self.buf.ends_with(b"\r") {
                    self.buf.pop();
                }
                return Ok(self.take_line());
            }
        }
    }

    fn take_line(&mut self) -> Line {
        let line = std::mem::take(&mut self.buf);
        if line.len() > self.limit {
            return Line::TooLong;
        }
        String::from_utf8(line).map_or(Line::NotUtf8, Line::Text)
    }
}

#[derive(Debug)]
pub(super) enum ParseError {
    InvalidJson(serde_json::Error),
    RepeatedMember,
}

/// Parse one JSON text like `serde_json::from_str`, but refuse an object that has two members
/// with the same name, at any depth. Which of the two counts depends on the parser, so such a
/// text can mean different things to the proxy and to its peer.
pub(super) fn parse_strict(text: &str) -> Result<Value, ParseError> {
    let repeated = Cell::new(false);
    let mut json = serde_json::Deserializer::from_str(text);
    StrictValue {
        repeated: &repeated,
    }
    .deserialize(&mut json)
    .and_then(|value| json.end().map(|()| value))
    .map_err(|err| {
        if repeated.get() {
            ParseError::RepeatedMember
        } else {
            ParseError::InvalidJson(err)
        }
    })
}

/// Builds a `Value`, and sets `repeated` when it stops at a repeated member name.
#[derive(Clone, Copy)]
struct StrictValue<'a> {
    repeated: &'a Cell<bool>,
}

impl<'de> DeserializeSeed<'de> for StrictValue<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValue<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value without repeated member names")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(item) = items.next_element_seed(self)? {
            out.push(item);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(name) = members.next_key::<String>()? {
            if out.contains_key(&name) {
                self.repeated.set(true);
                return Err(A::Error::custom("repeated member name"));
            }
            let value = members.next_value_seed(self)?;
            out.insert(name, value);
        }
        Ok(Value::Object(out))
    }
}

/// The three kinds of JSON-RPC message that a server may send.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ServerMessage<'a> {
    Request,
    Notification { method: &'a str },
    Response { id: &'a Value, has_result: bool },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ShapeError {
    NotAnObject,
    InvalidShape,
}

/// Decide what a server message is by which of `id`, `method`, `result` and `error` it has. A
/// member whose value is null is present. A message that could be read in two ways is an error.
pub(super) fn classify_server_message(msg: &Value) -> Result<ServerMessage<'_>, ShapeError> {
    let members = msg.as_object().ok_or(ShapeError::NotAnObject)?;
    let has_result = members.contains_key("result");
    let has_error = members.contains_key("error");
    match (members.get("method"), members.get("id")) {
        (Some(Value::String(method)), id) if !has_result && !has_error => Ok(match id {
            Some(_) => ServerMessage::Request,
            None => ServerMessage::Notification { method },
        }),
        (None, Some(id)) if has_result != has_error => {
            Ok(ServerMessage::Response { id, has_result })
        }
        _ => Err(ShapeError::InvalidShape),
    }
}

/// Key under which a request waits for its response. Two spellings of one integer, such as `7`
/// and `7.0`, have the same key. A string never has the key of a number.
pub(super) fn id_key(id: &Value) -> String {
    match id {
        Value::String(text) => format!("s:{text}"),
        Value::Number(number) => integer_digits(number)
            .map_or_else(|| format!("j:{number}"), |digits| format!("n:{digits}")),
        other => {
            let text = canonical_json_string(other).unwrap_or_else(|_| other.to_string());
            format!("j:{text}")
        }
    }
}

/// Decimal digits of a number that is an integer in value. A float counts only up to 2^53, where
/// every integer has its own float.
fn integer_digits(number: &Number) -> Option<String> {
    const MAX_EXACT: f64 = 9_007_199_254_740_992.0;
    if number.is_i64() || number.is_u64() {
        return Some(number.to_string());
    }
    let float = number.as_f64()?;
    (float.fract() == 0.0 && float.abs() <= MAX_EXACT).then(|| (float as i64).to_string())
}

/// What an id is, for a record that must not repeat the id itself.
pub(super) fn id_type(id: &Value) -> &'static str {
    match id {
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Null => "null",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{poll_fn, Future};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use serde_json::json;
    use tokio::io::{AsyncRead, AsyncWriteExt, BufReader, ReadBuf};

    async fn read_all<R: AsyncBufRead + Unpin>(mut lines: BoundedLines<R>) -> Vec<Line> {
        let mut out = Vec::new();
        loop {
            match lines.next_line().await.unwrap() {
                Line::Eof => return out,
                line => out.push(line),
            }
        }
    }

    fn text(bytes: usize) -> Line {
        Line::Text("a".repeat(bytes))
    }

    #[tokio::test]
    async fn lines_are_split_like_the_standard_reader_splits_them() {
        let inputs = [
            "",
            "a",
            "a\n",
            "a\r\n",
            "a\r",
            "\n",
            "\r\n",
            "\r",
            "\n\n",
            "\r\n\r\n",
            "a\n\nb",
            "a\nb\n",
            "a\r\nb\r\n",
            "a\r\nb",
            "a\r\r\n",
            "a\rb\n",
            "\ra\n",
            "a\n\r",
            "abc\nabcd\n",
            "abcd\nabc\n",
            "abcde\n",
            "abcdefg\n",
            "abcdefgh\n",
            "abcdefg\r\n",
            "abcdefgh\r\nx",
            "abcdefghi\n\n",
            "\u{e9}\n",
            "abc\u{e9}\u{20ac}\n",
            " a \n",
            "\n\n\nabcdefghijklmnop",
        ];
        for input in inputs {
            for capacity in [1, 4, 64] {
                let mut standard = BufReader::with_capacity(capacity, input.as_bytes()).lines();
                let mut expected = Vec::new();
                while let Some(line) = standard.next_line().await.unwrap() {
                    expected.push(Line::Text(line));
                }
                for discard in [false, true] {
                    let reader = BufReader::with_capacity(capacity, input.as_bytes());
                    let lines = read_all(BoundedLines::new(reader, 64, discard)).await;
                    assert_eq!(lines, expected, "{input:?} by {capacity}");
                }
            }
        }
    }

    #[tokio::test]
    async fn the_limit_does_not_count_the_line_ending() {
        for (bytes, ending, expected) in [
            (64, "\n", text(64)),
            (65, "\n", Line::TooLong),
            (64, "\r\n", text(64)),
            (65, "\r\n", Line::TooLong),
            (64, "", text(64)),
            (65, "", Line::TooLong),
            // Without a newline the last byte belongs to the line.
            (64, "\r", Line::TooLong),
        ] {
            let input = "a".repeat(bytes) + ending;
            for capacity in [1, 13, 64, 1024] {
                for discard in [false, true] {
                    let reader = BufReader::with_capacity(capacity, input.as_bytes());
                    let mut lines = BoundedLines::new(reader, 64, discard);
                    let line = lines.next_line().await.unwrap();
                    assert_eq!(line, expected, "{bytes} {ending:?} by {capacity}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_line_must_be_utf8() {
        let input = b"a\xffb\ncut \xe2\x82\nwhole \xe2\x82\xac\n";
        for capacity in [1, 64] {
            let reader = BufReader::with_capacity(capacity, input.as_slice());
            assert_eq!(
                read_all(BoundedLines::new(reader, 64, false)).await,
                [
                    Line::NotUtf8,
                    Line::NotUtf8,
                    Line::Text("whole \u{20ac}".to_string())
                ]
            );
        }
    }

    /// Serves one byte value without end of line and counts what was taken.
    struct Endless {
        left: usize,
        taken: usize,
    }

    impl AsyncRead for Endless {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let n = out.remaining().min(self.left);
            out.put_slice(&vec![b'a'; n]);
            self.left -= n;
            self.taken += n;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn reading_stops_at_the_limit_when_a_line_does_not_end() {
        for capacity in [1, 16, 100] {
            let mut source = Endless {
                left: 1024 * 1024,
                taken: 0,
            };
            let reader = BufReader::with_capacity(capacity, &mut source);
            let mut lines = BoundedLines::new(reader, 64, false);
            assert_eq!(lines.next_line().await.unwrap(), Line::TooLong);
            assert!(source.taken <= 64 + 1 + capacity, "{}", source.taken);
        }
    }

    #[tokio::test]
    async fn a_dropped_read_loses_nothing() {
        let (mut peer, side) = tokio::io::duplex(1024);
        let mut lines = BoundedLines::new(BufReader::new(side), 64, true);
        peer.write_all(b"first ").await.unwrap();
        let wait = Duration::from_millis(20);
        assert!(tokio::time::timeout(wait, lines.next_line()).await.is_err());
        peer.write_all(b"half\n").await.unwrap();
        assert_eq!(
            lines.next_line().await.unwrap(),
            Line::Text("first half".to_string())
        );

        // The same while an oversized line is being skipped.
        peer.write_all(&[b'a'; 100]).await.unwrap();
        assert!(tokio::time::timeout(wait, lines.next_line()).await.is_err());
        peer.write_all(b"rest\nnext\n").await.unwrap();
        assert_eq!(lines.next_line().await.unwrap(), Line::TooLong);
        assert_eq!(
            lines.next_line().await.unwrap(),
            Line::Text("next".to_string())
        );
    }

    #[tokio::test]
    async fn an_oversized_line_can_be_skipped_to_its_end() {
        for bytes in [65, 66, 1000] {
            let input = "b".repeat(bytes) + "\nnext\n" + &"b".repeat(bytes);
            for capacity in [1, 64, 4096] {
                let reader = BufReader::with_capacity(capacity, input.as_bytes());
                assert_eq!(
                    read_all(BoundedLines::new(reader, 64, true)).await,
                    [Line::TooLong, Line::Text("next".to_string()), Line::TooLong],
                    "{bytes} by {capacity}"
                );
            }
        }
    }

    /// Serves `input` in chunks of the given sizes, over and over. It is not ready before each
    /// chunk, so that a test can look at the line buffer after every one.
    struct Chunks<'a> {
        input: &'a [u8],
        sizes: std::iter::Cycle<std::slice::Iter<'a, usize>>,
        left: usize,
    }

    impl AsyncRead for Chunks<'_> {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _out: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            unreachable!("lines are read through fill_buf")
        }
    }

    impl AsyncBufRead for Chunks<'_> {
        fn poll_fill_buf(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<&[u8]>> {
            let this = self.get_mut();
            if this.left == 0 && !this.input.is_empty() {
                this.left = this.input.len().min(*this.sizes.next().unwrap());
                return Poll::Pending;
            }
            Poll::Ready(Ok(&this.input[..this.left]))
        }

        fn consume(self: Pin<&mut Self>, amount: usize) {
            let this = self.get_mut();
            this.input = &this.input[amount..];
            this.left -= amount;
        }
    }

    /// Reads all lines and checks that neither the line buffer nor a line ever reserves more than
    /// `limit + 1` bytes.
    async fn read_within_capacity(
        input: &[u8],
        sizes: &[usize],
        limit: usize,
        discard: bool,
    ) -> Vec<Line> {
        let reader = Chunks {
            input,
            sizes: sizes.iter().cycle(),
            left: 0,
        };
        let mut lines = BoundedLines::new(reader, limit, discard);
        let mut out = Vec::new();
        loop {
            let step = {
                let mut read = std::pin::pin!(lines.next_line());
                poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx))).await
            };
            let reserved = lines.buf.capacity();
            assert!(reserved <= limit + 1, "{reserved} by {sizes:?}");
            match step {
                Poll::Pending => {}
                Poll::Ready(line) => match line.unwrap() {
                    Line::Eof => return out,
                    line => {
                        if let Line::Text(text) = &line {
                            let reserved = text.capacity();
                            assert!(reserved <= limit + 1, "{reserved} by {sizes:?}");
                        }
                        let stop = line == Line::TooLong && !discard;
                        out.push(line);
                        if stop {
                            return out;
                        }
                    }
                },
            }
        }
    }

    #[tokio::test]
    async fn a_line_at_the_limit_reserves_at_most_one_byte_more() {
        for limit in [64, 8 * 1024 * 1024] {
            for ending in ["\n", "\r\n", ""] {
                let input = "a".repeat(limit) + ending;
                let mut lines = BoundedLines::new(BufReader::new(input.as_bytes()), limit, false);
                let Line::Text(line) = lines.next_line().await.unwrap() else {
                    panic!("{limit} {ending:?} was refused");
                };
                assert_eq!(line.len(), limit);
                let reserved = line.capacity();
                assert!(reserved <= limit + 1, "{limit} {ending:?}: {reserved}");
            }
        }
    }

    #[tokio::test]
    async fn the_capacity_limit_holds_for_every_chunk_size() {
        let chunkings: [&[usize]; 6] = [&[1, 7, 13, 4093], &[4093], &[8192], &[1], &[7], &[13]];
        // Only small lines are read by a few bytes at a time, which is slow.
        for (limit, chunkings) in [
            (64, &chunkings[..]),
            (10_000, &chunkings[..]),
            (8 * 1024 * 1024, &chunkings[..3]),
        ] {
            let full = "a".repeat(limit);
            for &sizes in chunkings {
                for ending in ["\n", "\r\n"] {
                    let input = format!("{full}{ending}next{ending}");
                    let lines = read_within_capacity(input.as_bytes(), sizes, limit, false).await;
                    // Not `assert_eq!`, which would print the lines.
                    let [Line::Text(line), Line::Text(next)] = lines.as_slice() else {
                        panic!("{limit} {ending:?} by {sizes:?}");
                    };
                    assert!(*line == full && next == "next", "{limit} by {sizes:?}");
                }
                // The last one passes the limit only after a `\r` that could have ended the line.
                for rest in ["a", "a\n", "a\r\n", "\ra\n"] {
                    let input = format!("{full}{rest}");
                    for discard in [false, true] {
                        let lines =
                            read_within_capacity(input.as_bytes(), sizes, limit, discard).await;
                        assert!(lines == [Line::TooLong], "{limit} {rest:?} by {sizes:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_text_without_repeated_names_parses_as_usual() {
        let nested = |depth: usize| "[".repeat(depth) + &"]".repeat(depth);
        let nested_objects = r#"{"a":"#.repeat(100) + "1" + &"}".repeat(100);
        let good = [
            "null",
            "true",
            "false",
            "0",
            "-0",
            "-0.0",
            "7",
            "-7",
            "1.0",
            "1.5",
            "1E2",
            "1e-2",
            "70e-1",
            "-3.2e4",
            "5e-324",
            "1.7976931348623157e308",
            "9007199254740993",
            "9223372036854775807",
            "-9223372036854775808",
            "-9223372036854775809",
            "18446744073709551615",
            "18446744073709551616",
            "98765432109876543210",
            "-98765432109876543210",
            r#""""#,
            r#""plain""#,
            r#""caf\u00e9""#,
            "\"caf\u{e9}\"",
            r#""\ud83d\ude00""#,
            r#""\"\\\/\b\f\n\r\t\u0000""#,
            r#""{\"a\":1,\"a\":2}""#,
            "[]",
            "{}",
            "[[],{},[{}]]",
            r#"{"":0}"#,
            r#"{"a":{},"b":[]}"#,
            r#"{"b":1,"a":2,"A":3}"#,
            r#"{"a":{"a":{"a":1}}}"#,
            r#"[{"a":1},{"a":2}]"#,
            r#"{"x":{"a":1},"y":{"a":1}}"#,
            r#"{"\u0061":1,"b":2}"#,
            " \t{ \"a\" :\t[ 1 , 2 ] , \"b\" : null }\r\n",
            r#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"x"}]}}"#,
            &nested(100),
            &nested(127),
            &nested_objects,
        ];
        assert!(good.len() >= 40);
        for text in good {
            let usual: Value = serde_json::from_str(text).unwrap();
            let strict = parse_strict(text).unwrap();
            assert_eq!(strict, usual, "{text}");
            // The spelling of numbers and the order of members are the same too.
            assert_eq!(strict.to_string(), usual.to_string(), "{text}");
        }

        for text in [
            "",
            " ",
            &nested(129),
            "1e999",
            r#""\ud800""#,
            "{} {}",
            "1 2",
            "[1,]",
            r#"{"a":1,}"#,
            r#"{"a"}"#,
            "{1:2}",
            "{not json",
            "'a'",
            "01",
            "NaN",
            "\u{feff}{}",
            "\"a\nb\"",
        ] {
            assert!(serde_json::from_str::<Value>(text).is_err(), "{text}");
            let strict = parse_strict(text);
            assert!(matches!(strict, Err(ParseError::InvalidJson(_))), "{text}");
        }
    }

    #[test]
    fn a_repeated_member_name_is_refused_at_any_depth() {
        for text in [
            r#"{"a":1,"a":1}"#,
            r#"{"a":1,"b":2,"a":null}"#,
            r#"{"id":7,"result":{"content":[],"content":[]}}"#,
            r#"{"id":7,"result":{"_meta":{"o":"x","o":"y"}}}"#,
            r#"[0,{"a":1,"a":2}]"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"result":1,"\u0072esult":2}"#,
            r#"{"a":{"a":{"a":{"a":{"b":1,"b":2}}}}}"#,
            r#"{"":1,"":2}"#,
        ] {
            assert!(serde_json::from_str::<Value>(text).is_ok(), "{text}");
            let strict = parse_strict(text);
            assert!(matches!(strict, Err(ParseError::RepeatedMember)), "{text}");
        }
    }

    #[test]
    fn a_server_message_has_exactly_one_kind() {
        let methods = [json!("x"), Value::Null, json!(7), json!({})];
        let mut kinds = [0; 4];
        for present in 0..16 {
            let [id, method, result, error] = [1, 2, 4, 8].map(|bit| present & bit != 0);
            for value in &methods {
                let mut members = Map::new();
                members.insert("jsonrpc".to_string(), json!("2.0"));
                for (name, is_present, value) in [
                    ("id", id, json!(7)),
                    ("method", method, value.clone()),
                    ("result", result, Value::Null),
                    ("error", error, Value::Null),
                ] {
                    if is_present {
                        members.insert(name.to_string(), value);
                    }
                }
                let msg = Value::Object(members);
                let named = method && value.is_string();
                let expected = match (id, method, result, error) {
                    (true, true, false, false) if named => {
                        kinds[0] += 1;
                        Ok(ServerMessage::Request)
                    }
                    (false, true, false, false) if named => {
                        kinds[1] += 1;
                        Ok(ServerMessage::Notification { method: "x" })
                    }
                    (true, false, true, false) | (true, false, false, true) => {
                        kinds[2] += 1;
                        Ok(ServerMessage::Response {
                            id: &msg["id"],
                            has_result: result,
                        })
                    }
                    _ => {
                        kinds[3] += 1;
                        Err(ShapeError::InvalidShape)
                    }
                };
                assert_eq!(classify_server_message(&msg), expected, "{msg}");
            }
        }
        assert_eq!(kinds, [1, 1, 8, 54]);

        // A null id is still an id.
        let null_id = json!({"id": null, "method": "x"});
        assert_eq!(
            classify_server_message(&null_id),
            Ok(ServerMessage::Request)
        );
        for other in [json!([]), json!("x"), json!(7), Value::Null, json!(true)] {
            assert_eq!(
                classify_server_message(&other),
                Err(ShapeError::NotAnObject),
                "{other}"
            );
        }
    }

    fn key(id: &str) -> String {
        id_key(&serde_json::from_str(id).unwrap())
    }

    #[test]
    fn an_id_has_one_key_for_all_spellings_of_its_value() {
        for (left, right) in [
            ("7", "7.0"),
            ("7", "7e0"),
            ("7", "70e-1"),
            ("7", "7.00"),
            ("0", "-0"),
            ("0", "-0.0"),
            ("-12", "-1.2e1"),
            ("9007199254740992", "9007199254740992.0"),
            ("-9007199254740992", "-9007199254740992.0"),
            (r#""a""#, r#""\u0061""#),
        ] {
            assert_eq!(key(left), key(right), "{left} {right}");
        }

        let different = [
            "7",
            "-7",
            "7.5",
            r#""7""#,
            r#""7.0""#,
            r#""n:7""#,
            r#""s:7""#,
            r#""j:null""#,
            "null",
            r#""null""#,
            "true",
            "false",
            "[7]",
            "[]",
            "{}",
            r#"{"a":7}"#,
            "9007199254740992",
            "9007199254740993",
            "18446744073709551615",
            "18446744073709551614",
            "18446744073709551616",
            "1e300",
        ];
        let keys: std::collections::BTreeSet<_> = different.iter().map(|id| key(id)).collect();
        assert_eq!(keys.len(), different.len(), "{keys:?}");
        assert_eq!(key("18446744073709551615"), "n:18446744073709551615");
    }

    #[test]
    fn an_id_type_is_one_of_four_words() {
        for (id, expected) in [
            (json!(7), "number"),
            (json!(7.5), "number"),
            (json!("7"), "string"),
            (Value::Null, "null"),
            (json!(true), "other"),
            (json!([7]), "other"),
            (json!({}), "other"),
        ] {
            assert_eq!(id_type(&id), expected, "{id}");
        }
    }
}
