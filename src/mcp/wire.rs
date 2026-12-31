//! Reading JSON-RPC lines from an MCP client or server.

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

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
/// line and one more, which may be the `\r` of its ending.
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
                too_long = self.buf.len() + part.len() > self.limit + 1;
                if !too_long {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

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
}
