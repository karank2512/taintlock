//! Reads a dotenv file of any size in a fixed amount of memory.
//!
//! The pairs are those that [`crate::vault::parse_env_file_content`] finds in the whole text. A
//! comment, blank space around a name or a value, and the value of a name that was not asked for
//! are passed over and never stored. All buffers have a fixed size and are wiped.

use std::io::{self, ErrorKind, Read};
use std::path::Path;
use std::str::from_utf8;

use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, TaintLockError};
use crate::vault::unquote_env_value;

const CHUNK_LEN: usize = 8 * 1024;
/// The longest name that can be captured.
pub(crate) const MAX_NAME_LEN: usize = 64;
/// The longest value that can be vaulted.
pub(crate) const MAX_VALUE_LEN: usize = 8 * 1024;
/// Quotes are two bytes, and an escape is two bytes for one. A longer text has too long a value.
const MAX_RAW_VALUE_LEN: usize = 2 * MAX_VALUE_LEN + 2;

/// One assignment.
pub(crate) struct Pair<'a> {
    pub line: usize,
    /// `None` if it is longer than [`MAX_NAME_LEN`] and than the name that was asked for.
    pub name: Option<&'a str>,
    /// `None` if it is too long to be vaulted. A value that is there may still be too long.
    pub value: Option<Zeroizing<String>>,
}

/// Call `each` for every assignment in `reader`, or only for the first one of `key`.
///
/// The text is read and checked to its end in any case, so that text that is not UTF-8 is an error
/// wherever it is. `path` is for messages only.
pub(crate) fn read_pairs(
    mut reader: impl Read,
    path: &Path,
    key: Option<&str>,
    mut each: impl FnMut(Pair) -> Result<()>,
) -> Result<()> {
    let fail = |err| TaintLockError::io(path, err);
    let invalid = || {
        let what = "stream did not contain valid UTF-8";
        fail(io::Error::new(ErrorKind::InvalidData, what))
    };
    let mut parser = Parser::new(key);
    let mut outcome = Ok(());
    let mut buffer = Zeroizing::new([0u8; CHUNK_LEN]);
    // The start of a character that the last chunk cut in two.
    let mut held = 0;
    loop {
        let count = match reader.read(&mut buffer[held..]) {
            Ok(count) => count,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(fail(err)),
        };
        let filled = held + count;
        let valid = match from_utf8(&buffer[..filled]) {
            Ok(_) => filled,
            Err(err) if err.error_len().is_none() && count > 0 => err.valid_up_to(),
            Err(_) => return Err(invalid()),
        };
        if outcome.is_ok() {
            let text = from_utf8(&buffer[..valid]).map_err(|_| invalid())?;
            outcome = parser.feed(text, &mut each);
        }
        if count == 0 {
            break;
        }
        buffer.copy_within(valid..filled, 0);
        held = filled - valid;
    }
    outcome.and_then(|()| parser.end_line(&mut each))
}

/// Text without the blank space around it, up to a fixed length.
struct Trimmed {
    text: Zeroizing<String>,
    limit: usize,
    full: bool,
    too_long: bool,
}

impl Trimmed {
    fn new(limit: usize) -> Self {
        Self {
            // It never grows, so no copy is left behind.
            text: Zeroizing::new(String::with_capacity(limit)),
            limit,
            full: false,
            too_long: false,
        }
    }

    fn push(&mut self, c: char) {
        let blank = c.is_whitespace();
        if blank && self.text.is_empty() {
            return;
        }
        self.full |= self.text.len() + c.len_utf8() > self.limit;
        match self.full {
            // Blank space at the end does not count.
            true => self.too_long |= !blank,
            false => self.text.push(c),
        }
    }

    fn get(&self) -> Option<&str> {
        (!self.too_long).then(|| self.text.trim_end())
    }

    fn clear(&mut self) {
        if !self.text.is_empty() {
            self.text.zeroize();
        }
        self.full = false;
        self.too_long = false;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Name,
    Value,
    /// The rest of the line does not matter.
    Skipped,
}

struct Parser<'a> {
    key: Option<&'a str>,
    line: usize,
    part: Part,
    exported: bool,
    found: bool,
    name: Trimmed,
    value: Trimmed,
}

impl<'a> Parser<'a> {
    fn new(key: Option<&'a str>) -> Self {
        Self {
            key,
            line: 1,
            part: Part::Name,
            exported: false,
            found: false,
            name: Trimmed::new(MAX_NAME_LEN.max(key.map_or(0, str::len))),
            value: Trimmed::new(MAX_RAW_VALUE_LEN),
        }
    }

    fn feed(&mut self, text: &str, each: &mut impl FnMut(Pair) -> Result<()>) -> Result<()> {
        if self.found {
            return Ok(());
        }
        for piece in text.split_inclusive('\n') {
            let line = piece.strip_suffix('\n');
            for c in line.unwrap_or(piece).chars() {
                if self.part == Part::Skipped {
                    break;
                }
                self.push(c);
            }
            if line.is_some() {
                self.end_line(each)?;
            }
        }
        Ok(())
    }

    fn push(&mut self, c: char) {
        match (self.part, c) {
            (Part::Skipped, _) => {}
            (Part::Value, _) => self.value.push(c),
            (Part::Name, '#') if self.name.text.is_empty() && !self.exported => {
                self.part = Part::Skipped;
            }
            (Part::Name, '=') => {
                let wanted = self.key.is_none() || self.key == self.name.get();
                self.part = match wanted && !self.found {
                    true => Part::Value,
                    false => Part::Skipped,
                };
            }
            (Part::Name, _) => {
                self.name.push(c);
                if !self.exported && *self.name.text == "export " {
                    self.exported = true;
                    self.name.clear();
                }
            }
        }
    }

    fn end_line(&mut self, each: &mut impl FnMut(Pair) -> Result<()>) -> Result<()> {
        if self.part == Part::Value {
            self.found = self.key.is_some();
            each(Pair {
                line: self.line,
                name: self.name.get(),
                value: self.value.get().map(unquote_env_value),
            })?;
        }
        self.name.clear();
        self.value.clear();
        self.exported = false;
        self.part = Part::Name;
        self.line += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::env_file_pairs;

    type Found = (usize, Option<String>, Option<String>);

    /// Gives `len` bytes at a time.
    struct Slow<'a>(&'a [u8], usize);

    impl Read for Slow<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let len = self.1.min(buffer.len());
            self.0.read(&mut buffer[..len])
        }
    }

    fn pairs(reader: impl Read, key: Option<&str>) -> Result<Vec<Found>> {
        let mut found = Vec::new();
        read_pairs(reader, Path::new("keys.env"), key, |pair| {
            let value = pair.value.map(|value| value.to_string());
            found.push((pair.line, pair.name.map(str::to_string), value));
            Ok(())
        })?;
        Ok(found)
    }

    fn whole(text: &str) -> Vec<Found> {
        env_file_pairs(text)
            .map(|(line, name, value)| (line, Some(name.to_string()), Some(value.to_string())))
            .collect()
    }

    #[test]
    fn the_pairs_are_those_of_the_whole_text() {
        let pieces = [
            "KEY",
            "export ",
            "export",
            "=",
            "#",
            " ",
            "\t",
            "\r",
            "\n",
            "\r\n",
            "'",
            "\"",
            "\\n",
            "\\\\",
            "\\\"",
            "v",
            "\u{e9}",
            "\u{3000}",
            "\u{85}",
            "\u{1f511}",
            "\0",
            "\u{feff}",
        ];
        let mut state = 1u64;
        for round in 0..2_000 {
            let mut text = String::new();
            for _ in 0..round % 24 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                text.push_str(pieces[(state % pieces.len() as u64) as usize]);
            }
            let quoted = format!("\"{text}\"");
            let plain = text
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace("\\\"", "\"")
                .replace("\\\\", "\\");
            assert_eq!(*unquote_env_value(&quoted), plain, "{text:?}");
            let expected = whole(&text);
            for len in [1, 2, 3, 5, CHUNK_LEN] {
                let found = pairs(Slow(text.as_bytes(), len), None).unwrap();
                assert_eq!(found, expected, "{text:?} by {len}");
                let first = expected
                    .iter()
                    .find(|pair| pair.1.as_deref() == Some("KEY"));
                let found = pairs(Slow(text.as_bytes(), len), Some("KEY")).unwrap();
                assert_eq!(found, Vec::from_iter(first.cloned()), "{text:?} by {len}");
            }
        }
    }

    #[test]
    fn a_line_may_be_longer_than_every_buffer() {
        let long = "x".repeat(20 * CHUNK_LEN);
        let blank = " \u{3000}".repeat(5 * CHUNK_LEN);
        for text in [
            format!("# {long}\nKEY=v\n"),
            format!("{blank}# {long}\nKEY=v"),
            format!("{long}\nKEY=v"),
            format!("{blank}export {blank}KEY{blank}={blank}'v'{blank}\nA=b\n"),
            format!("KEY=\"{}\"", "\\\"".repeat(MAX_VALUE_LEN)),
            format!("KEY={blank}\nexport {blank}"),
        ] {
            assert_eq!(pairs(text.as_bytes(), None).unwrap(), whole(&text));
        }
        // What is too long is reported without its text.
        let text = format!("{long}=v\nKEY={long}\nA{blank}B=v\nC={blank}{long}{blank}\n");
        let none = |line, name: Option<&str>| (line, name.map(str::to_string), None);
        let value = Some("v".to_string());
        assert_eq!(
            pairs(text.as_bytes(), None).unwrap(),
            [
                (1, None, value.clone()),
                none(2, Some("KEY")),
                (3, None, value),
                none(4, Some("C"))
            ]
        );
        // Only the name that was asked for can have too long a value.
        let text = format!("OTHER={long}\n{long}=v\nKEY=v\nKEY={long}\n");
        let found = pairs(text.as_bytes(), Some("KEY")).unwrap();
        assert_eq!(found, [(3, Some("KEY".to_string()), Some("v".to_string()))]);
        let name = "N".repeat(1000);
        let text = format!("{name}N=a\n{name}=b\n");
        let found = pairs(text.as_bytes(), Some(&name)).unwrap();
        assert_eq!(found, [(2, Some(name), Some("b".to_string()))]);
    }

    #[test]
    fn the_buffers_never_grow() {
        let long = "x".repeat(4 * CHUNK_LEN);
        for key in [None, Some("KEY")] {
            let mut parser = Parser::new(key);
            let size = |parser: &Parser| {
                let buffers = [&parser.name, &parser.value];
                buffers.map(|buffer| (buffer.text.as_ptr(), buffer.text.capacity()))
            };
            let before = size(&parser);
            for start in ["# ", "OTHER=", "KEY=", " ", "", "export ", "A='"] {
                parser.feed(start, &mut |_| Ok(())).unwrap();
                for _ in 0..8 {
                    parser.feed(&long, &mut |_| Ok(())).unwrap();
                    assert_eq!(size(&parser), before, "{start}");
                }
                parser.feed("\n", &mut |_| Ok(())).unwrap();
                assert!(parser.name.text.is_empty() && parser.value.text.is_empty());
            }
        }
    }

    #[test]
    fn text_that_is_not_utf8_is_refused_wherever_it_is() {
        let comment = format!("# {}\n", "x".repeat(CHUNK_LEN));
        for bad in [
            &b"\xff"[..],
            b"\xc3",
            b"\xf0\x9f\x94",
            b"\xed\xa0\x80",
            b"\xc3\n",
        ] {
            for start in [
                "",
                "# ",
                "KEY=",
                "OTHER=",
                "KEY=v\nOTHER=",
                "A-B=v\n",
                &comment,
            ] {
                let text = [start.as_bytes(), bad].concat();
                for len in [1, 3, CHUNK_LEN] {
                    for key in [None, Some("KEY")] {
                        // An error from a pair does not hide it.
                        let refuse = |_: Pair| Err(TaintLockError::Vault("pair".to_string()));
                        let path = Path::new("keys.env");
                        let error = read_pairs(Slow(&text, len), path, key, refuse).unwrap_err();
                        let expected =
                            TaintLockError::io(path, io::read_to_string(&text[..]).unwrap_err());
                        assert_eq!(error.to_string(), expected.to_string());
                    }
                }
            }
        }
    }
}
