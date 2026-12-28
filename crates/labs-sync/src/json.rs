//! Minimal strict recursive-descent JSON parser (RFC 8259) for GitHub API responses.

use crate::AppError;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object()?.get(key)
    }
}

pub fn parse(input: &str) -> Result<Value, AppError> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(AppError::runtime(format!(
            "Unexpected trailing JSON bytes at offset {}.",
            parser.pos
        )));
    }
    Ok(val)
}

pub fn escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

const MAX_DEPTH: usize = 64;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, AppError> {
        if depth > MAX_DEPTH {
            return Err(AppError::runtime("JSON nesting depth exceeded."));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(Value::Str),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b't') => {
                self.expect_lit(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.expect_lit(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'n') => {
                self.expect_lit(b"null")?;
                Ok(Value::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(AppError::runtime(format!(
                "Unexpected JSON byte 0x{c:02x} at offset {}.",
                self.pos
            ))),
            None => Err(AppError::runtime("Unexpected end of JSON input.")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), AppError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(AppError::runtime(format!(
                "Invalid JSON literal at offset {}.",
                self.pos
            )))
        }
    }

    fn parse_string(&mut self) -> Result<String, AppError> {
        if self.next() != Some(b'"') {
            return Err(AppError::runtime("Expected '\"' in JSON string."));
        }
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .next()
                        .ok_or_else(|| AppError::runtime("Unterminated JSON escape."))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                    return Err(AppError::runtime(
                                        "Missing low surrogate in JSON string.",
                                    ));
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(AppError::runtime(
                                        "Invalid low surrogate in JSON string.",
                                    ));
                                }
                                let scalar = 0x10000
                                    + (((code - 0xD800) as u32) << 10)
                                    + ((low - 0xDC00) as u32);
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    AppError::runtime("Invalid Unicode surrogate pair.")
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(code as u32).ok_or_else(|| {
                                    AppError::runtime("Invalid Unicode code point.")
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(AppError::runtime(format!(
                                "Unknown JSON escape '\\{}'.",
                                esc as char
                            )));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(AppError::runtime("Unescaped control byte in JSON string."));
                }
                c if c < 0x80 => out.push(c as char),
                first => {
                    // Decode UTF-8 sequence preserving multi-byte characters.
                    let start = self.pos - 1;
                    let width = utf8_char_width(first).ok_or_else(|| {
                        AppError::runtime("Invalid UTF-8 lead byte in JSON string.")
                    })?;
                    let end = start + width;
                    let slice = self
                        .bytes
                        .get(start..end)
                        .ok_or_else(|| AppError::runtime("Truncated UTF-8 in JSON string."))?;
                    let s = std::str::from_utf8(slice)
                        .map_err(|_| AppError::runtime("Invalid UTF-8 in JSON string."))?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
        Err(AppError::runtime("Unterminated JSON string."))
    }

    fn parse_hex4(&mut self) -> Result<u16, AppError> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self
                .next()
                .ok_or_else(|| AppError::runtime("Truncated \\uXXXX escape."))?;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(AppError::runtime("Invalid hex digit in \\uXXXX escape.")),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<Value, AppError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| AppError::runtime("Invalid JSON number bytes."))?;
        if is_float {
            text.parse::<f64>()
                .map(Value::Float)
                .map_err(|_| AppError::runtime(format!("Invalid JSON float '{text}'.")))
        } else {
            text.parse::<i64>()
                .map(Value::Int)
                .map_err(|_| AppError::runtime(format!("Invalid JSON integer '{text}'.")))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, AppError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(Value::Array(items)),
                _ => return Err(AppError::runtime("Expected ',' or ']' in JSON array.")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, AppError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(AppError::runtime("Expected ':' after JSON object key."));
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Value::Object(map)),
                _ => return Err(AppError::runtime("Expected ',' or '}' in JSON object.")),
            }
        }
    }
}

fn utf8_char_width(b: u8) -> Option<usize> {
    match b {
        0xC2..=0xDF => Some(2),
        0xE0..=0xEF => Some(3),
        0xF0..=0xF4 => Some(4),
        _ => None,
    }
}
