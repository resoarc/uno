//! Internal UNØ tokenizer. Kept separate from parser and VM so syntax
//! and Unicode compatibility can be reviewed without runtime distractions.
use super::{err, utf16_len, UnResult, MAX_TOKENS, MAX_SOURCE_BYTES,
    MAX_SOURCE_UTF16, MAX_STRING_UTF16, MAX_SAFE_INTEGER};

// Match JavaScript's /\s/ lexing semantics, not Rust's Unicode is_whitespace().
// Notably, JS accepts U+FEFF but rejects U+0085 (NEL).
fn js_whitespace(c: char) -> bool {
    matches!(c,
        '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r' | ' ' |
        '\u{00A0}' | '\u{1680}' |
        '\u{2000}'..='\u{200A}' |
        '\u{2028}' | '\u{2029}' | '\u{202F}' |
        '\u{205F}' | '\u{3000}' | '\u{FEFF}'
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TokKind { Name, Number, Text, Symbol, Eof }
#[derive(Clone, Debug)]
pub(super) struct Token { pub(super) kind: TokKind, pub(super) value: String, pub(super) line: usize, pub(super) col: usize }

pub(super) fn is_reserved(n: &str) -> bool {
    matches!(n, "let" | "set" | "print" | "page" | "text" | "input" | "button"
            | "if" | "else" | "repeat" | "push" | "pop" | "items" | "size"
            | "tasklist" | "add" | "cards" | "recordset" | "insert" | "rows"
            | "dos" | "crud" | "route" | "template" | "search" | "on" | "require" | "respond" | "permit"
            | "true" | "false" | "and" | "or" | "not" | "fn" | "return" | "table" | "select" | "for" | "update" | "delete" | "transaction")
}

pub(super) struct Lexer<'a> {
    source: &'a str,
    pos: usize,
    line: usize,
    col: usize,
    tokens: Vec<Token>,
}
impl<'a> Lexer<'a> {
    pub(super) fn new(source: &'a str) -> Self {
        Self { source, pos: 0, line: 1, col: 1, tokens: Vec::new() }
    }
    fn peek(&self) -> Option<char> { self.source[self.pos..].chars().next() }
    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        if c == '\n' { self.line += 1; self.col = 1; } else { self.col += 1; }
        Some(c)
    }
    fn push(&mut self, kind: TokKind, value: String, line: usize, col: usize) -> UnResult<()> {
        if self.tokens.len() >= MAX_TOKENS { return err("Token quota exceeded"); }
        self.tokens.push(Token { kind, value, line, col });
        Ok(())
    }
    fn hex4(&mut self) -> UnResult<u16> {
        let mut num = 0u16;
        for _ in 0..4 {
            let digit = self.next().and_then(|c| c.to_digit(16))
                .ok_or_else(|| "Invalid Unicode escape".to_string())?;
            num = (num << 4) | digit as u16;
        }
        Ok(num)
    }
    // Raw multiline literal: LF/CRLF -> LF, literal backslash, no interpolation,
    // no dedent, first triple quote closes. Same UTF-16 quota as normal strings.
    fn parse_multiline(&mut self) -> UnResult<String> {
        for _ in 0..3 { self.next(); }
        let mut out = String::new();
        let mut units = 0;
        loop {
            if self.source[self.pos..].starts_with("\"\"\"") {
                for _ in 0..3 { self.next(); }
                return Ok(out);
            }
            let mut c = self.next().ok_or("Unterminated multiline string")?;
            if c == '\r' && self.peek() == Some('\n') { self.next(); c = '\n'; }
            if (c as u32) < 0x20 && c != '\n' && c != '\t' {
                return err("Invalid control character in multiline string");
            }
            units += c.len_utf16();
            if units > MAX_STRING_UTF16 { return err("String size limit exceeded"); }
            out.push(c);
        }
    }
    fn parse_string(&mut self) -> UnResult<String> {
        let mut out = String::new();
        self.next(); // opening double-quote
        loop {
            let c = self.next().ok_or_else(|| "Unterminated string".to_string())?;
            if c == '"' { break; }
            if c == '\n' || (c as u32) < 0x20 { return err("Invalid control character in string"); }
            if c == '\\' {
                let escape = self.next().ok_or_else(|| "Unterminated string escape".to_string())?;
                match escape {
                    '"' => out.push('"'), '\\' => out.push('\\'), '/' => out.push('/'),
                    'b' => out.push('\x08'), 'f' => out.push('\x0c'), 'n' => out.push('\n'),
                    'r' => out.push('\r'), 't' => out.push('\t'),
                    'u' => {
                        let first = self.hex4()?;
                        let scalar = if (0xd800..=0xdbff).contains(&first) {
                            if self.next() != Some('\\') || self.next() != Some('u') {
                                return err("Unpaired UTF-16 high surrogate");
                            }
                            let second = self.hex4()?;
                            if !(0xdc00..=0xdfff).contains(&second) {
                                return err("Unpaired UTF-16 high surrogate");
                            }
                            0x10000 + (((first as u32 - 0xd800) << 10) | (second as u32 - 0xdc00))
                        } else if (0xdc00..=0xdfff).contains(&first) {
                            return err("Unpaired UTF-16 low surrogate");
                        } else { first as u32 };
                        out.push(char::from_u32(scalar).ok_or("Invalid Unicode code point")?);
                    }
                    _ => return err("Invalid string escape"),
                }
            } else {
                out.push(c);
            }
            if utf16_len(&out) > MAX_STRING_UTF16 { return err("String size limit exceeded"); }
        }
        Ok(out)
    }
    pub(super) fn lex(mut self) -> UnResult<Vec<Token>> {
        if self.source.len() > MAX_SOURCE_BYTES || utf16_len(self.source) > MAX_SOURCE_UTF16 {
            return err("Source exceeds size limit");
        }
        while let Some(c) = self.peek() {
            if js_whitespace(c) { self.next(); continue; }
            if c == '#' {
                while let Some(ch) = self.peek() {
                    if ch == '\n' { break; }
                    self.next();
                }
                continue;
            }
            let line = self.line;
            let col = self.col;
            if c.is_ascii_alphabetic() || c == '_' {
                let mut name = String::new();
                while let Some(ch) = self.peek() {
                    if !(ch.is_ascii_alphanumeric() || ch == '_') { break; }
                    name.push(ch);
                    self.next();
                }
                self.push(TokKind::Name, name, line, col)?;
            } else if c.is_ascii_digit() {
                let mut raw = String::new();
                while let Some(ch) = self.peek() {
                    if !ch.is_ascii_digit() { break; }
                    raw.push(ch);
                    self.next();
                }
                let parsed: i128 = raw.parse().map_err(|_| "Integer out of range".to_string())?;
                if parsed > MAX_SAFE_INTEGER { return err("Integer out of range"); }
                self.push(TokKind::Number, raw, line, col)?;
            } else if c == '"' {
                let s = if self.source[self.pos..].starts_with("\"\"\"") {
                    self.parse_multiline()?
                } else { self.parse_string()? };
                self.push(TokKind::Text, s, line, col)?;
            } else {
                let mut sym = String::new();
                sym.push(self.next().unwrap());
                if matches!(sym.as_str(), "=" | "!" | "<" | ">") && self.peek() == Some('=') {
                    sym.push(self.next().unwrap());
                } else if sym == "-" && self.peek() == Some('>') {
                    sym.push(self.next().unwrap());
                }
                if !matches!(sym.as_str(),
                    "=" | "==" | "!=" | "<" | "<=" | ">" | ">=" |
                    "+" | "-" | "*" | "/" | "(" | ")" | "[" | "]" | "{" | "}" | ";" | "," | "." | ":" | "->") {
                    return err(format!("Unexpected character at {line}:{col}"));
                }
                if sym == "." && !matches!(self.tokens.last(),
                    Some(t) if t.kind == TokKind::Name) {
                    return err(format!("Unexpected character at {line}:{col}"));
                }
                self.push(TokKind::Symbol, sym, line, col)?;
            }
        }
        self.push(TokKind::Eof, "<eof>".into(), self.line, self.col)?;
        Ok(self.tokens)
    }
}
