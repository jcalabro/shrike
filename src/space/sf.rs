//! Minimal, strict RFC 9651 Structured Field Values parser and canonical
//! serializer for ATProto Spaces (`Dictionary`, `InnerList`, `Item`, `BareItem`).
//!
//! Supports the exact subset used by RFC 9421 HTTP Message Signatures and
//! `Atproto-Space-Commit` / `Atproto-Space-Record` headers:
//! - Dictionary (`key=member, key2=member2`)
//! - InnerList (`(item1 item2);param=val`)
//! - Item (`bare_item;param=val`)
//! - BareItem: Integer, String, Token, ByteSequence (`:base64:`), Boolean (`?0`/`?1`)

use std::collections::HashMap;
use std::fmt::Write as _;

use crate::space::SpaceError;

/// A bare structured-field item (RFC 9651 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BareItem {
    Integer(i64),
    Decimal(String),
    String(String),
    Token(String),
    ByteSequence(Vec<u8>),
    Boolean(bool),
    Date(i64),
}

/// Ordered list of parameters (`;key` or `;key=bare_item`), preserving insertion
/// order with last-key-wins semantics on parse (per RFC 9651 §4.2.3.2).
pub type Parameters = Vec<(String, BareItem)>;

/// A structured-field Item: bare item + parameters (RFC 9651 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub value: BareItem,
    pub params: Parameters,
}

/// A structured-field Inner List: `(item1 item2 ...);params` (RFC 9651 §3.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerList {
    pub items: Vec<Item>,
    pub params: Parameters,
}

/// A member of a structured-field Dictionary (RFC 9651 §3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    Item(Item),
    InnerList(InnerList),
}

/// An ordered RFC 9651 Dictionary (`Vec<(key, Member)>`, unique keys).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dictionary {
    pub members: Vec<(String, Member)>,
}

impl Dictionary {
    /// Look up a member by key.
    pub fn get(&self, key: &str) -> Option<&Member> {
        self.members.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Look up a bare item value (ignoring parameters) if the member is an `Item`.
    pub fn get_bare(&self, key: &str) -> Option<&BareItem> {
        match self.get(key)? {
            Member::Item(item) => Some(&item.value),
            Member::InnerList(_) => None,
        }
    }
}

/// Look up a parameter by name on a `Parameters` slice.
pub fn get_param<'a>(params: &'a [(String, BareItem)], key: &str) -> Option<&'a BareItem> {
    params.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Parse an RFC 9651 Structured Field Dictionary.
pub fn parse_dictionary(input: &str) -> Result<Dictionary, SpaceError> {
    if !input.is_ascii() {
        return Err(SpaceError::InvalidMac(
            "structured field must be ASCII".into(),
        ));
    }
    let mut p = Parser::new(input.as_bytes());
    p.skip_sp();
    let mut members: Vec<(String, Member)> = Vec::new();
    let mut index_by_key: HashMap<String, usize> = HashMap::new();

    while !p.is_eof() {
        let key = p.parse_key()?;
        let member = if p.peek() == Some(b'=') {
            p.bump();
            p.parse_item_or_inner_list()?
        } else {
            let params = p.parse_parameters()?;
            Member::Item(Item {
                value: BareItem::Boolean(true),
                params,
            })
        };

        // RFC 9651 §4.2.2: duplicate key overwrites previous value in place (preserving position)
        // or appends if new.
        if let Some(&idx) = index_by_key.get(&key) {
            members[idx].1 = member;
        } else {
            let idx = members.len();
            index_by_key.insert(key.clone(), idx);
            members.push((key, member));
        }

        p.skip_ows();
        if p.is_eof() {
            break;
        }
        if p.peek() != Some(b',') {
            return Err(SpaceError::InvalidMac(
                "expected ',' between dictionary members".into(),
            ));
        }
        p.bump();
        p.skip_ows();
        if p.is_eof() {
            return Err(SpaceError::InvalidMac(
                "trailing comma in structured field dictionary".into(),
            ));
        }
    }

    Ok(Dictionary { members })
}

/// Canonically serialize an RFC 9651 Dictionary (RFC 9651 §4.1.2).
pub fn serialize_dictionary(dict: &Dictionary) -> String {
    let mut out = String::new();
    for (i, (key, member)) in dict.members.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(key);
        match member {
            Member::Item(item) => {
                if item.value == BareItem::Boolean(true) {
                    serialize_params(&item.params, &mut out);
                } else {
                    out.push('=');
                    serialize_item_into(item, &mut out);
                }
            }
            Member::InnerList(list) => {
                out.push('=');
                serialize_inner_list_into(list, &mut out);
            }
        }
    }
    out
}

/// Canonically serialize an RFC 9651 Inner List (RFC 9651 §4.1.1.1).
pub fn serialize_inner_list(list: &InnerList) -> String {
    let mut out = String::new();
    serialize_inner_list_into(list, &mut out);
    out
}

/// Canonically serialize an RFC 9651 Item (RFC 9651 §4.1.3).
pub fn serialize_item(item: &Item) -> String {
    let mut out = String::new();
    serialize_item_into(item, &mut out);
    out
}

fn serialize_inner_list_into(list: &InnerList, out: &mut String) {
    out.push('(');
    for (i, item) in list.items.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        serialize_item_into(item, out);
    }
    out.push(')');
    serialize_params(&list.params, out);
}

fn serialize_item_into(item: &Item, out: &mut String) {
    serialize_bare_item(&item.value, out);
    serialize_params(&item.params, out);
}

fn serialize_params(params: &[(String, BareItem)], out: &mut String) {
    for (k, v) in params {
        out.push(';');
        out.push_str(k);
        if *v != BareItem::Boolean(true) {
            out.push('=');
            serialize_bare_item(v, out);
        }
    }
}

fn serialize_bare_item(item: &BareItem, out: &mut String) {
    match item {
        BareItem::Integer(n) => {
            let _ = write!(out, "{n}");
        }
        BareItem::Decimal(d) => out.push_str(d),
        BareItem::String(s) => {
            out.push('"');
            for b in s.bytes() {
                if b == b'\\' || b == b'"' {
                    out.push('\\');
                }
                out.push(b as char);
            }
            out.push('"');
        }
        BareItem::Token(t) => out.push_str(t),
        BareItem::ByteSequence(bytes) => {
            out.push(':');
            out.push_str(&data_encoding::BASE64.encode(bytes));
            out.push(':');
        }
        BareItem::Boolean(b) => out.push_str(if *b { "?1" } else { "?0" }),
        BareItem::Date(d) => {
            let _ = write!(out, "@{d}");
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_sp(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }

    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn parse_key(&mut self) -> Result<String, SpaceError> {
        let start = self.pos;
        let Some(first) = self.peek() else {
            return Err(SpaceError::InvalidMac(
                "unexpected end while parsing key".into(),
            ));
        };
        if !(first.is_ascii_lowercase() || first == b'*') {
            return Err(SpaceError::InvalidMac(format!(
                "invalid structured field key start: {:?}",
                first as char
            )));
        }
        self.pos += 1;
        while let Some(b) = self.peek() {
            if b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'_' | b'-' | b'.' | b'*')
            {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| SpaceError::InvalidMac("non-UTF-8 key".into()))?;
        Ok(s.to_owned())
    }

    fn parse_item_or_inner_list(&mut self) -> Result<Member, SpaceError> {
        if self.peek() == Some(b'(') {
            Ok(Member::InnerList(self.parse_inner_list()?))
        } else {
            Ok(Member::Item(self.parse_item()?))
        }
    }

    fn parse_inner_list(&mut self) -> Result<InnerList, SpaceError> {
        if self.bump() != Some(b'(') {
            return Err(SpaceError::InvalidMac("expected '('".into()));
        }
        let mut items = Vec::new();
        loop {
            self.skip_sp();
            if self.peek() == Some(b')') {
                self.bump();
                let params = self.parse_parameters()?;
                return Ok(InnerList { items, params });
            }
            items.push(self.parse_item()?);
            match self.peek() {
                Some(b' ' | b')') => {}
                _ => {
                    return Err(SpaceError::InvalidMac(
                        "expected space or ')' in inner list".into(),
                    ));
                }
            }
        }
    }

    fn parse_item(&mut self) -> Result<Item, SpaceError> {
        let value = self.parse_bare_item()?;
        let params = self.parse_parameters()?;
        Ok(Item { value, params })
    }

    fn parse_parameters(&mut self) -> Result<Parameters, SpaceError> {
        let mut params: Parameters = Vec::new();
        let mut index_by_key: HashMap<String, usize> = HashMap::new();
        while self.peek() == Some(b';') {
            self.bump();
            self.skip_sp();
            let key = self.parse_key()?;
            let val = if self.peek() == Some(b'=') {
                self.bump();
                self.parse_bare_item()?
            } else {
                BareItem::Boolean(true)
            };
            if let Some(&idx) = index_by_key.get(&key) {
                params[idx].1 = val;
            } else {
                let idx = params.len();
                index_by_key.insert(key.clone(), idx);
                params.push((key, val));
            }
        }
        Ok(params)
    }

    fn parse_bare_item(&mut self) -> Result<BareItem, SpaceError> {
        let Some(b) = self.peek() else {
            return Err(SpaceError::InvalidMac("unexpected end of bare item".into()));
        };
        match b {
            b'-' | b'0'..=b'9' => self.parse_number(),
            b'"' => self.parse_string(),
            b':' => self.parse_byte_sequence(),
            b'?' => self.parse_boolean(),
            b'@' => self.parse_date(),
            b'a'..=b'z' | b'A'..=b'Z' | b'*' => self.parse_token(),
            _ => Err(SpaceError::InvalidMac(format!(
                "unexpected bare item char: 0x{b:02x}"
            ))),
        }
    }

    fn parse_number(&mut self) -> Result<BareItem, SpaceError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let int_digits = self.pos - digits_start;
        if int_digits == 0 {
            return Err(SpaceError::InvalidMac("invalid RFC 9651 number".into()));
        }
        if self.peek() == Some(b'.') {
            if int_digits > 12 {
                return Err(SpaceError::InvalidMac(
                    "invalid RFC 9651 decimal integer length".into(),
                ));
            }
            self.pos += 1;
            let frac_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let frac_digits = self.pos - frac_start;
            if frac_digits == 0 || frac_digits > 3 {
                return Err(SpaceError::InvalidMac(
                    "invalid RFC 9651 decimal fraction length".into(),
                ));
            }
            let s = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| SpaceError::InvalidMac("invalid decimal UTF-8".into()))?;
            return Ok(BareItem::Decimal(s.to_owned()));
        }
        if int_digits > 15 {
            return Err(SpaceError::InvalidMac(
                "invalid RFC 9651 integer length".into(),
            ));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| SpaceError::InvalidMac("invalid integer UTF-8".into()))?;
        let n: i64 = s
            .parse()
            .map_err(|_| SpaceError::InvalidMac("integer parse failed".into()))?;
        Ok(BareItem::Integer(n))
    }

    fn parse_date(&mut self) -> Result<BareItem, SpaceError> {
        if self.bump() != Some(b'@') {
            return Err(SpaceError::InvalidMac("expected '@'".into()));
        }
        match self.parse_number()? {
            BareItem::Integer(n) => Ok(BareItem::Date(n)),
            _ => Err(SpaceError::InvalidMac("date must be an integer".into())),
        }
    }

    fn parse_string(&mut self) -> Result<BareItem, SpaceError> {
        if self.bump() != Some(b'"') {
            return Err(SpaceError::InvalidMac("expected '\"'".into()));
        }
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'\\' => {
                    let Some(next) = self.bump() else {
                        return Err(SpaceError::InvalidMac(
                            "unterminated escape in string".into(),
                        ));
                    };
                    if next != b'"' && next != b'\\' {
                        return Err(SpaceError::InvalidMac(
                            "invalid escape sequence in structured field string".into(),
                        ));
                    }
                    out.push(next as char);
                }
                b'"' => return Ok(BareItem::String(out)),
                0x20..=0x7e => out.push(b as char),
                _ => {
                    return Err(SpaceError::InvalidMac(
                        "non-printable character in structured field string".into(),
                    ));
                }
            }
        }
        Err(SpaceError::InvalidMac(
            "unterminated structured field string".into(),
        ))
    }

    fn parse_token(&mut self) -> Result<BareItem, SpaceError> {
        let start = self.pos;
        let Some(first) = self.bump() else {
            return Err(SpaceError::InvalidMac("empty token".into()));
        };
        if !(first.is_ascii_alphabetic() || first == b'*') {
            return Err(SpaceError::InvalidMac("invalid token start".into()));
        }
        while let Some(b) = self.peek() {
            if is_tchar(b) || b == b':' || b == b'/' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| SpaceError::InvalidMac("invalid token UTF-8".into()))?;
        Ok(BareItem::Token(s.to_owned()))
    }

    fn parse_byte_sequence(&mut self) -> Result<BareItem, SpaceError> {
        if self.bump() != Some(b':') {
            return Err(SpaceError::InvalidMac("expected ':'".into()));
        }
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b':' {
                let raw = &self.bytes[start..self.pos];
                self.pos += 1;
                if !raw
                    .iter()
                    .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
                {
                    return Err(SpaceError::InvalidMac(
                        "invalid character in byte sequence".into(),
                    ));
                }
                let decoded = if raw.contains(&b'=') {
                    data_encoding::BASE64.decode(raw)
                } else {
                    data_encoding::BASE64_NOPAD.decode(raw)
                }
                .map_err(|e| SpaceError::InvalidMac(format!("invalid base64 in byte seq: {e}")))?;
                return Ok(BareItem::ByteSequence(decoded));
            }
            self.pos += 1;
        }
        Err(SpaceError::InvalidMac("unterminated byte sequence".into()))
    }

    fn parse_boolean(&mut self) -> Result<BareItem, SpaceError> {
        if self.bump() != Some(b'?') {
            return Err(SpaceError::InvalidMac("expected '?'".into()));
        }
        match self.bump() {
            Some(b'1') => Ok(BareItem::Boolean(true)),
            Some(b'0') => Ok(BareItem::Boolean(false)),
            _ => Err(SpaceError::InvalidMac("invalid boolean".into())),
        }
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_dictionary_and_inner_list() {
        let input =
            r#"mac=("atproto-space-commit";sf);keyid="did:key:zDna123";tag="atproto-space-commit""#;
        let dict = parse_dictionary(input).unwrap();
        assert_eq!(serialize_dictionary(&dict), input);

        // Extra whitespace around commas is normalized away on canonical re-serialization.
        let messy = r#"  ver=1 ,  repo="did:plc:bob" ,  data=:AAAA:  "#;
        let d2 = parse_dictionary(messy).unwrap();
        assert_eq!(
            serialize_dictionary(&d2),
            r#"ver=1, repo="did:plc:bob", data=:AAAA:"#
        );
        // Decimal, Date, and unpadded byte sequences in unrelated members are accepted.
        let extra = r#"dec=1.25, dt=@1700000000, raw=:AQID:"#;
        let d3 = parse_dictionary(extra).unwrap();
        assert_eq!(d3.get_bare("dec"), Some(&BareItem::Decimal("1.25".into())));
        assert_eq!(d3.get_bare("dt"), Some(&BareItem::Date(1_700_000_000)));
        assert_eq!(
            d3.get_bare("raw"),
            Some(&BareItem::ByteSequence(vec![1, 2, 3]))
        );
        // Unpadded base64 byte sequence: `:AQ:` -> [1]
        let unpadded = parse_dictionary("b=:AQ:").unwrap();
        assert_eq!(
            unpadded.get_bare("b"),
            Some(&BareItem::ByteSequence(vec![1]))
        );
    }

    #[test]
    fn rejects_malformed_sf() {
        for bad in [
            "ver=1,",
            "VER=1",
            "a=\"unterminated",
            "a=\"\\x\"",
            "a=:not base64:",
            "a=?2",
            "a=(x",
        ] {
            assert!(parse_dictionary(bad).is_err(), "should fail: {bad:?}");
        }
    }
}
