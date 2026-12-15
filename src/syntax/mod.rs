//! Core AT Protocol identifier types with validation-on-construction.
//!
//! All types validate their inputs when constructed and maintain the newtype
//! pattern with a private inner field. All types implement TryFrom, FromStr,
//! Display, Serialize, and Deserialize.
//!
//! Types: Did, Handle, Nsid, AtUri, Tid, TidClock, RecordKey, Datetime,
//! Language, AtIdentifier.

mod at_identifier;
mod aturi;
mod datetime;
mod did;
mod handle;
mod language;
mod nsid;
mod recordkey;
mod small_string;
mod spaceref;
mod tid;

pub use at_identifier::AtIdentifier;
pub use aturi::{AtUri, AtUriRef};
pub use datetime::{Datetime, DatetimeRef};
pub use did::Did;
pub use handle::Handle;
pub use language::Language;
pub use nsid::Nsid;
pub use recordkey::RecordKey;
pub use spaceref::SpaceRef;
pub use tid::{Tid, TidClock};

use thiserror::Error;

pub(crate) const CC_LOWER: u8 = 0x01;
pub(crate) const CC_UPPER: u8 = 0x02;
pub(crate) const CC_DIGIT: u8 = 0x04;
pub(crate) const CC_ALPHA: u8 = CC_LOWER | CC_UPPER;
pub(crate) const CC_ALNUM: u8 = CC_ALPHA | CC_DIGIT;
pub(crate) const CC_DID_IDENT: u8 = 0x08;
pub(crate) const CC_RECORD_KEY: u8 = 0x10;
pub(crate) const CC_DOMAIN_INNER: u8 = 0x20;
pub(crate) const CC_FRAG: u8 = 0x40;

/// Single 256-byte character-class lookup table shared across all syntax validators.
pub(crate) const CHAR_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut c = 0usize;
    while c < 256 {
        let b = c as u8;
        let mut m = 0u8;
        if b >= b'a' && b <= b'z' {
            m |= CC_LOWER | CC_DID_IDENT | CC_RECORD_KEY | CC_DOMAIN_INNER | CC_FRAG;
        }
        if b >= b'A' && b <= b'Z' {
            m |= CC_UPPER | CC_DID_IDENT | CC_RECORD_KEY | CC_DOMAIN_INNER | CC_FRAG;
        }
        if b >= b'0' && b <= b'9' {
            m |= CC_DIGIT | CC_DID_IDENT | CC_RECORD_KEY | CC_DOMAIN_INNER | CC_FRAG;
        }
        if matches!(b, b'.' | b'_' | b':' | b'-') {
            m |= CC_DID_IDENT | CC_RECORD_KEY | CC_FRAG;
        }
        if b == b'~' {
            m |= CC_RECORD_KEY | CC_FRAG;
        }
        if b == b'-' {
            m |= CC_DOMAIN_INNER;
        }
        if matches!(
            b,
            b'@' | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
                | b'['
                | b']'
                | b'/'
        ) {
            m |= CC_FRAG;
        }
        t[c] = m;
        c += 1;
    }
    t
};

/// Zero-allocation `Deserialize` implementation for validated string syntax types.
macro_rules! impl_str_deserialize {
    ($ty:ty, $expecting:literal) => {
        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct StrVisitor;

                impl serde::de::Visitor<'_> for StrVisitor {
                    type Value = $ty;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str($expecting)
                    }

                    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                        <$ty>::try_from(v).map_err(E::custom)
                    }
                }

                deserializer.deserialize_str(StrVisitor)
            }
        }
    };
}
pub(crate) use impl_str_deserialize;

#[derive(Debug, Error)]
#[allow(clippy::enum_variant_names)]
pub enum SyntaxError {
    #[error("invalid DID: {0}")]
    InvalidDid(String),
    #[error("invalid handle: {0}")]
    InvalidHandle(String),
    #[error("invalid NSID: {0}")]
    InvalidNsid(String),
    #[error("invalid AT-URI: {0}")]
    InvalidAtUri(String),
    #[error("invalid space ref: {0}")]
    InvalidSpaceRef(String),
    #[error("invalid TID: {0}")]
    InvalidTid(String),
    #[error("invalid datetime: {0}")]
    InvalidDatetime(String),
    #[error("invalid record key: {0}")]
    InvalidRecordKey(String),
    #[error("invalid language tag: {0}")]
    InvalidLanguage(String),
}
