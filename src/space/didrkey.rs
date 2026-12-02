//! Escaping `did:web` port separators (`%3A`) for use as ATProto `RecordKey`s.
//!
//! Because `RecordKey` forbids `%`, published member records
//! (`com.atproto.memberspace.member/{rkey}`) and space-meta policy-state keys
//! replace `%3A` in `did:web:<host>%3A<port>` with `:` and reverse it on read.

/// Convert a DID string to a valid ATProto record key by unescaping `%3A` port
/// colons in `did:web:` DIDs (`did:web:localhost%3A2583` → `did:web:localhost:2583`).
pub fn did_to_record_key(did: &str) -> String {
    if let Some(rest) = did.strip_prefix("did:web:")
        && let Some((host, port)) = rest.split_once("%3A")
        && !host.is_empty()
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return format!("did:web:{host}:{port}");
    }
    did.to_owned()
}

/// Convert a record key back to a DID string by re-escaping `did:web:<host>:<digits>`
/// port colons (`did:web:localhost:2583` → `did:web:localhost%3A2583`).
pub fn record_key_to_did(rkey: &str) -> String {
    if let Some(rest) = rkey.strip_prefix("did:web:")
        && let Some((host, port)) = rest.split_once(':')
        && !host.is_empty()
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return format!("did:web:{host}%3A{port}");
    }
    rkey.to_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn did_web_port_escaping_roundtrip() {
        assert_eq!(
            did_to_record_key("did:web:localhost%3A2583"),
            "did:web:localhost:2583"
        );
        assert_eq!(
            record_key_to_did("did:web:localhost:2583"),
            "did:web:localhost%3A2583"
        );
        assert_eq!(
            did_to_record_key("did:plc:z72i7hdynmk6r22z27h6tvur"),
            "did:plc:z72i7hdynmk6r22z27h6tvur"
        );
        assert_eq!(
            record_key_to_did("did:plc:z72i7hdynmk6r22z27h6tvur"),
            "did:plc:z72i7hdynmk6r22z27h6tvur"
        );
        assert_eq!(
            did_to_record_key("did:web:example.com"),
            "did:web:example.com"
        );
        assert_eq!(
            record_key_to_did("did:web:example.com"),
            "did:web:example.com"
        );
        // Path segments (non-numeric after ':') are not treated as ports.
        assert_eq!(
            record_key_to_did("did:web:example.com:users:alice"),
            "did:web:example.com:users:alice"
        );
    }
}
