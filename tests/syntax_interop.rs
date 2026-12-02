//! Differential tests against the reference TypeScript `@atproto/syntax`.
//!
//! The vectors come from `scripts/syntax-vectors.mjs`, which runs the
//! reference over its interop fixtures, every string in its own tests, and
//! generated and mutated values, recording each verdict. Point
//! `SHRIKE_SYNTAX_VECTORS` at a larger generated file for a deeper run.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde::Deserialize;
use shrike::syntax::{AtUri, Language, SpaceRef};

#[derive(Deserialize)]
struct Vectors {
    atproto: String,
    language: Verdicts,
    aturi: Verdicts,
}

#[derive(Deserialize)]
struct Verdicts {
    valid: Vec<String>,
    invalid: Vec<String>,
}

fn vectors() -> Vectors {
    let path = std::env::var("SHRIKE_SYNTAX_VECTORS")
        .unwrap_or_else(|_| "testdata/syntax/ts_vectors.json".to_owned());
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

/// Every value must get the reference's verdict.
fn check(name: &str, atproto: &str, verdicts: &Verdicts, accepts: impl Fn(&str) -> bool) {
    assert!(
        !verdicts.valid.is_empty() && !verdicts.invalid.is_empty(),
        "{name}: no vectors"
    );
    let mut wrong: Vec<String> = Vec::new();
    for (expected, values) in [(true, &verdicts.valid), (false, &verdicts.invalid)] {
        for v in values {
            if accepts(v) != expected {
                wrong.push(format!("{v:?} (reference: {expected})"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{name}: {} of {} values disagree with @atproto/syntax at {atproto}:\n{}",
        wrong.len(),
        verdicts.valid.len() + verdicts.invalid.len(),
        wrong
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn language_matches_reference() {
    let v = vectors();
    check("language", &v.atproto, &v.language, |s| {
        Language::try_from(s).is_ok()
    });
}

#[test]
fn aturi_matches_reference() {
    let mut v = vectors();
    // Deliberate divergence: shrike rejects '%' in DIDs, which the reference
    // allows, so an authority holding one makes the URI invalid here.
    let authority = |uri: &str| {
        let rest = uri.strip_prefix("at://").unwrap_or("");
        rest.split(['/', '?', '#']).next().unwrap_or("").to_owned()
    };
    let (diverging, valid): (Vec<String>, Vec<String>) = v
        .aturi
        .valid
        .into_iter()
        .partition(|uri| authority(uri).contains('%'));
    assert!(!diverging.is_empty(), "no '%' authorities in the vectors");
    v.aturi.valid = valid;
    v.aturi.invalid.extend(diverging);

    check("at-uri", &v.atproto, &v.aturi, |s| {
        AtUri::try_from(s).is_ok()
    });
}

#[test]
fn space_uri_and_space_ref_interop() {
    let space = "at:space/did:plc:asdf123/com.example.group/default";
    let record = format!("{space}/did:plc:user1/com.atproto.feed.post/abc123");

    let valid_space_refs = [
        space,
        "at:space/did:web:example.com/com.example.group/default",
        "at:space/did:web:foo_bar.example.com/com.example.group/default",
        "at:space/did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.space.bookmarks/self",
        "at:space/did:plc:asdf123/com.example.myGroup/3jui7kd54zh2y",
    ];
    for sr in valid_space_refs {
        let parsed_sr = SpaceRef::parse(sr).unwrap_or_else(|e| panic!("valid SpaceRef {sr}: {e}"));
        assert_eq!(parsed_sr.as_str(), sr);
        let parsed_uri = AtUri::try_from(sr).unwrap_or_else(|e| panic!("valid AtUri {sr}: {e}"));
        assert!(parsed_uri.is_space());
        assert!(parsed_uri.is_space_ref());
        assert_eq!(parsed_uri.space_ref().unwrap(), parsed_sr);
    }

    let valid_space_uris_not_refs = [
        record.as_str(),
        "at:space/did:plc:asdf123/com.example.group/default#/frag",
        "at:space/did:plc:asdf123/com.example.group/default/did:plc:user1/com.atproto.feed.post/abc123#/text",
    ];
    for u in valid_space_uris_not_refs {
        assert!(SpaceRef::parse(u).is_err(), "not a SpaceRef: {u}");
        let parsed = AtUri::try_from(u).unwrap_or_else(|e| panic!("valid AtUri {u}: {e}"));
        assert!(parsed.is_space());
        assert!(!parsed.is_space_ref());
        assert_eq!(parsed.space_ref().unwrap().as_str(), space);
    }

    let invalid_both = [
        "at:space",
        "at:space/",
        "at:space/did:plc:asdf123",
        "at:space/did:plc:asdf123/com.example.group",
        "at:space/did:plc:asdf123/short/default",
        "at:space/user.bsky.social/com.example.group/default",
        "at:space//did:plc:asdf123/com.example.group/default",
        "at:space/did:plc:asdf123/com.example.group/..",
        "at:space/did:plc:asdf123/com.example.group/default/",
        "at:space/did:plc:asdf123/com.example.group/default?foo=bar",
        "at:space/did:plc:asdf123/com.example.group/default#",
        "at://did:plc:asdf123/space/com.example.group/default",
        "ats://did:plc:asdf123/com.example.group/default",
    ];
    for bad in invalid_both {
        assert!(SpaceRef::parse(bad).is_err(), "invalid SpaceRef: {bad}");
        assert!(AtUri::try_from(bad).is_err(), "invalid AtUri: {bad}");
    }
}
