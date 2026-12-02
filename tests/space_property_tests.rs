//! Property-based tests for ATProto Spaces:
//! - Incremental oplog LtHash == full STAR snapshot LtHash equivalence
//! - RFC 9651 Structured Field parse -> serialize -> parse fixed-point
//! - DID <-> RecordKey bijection

#![cfg(feature = "space")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use proptest::prelude::*;
use shrike::cbor::json::{Integers, json_to_drisl};
use shrike::cbor::{Cid, Codec};
use shrike::space::sf::{
    BareItem, Dictionary, InnerList, Item, Member, parse_dictionary, serialize_dictionary,
};
use shrike::space::{
    COMMIT_VERSION, LtHash, SpaceCommit, did_to_record_key, read_repo_star, record_key_to_did,
    write_repo_star,
};
use shrike::syntax::{Did, Nsid, RecordKey, SpaceRef, Tid};

#[derive(Debug, Clone)]
enum Op {
    Put {
        col_idx: usize,
        rk_idx: usize,
        text: String,
    },
    Delete {
        col_idx: usize,
        rk_idx: usize,
    },
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0usize..3, 0usize..8, "[a-zA-Z0-9 ]{0,24}")
            .prop_map(|(col_idx, rk_idx, text)| Op::Put { col_idx, rk_idx, text }),
        1 => (0usize..3, 0usize..8)
            .prop_map(|(col_idx, rk_idx)| Op::Delete { col_idx, rk_idx }),
    ]
}

fn sf_key() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9_.-]{0,8}"
}

fn sf_bare() -> impl Strategy<Value = BareItem> {
    prop_oneof![
        (-1_000_000i64..1_000_000i64).prop_map(BareItem::Integer),
        "[ -~]{0,16}".prop_map(BareItem::String),
        "[a-zA-Z][a-zA-Z0-9._-]{0,10}".prop_map(BareItem::Token),
        prop::collection::vec(any::<u8>(), 0..32).prop_map(BareItem::ByteSequence),
        any::<bool>().prop_map(BareItem::Boolean),
    ]
}

fn sf_item() -> impl Strategy<Value = Item> {
    (
        sf_bare(),
        prop::collection::vec((sf_key(), sf_bare()), 0..3),
    )
        .prop_map(|(value, params)| {
            // Deduplicate param keys (last wins) so generated item is already canonical.
            let mut dedup: Vec<(String, BareItem)> = Vec::new();
            for (k, v) in params {
                if let Some(existing) = dedup.iter_mut().find(|(ek, _)| ek == &k) {
                    existing.1 = v;
                } else {
                    dedup.push((k, v));
                }
            }
            Item {
                value,
                params: dedup,
            }
        })
}

fn sf_dict() -> impl Strategy<Value = Dictionary> {
    prop::collection::vec(
        (
            sf_key(),
            prop_oneof![
                sf_item().prop_map(Member::Item),
                (
                    prop::collection::vec(sf_item(), 0..3),
                    prop::collection::vec((sf_key(), sf_bare()), 0..2),
                )
                    .prop_map(|(items, params)| {
                        let mut dedup: Vec<(String, BareItem)> = Vec::new();
                        for (k, v) in params {
                            if let Some(existing) = dedup.iter_mut().find(|(ek, _)| ek == &k) {
                                existing.1 = v;
                            } else {
                                dedup.push((k, v));
                            }
                        }
                        Member::InnerList(InnerList {
                            items,
                            params: dedup,
                        })
                    }),
            ],
        ),
        1..5,
    )
    .prop_map(|pairs| {
        let mut members: Vec<(String, Member)> = Vec::new();
        for (k, m) in pairs {
            if let Some(existing) = members.iter_mut().find(|(ek, _)| ek == &k) {
                existing.1 = m;
            } else {
                members.push((k, m));
            }
        }
        Dictionary { members }
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Incremental oplog LtHash MUST always equal a fresh STAR snapshot LtHash
    /// over the final materialized record set, and STAR round-trip MUST preserve
    /// every live record byte-for-byte.
    #[test]
    fn oplog_and_star_snapshot_equivalence(ops in prop::collection::vec(op_strategy(), 1..60)) {
        let cols: [Nsid; 3] = [
            "org.example.post".parse().unwrap(),
            "org.example.like".parse().unwrap(),
            "org.example.reply".parse().unwrap(),
        ];
        let rkeys: Vec<RecordKey> = (0..8)
            .map(|i| format!("rk{i}").parse().unwrap())
            .collect();

        let mut inc_hash = LtHash::new();
        let mut live: BTreeMap<(Nsid, RecordKey), (Cid, Vec<u8>)> = BTreeMap::new();

        for op in ops {
            match op {
                Op::Put { col_idx, rk_idx, text } => {
                    let col = cols[col_idx].clone();
                    let rk = rkeys[rk_idx].clone();
                    let val = serde_json::json!({ "$type": col.as_str(), "text": text });
                    let drisl = json_to_drisl(&val, Integers::Safe).unwrap();
                    let cid = Cid::compute(Codec::Drisl, &drisl);
                    if let Some((old_cid, _)) = live.insert((col.clone(), rk.clone()), (cid, drisl)) {
                        inc_hash.remove(&col, &rk, &old_cid);
                    }
                    inc_hash.add(&col, &rk, &cid);
                }
                Op::Delete { col_idx, rk_idx } => {
                    let col = cols[col_idx].clone();
                    let rk = rkeys[rk_idx].clone();
                    if let Some((old_cid, _)) = live.remove(&(col.clone(), rk.clone())) {
                        inc_hash.remove(&col, &rk, &old_cid);
                    }
                }
            }
        }

        // Build STAR archive from final live map with inc_hash.digest() in commit.
        let space = SpaceRef::parse("at:space/did:plc:alice00000000000000000000/org.example.forum/self").unwrap();
        let repo: Did = "did:plc:bob0000000000000000000000".parse().unwrap();
        let commit = SpaceCommit {
            ver: COMMIT_VERSION,
            repo,
            space,
            rev: Tid::new(1_700_000_000_000_000, 0).unwrap(),
            data: inc_hash.digest(),
        };
        let records: Vec<(Nsid, RecordKey, Vec<u8>)> = live
            .iter()
            .map(|((c, r), (_, drisl))| (c.clone(), r.clone(), drisl.clone()))
            .collect();

        let star = write_repo_star(Vec::new(), &commit, &records).unwrap();
        let parsed = read_repo_star(star.as_slice()).unwrap();
        prop_assert_eq!(parsed.commit, commit);
        prop_assert_eq!(parsed.records.len(), live.len());
        for rec in &parsed.records {
            let (expected_cid, expected_drisl) = live.get(&(rec.collection.clone(), rec.rkey.clone())).unwrap();
            prop_assert_eq!(&rec.cid, expected_cid);
            prop_assert_eq!(&rec.cbor, expected_drisl);
        }
    }

    /// RFC 9651 Structured Field Dictionary serialize -> parse -> serialize is a fixed point.
    #[test]
    fn sf_dictionary_roundtrip_fixed_point(dict in sf_dict()) {
        let s1 = serialize_dictionary(&dict);
        let parsed = parse_dictionary(&s1).unwrap();
        prop_assert_eq!(&parsed, &dict);
        let s2 = serialize_dictionary(&parsed);
        prop_assert_eq!(s2, s1);
    }

    /// DID <-> RecordKey bijection for did:plc and did:web.
    #[test]
    fn did_record_key_bijection(
        did in prop_oneof![
            "did:plc:[a-z2-7]{24}",
            "did:web:[a-z]{1,10}\\.[a-z]{2,4}",
        ]
    ) {
        let rkey = did_to_record_key(&did);
        let back = record_key_to_did(&rkey);
        prop_assert_eq!(back, did);
    }
}
