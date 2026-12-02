#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Performance benchmarks for ATProto Spaces primitives:
//! - SpaceRef parsing
//! - SWAR LtHash add / remove / digest
//! - RFC 9180 HPKE DHKEM(P-256, HKDF-SHA256) encapsulate / decapsulate
//! - RFC 9421 Space Credential PoP sign / verify
//! - Commit MAC sign / verify
//! - 10,000-record STAR repo archive streaming verification

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use shrike::cbor::json::{Integers, json_to_drisl};
use shrike::cbor::{Cid, Codec};
use shrike::crypto::{P256SigningKey, SigningKey};
use shrike::space::{
    COMMIT_VERSION, LtHash, MacProfile, SpaceCommit, decapsulate_mac_key, encapsulate_mac_key,
    format_mac_request, parse_mac_request, sign_commit_mac, sign_credential_request,
    verify_commit_mac, verify_credential_request, verify_repo_star_with, write_repo_star,
};
use shrike::syntax::{Did, Nsid, RecordKey, SpaceRef, Tid};

fn bench_space_primitives(c: &mut Criterion) {
    let mut group = c.benchmark_group("space");

    let raw_sr = "at:space/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.space.personal/self";
    group.bench_function("parse_space_ref", |b| {
        b.iter(|| black_box(SpaceRef::parse(black_box(raw_sr)).unwrap()));
    });

    let col: Nsid = "org.example.post".parse().unwrap();
    let rkey: RecordKey = "3jui7kd54zh2y".parse().unwrap();
    let drisl = json_to_drisl(
        &serde_json::json!({"$type": "org.example.post", "text": "hello"}),
        Integers::Safe,
    )
    .unwrap();
    let cid = Cid::compute(Codec::Drisl, &drisl);
    let mut h = LtHash::new();

    group.bench_function("lthash_add", |b| {
        b.iter(|| {
            h.add(black_box(&col), black_box(&rkey), black_box(&cid));
        });
    });
    group.bench_function("lthash_remove", |b| {
        b.iter(|| {
            h.remove(black_box(&col), black_box(&rkey), black_box(&cid));
        });
    });
    group.bench_function("lthash_digest", |b| {
        b.iter(|| black_box(h.digest()));
    });

    let recipient = P256SigningKey::generate();
    let recipient_pk = recipient.p256_public_key().clone();
    let (key_share, sender_secret) = encapsulate_mac_key(&recipient_pk).unwrap();

    group.bench_function("hpke_encapsulate", |b| {
        b.iter(|| black_box(encapsulate_mac_key(black_box(&recipient_pk)).unwrap()));
    });
    group.bench_function("hpke_decapsulate", |b| {
        b.iter(|| {
            black_box(decapsulate_mac_key(black_box(&recipient), black_box(&key_share)).unwrap())
        });
    });

    let cred_sk = P256SigningKey::generate();
    let cred_did_key = cred_sk.public_key().did_key();
    let aud: Did = "did:plc:bob0000000000000000000000".parse().unwrap();
    let auth = "Atproto-Space-Credential eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.sig";
    let pop = sign_credential_request(auth, &aud, &cred_sk).unwrap();

    group.bench_function("pop_sign", |b| {
        b.iter(|| {
            black_box(
                sign_credential_request(black_box(auth), black_box(&aud), black_box(&cred_sk))
                    .unwrap(),
            )
        });
    });
    group.bench_function("pop_verify", |b| {
        b.iter(|| {
            verify_credential_request(
                black_box(&pop.authorization),
                black_box(&pop.atproto_space_audience),
                black_box(&aud),
                black_box(&pop.signature_input),
                black_box(&pop.signature),
                black_box(&cred_did_key),
            )
            .unwrap();
        });
    });

    let space = SpaceRef::parse(raw_sr).unwrap();
    let commit = SpaceCommit {
        ver: COMMIT_VERSION,
        repo: aud.clone(),
        space: space.clone(),
        rev: Tid::new(1_700_000_000_000_000, 0).unwrap(),
        data: h.digest(),
    };
    let accept = format_mac_request(MacProfile::Commit, &key_share);
    let mac_req = parse_mac_request(&accept, MacProfile::Commit)
        .unwrap()
        .unwrap();
    let mac_hdrs = sign_commit_mac(&commit, &mac_req, &sender_secret);

    group.bench_function("commit_mac_sign", |b| {
        b.iter(|| {
            black_box(sign_commit_mac(
                black_box(&commit),
                black_box(&mac_req),
                black_box(&sender_secret),
            ))
        });
    });
    group.bench_function("commit_mac_verify", |b| {
        b.iter(|| {
            verify_commit_mac(
                black_box(&commit),
                black_box(&mac_hdrs.covered_header_value),
                black_box(&mac_hdrs.signature_input),
                black_box(&mac_hdrs.signature),
                black_box(&key_share),
                black_box(&sender_secret),
            )
            .unwrap();
        });
    });

    group.finish();

    // 10,000-record STAR repo archive streaming verification benchmark.
    let mut star_hash = LtHash::new();
    let mut recs: Vec<(Nsid, RecordKey, Vec<u8>)> = Vec::with_capacity(10_000);
    for i in 0..10_000u32 {
        let rk: RecordKey = format!("rec{i:06}").parse().unwrap();
        let rec_drisl = json_to_drisl(
            &serde_json::json!({"$type": "org.example.post", "text": format!("post #{i}")}),
            Integers::Safe,
        )
        .unwrap();
        let rec_cid = Cid::compute(Codec::Drisl, &rec_drisl);
        star_hash.add(&col, &rk, &rec_cid);
        recs.push((col.clone(), rk, rec_drisl));
    }
    let star_commit = SpaceCommit {
        ver: COMMIT_VERSION,
        repo: aud,
        space,
        rev: Tid::new(1_700_000_000_000_000, 0).unwrap(),
        data: star_hash.digest(),
    };
    let star_bytes = write_repo_star(Vec::new(), &star_commit, &recs).unwrap();

    let mut star_group = c.benchmark_group("space_star");
    star_group.sample_size(10);
    star_group.throughput(Throughput::Bytes(star_bytes.len() as u64));
    star_group.bench_function("verify_repo_star_10k_records", |b| {
        b.iter(|| {
            let mut count = 0usize;
            let c = verify_repo_star_with(black_box(star_bytes.as_slice()), |_rec| {
                count += 1;
                Ok(())
            })
            .unwrap();
            black_box((c, count));
        });
    });
    star_group.finish();
}

criterion_group!(benches, bench_space_primitives);
criterion_main!(benches);
