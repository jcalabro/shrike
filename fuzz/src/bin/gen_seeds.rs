//! Generate seed corpora for the byte-oriented fuzz targets.
//!
//! Writes valid, real-world-shaped encoded artifacts (DRISL values, MST node
//! blocks, CAR files, CIDs, commits, labels) into `corpus/<target>/` so the
//! fuzzer starts from meaningful inputs and mutates outward, reaching deep code
//! paths far faster than from empty/random seeds.
//!
//! Run from the repo root: `just fuzz-seed` (or `cargo run --bin gen_seeds`
//! inside `fuzz/`). Idempotent; safe to re-run.

use std::fs;
use std::io::Write;
use std::path::Path;

use shrike::cbor::{Cid, Codec, Value, encode_value};
use shrike::mst::node::{EntryData, NodeData, encode_node_data};

fn write_seed(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new("corpus").join(target);
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("warn: mkdir {dir:?}: {e}");
        return;
    }
    let path = dir.join(name);
    match fs::File::create(&path).and_then(|mut f| f.write_all(bytes)) {
        Ok(()) => println!("  {target}/{name} ({} bytes)", bytes.len()),
        Err(e) => eprintln!("warn: write {path:?}: {e}"),
    }
}

fn cid() -> Cid {
    Cid::compute(Codec::Drisl, b"seed")
}

fn main() {
    println!("generating fuzz seeds...");

    // --- DRISL values (cbor_decode, cbor_decode_differential, cbor_json_writer) ---
    let values: &[(&str, Value)] = &[
        ("u0", Value::Unsigned(0)),
        ("imax", Value::Unsigned(i64::MAX as u64)),
        ("neg", Value::Signed(-42)),
        ("float", Value::Float(1.5)),
        ("true", Value::Bool(true)),
        ("null", Value::Null),
        ("text", Value::Text("hello world")),
        ("bytes", Value::Bytes(&[0xDE, 0xAD, 0xBE, 0xEF])),
        ("cid", Value::Cid(cid())),
        (
            "array",
            Value::Array(vec![Value::Unsigned(1), Value::Text("x"), Value::Null]),
        ),
        (
            "map",
            Value::Map(vec![
                ("a", Value::Unsigned(1)),
                ("b", Value::Cid(cid())),
                ("text", Value::Text("v")),
            ]),
        ),
    ];
    for (name, v) in values {
        if let Ok(bytes) = encode_value(v) {
            for t in ["cbor_decode", "cbor_decode_differential", "cbor_json_writer"] {
                write_seed(t, name, &bytes);
            }
        }
    }

    // Real generated records exercise nested typed maps as well as generic CBOR.
    for (name, bytes) in [
        (
            "feed_like",
            include_bytes!("../../../benches/fixtures/record_like.cbor").as_slice(),
        ),
        (
            "feed_post",
            include_bytes!("../../../benches/fixtures/record_post.cbor").as_slice(),
        ),
        (
            "actor_profile",
            include_bytes!("../../../benches/fixtures/record_profile.cbor").as_slice(),
        ),
    ] {
        for target in ["cbor_decode", "cbor_decode_differential", "cbor_json_writer"] {
            write_seed(target, name, bytes);
        }
    }

    // Archive seeds reach column validation and decompression past the headers.
    let frame = include_bytes!("../../../testdata/jetstream/golden/golden_block.bin");
    write_seed("jetstream_decode_block_frame", "golden", frame);
    let segment = include_bytes!("../../../testdata/jetstream/golden/golden_seal.bin");
    for target in ["jetstream_decode_segment", "jetstream_read_header"] {
        write_seed(target, "golden", segment);
    }
    if let Ok(body) = shrike::jetstream::decompress_bounded(frame, 1 << 20, None) {
        write_seed("jetstream_decode_block_body", "golden", &body);
    }
    let mut bounded = vec![0xff, 0xff];
    bounded.extend_from_slice(frame);
    write_seed("jetstream_decompress", "golden", &bounded);

    // --- MST node blocks (mst_decode_node_data*, mst_load_and_walk) ---
    let nodes: &[(&str, NodeData)] = &[
        (
            "empty",
            NodeData {
                left: None,
                entries: vec![],
            },
        ),
        (
            "single",
            NodeData {
                left: None,
                entries: vec![EntryData {
                    prefix_len: 0,
                    key_suffix: b"app.bsky.feed.post/aaa".to_vec(),
                    value: cid(),
                    right: None,
                }],
            },
        ),
        (
            "prefix_compressed",
            NodeData {
                left: Some(cid()),
                entries: vec![
                    EntryData {
                        prefix_len: 0,
                        key_suffix: b"app.bsky.feed.post/aaa".to_vec(),
                        value: cid(),
                        right: None,
                    },
                    EntryData {
                        prefix_len: 19,
                        key_suffix: b"bbb".to_vec(),
                        value: cid(),
                        right: Some(cid()),
                    },
                ],
            },
        ),
    ];
    for (name, nd) in nodes {
        if let Ok(bytes) = encode_node_data(nd) {
            for t in [
                "mst_decode_node_data",
                "mst_decode_node_data_roundtrip",
                "mst_load_and_walk",
            ] {
                write_seed(t, name, &bytes);
            }
        }
    }

    // --- CID bytes (cid_parse) ---
    write_seed("cid_parse", "drisl_cid", &cid().to_bytes());
    write_seed(
        "cid_parse",
        "raw_cid",
        &Cid::compute(Codec::Raw, b"blob").to_bytes(),
    );
    write_seed("cid_parse", "cid_string", cid().to_string().as_bytes());

    // --- CAR files (car_read_all) ---
    {
        use shrike::car::{Block, write_all};
        let block = Block {
            cid: Cid::compute(Codec::Raw, b"hello"),
            data: b"hello".to_vec(),
        };
        if let Ok(car) = write_all(&[block.cid], std::slice::from_ref(&block)) {
            write_seed("car_read_all", "one_block", &car);
        }
        if let Ok(empty) = write_all(&[cid()], &[]) {
            write_seed("car_read_all", "empty", &empty);
        }
    }

    // --- Record proofs (repo_record_proof) ---
    // The key, DID, and record must match the fuzz target's constants: every
    // commit holds RECORD at com.example.present and nothing at
    // com.example.absent.
    {
        use shrike::crypto::P256SigningKey;
        use shrike::repo::Repo;
        use shrike::syntax::{Did, Nsid, RecordKey, TidClock};

        let key = P256SigningKey::from_bytes(&[7; 32]).expect("valid key");
        let did = Did::try_from("did:plc:fuzzfuzzfuzzfuzzfuzzfuzz").expect("valid DID");
        let col = Nsid::try_from("com.atproto.lexicon.schema").expect("valid NSID");
        let rk = |s: &str| RecordKey::try_from(s).expect("valid rkey");
        for filler in [0usize, 20, 300] {
            let mut repo = Repo::new(did.clone(), TidClock::new(0).expect("clock"));
            repo.create(&col, &rk("com.example.present"), b"\xa1\x62id\x73com.example.present")
                .expect("create");
            for i in 0..filler {
                repo.create(&col, &rk(&format!("com.example.f{i:04}")), b"\xa0")
                    .expect("create");
            }
            repo.commit(&key).expect("commit");
            for rkey in ["com.example.present", "com.example.absent"] {
                if let Ok(car) = repo.record_proof(&col, &rk(rkey)) {
                    write_seed("repo_record_proof", &format!("{rkey}_{filler}"), &car);
                }
            }
            let paths: Vec<_> = ["com.example.present", "com.example.absent", "com.example.f0003"]
                .into_iter()
                .map(|k| (col.clone(), rk(k)))
                .collect();
            if let Ok(car) = repo.records_proof(&paths) {
                write_seed("repo_proofs", &format!("multi_{filler}"), &car);
            }
            if let Ok(car) = repo.export_car() {
                write_seed("repo_load_car", &format!("repo_{filler}"), &car);
            }
        }
    }

    // --- Record JSON (json_slice_to_drisl) ---
    for (name, s) in [
        (
            "post",
            r#"{"$type":"app.bsky.feed.post","text":"hi \u00e9\ud83d\ude00","createdAt":"2024-01-01T00:00:00.000Z","langs":["en"],"embed":{"$type":"app.bsky.embed.images","images":[{"alt":"","image":{"$type":"blob","ref":{"$link":"bafkreig77vqcdozl2wyk6z3cscaj5q5fggi53aoh64fewkdiri3cdauyn4"},"mimeType":"image/jpeg","size":10000},"aspectRatio":{"width":3,"height":2}}]}}"#,
        ),
        (
            "edge",
            r#"{"b":[1,-0,1.0,1e3,9007199254740991],"a":{"$bytes":"TQ=="},"a":{"$link":"x","$link":"bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a"},"aaaaaaaaaaaaaaaaaaaaaaaa":{"$bytes":"-_","x":null}}"#,
        ),
    ] {
        write_seed("json_slice_to_drisl", name, s.as_bytes());
    }

    // --- Firehose frames (firehose_frame) ---
    // Real commits (indigo's test vectors), whose blocks verify, so that
    // mutations reach the ops and records rather than stopping at the CAR.
    {
        use shrike::cbor::json::{Integers, json_to_drisl};
        let header = encode_value(&Value::Map(vec![
            ("t", Value::Text("#commit")),
            ("op", Value::Unsigned(1)),
        ]))
        .expect("header");
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/repo_proofs");
        for entry in fs::read_dir(dir.join("firehose_commits")).expect("fixtures") {
            let path = entry.expect("fixture").path();
            let json = fs::read(&path).expect("fixture");
            let mut body: serde_json::Value = serde_json::from_slice(&json).expect("JSON");
            let fields = body.as_object_mut().expect("object");
            fields.retain(|_, v| !v.is_null());
            fields.insert("blobs".into(), serde_json::json!([]));
            let name = path.file_stem().expect("name").to_string_lossy();
            if let Ok(body) = json_to_drisl(&body, Integers::Any) {
                write_seed("firehose_frame", &name, &[&header[..], &body].concat());
            }
        }
    }

    // --- Syntax identifiers (syntax_parsers) ---
    for (name, s) in [
        ("did_plc", "did:plc:z72i7hdynmk6r22z27h6tvur"),
        ("did_web", "did:web:example.com"),
        ("handle", "alice.bsky.social"),
        ("nsid", "app.bsky.feed.post"),
        (
            "aturi",
            "at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/3jui7kd2z3b2a",
        ),
        ("tid", "3jui7kd2z3b2a"),
        ("datetime", "2024-01-01T00:00:00.000Z"),
        ("recordkey", "self"),
        ("language", "en-US"),
    ] {
        write_seed("syntax_parsers", name, s.as_bytes());
    }

    // --- OAuth scopes (oauth_scopes) ---
    for (name, s) in [
        ("static", "atproto transition:generic transition:email transition:chat.bsky"),
        ("repo", "repo:app.bsky.feed.post?action=create repo?collection=*&action=delete"),
        ("rpc", "rpc:app.bsky.feed.getFeed?aud=did:web:api.bsky.app%23bsky_appview rpc?lxm=a.b.c&lxm=*&aud=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa%23x"),
        ("blob", "blob:image/* blob?accept=image/png&accept=image/svg%2Bxml"),
        ("account", "account:email?action=manage account?attr=status identity:handle identity:*"),
        ("localhost", "rpc:a.b.c?aud=did:web:localhost%253A3000%23svc include:a.b.c?aud=did:web:x.com#y"),
        (
            "include",
            "include:com.example.calendar.auth?aud=did:web:example.com%23svc\n\
             {\"type\":\"permission-set\",\"permissions\":[\
             {\"type\":\"permission\",\"resource\":\"repo\",\"collection\":[\"com.example.calendar.event\"],\"action\":[\"create\"]},\
             {\"type\":\"permission\",\"resource\":\"rpc\",\"inheritAud\":true,\"lxm\":[\"com.example.calendar.list\"]},\
             {\"type\":\"permission\",\"resource\":\"rpc\",\"aud\":\"*\",\"lxm\":[\"com.example.calendar.get\"]}]}",
        ),
    ] {
        write_seed("oauth_scopes", name, s.as_bytes());
    }

    // --- ATProto Spaces & STAR ---
    let sample_sr = "at:space/did:plc:ewvi7nxzyoun6zhxrhs64oiz/org.example.forum/self";
    let sample_uri = "at:space/did:plc:ewvi7nxzyoun6zhxrhs64oiz/org.example.forum/self/did:plc:bob0000000000000000000000/org.example.post/3jui7kd54zh2y";
    write_seed("space_ref", "valid", sample_sr.as_bytes());
    write_seed("space_aturi", "space_ref", sample_sr.as_bytes());
    write_seed("space_aturi", "space_record", sample_uri.as_bytes());
    write_seed(
        "space_sf",
        "mac",
        br#"mac=("atproto-space-commit";sf);keyid="did:key:zDna123";tag="atproto-space-commit""#,
    );
    write_seed(
        "space_scope",
        "full",
        b"space:com.atmoboards.forum?authority=*&collection=com.atmoboards.thread&action=read&action=create&manage=update",
    );
    write_seed("space_jwt", "stub", b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJkaWQ6cGxjOmEifQ.AA");

    // Valid atproto-space-repo STAR archive seed (with matching LtHash).
    {
        use shrike::cbor::json::{Integers, json_to_drisl};
        use shrike::cbor::{Cid, Codec};
        use shrike::space::{COMMIT_VERSION, LtHash, SpaceCommit, write_repo_star};
        use shrike::syntax::{Did, Nsid, RecordKey, SpaceRef, Tid};

        let col: Nsid = "org.example.post".parse().unwrap();
        let rk: RecordKey = "post1".parse().unwrap();
        let drisl = json_to_drisl(
            &serde_json::json!({"$type": "org.example.post", "text": "seed"}),
            Integers::Safe,
        )
        .unwrap();
        let cid = Cid::compute(Codec::Drisl, &drisl);
        let mut h = LtHash::new();
        h.add(&col, &rk, &cid);
        let commit = SpaceCommit {
            ver: COMMIT_VERSION,
            repo: Did::try_from("did:plc:bob0000000000000000000000").unwrap(),
            space: SpaceRef::parse(sample_sr).unwrap(),
            rev: Tid::new(1_700_000_000_000_000, 0).unwrap(),
            data: h.digest(),
        };
        let star = write_repo_star(Vec::new(), &commit, &[(col, rk, drisl)]).unwrap();
        write_seed("star_read", "valid_repo", &star);
        write_seed("space_repo_star", "valid_repo", &star);
    }

    println!("done.");
}
