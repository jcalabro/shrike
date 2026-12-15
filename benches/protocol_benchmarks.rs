#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Benchmarks for syntax parsing & serde, generated API typed CBOR/JSON,
//! Jetstream v2 archive/live decoding, and Sync 1.1 verification/inversion.

mod common;

use criterion::{Criterion, Throughput, black_box, criterion_group, criterion_main};
use shrike::api::app::bsky::{FeedLike, FeedLikeCborView, FeedPost, FeedPostCborView};
use shrike::cbor::json::drisl_to_json;
use shrike::cbor::{Cid, Codec, Value, encode_value};
use shrike::crypto::K256SigningKey;
use shrike::jetstream::{
    EventPayloadView, Filter, decode_block, decode_block_frame_filtered, decode_block_frame_mapped,
    micros_to_rfc3339, parse_live_frame, rfc3339_to_micros,
};
use shrike::repo::CommitData;
use shrike::streaming::parse_raw_sync_frame;
use shrike::sync::{
    DownloadedRepo, check_op_cids, decode_commit_car, invert_decoded_commit, verify_blocks,
};
use shrike::syntax::{AtIdentifier, AtUri, Datetime, Did, Handle, Language, Nsid, RecordKey, Tid};

fn bench_syntax(c: &mut Criterion) {
    let mut group = c.benchmark_group("syntax");

    group.bench_function("did_plc", |b| {
        b.iter(|| black_box(Did::try_from(black_box("did:plc:z72i7hdynmk6r22z27h6tvur")).unwrap()));
    });
    group.bench_function("did_web", |b| {
        b.iter(|| black_box(Did::try_from(black_box("did:web:subdomain.bsky.social")).unwrap()));
    });
    group.bench_function("handle", |b| {
        b.iter(|| black_box(Handle::try_from(black_box("jay.bsky.team")).unwrap()));
    });
    group.bench_function("nsid", |b| {
        b.iter(|| black_box(Nsid::try_from(black_box("app.bsky.feed.getAuthorFeed")).unwrap()));
    });
    group.bench_function("record_key", |b| {
        b.iter(|| black_box(RecordKey::try_from(black_box("3l3qo2vuowo2b")).unwrap()));
    });
    group.bench_function("tid_parse", |b| {
        b.iter(|| black_box(Tid::try_from(black_box("3l3qo2vuowo2b")).unwrap()));
    });
    let tid = Tid::try_from("3l3qo2vuowo2b").unwrap();
    group.bench_function("tid_to_string", |b| {
        b.iter(|| black_box(black_box(tid).to_string()));
    });
    group.bench_function("datetime", |b| {
        b.iter(|| black_box(Datetime::try_from(black_box("2024-06-15T12:34:56.789Z")).unwrap()));
    });
    group.bench_function("language", |b| {
        b.iter(|| black_box(Language::try_from(black_box("pt-BR")).unwrap()));
    });
    group.bench_function("at_identifier", |b| {
        b.iter(|| {
            black_box(
                AtIdentifier::try_from(black_box("did:plc:z72i7hdynmk6r22z27h6tvur")).unwrap(),
            )
        });
    });
    group.bench_function("aturi_parse", |b| {
        let raw = "at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/3l3qo2vuowo2b";
        b.iter(|| black_box(AtUri::try_from(black_box(raw)).unwrap()));
    });

    #[derive(serde::Serialize, serde::Deserialize)]
    struct SyntaxBundle {
        did: Did,
        nsid: Nsid,
        rkey: RecordKey,
        tid: Tid,
        cid: Cid,
        dt: Datetime,
    }
    let bundle = SyntaxBundle {
        did: Did::try_from("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap(),
        nsid: Nsid::try_from("app.bsky.feed.post").unwrap(),
        rkey: RecordKey::try_from("3l3qo2vuowo2b").unwrap(),
        tid,
        cid: Cid::compute(Codec::Drisl, b"serde syntax bench"),
        dt: Datetime::try_from("2024-06-15T12:34:56.789Z").unwrap(),
    };
    let bundle_json = serde_json::to_vec(&bundle).unwrap();

    group.bench_function("serde_json_serialize_bundle", |b| {
        b.iter(|| black_box(serde_json::to_vec(black_box(&bundle)).unwrap()));
    });
    group.bench_function("serde_json_deserialize_bundle", |b| {
        b.iter(|| {
            black_box(serde_json::from_slice::<SyntaxBundle>(black_box(&bundle_json)).unwrap())
        });
    });

    group.finish();
}

fn bench_api_typed(c: &mut Criterion) {
    let likes_cbor = common::calabro_records("app.bsky.feed.like");
    let posts_cbor = common::calabro_records("app.bsky.feed.post");

    let likes_typed: Vec<FeedLike> = likes_cbor
        .iter()
        .filter_map(|b| FeedLike::from_cbor(b).ok())
        .collect();
    let posts_typed: Vec<FeedPost> = posts_cbor
        .iter()
        .filter_map(|b| FeedPost::from_cbor(b).ok())
        .collect();

    let likes_json: Vec<Vec<u8>> = likes_cbor
        .iter()
        .map(|b| serde_json::to_vec(&drisl_to_json(b).unwrap()).unwrap())
        .collect();
    let posts_json: Vec<Vec<u8>> = posts_cbor
        .iter()
        .map(|b| serde_json::to_vec(&drisl_to_json(b).unwrap()).unwrap())
        .collect();

    let mut group = c.benchmark_group("api_cbor");
    group.throughput(Throughput::Elements(likes_cbor.len() as u64));
    group.bench_function("like_from_cbor_owned", |b| {
        b.iter(|| {
            for rec in &likes_cbor {
                let _ = black_box(FeedLike::from_cbor(black_box(rec)));
            }
        });
    });
    group.bench_function("like_from_cbor_view", |b| {
        b.iter(|| {
            for rec in &likes_cbor {
                let _ = black_box(FeedLikeCborView::from_cbor(black_box(rec)));
            }
        });
    });
    group.bench_function("like_to_cbor", |b| {
        b.iter(|| {
            for rec in &likes_typed {
                black_box(black_box(rec).to_cbor().unwrap());
            }
        });
    });

    group.throughput(Throughput::Elements(posts_cbor.len() as u64));
    group.bench_function("post_from_cbor_owned", |b| {
        b.iter(|| {
            for rec in &posts_cbor {
                let _ = black_box(FeedPost::from_cbor(black_box(rec)));
            }
        });
    });
    group.bench_function("post_from_cbor_view", |b| {
        b.iter(|| {
            for rec in &posts_cbor {
                let _ = black_box(FeedPostCborView::from_cbor(black_box(rec)));
            }
        });
    });
    group.bench_function("post_to_cbor", |b| {
        b.iter(|| {
            for rec in &posts_typed {
                black_box(black_box(rec).to_cbor().unwrap());
            }
        });
    });
    group.finish();

    let mut group = c.benchmark_group("api_json");
    group.throughput(Throughput::Elements(likes_json.len() as u64));
    group.bench_function("like_from_json", |b| {
        b.iter(|| {
            for j in &likes_json {
                let _ = black_box(serde_json::from_slice::<FeedLike>(black_box(j)));
            }
        });
    });
    group.throughput(Throughput::Elements(posts_json.len() as u64));
    group.bench_function("post_from_json", |b| {
        b.iter(|| {
            for j in &posts_json {
                let _ = black_box(serde_json::from_slice::<FeedPost>(black_box(j)));
            }
        });
    });
    group.finish();
}

fn build_jetstream_block_and_frame(n: usize) -> (Vec<u8>, Vec<u8>, Vec<Vec<u8>>) {
    let posts = common::calabro_records("app.bsky.feed.post");
    let likes = common::calabro_records("app.bsky.feed.like");

    let mut seqs = Vec::with_capacity(n);
    let mut wits = Vec::with_capacity(n);
    let mut idxs = Vec::with_capacity(n);
    let mut kinds = Vec::with_capacity(n);
    let mut colls = Vec::with_capacity(n);
    let mut dids = Vec::with_capacity(n);
    let mut rkeys = Vec::with_capacity(n);
    let mut revs = Vec::with_capacity(n);
    let mut payloads = Vec::with_capacity(n);
    let mut live_frames = Vec::with_capacity(64);

    for i in 0..n {
        let seq = (i + 1) as u64;
        let is_post = i % 4 == 0;
        let coll = if is_post {
            "app.bsky.feed.post"
        } else {
            "app.bsky.feed.like"
        };
        let payload = if is_post {
            &posts[i % posts.len()]
        } else {
            &likes[i % likes.len()]
        };
        let did = format!(
            "did:plc:{:024x}",
            ((i / 4) as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        );
        let rkey = common::tid(i as u64).to_string();
        let rev = common::tid(i as u64 + 1000).to_string();

        seqs.push(seq);
        wits.push(1_704_067_200_000_000i64 + (i as i64) * 1000);
        idxs.push(0i64);
        kinds.push(1u8);
        colls.push(coll.as_bytes().to_vec());
        dids.push(did.as_bytes().to_vec());
        rkeys.push(rkey.as_bytes().to_vec());
        revs.push(rev.as_bytes().to_vec());
        payloads.push(payload.clone());

        if live_frames.len() < 64 {
            let rec_json = drisl_to_json(payload).unwrap();
            let cid_str = Cid::compute(Codec::Drisl, payload).to_string();
            let frame = serde_json::to_vec(&serde_json::json!({
                "$type": "message",
                "payload": {
                    "$type": "network.bsky.jetstream.subscribeEvents#commit",
                    "seq": seq,
                    "did": did,
                    "time": "2024-06-15T12:34:56.789123Z",
                    "rev": rev,
                    "operation": "create",
                    "collection": coll,
                    "rkey": rkey,
                    "cid": cid_str,
                    "record": rec_json,
                }
            }))
            .unwrap();
            live_frames.push(frame);
        }
    }

    let mut body = Vec::new();
    body.extend_from_slice(&(n as u32).to_le_bytes());
    for v in &seqs {
        body.extend_from_slice(&v.to_le_bytes());
    }
    for v in &wits {
        body.extend_from_slice(&v.to_le_bytes());
    }
    for v in &idxs {
        body.extend_from_slice(&v.to_le_bytes());
    }
    body.extend_from_slice(&kinds);
    for c in &colls {
        body.push(c.len() as u8);
    }
    for d in &dids {
        body.extend_from_slice(&(d.len() as u16).to_le_bytes());
    }
    for k in &rkeys {
        body.push(k.len() as u8);
    }
    for r in &revs {
        body.push(r.len() as u8);
    }
    for p in &payloads {
        body.extend_from_slice(&(p.len() as u32).to_le_bytes());
    }
    for c in &colls {
        body.extend_from_slice(c);
    }
    for d in &dids {
        body.extend_from_slice(d);
    }
    for k in &rkeys {
        body.extend_from_slice(k);
    }
    for r in &revs {
        body.extend_from_slice(r);
    }
    for p in &payloads {
        body.extend_from_slice(p);
    }

    let frame = zstd::bulk::compress(&body, 3).unwrap();
    (body, frame, live_frames)
}

fn bench_jetstream(c: &mut Criterion) {
    let n = 512usize;
    let (body, frame, live_frames) = build_jetstream_block_and_frame(n);
    let all_filter = Filter::new();
    let post_filter = Filter::new().collection("app.bsky.feed.post").unwrap();

    let mut group = c.benchmark_group("jetstream");
    group.throughput(Throughput::Elements(n as u64));
    group.bench_function("decode_block_raw_512", |b| {
        b.iter(|| black_box(decode_block(black_box(&body)).unwrap()));
    });
    group.bench_function("decode_frame_all_512", |b| {
        b.iter(|| black_box(decode_block_frame_filtered(black_box(&frame), &all_filter).unwrap()));
    });
    group.bench_function("decode_frame_filtered_posts_512", |b| {
        b.iter(|| black_box(decode_block_frame_filtered(black_box(&frame), &post_filter).unwrap()));
    });
    group.bench_function("decode_frame_mapped_view_512", |b| {
        b.iter(|| {
            let decoded = decode_block_frame_mapped(black_box(&frame), &all_filter, &|ev| {
                if let EventPayloadView::Commit(c) = &ev.payload
                    && let Some(rec) = c.record
                {
                    if c.collection == "app.bsky.feed.post" {
                        u64::from(FeedPostCborView::from_cbor(rec).is_ok())
                    } else {
                        u64::from(FeedLikeCborView::from_cbor(rec).is_ok())
                    }
                } else {
                    0
                }
            })
            .unwrap();
            black_box(decoded);
        });
    });

    group.throughput(Throughput::Elements(live_frames.len() as u64));
    group.bench_function("parse_live_frames_64", |b| {
        b.iter(|| {
            for lf in &live_frames {
                black_box(parse_live_frame(black_box(lf)).unwrap());
            }
        });
    });

    group.throughput(Throughput::Elements(1));
    group.bench_function("rfc3339_to_micros", |b| {
        b.iter(|| black_box(rfc3339_to_micros(black_box("2024-06-15T12:34:56.789123Z")).unwrap()));
    });
    group.bench_function("micros_to_rfc3339", |b| {
        b.iter(|| black_box(micros_to_rfc3339(black_box(1_718_454_896_789_123)).unwrap()));
    });

    group.finish();
}

fn bench_sync(c: &mut Criterion) {
    let key = K256SigningKey::from_bytes(&[7; 32]).unwrap();
    let mut repo = common::synthetic_repo(5_000, &key);
    let (collection, rkey, record) = common::record(999_999);
    repo.create(&collection, &rkey, &record).unwrap();
    let cdata: CommitData = repo.commit(&key).unwrap();
    let car = cdata.relevant_car().unwrap();
    let repo_did = cdata.commit.did.to_string();
    let rev = cdata.rev().to_string();
    let since = cdata.since.unwrap().to_string();
    let paths: Vec<String> = cdata.ops.iter().map(|o| o.path()).collect();
    let ops = cdata
        .ops
        .iter()
        .zip(&paths)
        .map(|(op, path)| {
            let link = |cid: Option<Cid>| cid.map_or(Value::Null, Value::Cid);
            Value::Map(vec![
                ("cid", link(op.cid)),
                ("path", Value::Text(path)),
                ("prev", link(op.prev)),
                ("action", Value::Text(op.action.as_str())),
            ])
        })
        .collect();
    let header = encode_value(&Value::Map(vec![
        ("t", Value::Text("#commit")),
        ("op", Value::Unsigned(1)),
    ]))
    .unwrap();
    let body = Value::Map(vec![
        ("ops", Value::Array(ops)),
        ("rev", Value::Text(&rev)),
        ("seq", Value::Unsigned(123_456_789)),
        ("repo", Value::Text(&repo_did)),
        ("time", Value::Text("2024-01-01T00:00:00.000Z")),
        ("blobs", Value::Array(vec![])),
        ("since", Value::Text(&since)),
        ("blocks", Value::Bytes(&car)),
        ("commit", Value::Cid(cdata.cid)),
        ("rebase", Value::Bool(false)),
        ("tooBig", Value::Bool(false)),
        ("prevData", Value::Cid(cdata.prev_data.unwrap())),
    ]);
    let mut frame = header;
    frame.extend(encode_value(&body).unwrap());

    let full_car = repo.export_car().unwrap();
    let (_, all_blocks) = shrike::car::read_all(full_car.as_slice()).unwrap();
    let downloaded = DownloadedRepo {
        did: cdata.commit.did.clone(),
        commit: cdata.commit.clone(),
        blocks: all_blocks,
    };

    let mut group = c.benchmark_group("sync");
    group.bench_function("parse_raw_sync_frame", |b| {
        b.iter(|| black_box(parse_raw_sync_frame(black_box(&frame)).unwrap()));
    });

    let raw_commit = parse_raw_sync_frame(&frame).unwrap().into_commit().unwrap();
    group.bench_function("sync11_decode_invert_check", |b| {
        b.iter(|| {
            let decoded = decode_commit_car(black_box(&raw_commit)).unwrap();
            let prev_root =
                invert_decoded_commit(&raw_commit, &decoded.inner, &decoded.store).unwrap();
            assert_eq!(Some(prev_root), raw_commit.prev_data);
            check_op_cids(&raw_commit, decoded.inner.data, &decoded.store).unwrap();
            black_box(prev_root);
        });
    });

    group.bench_function("verify_blocks_5k_repo", |b| {
        b.iter(|| {
            verify_blocks(black_box(&downloaded)).unwrap();
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_syntax,
    bench_api_typed,
    bench_jetstream,
    bench_sync,
);
criterion_main!(benches);
