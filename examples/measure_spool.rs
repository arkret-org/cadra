//! Local codec and anonymous-file workload. No grants or Blob receipts.
use arkret_canonical::canonical::{DigestSuite, sha256_bytes};
use arkret_crypto::call_recording::RecordingStreamEncoder;
use arkret_models_collaboration::events_payloads::call::CallRecordingArtifact;
use cadra::RecordingSpool;
use std::{num::NonZeroUsize, sync::Barrier, time::Instant};

fn main() {
    let mut args = std::env::args().skip(1);
    let mib: usize = args.next().unwrap().parse().unwrap();
    let jobs: usize = args.next().unwrap().parse().unwrap();
    assert!(matches!(mib, 1 | 16) && (1..=16).contains(&jobs));
    let size = mib << 20;
    let start = Barrier::new(jobs);
    let outputs = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..jobs)
            .map(|_| {
                scope.spawn(|| {
                    let a: CallRecordingArtifact = serde_json::from_str(include_str!(
                        "../tests/fixtures/recording-artifact.json"
                    ))
                    .unwrap();
                    let mut key = [0; 32];
                    getrandom::fill(&mut key).unwrap();
                    let encoder = RecordingStreamEncoder::fresh(
                        key,
                        a.encryption.context,
                        a.encryption.key_ref,
                        262144,
                        a.media_type,
                        DigestSuite::Sha256,
                    )
                    .unwrap();
                    let mut storage =
                        RecordingSpool::new(encoder, NonZeroUsize::new(size + 65536).unwrap());
                    let chunk = [0x37; 65536];
                    start.wait();
                    let t = Instant::now();
                    for _ in 0..size / chunk.len() {
                        storage.push(&chunk).unwrap();
                    }
                    let frozen = storage.finish().unwrap();
                    let seal_us = t.elapsed().as_micros();
                    let t = Instant::now();
                    std::hint::black_box(sha256_bytes(frozen.ciphertext()));
                    let digest_us = t.elapsed().as_micros();
                    (frozen, seal_us, digest_us)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    println!(
        "{}",
        serde_json::json!({
            "jobs": jobs, "input_bytes_per_job": size,
            "live_ciphertext_file_bytes": outputs.iter().map(|v| v.0.ciphertext().len()).sum::<usize>(),
            "seal_us": outputs.iter().map(|v| v.1).collect::<Vec<_>>(),
            "digest_us": outputs.iter().map(|v| v.2).collect::<Vec<_>>()
        })
    );
}
