use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use dwg_dnssec_signer::name::to_wire_name;
use dwg_dnssec_signer::simd::sha1::{sha1_hash, sha1_nsec3, sha1_nsec3_batch};
use std::hint::black_box;

fn bench_sha1(c: &mut Criterion) {
    for n in [16, 55, 56, 64] {
        let data = vec![0u8; n];
        c.bench_function(&format!("sha1_{n}"), |b| {
            b.iter(|| sha1_hash(black_box(&data)))
        });
    }
    let names: Vec<_> = (0..4096)
        .map(|i| {
            let suffix = if i % 8 == 0 {
                "longer-child-label.sub.example.com."
            } else {
                "com."
            };
            to_wire_name(&format!("owner{i}.{suffix}")).unwrap()
        })
        .collect();
    let refs: Vec<_> = names.iter().map(Vec::as_slice).collect();
    for (salt, iterations) in [(&[][..], 0), (&[1, 2, 3, 4][..], 12)] {
        let mut group = c.benchmark_group(format!("nsec3/iter{iterations}"));
        for n in [1, 15, 16, 17, 64, 512, 4096] {
            let batch = &refs[..n];
            group.throughput(Throughput::Elements(n as u64));
            group.bench_function(format!("serial/{n}"), |b| {
                b.iter(|| {
                    black_box(batch)
                        .iter()
                        .map(|w| sha1_nsec3(w, salt, iterations))
                        .collect::<Vec<_>>()
                })
            });
            group.bench_function(format!("dispatch/{n}"), |b| {
                b.iter(|| sha1_nsec3_batch(black_box(batch), salt, iterations))
            });
        }
        group.finish();
    }
}

criterion_group!(benches, bench_sha1);
criterion_main!(benches);
