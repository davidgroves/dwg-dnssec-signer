use criterion::{criterion_group, criterion_main, Criterion};
use dwg_dnssec_signer::name::encode_sort_key;

fn bench_sort_key(c: &mut Criterion) {
    c.bench_function("encode_sort_key", |b| {
        b.iter(|| {
            let k = encode_sort_key("www.example.com.", "com.");
            std::hint::black_box(k);
        })
    });
}

criterion_group!(benches, bench_sort_key);
criterion_main!(benches);
