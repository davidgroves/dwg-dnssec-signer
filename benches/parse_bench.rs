use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use dwg_dnssec_signer::simd::{lowercase_ascii, validate_label_lengths};
use dwg_dnssec_signer::zonefile::{fastpath, general};
use std::hint::black_box;

fn bench_fastpath(c: &mut Criterion) {
    let flat = [
        "example.com.\t172800\tin\tns\tns1.example.com.",
        "Ns1.EXAMPLE.com. 300 IN A 192.0.2.1 ; ignored \" (",
        "a.b.c.d.e.f.long-MixedCase-label.test.com. 3600 IN AAAA 2001:db8::1",
        "delegation.com. 3600 IN DS 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
    ];
    for line in flat {
        fastpath::try_parse_line(line.as_bytes(), "com.")
            .unwrap()
            .unwrap();
    }
    let mut group = c.benchmark_group("parser");
    group.throughput(Throughput::Elements(flat.len() as u64));
    group.bench_function("flat", |b| {
        b.iter(|| {
            for line in black_box(flat) {
                black_box(
                    fastpath::try_parse_line(line.as_bytes(), "com.")
                        .unwrap()
                        .unwrap(),
                );
            }
        });
    });
    let mixed = format!(
        "{}\n$TTL 1h\n@ IN NS ns\n  TXT \"semi;colon\"\n",
        flat.join("\n")
    );
    group.throughput(Throughput::Elements(flat.len() as u64 + 2));
    group.bench_function("with_fallback", |b| {
        b.iter(|| {
            let mut state = general::ParseState::new("com.", ".".into());
            let mut out = Vec::new();
            general::parse_buffer(black_box(mixed.as_bytes()), &mut state, &mut out).unwrap();
            black_box(out)
        });
    });
    group.finish();
}

fn bench_names(c: &mut Criterion) {
    let mut group = c.benchmark_group("names");
    for n in [9, 15, 16, 17, 32, 63, 128, 254] {
        let mut name = vec![b'A'; n];
        for i in (30..n - 2).step_by(31) {
            name[i] = b'.';
        }
        name[n - 1] = b'.';
        assert!(validate_label_lengths(&name));
        group.throughput(Throughput::Bytes(n as u64));
        group.bench_function(format!("labels/{n}"), |b| {
            b.iter(|| validate_label_lengths(black_box(&name)))
        });
        group.bench_function(format!("lower/{n}"), |b| {
            b.iter_batched_ref(
                || name.clone(),
                |v| lowercase_ascii(black_box(v)),
                BatchSize::SmallInput,
            )
        });
    }
    group.finish();
}

criterion_group!(benches, bench_fastpath, bench_names);
criterion_main!(benches);
