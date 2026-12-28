use {criterion::Criterion, std::hint::black_box, stedy::memory::ct_eq};

pub fn bench(c: &mut Criterion) {
    let a = [
        189, 98, 126, 118, 130, 133, 147, 107, 179, 195, 232, 245, 105, 149, 156, 11, 102, 238,
        246, 149, 42, 27, 28, 74, 169, 187, 175, 23, 175, 195, 58, 204,
    ];

    c.bench_function("ct_eq", |b| {
        let b_bytes = a;
        b.iter(|| ct_eq(black_box(&a), black_box(&b_bytes)));
    });
}
