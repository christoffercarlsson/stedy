use criterion::{Criterion, criterion_group, criterion_main};

mod aeads;
#[cfg(feature = "hazmat")]
mod ciphers;
mod csprngs;
mod hashes;
mod kdfs;
mod kems;
mod key_exchange;
mod macs;
mod memory;
#[cfg(feature = "secret_sharing")]
mod secret_sharing;
mod signatures;

fn backend_id(name: &str, accelerated: bool) -> String {
    let backend = if accelerated { "hardware" } else { "software" };
    format!("{name}/{backend}")
}

#[cfg(feature = "aes")]
fn aes_id(name: &str) -> String {
    backend_id(name, stedy::aeads::Aes128Gcm::is_accelerated())
}

fn sha256_id(name: &str) -> String {
    backend_id(name, stedy::hashes::Sha256::is_accelerated())
}

fn sha512_id(name: &str) -> String {
    backend_id(name, stedy::hashes::Sha512::is_accelerated())
}

fn bench(c: &mut Criterion) {
    aeads::bench(c);
    #[cfg(feature = "hazmat")]
    ciphers::bench(c);
    csprngs::bench(c);
    hashes::bench(c);
    kdfs::bench(c);
    kems::bench(c);
    key_exchange::bench(c);
    macs::bench(c);
    memory::bench(c);
    #[cfg(feature = "secret_sharing")]
    secret_sharing::bench(c);
    signatures::bench(c);
}

criterion_group!(benches, bench);
criterion_main!(benches);
