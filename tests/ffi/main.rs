use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

use xtask::{Ffi, Workspace};

const FEATURES: [(&str, bool); 5] = [
    ("aes", cfg!(feature = "aes")),
    ("argon2", cfg!(feature = "argon2")),
    ("hazmat", cfg!(feature = "hazmat")),
    ("secret_sharing", cfg!(feature = "secret_sharing")),
    ("std", cfg!(feature = "std")),
];

struct Harness {
    ffi: Ffi,
    library: PathBuf,
}

impl Harness {
    fn get() -> &'static Self {
        static HARNESS: OnceLock<Harness> = OnceLock::new();
        HARNESS.get_or_init(|| {
            let features: Vec<&str> = FEATURES
                .iter()
                .filter(|(_, enabled)| *enabled)
                .map(|(feature, _)| *feature)
                .collect();
            let ffi = Ffi::harness(Workspace::new().unwrap(), &features).unwrap();
            let library = ffi.build().unwrap();
            Self { ffi, library }
        })
    }

    fn run(name: &str) {
        let harness = Self::get();
        let test = format!("tests/ffi/{name}.c");
        assert!(
            harness
                .ffi
                .program(&harness.library, Path::new(&test))
                .unwrap()
        );
    }
}

#[test]
fn features() {
    let features: Vec<&str> = FEATURES.iter().map(|(feature, _)| *feature).collect();
    assert_eq!(Workspace::new().unwrap().features().unwrap(), features);
}

#[test]
fn aeads() {
    Harness::run("aeads");
}

#[test]
fn ciphers() {
    Harness::run("ciphers");
}

#[test]
fn csprngs() {
    Harness::run("csprngs");
}

#[test]
fn error() {
    Harness::run("error");
}

#[test]
fn hashes() {
    Harness::run("hashes");
}

#[test]
fn kdfs() {
    Harness::run("kdfs");
}

#[test]
fn kems() {
    Harness::run("kems");
}

#[test]
fn key_exchange() {
    Harness::run("key_exchange");
}

#[test]
fn macs() {
    Harness::run("macs");
}

#[test]
fn memory() {
    Harness::run("memory");
}

#[test]
fn secret_sharing() {
    Harness::run("secret_sharing");
}

#[test]
fn signatures() {
    Harness::run("signatures");
}
