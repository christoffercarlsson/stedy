use std::fs;

use crate::{Execute, Result, Workspace};

const REF: &str = "main";
const CCTV: &str = "tests/cctv/vectors";
const WYCHEPROOF: &str = "tests/wycheproof/vectors";
const WYCHEPROOF_FILES: [&str; 50] = [
    "aes_gcm",
    "chacha20_poly1305",
    "ecdh_secp256r1_ecpoint",
    "ecdh_secp384r1_ecpoint",
    "ecdh_secp521r1_ecpoint",
    "ecdsa_secp256r1_sha256_p1363",
    "ecdsa_secp384r1_sha384_p1363",
    "ecdsa_secp521r1_sha512_p1363",
    "ed448",
    "ed25519",
    "hkdf_sha1",
    "hkdf_sha256",
    "hkdf_sha384",
    "hkdf_sha512",
    "hmac_sha1",
    "hmac_sha256",
    "hmac_sha384",
    "hmac_sha3_224",
    "hmac_sha3_256",
    "hmac_sha3_384",
    "hmac_sha3_512",
    "hmac_sha512",
    "mldsa_44_sign_noseed",
    "mldsa_44_sign_seed",
    "mldsa_44_verify",
    "mldsa_65_sign_noseed",
    "mldsa_65_sign_seed",
    "mldsa_65_verify",
    "mldsa_87_sign_noseed",
    "mldsa_87_sign_seed",
    "mldsa_87_verify",
    "mlkem_1024",
    "mlkem_1024_encaps",
    "mlkem_1024_keygen_seed",
    "mlkem_1024_semi_expanded_decaps",
    "mlkem_512",
    "mlkem_512_encaps",
    "mlkem_512_keygen_seed",
    "mlkem_512_semi_expanded_decaps",
    "mlkem_768",
    "mlkem_768_encaps",
    "mlkem_768_keygen_seed",
    "mlkem_768_semi_expanded_decaps",
    "pbkdf2_hmacsha1",
    "pbkdf2_hmacsha256",
    "pbkdf2_hmacsha384",
    "pbkdf2_hmacsha512",
    "x448",
    "x25519",
    "xchacha20_poly1305",
];

pub struct Vectors;

impl Vectors {
    pub fn update(workspace: &Workspace) -> Result<()> {
        Self::fetch_cctv(workspace)?;
        Self::fetch_wycheproof(workspace)
    }

    fn fetch_cctv(workspace: &Workspace) -> Result<()> {
        let url = format!("https://raw.githubusercontent.com/C2SP/CCTV/{REF}/ed25519");
        Self::fetch(workspace, &url, CCTV, &["LICENSE", "ed25519vectors.json"])?;
        println!("{CCTV}: 1 file from C2SP/CCTV@{REF}");
        Ok(())
    }

    fn fetch_wycheproof(workspace: &Workspace) -> Result<()> {
        let url = format!("https://raw.githubusercontent.com/C2SP/wycheproof/{REF}");
        let files = WYCHEPROOF_FILES.map(|file| format!("testvectors_v1/{file}_test.json"));
        let mut files: Vec<&str> = files.iter().map(String::as_str).collect();
        files.push("LICENSE");
        Self::fetch(workspace, &url, WYCHEPROOF, &files)?;
        println!(
            "{WYCHEPROOF}: {} files from C2SP/wycheproof@{REF}",
            WYCHEPROOF_FILES.len()
        );
        Ok(())
    }

    fn fetch(workspace: &Workspace, url: &str, dir: &str, files: &[&str]) -> Result<()> {
        fs::create_dir_all(workspace.path(dir))?;
        let mut command = workspace.command("curl");
        command.args(["-fsSL", "--parallel", "--output-dir", dir]);
        for file in files {
            command.args(["-O", &format!("{url}/{file}")]);
        }
        command.run()
    }
}
