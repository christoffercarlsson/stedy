use std::env;

use crate::{Execute, Result, Workspace};

pub struct Cpu;

impl Cpu {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    const FEATURES: [&str; 5] = ["aes", "pclmulqdq", "sha", "ssse3", "sse4.1"];
    #[cfg(target_arch = "aarch64")]
    const FEATURES: [&str; 3] = ["aes", "sha2", "sha3"];
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    const FEATURES: [&str; 0] = [];

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub const SETS: &[&str] = &["+aes,+pclmulqdq", "+sha,+ssse3,+sse4.1"];
    #[cfg(target_arch = "aarch64")]
    pub const SETS: &[&str] = &["+aes", "+sha2", "+sha3", "+sha2,+sha3"];
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    pub const SETS: &[&str] = &[];

    #[must_use]
    pub fn features() -> Vec<&'static str> {
        Self::FEATURES
            .into_iter()
            .filter(|feature| Self::detected(feature) == Some(true))
            .collect()
    }

    pub fn supports(features: &str) -> Result<bool> {
        let mut missing = Vec::new();
        for feature in features.split(',') {
            let name = feature.strip_prefix('+').unwrap_or(feature);
            match Self::detected(name) {
                Some(true) => {}
                Some(false) => missing.push(name),
                None => return Err(format!("unknown target feature: {name}").into()),
            }
        }
        if missing.is_empty() {
            return Ok(true);
        }
        let prefix = if env::var_os("GITHUB_ACTIONS").is_some() {
            "::warning::"
        } else {
            ""
        };
        println!("{prefix}skipping: the CPU lacks {}", missing.join(", "));
        Ok(false)
    }

    pub fn test(workspace: &Workspace, features: &str, args: &[String]) -> Result<()> {
        if !Self::supports(features)? {
            return Ok(());
        }
        workspace
            .cargo()
            .args(["test", "--all-features"])
            .args(args)
            .env_remove("RUSTFLAGS")
            .env(
                "CARGO_BUILD_RUSTFLAGS",
                format!("-C target-feature={features}"),
            )
            .run()
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    fn detected(feature: &str) -> Option<bool> {
        Some(match feature {
            "aes" => std::arch::is_x86_feature_detected!("aes"),
            "pclmulqdq" => std::arch::is_x86_feature_detected!("pclmulqdq"),
            "sha" => std::arch::is_x86_feature_detected!("sha"),
            "ssse3" => std::arch::is_x86_feature_detected!("ssse3"),
            "sse4.1" => std::arch::is_x86_feature_detected!("sse4.1"),
            _ => return None,
        })
    }

    #[cfg(target_arch = "aarch64")]
    fn detected(feature: &str) -> Option<bool> {
        Some(match feature {
            "aes" => std::arch::is_aarch64_feature_detected!("aes"),
            "sha2" => std::arch::is_aarch64_feature_detected!("sha2"),
            "sha3" => std::arch::is_aarch64_feature_detected!("sha3"),
            _ => return None,
        })
    }

    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    fn detected(_: &str) -> Option<bool> {
        None
    }
}
