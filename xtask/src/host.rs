use crate::{Cpu, Execute, Profile, Result, Workspace, Wycheproof};

pub struct Host;

impl Host {
    const TESTS: [&[&str]; 3] = [&[], &["--all-features"], &["--all-features", "--release"]];

    pub fn test(workspace: &Workspace, target: Option<&str>) -> Result<()> {
        let target = target.map_or_else(Vec::new, |target| {
            vec!["--target".to_owned(), target.to_owned()]
        });
        for flags in Self::TESTS {
            println!("xtask: cargo test {}", flags.join(" "));
            workspace
                .cargo()
                .arg("test")
                .args(flags)
                .args(&target)
                .run()?;
        }
        for features in Cpu::SETS {
            for release in [false, true] {
                let mut args = target.clone();
                if release {
                    args.push("--release".to_owned());
                }
                println!("xtask: cpu {features} {}", args.join(" "));
                Cpu::test(workspace, features, &args)?;
            }
        }
        println!("xtask: wycheproof {}", target.join(" "));
        Wycheproof::test(workspace, None, &target)?;
        for features in Cpu::SETS {
            println!("xtask: wycheproof {features} {}", target.join(" "));
            Wycheproof::test(workspace, Some(features), &target)?;
        }
        if target.is_empty() {
            let features = Profile::Ffi.features();
            println!("xtask: nightly cargo test --test ffi --features {features}");
            workspace
                .nightly("cargo")
                .args(["test", "--test", "ffi", "--features", features])
                .run()?;
        }
        Ok(())
    }
}
