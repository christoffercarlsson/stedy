use crate::{Cpu, Execute, Result, Workspace};

pub struct Wycheproof;

impl Wycheproof {
    pub fn test(workspace: &Workspace, cpu: Option<&str>, args: &[String]) -> Result<()> {
        let mut rustflags = String::from("--cfg stedy_wycheproof");
        if let Some(cpu) = cpu {
            if !Cpu::supports(cpu)? {
                return Ok(());
            }
            rustflags.push_str(" -C target-feature=");
            rustflags.push_str(cpu);
        }
        workspace
            .cargo()
            .args([
                "test",
                "--test",
                "wycheproof",
                "--all-features",
                "--release",
            ])
            .args(args)
            .args(["--", "--nocapture"])
            .env_remove("CARGO_BUILD_RUSTFLAGS")
            .env("RUSTFLAGS", rustflags)
            .run()
    }
}
