use crate::{Execute, Result, Workspace};

const CONFIG: [&str; 2] = [
    r#"target.'cfg(target_arch = "aarch64")'.rustflags=["-C", "target-feature=+aes,+sha2,+sha3"]"#,
    r#"target.'cfg(target_arch = "x86_64")'.rustflags=["-C", "target-feature=+aes,+pclmulqdq,+sha,+ssse3,+sse4.1"]"#,
];

pub struct Bench;

impl Bench {
    pub fn run(workspace: &Workspace) -> Result<()> {
        let mut command = workspace.cargo();
        command.arg("bench");
        for config in CONFIG {
            command.args(["--config", config]);
        }
        command.args(["--quiet", "--all-features"]).run()
    }
}
