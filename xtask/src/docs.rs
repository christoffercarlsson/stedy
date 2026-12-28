use std::path::PathBuf;

use crate::{Execute, Result, Workspace};

pub struct Docs;

impl Docs {
    pub fn build(workspace: &Workspace) -> Result<PathBuf> {
        workspace
            .nightly("cargo")
            .args(["doc", "--quiet", "--all-features"])
            .args([
                "--config",
                "build.rustdocflags=['--cfg', 'docsrs', '-D', 'warnings']",
            ])
            .run()?;
        Ok(workspace.target_dir()?.join("doc/stedy/index.html"))
    }
}
