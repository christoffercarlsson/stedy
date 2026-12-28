use std::{
    env,
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

use crate::{Execute, Result};

pub struct Workspace {
    root: PathBuf,
    nightly: String,
}

impl Workspace {
    pub fn new() -> Result<Self> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or("missing workspace root")?
            .to_owned();
        let nightly = fs::read_to_string(root.join(".rust-nightly"))?
            .trim()
            .to_owned();
        Ok(Self { root, nightly })
    }

    #[must_use]
    pub fn path(&self, path: impl AsRef<Path>) -> PathBuf {
        self.root.join(path)
    }

    #[must_use]
    pub fn relative<'a>(&self, path: &'a Path) -> &'a Path {
        path.strip_prefix(&self.root).unwrap_or(path)
    }

    #[must_use]
    pub fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut command = Command::new(program);
        command.current_dir(&self.root);
        command
    }

    pub fn words(&self, line: &str) -> Result<Command> {
        let mut words = line.split_whitespace();
        let mut command = self.command(words.next().ok_or("empty command")?);
        command.args(words);
        Ok(command)
    }

    #[must_use]
    pub fn cargo(&self) -> Command {
        self.command(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
    }

    #[must_use]
    pub fn nightly(&self, program: &str) -> Command {
        let mut command = self.command("rustup");
        command
            .args(["run", &self.nightly, program])
            .env_remove("CARGO");
        command
    }

    pub fn files(&self, dir: &str, extension: &str) -> Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(self.path(dir))? {
            let path = entry?.path();
            if path.extension().is_some_and(|found| found == extension) {
                files.push(path);
            }
        }
        files.sort();
        Ok(files)
    }

    pub fn host(&self) -> Result<String> {
        let version = self.command("rustc").arg("-vV").read()?;
        let host = version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .ok_or("missing host target")?;
        Ok(host.to_owned())
    }

    pub fn target_dir(&self) -> Result<PathBuf> {
        let metadata = self.metadata()?;
        let dir = metadata["target_directory"]
            .as_str()
            .ok_or("missing target directory")?;
        Ok(dir.into())
    }

    pub fn features(&self) -> Result<Vec<String>> {
        let metadata = self.metadata()?;
        let features = metadata["packages"]
            .as_array()
            .and_then(|packages| {
                packages.iter().find(|package| package["name"] == "stedy")?["features"].as_object()
            })
            .ok_or("missing features")?;
        Ok(features.keys().cloned().collect())
    }

    fn metadata(&self) -> Result<Value> {
        let metadata = self
            .cargo()
            .args(["metadata", "--format-version", "1", "--no-deps"])
            .read()?;
        Ok(serde_json::from_str(&metadata)?)
    }
}
