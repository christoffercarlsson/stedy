use std::{
    env,
    fmt::Write,
    fs,
    io::{IsTerminal, stdout},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::{Execute, Result, Workspace};

const CONTROL: &str = "tests/ct/control.c";
const VALGRIND_ERROR: i32 = 99;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Ffi,
    Ct,
}

impl Profile {
    fn name(self) -> &'static str {
        match self {
            Self::Ffi => "ffi",
            Self::Ct => "ct",
        }
    }

    #[must_use]
    pub fn features(self) -> &'static str {
        match self {
            Self::Ffi => "aes,argon2,secret_sharing",
            Self::Ct => "aes,argon2,hazmat,secret_sharing",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Toolchain {
    Pinned,
    Nightly,
    Stable,
}

pub struct Ffi {
    workspace: Workspace,
    profile: Profile,
    toolchain: Toolchain,
    target: Option<String>,
    features: String,
    rustflags: String,
    cflags: String,
    defines: Vec<String>,
    dir: PathBuf,
}

impl Ffi {
    pub fn new(workspace: Workspace, profile: Profile, cpu: Option<&str>) -> Result<Self> {
        let target = match Self::var("FFI_TARGET", "") {
            target if target.is_empty() => workspace.host()?,
            target => target,
        };
        let features = Self::var("FFI_FEATURES", profile.features());
        let mut rustflags = Self::var("FFI_RUSTFLAGS", "");
        if let Some(cpu) = cpu {
            write!(rustflags, " -C target-feature={cpu}")?;
        }
        Self::with(
            workspace,
            profile,
            Toolchain::Pinned,
            Some(target),
            features,
            rustflags,
        )
    }

    pub fn harness(workspace: Workspace, features: &[&str]) -> Result<Self> {
        let executable = env::current_exe()?;
        let targets = workspace
            .command("rustc")
            .args(["--print", "target-list"])
            .read()?;
        let target = executable
            .ancestors()
            .filter_map(|ancestor| ancestor.file_name()?.to_str())
            .find(|name| targets.lines().any(|target| target == *name))
            .map(str::to_owned);
        let nightly = workspace
            .command("rustc")
            .arg("-vV")
            .read()?
            .lines()
            .any(|line| line.starts_with("release: ") && line.ends_with("-nightly"));
        let (toolchain, target) = match target {
            None if nightly => (Toolchain::Nightly, Some(workspace.host()?)),
            target if nightly => (Toolchain::Nightly, target),
            target => (Toolchain::Stable, target),
        };
        let mut rustflags = match env::var("RUSTFLAGS") {
            Ok(rustflags) => rustflags,
            Err(_) => Self::var("CARGO_BUILD_RUSTFLAGS", ""),
        };
        rustflags.push(' ');
        rustflags.push_str(&Self::var("FFI_RUSTFLAGS", ""));
        Self::with(
            workspace,
            Profile::Ffi,
            toolchain,
            target,
            features.join(","),
            rustflags,
        )
    }

    #[must_use]
    pub fn workspace(&self) -> &Workspace {
        &self.workspace
    }

    pub fn build(&self) -> Result<PathBuf> {
        self.config()?;
        let mut rustflags = String::from("--cfg stedy_ffi");
        if self.profile == Profile::Ct {
            rustflags.push_str(" --cfg stedy_ct");
        }
        rustflags.push(' ');
        rustflags.push_str(&self.rustflags);
        let mut command = if self.toolchain == Toolchain::Pinned {
            self.workspace.nightly("cargo")
        } else {
            self.workspace.cargo()
        };
        command
            .args(["rustc", "--quiet", "--lib", "--crate-type", "staticlib"])
            .args(["--profile", self.profile.name()])
            .args(["--features", &self.features])
            .env_remove("CARGO_BUILD_RUSTFLAGS")
            .env("RUSTFLAGS", rustflags);
        if self.toolchain != Toolchain::Stable {
            let build_std = if self.std() {
                "std,panic_abort"
            } else {
                "core"
            };
            command.args(["-Z", &format!("build-std={build_std}")]);
        }
        if let Some(target) = &self.target {
            command.args(["--target", target]);
        }
        command.run()?;
        Ok(self.dir.join("libstedy.a"))
    }

    pub fn program(&self, library: &Path, test: &Path) -> Result<bool> {
        let binary = self.dir.join(test.file_stem().ok_or("missing test name")?);
        let libs: &[&str] = if self.std() {
            &["-lpthread", "-ldl", "-lm"]
        } else {
            &[]
        };
        let mut runner = if self.profile == Profile::Ct {
            let mut runner = self.valgrind()?;
            runner.arg(&binary);
            runner
        } else {
            self.workspace.command(&binary)
        };
        Ok(self
            .compiler()?
            .args(&self.defines)
            .arg("-o")
            .args([&binary, test, library])
            .args(libs)
            .succeeds()?
            && runner.succeeds()?)
    }

    pub fn ct(&self) -> Result<bool> {
        let library = self.build()?;
        let control = self.workspace.path(CONTROL);
        let mut tests = self.workspace.files("tests/ffi", "c")?;
        tests.extend(self.workspace.files("tests/ct", "c")?);
        tests.retain(|test| *test != control);
        println!("running CT tests\n");
        let binary = self.dir.join("control");
        let detected = self
            .compiler()?
            .arg("-o")
            .args([&binary, &control])
            .succeeds()?
            && self.valgrind()?.arg(&binary).stderr(Stdio::null()).code()? == Some(VALGRIND_ERROR);
        let mut failed = (!detected).then_some(control);
        let mut count = 0;
        for test in tests {
            if failed.is_some() {
                break;
            }
            if !self.program(&library, &test)? {
                failed = Some(test);
            }
            count += 1;
        }
        let (color, result, detail) = match &failed {
            Some(failed) => (
                31,
                "FAILED",
                self.workspace.relative(failed).display().to_string(),
            ),
            None => (32, "ok", format!("{count} programs passed")),
        };
        if stdout().is_terminal() {
            println!("test result: \x1b[{color}m{result}\x1b[0m. {detail}");
        } else {
            println!("test result: {result}. {detail}");
        }
        Ok(failed.is_none())
    }

    fn with(
        workspace: Workspace,
        profile: Profile,
        toolchain: Toolchain,
        target: Option<String>,
        features: String,
        rustflags: String,
    ) -> Result<Self> {
        let mut dir = workspace.target_dir()?;
        if let Some(target) = &target {
            dir.push(target);
        }
        dir.push(profile.name());
        let mut cflags = Self::var("FFI_CFLAGS", "-std=c99 -Wall -Wextra -Werror -pedantic");
        if profile == Profile::Ct {
            cflags.push_str(" -DSTEDY_CT -g");
        }
        let sanitizer = Self::var("FFI_SANITIZER", "");
        let mut rustflags = rustflags;
        if !sanitizer.is_empty() {
            write!(rustflags, " -Zsanitizer={sanitizer}")?;
            write!(cflags, " -fsanitize={sanitizer}")?;
        }
        let mut ffi = Self {
            workspace,
            profile,
            toolchain,
            target,
            features,
            rustflags,
            cflags,
            defines: Vec::new(),
            dir,
        };
        ffi.defines = ffi.defines()?;
        Ok(ffi)
    }

    fn config(&self) -> Result<()> {
        let mut config = String::from("#ifndef STEDY_CONFIG_H\n#define STEDY_CONFIG_H\n\n");
        for feature in self
            .features
            .split(',')
            .filter(|feature| !feature.is_empty())
        {
            writeln!(config, "#define STEDY_{}", feature.to_uppercase())?;
        }
        config.push('\n');
        for source in self.workspace.files("src/ffi", "rs")? {
            for line in fs::read_to_string(source)?.lines() {
                if let Some((name, words)) = Self::words(line) {
                    writeln!(config, "#define {name} {words}")?;
                }
            }
        }
        config.push_str("\n#endif\n");
        fs::create_dir_all(&self.dir)?;
        fs::write(self.dir.join("config.h"), config)?;
        Ok(())
    }

    fn var(name: &str, default: &str) -> String {
        env::var(name)
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| default.to_owned())
    }

    fn words(line: &str) -> Option<(&str, &str)> {
        let (name, words) = line
            .strip_prefix("const ")?
            .strip_suffix(';')?
            .split_once(": usize = ")?;
        let valid = name.starts_with("STEDY_")
            && name.ends_with("_WORDS")
            && name
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            && words.bytes().all(|byte| byte.is_ascii_digit());
        valid.then_some((name, words))
    }

    fn std(&self) -> bool {
        self.features.split(',').any(|feature| feature == "std")
    }

    fn defines(&self) -> Result<Vec<String>> {
        let mut command = if self.toolchain == Toolchain::Pinned {
            self.workspace.nightly("rustc")
        } else {
            self.workspace.command("rustc")
        };
        if let Some(target) = &self.target {
            command.args(["--target", target]);
        }
        let cfg = command
            .args(["--print", "cfg"])
            .args(self.rustflags.split_whitespace())
            .read()?;
        Ok(cfg
            .lines()
            .filter_map(|line| line.strip_prefix("target_feature=\"")?.strip_suffix('"'))
            .map(|feature| {
                format!(
                    "-DSTEDY_TARGET_FEATURE_{}",
                    feature.to_uppercase().replace(['.', '-'], "_")
                )
            })
            .collect())
    }

    fn compiler(&self) -> Result<Command> {
        let mut command = self.workspace.words(&Self::var("CC", "cc"))?;
        if self
            .target
            .as_deref()
            .is_some_and(|target| target.starts_with("i686"))
        {
            command.arg("-m32");
        }
        command
            .args(self.cflags.split_whitespace())
            .arg("-Iinclude")
            .arg("-I")
            .arg(&self.dir);
        Ok(command)
    }

    fn valgrind(&self) -> Result<Command> {
        let mut command = self.workspace.words(&Self::var("VALGRIND", "valgrind"))?;
        command
            .args(Self::var("VALGRIND_FLAGS", "--quiet").split_whitespace())
            .arg(format!("--error-exitcode={VALGRIND_ERROR}"));
        Ok(command)
    }
}
