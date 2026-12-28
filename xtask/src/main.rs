use std::{env, process::ExitCode};

use xtask::{Bench, Cpu, Docs, Ffi, Host, Profile, Result, Vectors, Workspace, Wycheproof};

const USAGE: &str = "\
usage: cargo xtask <task> [args]

tasks:
  bench       run the benchmarks
  cpu         list the CPU features the library can use, or with a feature
              list such as +sha2,+sha3 run the tests built for those features
  ct          run the constant-time tests under Valgrind, optionally built
              for a feature list such as +aes,+sha2
  docs        build the documentation
  ffi         build the FFI static library
  host        run every test configuration for this machine, or for a
              target such as i686-unknown-linux-gnu
  vectors     fetch the CCTV and Wycheproof test vectors
  wycheproof  run the Wycheproof tests including the hazmat vectors,
              optionally built for a feature list such as +aes";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let (task, args) = args
        .split_first()
        .map_or(("", &[][..]), |(task, args)| (task, args));
    match run(task, args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(task: &str, args: &[String]) -> Result<bool> {
    let workspace = Workspace::new()?;
    match task {
        "bench" => Bench::run(&workspace)?,
        "cpu" => match args.split_first() {
            Some((features, args)) => Cpu::test(&workspace, features, args)?,
            None => println!("{}", Cpu::features().join(",")),
        },
        "ct" => {
            let cpu = args.first().map(String::as_str);
            if let Some(cpu) = cpu
                && !Cpu::supports(cpu)?
            {
                return Ok(true);
            }
            return Ffi::new(workspace, Profile::Ct, cpu)?.ct();
        }
        "docs" => {
            let index = Docs::build(&workspace)?;
            println!("{}", workspace.relative(&index).display());
        }
        "ffi" => {
            let ffi = Ffi::new(workspace, Profile::Ffi, None)?;
            println!("{}", ffi.workspace().relative(&ffi.build()?).display());
        }
        "host" => Host::test(&workspace, args.first().map(String::as_str))?,
        "vectors" => Vectors::update(&workspace)?,
        "wycheproof" => Wycheproof::test(&workspace, args.first().map(String::as_str), &[])?,
        _ => {
            eprintln!("{USAGE}");
            return Ok(false);
        }
    }
    Ok(true)
}
