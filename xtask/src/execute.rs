use std::{error::Error, fmt::Display, process::Command};

use crate::Result;

pub trait Execute {
    fn run(&mut self) -> Result<()>;
    fn succeeds(&mut self) -> Result<bool>;
    fn code(&mut self) -> Result<Option<i32>>;
    fn read(&mut self) -> Result<String>;
    fn failure(&self, reason: &dyn Display) -> Box<dyn Error>;
}

impl Execute for Command {
    fn run(&mut self) -> Result<()> {
        let status = self.status().map_err(|error| self.failure(&error))?;
        if status.success() {
            Ok(())
        } else {
            Err(self.failure(&status))
        }
    }

    fn succeeds(&mut self) -> Result<bool> {
        Ok(self.code()? == Some(0))
    }

    fn code(&mut self) -> Result<Option<i32>> {
        match self.status() {
            Ok(status) => Ok(status.code()),
            Err(error) => Err(self.failure(&error)),
        }
    }

    fn read(&mut self) -> Result<String> {
        let output = self.output().map_err(|error| self.failure(&error))?;
        if output.status.success() {
            Ok(String::from_utf8(output.stdout)?)
        } else {
            Err(format!(
                "{}\n{}",
                self.failure(&output.status),
                String::from_utf8_lossy(&output.stderr).trim_end()
            )
            .into())
        }
    }

    fn failure(&self, reason: &dyn Display) -> Box<dyn Error> {
        format!("{}: {reason}", self.get_program().display()).into()
    }
}
