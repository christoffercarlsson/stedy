mod bench;
mod cpu;
mod docs;
mod execute;
mod ffi;
mod host;
mod vectors;
mod workspace;
mod wycheproof;

use std::error::Error;

pub use bench::Bench;
pub use cpu::Cpu;
pub use docs::Docs;
pub use execute::Execute;
pub use ffi::{Ffi, Profile};
pub use host::Host;
pub use vectors::Vectors;
pub use workspace::Workspace;
pub use wycheproof::Wycheproof;

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;
