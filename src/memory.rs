#![doc = include_str!("../docs/memory/README.md")]

mod block;
mod constant_time_eq;

pub(crate) use block::*;

pub use constant_time_eq::constant_time_eq;
