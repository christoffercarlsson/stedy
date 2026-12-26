#![doc = include_str!("../docs/memory/README.md")]

mod block;
mod constant_time_eq;
mod wipe;

pub(crate) use {
    block::*,
    wipe::{Wipe, Wiped, zero},
};

pub use {
    constant_time_eq::constant_time_eq,
    wipe::{wipe, wipe_stack},
};
