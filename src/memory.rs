#![doc = include_str!("../docs/memory/README.md")]

mod block;
mod ct_eq;
mod wipe;

pub(crate) use {
    block::*,
    wipe::{Wipe, Wiped, zero},
};

pub use {
    ct_eq::ct_eq,
    wipe::{wipe, wipe_stack},
};
