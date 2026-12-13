//! Unified top-level facade for `.pnk` v1 containers, verification, patch operations, anchors, and runtime profiles.

#![deny(unsafe_code)]

pub mod kit;

pub use kit::{PnkKit, load};
pub use pnk_format;
pub use pnk_patchops;
pub use pnk_profile;
