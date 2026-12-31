//! The RLN zone query protocol, `/logos/rln/zone-query/1.0.0` (`docs/zone-query.md`): a node
//! asks a service beside the RLN zone for the valid roots of a registry's tree, or for one
//! leaf's Merkle path.

pub mod http;
pub mod source;
pub mod wire;

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "server")]
pub mod server;

pub use source::{
    handle_request, handle_request_among, valid_window, Settlement, SourceError,
    ZoneHistoricalRoots, ZoneProof, ZoneRoot, ZoneRoots, ZoneSource,
};
pub use wire::{Head, HistoricalRoot, Proof, Query, Request, Response, Root, Status};

/// The libp2p protocol id, and the service id the service advertises under.
pub const PROTOCOL_ID: &str = "/logos/rln/zone-query/1.0.0";

/// The `version` every message of this crate carries.
pub const PROTOCOL_VERSION: u32 = 1;

/// The depth of the membership tree: every path has this many levels.
pub const TREE_DEPTH: usize = 20;

/// The RFC's valid-root window.
pub const ROOTS_WINDOW: u32 = 5;

/// The most roots one answer carries; a larger `window_size` is served as this.
pub const MAX_WINDOW_SIZE: u32 = 64;

/// The most historical roots one `RootsInRange` answer carries.
pub const MAX_HISTORY_ROOTS: u32 = 500;

/// The most slashed identity secrets one roots answer carries.
pub const MAX_SLASHED_SECRETS: usize = 1024;

/// A proof is served only at a root among the newest this many valid roots.
pub const PROOF_ROOT_WINDOW: u32 = ROOTS_WINDOW;

/// The largest request frame a service reads.
pub const MAX_REQUEST_BYTES: usize = 512;
