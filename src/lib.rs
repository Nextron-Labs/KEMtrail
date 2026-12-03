//! KEMtrail: post-quantum migration assessment for network services.
//!
//! The binary (`src/main.rs`) is a thin CLI over this library; integration
//! tests drive the library directly against local test servers.

pub mod assess;
pub mod guidance;
pub mod html;
pub mod import;
pub mod model;
pub mod net;
pub mod report;
pub mod scan;
pub mod ssh;
pub mod target;

pub mod tls {
    pub mod cert;
    pub mod codepoints;
    pub mod handshake;
    pub mod keyshare;
    pub mod probe;
    pub mod wire;
}
