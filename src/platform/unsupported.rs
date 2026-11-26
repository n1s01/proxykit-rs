//! Platform backend for every OS without interface binding (FreeBSD, OpenBSD,
//! NetBSD, ...). Contract: `platform/mod.rs`. Adding an OS means a new
//! backend module and narrowing the `cfg` that selects this one.

use std::io;

use super::{AsSocket, Iface, Platform};

pub(super) const SUPPORTED: bool = false;

pub(super) fn info() -> Platform {
    Platform {
        os: std::env::consts::OS,
        bypass: false,
        socket_option: "",
        route_table: "",
        notes: vec!["no interface binding: set DialOptions::advanced.disable_bypass to use the system route"],
    }
}

pub(super) fn interfaces() -> io::Result<Vec<Iface>> {
    Ok(Vec::new())
}

pub(super) fn bind<S: AsSocket>(_: &S, _: bool, _: &Iface) -> io::Result<()> {
    Err(io::Error::other(crate::Error::new(crate::ErrorKind::BypassUnsupported)))
}

pub(super) fn physical_name(_: &str) -> bool {
    false
}

pub(super) fn default_routes(_: &[Iface]) -> Option<Vec<u32>> {
    None
}
