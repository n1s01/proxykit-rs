//! Route selection: how the TCP socket reaches the PROXY (not the target).
//!
//! ```text
//! DialOptions::default()                          -> Route::Bypass (default)
//! DialOptions { bypass: BypassOptions { .. } }    -> Route::Bypass, tuned
//! advanced: { disable_bypass: true }              -> Route::System (OS routing table, i.e. through a VPN)
//! advanced: { forward: Some(f) }                  -> Route::Custom (f owns the whole route)
//! ```
//!
//! Conflicting combinations are rejected with `ErrorKind::Invalid` rather than
//! one silently winning. On a platform without bypass the default fails with
//! `ErrorKind::BypassUnsupported`; the caller opts out explicitly.

use std::{fmt, sync::OnceLock};

use serde::Serialize;

use crate::{
    bypass::Bypass,
    dial::{DialOptions, Dialer, Forward},
    error::Result,
    spec::Spec,
};

/// Route overrides that switch the default VPN bypass off. Use them only when
/// traffic to the proxy must follow the OS routing table or a custom transport.
#[derive(Clone, Debug, Default)]
pub struct AdvancedDialOptions {
    /// Sends the connection to the proxy through the OS routing table, which
    /// includes any active VPN/TUN. Required where
    /// [`bypass_supported`](crate::bypass_supported) is false.
    pub disable_bypass: bool,
    /// Replaces the built-in route entirely: opens only the connection to the
    /// proxy. Inject custom DNS, tracing or test transports here. Takes
    /// precedence over `disable_bypass`; bypass settings cannot be combined
    /// with it.
    pub forward: Option<Forward>,
}

/// How a [`Dialer`] reaches its proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    /// The socket is pinned to a physical interface, around VPN tunnels.
    Bypass,
    /// The OS routing table (`advanced.disable_bypass`).
    System,
    /// `advanced.forward`.
    Custom,
}

impl Route {
    pub fn as_str(self) -> &'static str {
        match self {
            Route::Bypass => "bypass",
            Route::System => "system",
            Route::Custom => "custom",
        }
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The single place that turns [`DialOptions`] into a forward dialer.
pub(crate) fn build_route(opts: &DialOptions) -> Result<(Forward, Route)> {
    let adv = &opts.advanced;
    if let Some(forward) = &adv.forward {
        if !opts.bypass.is_zero() {
            return Err(crate::Error::invalid("bypass settings cannot be combined with advanced.forward"));
        }
        return Ok((forward.clone(), Route::Custom));
    }
    if adv.disable_bypass {
        if !opts.bypass.is_zero() {
            return Err(crate::Error::invalid("bypass settings cannot be combined with advanced.disable_bypass"));
        }
        return Ok((Forward::system(), Route::System));
    }
    Ok((Bypass::new(&opts.bypass)?.forward(), Route::Bypass))
}

/// Builds the route of one operation once (lazily, on the first Dialer) and
/// hands it to every Dialer of that operation. With the default bypass this
/// shares the DNS cache, the DoT preference and the interface choice across
/// all proxies of a `check_all` or all candidates of a `detect`. Scoped to the
/// operation, never global.
pub(crate) struct SharedRoute {
    opts: DialOptions,
    route: OnceLock<Result<(Forward, Route)>>,
}

impl SharedRoute {
    pub(crate) fn new(opts: DialOptions) -> SharedRoute {
        SharedRoute { opts, route: OnceLock::new() }
    }

    pub(crate) fn get(&self) -> Result<(Forward, Route)> {
        self.route.get_or_init(|| build_route(&self.opts)).clone()
    }

    /// A Dialer on this route; a bad spec is reported ahead of route problems.
    pub(crate) fn dialer(&self, spec: Spec) -> Result<Dialer> {
        Dialer::with_route(spec, &self.opts, || self.get())
    }
}
