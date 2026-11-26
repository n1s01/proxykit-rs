//! Platform layer: the ONLY place where operating systems differ.
//!
//! Every OS-specific line lives in exactly one backend module selected by
//! `cfg`. Each backend provides the same functions (`info`, `interfaces`,
//! `bind`, `physical_name`, `default_routes`), so a missing one is a compile
//! error on that OS. Portable code (`bypass`) calls `backend::*` only.
//!
//! ```text
//! module          target_os                 bypass  socket option              route table
//! darwin.rs       macos (ios compiles)      yes     IP_BOUND_IF/IPV6_BOUND_IF  sysctl NET_RT_DUMP
//! linux.rs        linux (android compiles)  yes     SO_BINDTODEVICE            /proc/net/route
//! windows.rs      windows                   yes     IP_UNICAST_IF              GetIpForwardTable
//! unsupported.rs  everything else           no      -                          -
//! ```
//!
//! Targets are desktop Windows, macOS and Linux. ios and android compile but
//! are not supported: cellular interfaces have no MAC or broadcast and are
//! never picked. On an unsupported OS the default route (bypass) cannot be
//! built, so `Dialer::new` fails with `ErrorKind::BypassUnsupported` until the
//! caller sets `DialOptions::advanced.disable_bypass`. No silent downgrade.

use std::{io, net::IpAddr};

use serde::Serialize;

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[path = "darwin.rs"]
mod backend;
#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "linux.rs"]
mod backend;
#[cfg(windows)]
#[path = "windows.rs"]
mod backend;
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux", target_os = "android", windows)))]
#[path = "unsupported.rs"]
mod backend;

#[cfg(unix)]
pub(crate) use std::os::fd::AsFd as AsSocket;
#[cfg(windows)]
pub(crate) use std::os::windows::io::AsSocket;
#[cfg(not(any(unix, windows)))]
pub(crate) trait AsSocket {}
#[cfg(not(any(unix, windows)))]
impl<T> AsSocket for T {}

/// How this build implements VPN bypass. Fixed at compile time; see
/// [`current_platform`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Platform {
    /// `std::env::consts::OS` of this build.
    pub os: &'static str,
    /// Whether interface binding is implemented. When false, every
    /// [`Dialer`](crate::Dialer) needs `DialOptions::advanced.disable_bypass`.
    pub bypass: bool,
    /// The mechanism that pins a socket to an interface.
    #[serde(skip_serializing_if = "str::is_empty")]
    pub socket_option: &'static str,
    /// The source used to rank candidate interfaces by their default route.
    /// Empty means candidates keep system order.
    #[serde(skip_serializing_if = "str::is_empty")]
    pub route_table: &'static str,
    /// OS-specific caveats worth showing to an operator.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<&'static str>,
}

/// The bypass implementation compiled into this binary (Go `CurrentPlatform`).
pub fn current_platform() -> Platform {
    backend::info()
}

/// Shorthand for `current_platform().bypass`.
pub fn bypass_supported() -> bool {
    backend::SUPPORTED
}

/// One network interface as the bypass sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Iface {
    pub name: String,
    pub index: u32,
    pub up: bool,
    pub running: bool,
    pub loopback: bool,
    pub point_to_point: bool,
    pub broadcast: bool,
    pub has_mac: bool,
    /// A global unicast IPv4 or IPv6 address (not loopback or link-local).
    pub routable: bool,
}

pub(crate) fn interfaces() -> io::Result<Vec<Iface>> {
    backend::interfaces()
}

/// Pins an unconnected socket to `iface` before connect.
pub(crate) fn bind<S: AsSocket>(socket: &S, ipv6: bool, iface: &Iface) -> io::Result<()> {
    backend::bind(socket, ipv6, iface)
}

/// Whether a name may belong to Wi-Fi or Ethernet. A coarse filter; MAC and
/// broadcast checks follow.
pub(crate) fn physical_name(name: &str) -> bool {
    backend::physical_name(name)
}

/// Indexes of interfaces owning an IPv4 default route, best first. `None`
/// means the routing table is unavailable and system order wins.
pub(crate) fn default_routes(ifaces: &[Iface]) -> Option<Vec<u32>> {
    backend::default_routes(ifaces)
}

/// Go `net.IP.IsGlobalUnicast`: private ranges count, link-local does not.
pub(crate) fn global_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified() || v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            let link_local = v6.segments()[0] & 0xffc0 == 0xfe80;
            !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || link_local)
        }
    }
}

/// Tunnel, bridge and hypervisor adapters by name. Linux and Windows have no
/// naming scheme for physical adapters, so their `physical_name` negates this.
#[cfg_attr(any(target_os = "macos", target_os = "ios"), allow(dead_code))]
pub(crate) fn virtual_name(name: &str) -> bool {
    const MARKS: &[&str] = &[
        "tun", "tap", "wg", "ppp", "warp", "vpn", "wireguard", "tailscale", "zerotier", "zt", "xray", "v2ray",
        "sing-box", "clash", "mihomo", "hiddify", "nekoray", "outline", "nordlynx", "ipsec", "docker", "veth", "br-",
        "virbr", "vmnet", "vmware", "virtual", "vethernet", "hyper-v", "loopback", "bluetooth",
    ];
    let name = name.to_lowercase();
    MARKS.iter().any(|m| name.contains(m))
}

/// Interfaces from `getifaddrs`, shared by the unix backends.
#[cfg(unix)]
#[cfg_attr(not(any(target_os = "macos", target_os = "ios", target_os = "linux", target_os = "android")), allow(dead_code))]
fn unix_interfaces() -> io::Result<Vec<Iface>> {
    use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags};

    let mut out: Vec<Iface> = Vec::new();
    for ifa in getifaddrs().map_err(io::Error::from)? {
        let pos = match out.iter().position(|i| i.name == ifa.interface_name) {
            Some(p) => p,
            None => {
                let index = nix::net::if_::if_nametoindex(ifa.interface_name.as_str()).unwrap_or(0);
                out.push(Iface { name: ifa.interface_name.clone(), index, ..Iface::default() });
                out.len() - 1
            }
        };
        let iface = &mut out[pos];
        let flags = ifa.flags;
        iface.up = flags.contains(InterfaceFlags::IFF_UP);
        iface.running = flags.contains(InterfaceFlags::IFF_RUNNING);
        iface.loopback = flags.contains(InterfaceFlags::IFF_LOOPBACK);
        iface.point_to_point = flags.contains(InterfaceFlags::IFF_POINTOPOINT);
        iface.broadcast = flags.contains(InterfaceFlags::IFF_BROADCAST);
        if let Some(addr) = ifa.address {
            if addr.as_link_addr().is_some_and(|l| l.addr().is_some_and(|mac| mac != [0; 6])) {
                iface.has_mac = true;
            }
            let ip = addr
                .as_sockaddr_in()
                .map(|s| IpAddr::V4(s.ip()))
                .or_else(|| addr.as_sockaddr_in6().map(|s| IpAddr::V6(s.ip())));
            if ip.is_some_and(global_unicast) {
                iface.routable = true;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_names() {
        for (name, want) in [
            ("utun3", true),
            ("wg0", true),
            ("Cloudflare WARP", true),
            ("vEthernet (WSL)", true),
            ("tailscale0", true),
            ("docker0", true),
            ("eth0", false),
            ("Wi-Fi", false),
            ("enp3s0", false),
        ] {
            assert_eq!(virtual_name(name), want, "{name}");
        }
    }

    #[test]
    fn global_unicast_matches_go() {
        for (ip, want) in [
            ("192.168.1.5", true),
            ("8.8.8.8", true),
            ("169.254.1.1", false),
            ("127.0.0.1", false),
            ("0.0.0.0", false),
            ("255.255.255.255", false),
            ("2001:db8::1", true),
            ("fe80::1", false),
            ("::1", false),
            ("ff02::1", false),
        ] {
            assert_eq!(global_unicast(ip.parse().unwrap()), want, "{ip}");
        }
    }

    #[test]
    fn platform_is_consistent() {
        let p = current_platform();
        assert!(!p.os.is_empty());
        assert_eq!(p.bypass, bypass_supported());
        if p.bypass {
            assert!(!p.socket_option.is_empty());
        }
    }
}
