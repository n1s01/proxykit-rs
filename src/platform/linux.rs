//! Platform backend for desktop Linux. android compiles through this module
//! but is not a supported target. Contract: `platform/mod.rs`.

use std::{collections::HashMap, io};

use super::{AsSocket, Iface, Platform};

pub(super) const SUPPORTED: bool = true;

pub(super) fn info() -> Platform {
    Platform {
        os: std::env::consts::OS,
        bypass: true,
        socket_option: "SO_BINDTODEVICE",
        route_table: "/proc/net/route",
        notes: vec![
            "SO_BINDTODEVICE needs Linux 5.7+ or CAP_NET_RAW; older kernels fail with EPERM",
            "/proc/net/route shows the main table only; policy-routed VPNs leave it intact",
        ],
    }
}

pub(super) fn interfaces() -> io::Result<Vec<Iface>> {
    super::unix_interfaces()
}

pub(super) fn bind<S: AsSocket>(socket: &S, _ipv6: bool, iface: &Iface) -> io::Result<()> {
    socket2::SockRef::from(socket).bind_device(Some(iface.name.as_bytes()))
}

pub(super) fn physical_name(name: &str) -> bool {
    !super::virtual_name(name)
}

pub(super) fn default_routes(ifaces: &[Iface]) -> Option<Vec<u32>> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    // One interface dump for the whole table, already taken by the caller.
    let indexes: HashMap<&str, u32> = ifaces.iter().map(|i| (i.name.as_str(), i.index)).collect();
    Some(parse_proc_net_route(&table, |name| indexes.get(name).copied()))
}

/// IPv4 default routes from /proc/net/route, lowest metric first. Columns:
/// Iface Destination Gateway Flags RefCnt Use Metric Mask ...; addresses are
/// hex in host byte order, so zero is zero either way.
pub(crate) fn parse_proc_net_route(table: &str, index: impl Fn(&str) -> Option<u32>) -> Vec<u32> {
    const RTF_UP: u32 = 0x1;
    let mut routes: Vec<(u32, u32)> = Vec::new();
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(f[3], 16) else { continue };
        if flags & RTF_UP == 0 {
            continue;
        }
        let Ok(metric) = f[6].parse::<u32>() else { continue };
        if let Some(i) = index(f[0]) {
            routes.push((i, metric));
        }
    }
    routes.sort_by_key(|r| r.1);
    routes.into_iter().map(|r| r.0).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net_route() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
            down0\t00000000\t01000001\t0002\t0\t0\t1\t00000000\t0\t0\t0\n\
            gone0\t00000000\t01000001\t0003\t0\t0\t1\t00000000\t0\t0\t0\n";
        let got = parse_proc_net_route(table, |name| match name {
            "wlan0" => Some(3),
            "eth0" => Some(2),
            "down0" => Some(9),
            _ => None,
        });
        assert_eq!(got, vec![2, 3]);
    }
}
