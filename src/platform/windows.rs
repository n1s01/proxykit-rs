//! Platform backend for Windows. Contract: `platform/mod.rs`.

use std::{io, net::IpAddr, os::windows::io::AsRawSocket};

use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetIpForwardTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARDTABLE,
    },
    Networking::WinSock::{setsockopt, AF_INET, AF_INET6, AF_UNSPEC},
};

use super::{AsSocket, Iface, Platform};

pub(super) const SUPPORTED: bool = true;

pub(super) fn info() -> Platform {
    Platform {
        os: "windows",
        bypass: true,
        socket_option: "IP_UNICAST_IF / IPV6_UNICAST_IF",
        route_table: "GetIpForwardTable",
        notes: vec![
            "adapter names are free-form; tunnels are recognized by missing MAC/broadcast and by name",
            "hypervisor host-only adapters look physical; the default-route ranking skips them",
        ],
    }
}

const ERROR_SUCCESS: u32 = 0;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

// IANA ifType values, mapped to flags the way Go's net package does.
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_ISO88025_TOKENRING: u32 = 9;
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_ATM: u32 = 37;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_TUNNEL: u32 = 131;
const IF_TYPE_IEEE1394: u32 = 144;
const IF_OPER_STATUS_UP: i32 = 1;

/// The raw adapter list. Records contain u64 fields, so the buffer is u64
/// words to keep them aligned.
fn adapters() -> io::Result<Vec<u64>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 15 * 1024;
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: buf has at least `size` writable, 8-byte aligned bytes.
        let code = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        match code {
            ERROR_SUCCESS => return Ok(buf),
            ERROR_BUFFER_OVERFLOW if size > 0 => continue,
            _ => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(io::Error::other("GetAdaptersAddresses: adapter list keeps growing"))
}

pub(super) fn interfaces() -> io::Result<Vec<Iface>> {
    let buf = adapters()?;
    let mut out = Vec::new();
    let mut p = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !p.is_null() {
        // SAFETY: GetAdaptersAddresses filled buf with a linked list of
        // records that all live inside buf, which outlives this loop.
        let a = unsafe { &*p };
        let mut iface = Iface {
            name: wide_to_string(a.FriendlyName),
            // SAFETY: the union's IfIndex view is always initialized by the API.
            index: unsafe { a.Anonymous1.Anonymous.IfIndex },
            ..Iface::default()
        };
        if iface.index == 0 {
            iface.index = a.Ipv6IfIndex;
        }
        if a.OperStatus == IF_OPER_STATUS_UP {
            iface.up = true;
            iface.running = true;
        }
        match a.IfType {
            IF_TYPE_ETHERNET_CSMACD | IF_TYPE_ISO88025_TOKENRING | IF_TYPE_IEEE80211 | IF_TYPE_IEEE1394 => {
                iface.broadcast = true
            }
            IF_TYPE_PPP | IF_TYPE_TUNNEL => iface.point_to_point = true,
            IF_TYPE_SOFTWARE_LOOPBACK => iface.loopback = true,
            IF_TYPE_ATM => {
                iface.broadcast = true;
                iface.point_to_point = true;
            }
            _ => {}
        }
        let mac_len = (a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len());
        iface.has_mac = a.PhysicalAddress[..mac_len].iter().any(|b| *b != 0);
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() {
            // SAFETY: unicast entries live inside buf as well.
            let entry = unsafe { &*u };
            if let Some(ip) = sockaddr_ip(entry.Address.lpSockaddr.cast(), entry.Address.iSockaddrLength) {
                if super::global_unicast(ip) {
                    iface.routable = true;
                }
            }
            u = entry.Next;
        }
        out.push(iface);
        p = a.Next;
    }
    Ok(out)
}

fn wide_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: the API returns NUL-terminated UTF-16 strings inside its buffer.
    unsafe {
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

/// Reads the address out of a SOCKADDR_IN / SOCKADDR_IN6 by offset.
fn sockaddr_ip(sa: *const u8, len: i32) -> Option<IpAddr> {
    if sa.is_null() || len < 8 {
        return None;
    }
    // SAFETY: `len` bytes are readable at `sa`, as reported by the API.
    let bytes = unsafe { std::slice::from_raw_parts(sa, len as usize) };
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    if family == AF_INET && bytes.len() >= 8 {
        Some(IpAddr::from([bytes[4], bytes[5], bytes[6], bytes[7]]))
    } else if family == AF_INET6 && bytes.len() >= 24 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&bytes[8..24]);
        Some(IpAddr::from(octets))
    } else {
        None
    }
}

/// The value of both IP_UNICAST_IF and IPV6_UNICAST_IF.
const UNICAST_IF: i32 = 31;
const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;

pub(super) fn bind<S: AsSocket>(socket: &S, ipv6: bool, iface: &Iface) -> io::Result<()> {
    let raw = socket.as_socket().as_raw_socket() as usize;
    // IPv4 expects the interface index in network byte order, IPv6 in host order.
    let (level, value) = if ipv6 { (IPPROTO_IPV6, iface.index) } else { (IPPROTO_IP, iface.index.to_be()) };
    // SAFETY: a valid socket handle and a 4-byte option value.
    let rc = unsafe { setsockopt(raw, level, UNICAST_IF, (&value as *const u32).cast(), 4) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn physical_name(name: &str) -> bool {
    !super::virtual_name(name)
}

/// Interfaces owning an IPv4 default route, best metric first. A VPN adds its
/// own routes but leaves the physical default in place.
pub(super) fn default_routes(_: &[Iface]) -> Option<Vec<u32>> {
    // MIB_IPFORWARDTABLE: a DWORD row count followed by MIB_IPFORWARDROW rows
    // of 14 DWORDs: Dest, Mask, Policy, NextHop, IfIndex, Type, Proto, Age,
    // NextHopAS, Metric1 (includes the interface metric), Metric2..5.
    const ROW_WORDS: usize = 14;
    let mut buf: Vec<u32> = Vec::new();
    let mut size: u32 = 0;
    for attempt in 0.. {
        let table = if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>() };
        // SAFETY: table is null for the sizing call or points at `size` bytes.
        let code = unsafe { GetIpForwardTable(table, &mut size, 0) };
        if code == ERROR_SUCCESS && !buf.is_empty() {
            break;
        }
        // The table may grow between the sizing call and the next one.
        if code != ERROR_INSUFFICIENT_BUFFER || size == 0 || attempt == 3 {
            return None;
        }
        buf = vec![0u32; (size as usize).div_ceil(4)];
    }
    let count = buf[0] as usize;
    if count == 0 || count > (buf.len() - 1) / ROW_WORDS {
        return None;
    }
    let mut routes: Vec<(u32, u32)> = buf[1..1 + count * ROW_WORDS]
        .chunks_exact(ROW_WORDS)
        .filter(|row| row[0] == 0 && row[1] == 0)
        .map(|row| (row[4], row[9]))
        .collect();
    routes.sort_by_key(|r| r.1);
    Some(routes.into_iter().map(|r| r.0).collect())
}
