//! Platform backend for macOS. ios compiles through this module but is not a
//! supported target. Contract: `platform/mod.rs`.

use std::io;

use super::{AsSocket, Iface, Platform};

pub(super) const SUPPORTED: bool = true;

pub(super) fn info() -> Platform {
    Platform {
        os: std::env::consts::OS,
        bypass: true,
        socket_option: "IP_BOUND_IF / IPV6_BOUND_IF",
        route_table: "sysctl NET_RT_DUMP",
        notes: vec!["physical interfaces are en*; VPN tunnels are utun*"],
    }
}

pub(super) fn interfaces() -> io::Result<Vec<Iface>> {
    super::unix_interfaces()
}

pub(super) fn bind<S: AsSocket>(socket: &S, ipv6: bool, iface: &Iface) -> io::Result<()> {
    let index = std::num::NonZeroU32::new(iface.index);
    let sock = socket2::SockRef::from(socket);
    if ipv6 {
        sock.bind_device_by_index_v6(index)
    } else {
        sock.bind_device_by_index_v4(index)
    }
}

/// en*: Wi-Fi, Ethernet and USB/Thunderbolt adapters.
pub(super) fn physical_name(name: &str) -> bool {
    name.starts_with("en")
}

const RTF_IFSCOPE: i32 = 0x0100_0000;

/// IPv4 default routes from the kernel. A VPN installs its own unscoped
/// default via utun and leaves the physical one scoped (`RTF_IFSCOPE`); utun is
/// filtered out later, so both orders end up on the adapter owning a gateway.
pub(super) fn default_routes(_: &[Iface]) -> Option<Vec<u32>> {
    let buf = route_dump()?;
    let header = std::mem::size_of::<libc::rt_msghdr>();
    let (mut unscoped, mut scoped) = (Vec::new(), Vec::new());
    let mut pos = 0;
    while pos + header <= buf.len() {
        // SAFETY: at least `header` bytes remain; read_unaligned has no alignment needs.
        let rtm: libc::rt_msghdr = unsafe { std::ptr::read_unaligned(buf[pos..].as_ptr().cast()) };
        let len = rtm.rtm_msglen as usize;
        if len == 0 || pos + len > buf.len() {
            break;
        }
        let msg = &buf[pos..pos + len];
        pos += len;
        let flags = rtm.rtm_flags;
        if flags & libc::RTF_UP == 0 || flags & libc::RTF_GATEWAY == 0 || rtm.rtm_addrs & libc::RTA_DST == 0 {
            continue;
        }
        if !default_destination(&msg[header..]) {
            continue;
        }
        let index = rtm.rtm_index as u32;
        if flags & RTF_IFSCOPE != 0 {
            scoped.push(index);
        } else {
            unscoped.push(index);
        }
    }
    unscoped.extend(scoped);
    Some(unscoped)
}

/// The first sockaddr after the header is RTA_DST: 0.0.0.0 for a default
/// route. The kernel may shorten it (sa_len below 8, even 0) when the trailing
/// bytes are zero.
fn default_destination(sa: &[u8]) -> bool {
    let Some(&sa_len) = sa.first() else { return false };
    if sa_len == 0 {
        return true;
    }
    if sa.get(1) != Some(&(libc::AF_INET as u8)) {
        return false;
    }
    let end = (sa_len as usize).min(8).min(sa.len());
    sa.get(4..end).map_or(true, |addr| addr.iter().all(|b| *b == 0))
}

fn route_dump() -> Option<Vec<u8>> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, libc::AF_INET, libc::NET_RT_DUMP, 0];
    for _ in 0..3 {
        let mut size: libc::size_t = 0;
        // SAFETY: a sizing call with a null buffer and valid mib/size pointers.
        let rc = unsafe {
            libc::sysctl(mib.as_mut_ptr(), mib.len() as u32, std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0)
        };
        if rc != 0 || size == 0 {
            return None;
        }
        // The table may grow between the sizing call and the read.
        size += size / 8 + 512;
        let mut buf = vec![0u8; size];
        // SAFETY: buf holds `size` writable bytes; sysctl updates size to the bytes written.
        let rc = unsafe {
            libc::sysctl(mib.as_mut_ptr(), mib.len() as u32, buf.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0)
        };
        if rc == 0 {
            buf.truncate(size);
            return Some(buf);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
            return None;
        }
    }
    None
}
