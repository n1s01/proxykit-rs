//! VPN bypass: the DEFAULT route for every connection to a proxy.
//!
//! The socket to the proxy is pinned to a physical interface (Wi-Fi/Ethernet),
//! so a VPN/WARP/TUN client on the same machine does not carry proxy traffic.
//! Names are resolved over that same interface, because a VPN resolver may
//! answer with tunnel-only fake-ip addresses. There is no fallback through the
//! tunnel: without a physical interface the dial fails with
//! `ErrorKind::NoInterface`.
//!
//! This module is portable; everything OS-specific goes through `platform`.
//! Route selection lives in `route.rs`.

mod dns;

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use futures_util::{stream::FuturesUnordered, StreamExt};
use tokio::{
    net::{TcpSocket, TcpStream},
    sync::watch,
    time::Instant,
};

use crate::{
    dial::{tune_tcp, Forward},
    error::{Error, ErrorKind, Result},
    platform::{self, Iface},
    spec::{parse_port, split_host_port},
};

/// Tunes the default bypass route. The default value is the recommended
/// setting: pick the interface automatically and use public DNS. To turn
/// bypass off, use `DialOptions::advanced.disable_bypass` instead.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BypassOptions {
    /// Pins a network interface by name (`en0`, `eth0`, `Wi-Fi`); it must be
    /// up and running. Empty selects a running interface with a MAC address,
    /// broadcast and a routable IPv4 or IPv6 address whose name does not look
    /// like a tunnel; among those, the one owning the best default route wins
    /// (see [`Platform`](crate::Platform)).
    pub interface: String,
    /// `ip:port` resolvers queried over the same interface, all at once.
    /// Empty uses 1.1.1.1, 8.8.8.8 and 77.88.8.8. When plain DNS gets no
    /// answer, the same servers are asked over TLS on port 853. Answers are
    /// cached for a minute per route (shared within `check_all`, `detect`,
    /// `new` and `inspect`).
    pub dns: Vec<String>,
}

impl BypassOptions {
    pub(crate) fn is_zero(&self) -> bool {
        self.interface.is_empty() && self.dns.is_empty()
    }
}

const DEFAULT_DNS: [&str; 3] = ["1.1.1.1:53", "8.8.8.8:53", "77.88.8.8:53"];

/// The bound dialer behind the default route, for connections that are not
/// proxy tunnels, such as diagnostics or IP checks (Go `BypassDialContext`).
pub fn bypass_forward(opts: BypassOptions) -> Result<Forward> {
    Ok(Bypass::new(&opts)?.forward())
}

/// Resolved proxy addresses are kept this long. A minute is short enough for
/// rotating DNS and long enough for a batch.
const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
/// Bounds the cache; expired entries are pruned past it.
const DNS_CACHE_MAX: usize = 4096;
/// Bounds the first transport: blocked DNS is silent.
const PLAIN_DNS_BUDGET: Duration = Duration::from_secs(2);
/// Bounds one shared resolution independently of any caller.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(8);
/// Reuses the chosen interface: listing interfaces and the routing table
/// costs several system calls and runs before every connect.
const PICK_TTL: Duration = Duration::from_secs(2);

/// A resolution outcome that every waiter can clone.
#[derive(Clone, Debug)]
enum Lookup {
    Found(Vec<IpAddr>),
    NotFound,
    Failed(io::ErrorKind, String),
}

impl Lookup {
    fn into_result(self) -> io::Result<Vec<IpAddr>> {
        match self {
            Lookup::Found(ips) => Ok(ips),
            Lookup::NotFound => Err(io::Error::new(io::ErrorKind::NotFound, "no such host")),
            Lookup::Failed(kind, msg) => Err(io::Error::new(kind, msg)),
        }
    }
}

type Pending = watch::Receiver<Option<Lookup>>;

#[derive(Default)]
struct DnsState {
    cache: HashMap<String, (Vec<IpAddr>, Instant)>,
    inflight: HashMap<String, Pending>,
}

pub(crate) struct Bypass {
    iface: String,
    dns: Vec<SocketAddr>,
    /// Plain DNS was blocked and DNS over TLS answered last time.
    dot: AtomicBool,
    picked: Mutex<Option<(Iface, Instant)>>,
    state: Mutex<DnsState>,
}

fn crate_err(kind: ErrorKind) -> io::Error {
    io::Error::other(Error::new(kind))
}

impl Bypass {
    pub(crate) fn new(opts: &BypassOptions) -> Result<Arc<Bypass>> {
        if !platform::bypass_supported() {
            return Err(Error::build(
                ErrorKind::BypassUnsupported,
                Some("set DialOptions::advanced.disable_bypass to use the system route"),
                None,
                None,
                Vec::new(),
            ));
        }
        let raw: Vec<&str> =
            if opts.dns.is_empty() { DEFAULT_DNS.to_vec() } else { opts.dns.iter().map(String::as_str).collect() };
        let mut dns = Vec::with_capacity(raw.len());
        for server in raw {
            let (host, port) = split_host_port(server).ok_or_else(|| Error::invalid("bypass DNS requires ip:port"))?;
            let ip: IpAddr = host.parse().map_err(|_| Error::invalid("bypass DNS requires ip:port"))?;
            dns.push(SocketAddr::new(ip, parse_port(port)?));
        }
        Ok(Arc::new(Bypass::with_servers(opts.interface.clone(), dns)))
    }

    fn with_servers(iface: String, dns: Vec<SocketAddr>) -> Bypass {
        Bypass { iface, dns, dot: AtomicBool::new(false), picked: Mutex::new(None), state: Mutex::default() }
    }

    pub(crate) fn forward(self: Arc<Self>) -> Forward {
        Forward::new(move |addr: String| {
            let bypass = self.clone();
            async move { bypass.dial(&addr).await }
        })
    }

    async fn dial(self: &Arc<Self>, addr: &str) -> io::Result<TcpStream> {
        let (host, port) =
            split_host_port(addr).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "address requires host:port"))?;
        let port: u16 = port.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "port"))?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.connect(SocketAddr::new(ip, port)).await;
        }
        if is_localhost(host) {
            // Public DNS does not know localhost; loopback is never bound anyway.
            let stream = TcpStream::connect((host, port)).await?;
            tune_tcp(&stream);
            return Ok(stream);
        }
        let ips = self.lookup(host).await?;
        self.dial_first(&ips, port).await
    }

    /// Connects to whichever address answers first. A new attempt starts every
    /// 250 ms or as soon as one fails, so an address that silently drops
    /// packets costs a fraction of a second instead of the whole deadline.
    /// Losing attempts are dropped (and closed) with the set.
    async fn dial_first(&self, ips: &[IpAddr], port: u16) -> io::Result<TcpStream> {
        dial_first(ips, |ip| self.connect(SocketAddr::new(ip, port))).await
    }

    async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        if !addr.ip().is_loopback() {
            let iface = self.pick()?;
            platform::bind(&socket, addr.is_ipv6(), &iface)?;
        }
        let stream = socket.connect(addr).await?;
        tune_tcp(&stream);
        Ok(stream)
    }

    /// Re-evaluated at most every [`PICK_TTL`]: interfaces come and go with
    /// Wi-Fi and VPN, but listing them before every connect is expensive.
    pub(crate) fn pick(&self) -> io::Result<Iface> {
        let mut picked = self.picked.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((iface, at)) = picked.as_ref() {
            if at.elapsed() < PICK_TTL {
                return Ok(iface.clone());
            }
        }
        match self.choose() {
            Ok(iface) => {
                *picked = Some((iface.clone(), Instant::now()));
                Ok(iface)
            }
            Err(e) => {
                *picked = None;
                Err(e)
            }
        }
    }

    fn choose(&self) -> io::Result<Iface> {
        let ifaces = platform::interfaces()?;
        if !self.iface.is_empty() {
            return ifaces
                .into_iter()
                .find(|i| i.name == self.iface && i.up && i.running)
                .ok_or_else(|| crate_err(ErrorKind::NoInterface));
        }
        let routed = platform::default_routes(&ifaces);
        let candidates: Vec<Iface> = ifaces.into_iter().filter(physical_candidate).collect();
        prefer_routed(candidates, routed.as_deref()).ok_or_else(|| crate_err(ErrorKind::NoInterface))
    }

    /// Resolves `host` over the physical interface, from the cache when
    /// possible. Concurrent lookups of one name share a single resolution,
    /// which runs on its own deadline in its own task, so one caller dropping
    /// its future does not fail the others.
    async fn lookup(self: &Arc<Self>, host: &str) -> io::Result<Vec<IpAddr>> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        let mut pending = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ips, expires)) = st.cache.get(&key) {
                if Instant::now() < *expires {
                    return Ok(ips.clone());
                }
            }
            match st.inflight.get(&key) {
                Some(rx) => rx.clone(),
                None => {
                    let (tx, rx) = watch::channel(None);
                    st.inflight.insert(key.clone(), rx.clone());
                    let me = self.clone();
                    tokio::spawn(async move { me.resolve_shared(key, tx).await });
                    rx
                }
            }
        };
        let outcome = pending
            .wait_for(Option::is_some)
            .await
            .map_err(|_| io::Error::other("DNS resolution was abandoned"))?
            .clone();
        outcome.map_or_else(|| Err(io::Error::other("DNS resolution was abandoned")), Lookup::into_result)
    }

    async fn resolve_shared(&self, key: String, tx: watch::Sender<Option<Lookup>>) {
        let outcome = match tokio::time::timeout(RESOLVE_TIMEOUT, self.resolve(&key)).await {
            Ok(outcome) => outcome,
            Err(_) => Lookup::Failed(io::ErrorKind::TimedOut, "DNS lookup timed out".into()),
        };
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.inflight.remove(&key);
            if let Lookup::Found(ips) = &outcome {
                let now = Instant::now();
                if st.cache.len() >= DNS_CACHE_MAX {
                    st.cache.retain(|_, (_, expires)| now < *expires);
                    if st.cache.len() >= DNS_CACHE_MAX {
                        st.cache.clear();
                    }
                }
                st.cache.insert(key, (ips.clone(), now + DNS_CACHE_TTL));
            }
        }
        let _ = tx.send(Some(outcome));
    }

    /// Plain DNS (every server at once) first, then DNS over TLS. VPN clients
    /// in strict-route mode drop plain DNS outside the tunnel, so DoT is the
    /// second try; whichever worked last goes first next time. Queries are
    /// built by hand and always rooted, so VPN search domains never apply.
    async fn resolve(&self, host: &str) -> Lookup {
        let order = if self.dot.load(Ordering::Relaxed) { [true, false] } else { [false, true] };
        let mut last = Lookup::Failed(io::ErrorKind::TimedOut, "DNS lookup timed out".into());
        for secure in order {
            let outcome = if secure {
                dns::lookup_tls(self, host).await
            } else {
                // Blocked DNS is silent; leave time for the other transport.
                tokio::time::timeout(PLAIN_DNS_BUDGET, dns::lookup_plain(self, host))
                    .await
                    .unwrap_or_else(|_| Err(dns::DnsError::Other(io::ErrorKind::TimedOut.into())))
            };
            match outcome {
                Ok(ips) => {
                    self.dot.store(secure, Ordering::Relaxed);
                    return Lookup::Found(ipv4_first(ips));
                }
                Err(dns::DnsError::NotFound) => return Lookup::NotFound,
                Err(dns::DnsError::Other(e)) => last = Lookup::Failed(e.kind(), e.to_string()),
            }
        }
        last
    }
}

/// See [`Bypass::dial_first`]; generic over the connect step for tests.
async fn dial_first<T, F, Fut>(ips: &[IpAddr], connect: F) -> io::Result<T>
where
    F: Fn(IpAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let mut pending = FuturesUnordered::new();
    let mut started = 0;
    let mut last = io::Error::new(io::ErrorKind::NotFound, "host has no addresses");
    let next = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(next);
    loop {
        if started == ips.len() && pending.is_empty() {
            return Err(last);
        }
        tokio::select! {
            _ = &mut next, if started < ips.len() => {
                pending.push(connect(ips[started]));
                started += 1;
                next.as_mut().reset(Instant::now() + Duration::from_millis(250));
            }
            Some(r) = pending.next(), if !pending.is_empty() => match r {
                Ok(stream) => return Ok(stream),
                Err(e) => {
                    last = e;
                    next.as_mut().reset(Instant::now());
                }
            },
        }
    }
}

fn is_localhost(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

fn physical_candidate(i: &Iface) -> bool {
    i.up && i.running
        && !i.loopback
        && !i.point_to_point
        && platform::physical_name(&i.name)
        // TUN adapters (Wintun, utun) are layer 3: no MAC and no broadcast.
        // This catches tunnels whatever the VPN client named them.
        && i.has_mac
        && i.broadcast
        // Link-local addresses (169.254/16, fe80::/10) do not reach a gateway.
        && i.routable
}

/// The candidate owning the best default route; `routed` lists interface
/// indexes, best first. Host-only and internal hypervisor adapters look
/// physical but lead nowhere. Without a routed candidate the first one wins.
fn prefer_routed(mut candidates: Vec<Iface>, routed: Option<&[u32]>) -> Option<Iface> {
    for index in routed.unwrap_or_default() {
        if let Some(pos) = candidates.iter().position(|i| i.index == *index) {
            return Some(candidates.swap_remove(pos));
        }
    }
    candidates.into_iter().next()
}

/// Keeps resolver order within each family and tries IPv4 first: the
/// physical network almost always has it, IPv6 is not guaranteed.
fn ipv4_first(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let (mut v4, v6): (Vec<IpAddr>, Vec<IpAddr>) = ips.into_iter().partition(IpAddr::is_ipv4);
    v4.extend(v6);
    v4
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(index: u32) -> Iface {
        Iface { index, name: format!("if{index}"), ..Iface::default() }
    }

    #[test]
    fn prefer_routed_cases() {
        // A VirtualBox host-only adapter listed before the one with internet.
        let candidates = vec![iface(12), iface(11), iface(7)];
        for (name, routed, want) in [
            ("default route wins over order", Some(vec![11]), 11),
            ("best metric first", Some(vec![7, 11]), 7),
            ("tunnel route is skipped", Some(vec![40, 11]), 11),
            ("no routed candidate", Some(vec![40]), 12),
            ("routing table unknown", None, 12),
        ] {
            let got = prefer_routed(candidates.clone(), routed.as_deref()).unwrap();
            assert_eq!(got.index, want, "{name}");
        }
        assert!(prefer_routed(Vec::new(), None).is_none());
    }

    #[test]
    fn localhost_names() {
        for (host, want) in [
            ("localhost", true),
            ("LOCALHOST.", true),
            ("app.localhost", true),
            ("localhost.example", false),
            ("example.com", false),
        ] {
            assert_eq!(is_localhost(host), want, "{host}");
        }
    }

    #[test]
    fn ipv4_goes_first() {
        let ips: Vec<IpAddr> = ["2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"].map(|s| s.parse().unwrap()).into();
        let want: Vec<IpAddr> = ["192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"].map(|s| s.parse().unwrap()).into();
        assert_eq!(ipv4_first(ips), want);
    }

    #[tokio::test]
    async fn dial_first_skips_dead_address() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let ips: Vec<IpAddr> = vec!["127.0.0.2".parse().unwrap(), "127.0.0.1".parse().unwrap()];
        let connect = |ip| TcpStream::connect(SocketAddr::new(ip, addr.port()));
        let s = dial_first(&ips, connect).await;
        // macOS has no 127.0.0.2 by default; either way the live address wins.
        assert_eq!(s.unwrap().peer_addr().unwrap(), addr);
        drop(l);
        // 127.0.0.2 is refused on Linux and silently dropped on macOS.
        let dead = tokio::time::timeout(Duration::from_millis(800), dial_first(&ips, connect)).await;
        assert!(!matches!(dead, Ok(Ok(_))), "no address accepts");
        assert!(dial_first(&[], connect).await.is_err());
    }

    fn test_bypass() -> Arc<Bypass> {
        Arc::new(Bypass::with_servers(String::new(), Vec::new()))
    }

    #[tokio::test]
    async fn lookup_serves_cache_case_insensitively() {
        let b = test_bypass();
        let cached: Vec<IpAddr> = vec!["192.0.2.7".parse().unwrap()];
        b.state.lock().unwrap().cache.insert("proxy.example".into(), (cached.clone(), Instant::now() + DNS_CACHE_TTL));
        assert_eq!(b.lookup("Proxy.Example.").await.unwrap(), cached);
    }

    #[tokio::test]
    async fn lookup_shares_inflight_resolution() {
        let b = test_bypass();
        let (tx, rx) = watch::channel(None);
        b.state.lock().unwrap().inflight.insert("proxy.example".into(), rx);

        // A caller giving up does not fail the shared resolution.
        assert!(tokio::time::timeout(Duration::from_millis(50), b.lookup("proxy.example")).await.is_err());

        let waiters: Vec<_> = (0..2)
            .map(|_| {
                let b = b.clone();
                tokio::spawn(async move { b.lookup("proxy.example").await })
            })
            .collect();
        tokio::task::yield_now().await;
        let ips: Vec<IpAddr> = vec!["192.0.2.9".parse().unwrap()];
        tx.send(Some(Lookup::Found(ips.clone()))).unwrap();
        for w in waiters {
            let got = tokio::time::timeout(Duration::from_secs(2), w).await.unwrap().unwrap().unwrap();
            assert_eq!(got, ips);
        }
    }
}
