//! Minimal A/AAAA resolver over sockets bound to the physical interface:
//! plain UDP (TCP on truncation) and DNS over TLS. Names are always queried
//! as absolute, so search domains a VPN pushed into the system never apply.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use futures_util::{stream::FuturesUnordered, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, UdpSocket},
};
use tokio_rustls::TlsConnector;

use super::Bypass;
use crate::{platform, tls};

pub(super) enum DnsError {
    NotFound,
    Other(io::Error),
}

impl From<io::Error> for DnsError {
    fn from(e: io::Error) -> DnsError {
        DnsError::Other(e)
    }
}

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const TYPES: [u16; 2] = [TYPE_A, TYPE_AAAA];

fn bad(msg: &'static str) -> DnsError {
    DnsError::Other(io::Error::new(io::ErrorKind::InvalidData, msg))
}

fn query_id() -> u16 {
    let mut b = [0u8; 2];
    let _ = getrandom::getrandom(&mut b);
    u16::from_be_bytes(b)
}

fn build_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    let mut q = Vec::with_capacity(host.len() + 18);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // recursion desired
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // one question
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(bad("DNS label"));
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(q)
}

fn skip_name(msg: &[u8], mut pos: usize) -> Result<usize, DnsError> {
    loop {
        let len = *msg.get(pos).ok_or_else(|| bad("truncated name"))?;
        match len {
            0 => return Ok(pos + 1),
            l if l & 0xC0 == 0xC0 => return Ok(pos + 2),
            l => pos += 1 + l as usize,
        }
    }
}

fn read_u16(msg: &[u8], pos: usize) -> Result<u16, DnsError> {
    msg.get(pos..pos + 2).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or_else(|| bad("truncated message"))
}

/// One parsed answer: addresses (possibly none) and the truncation flag.
/// NXDOMAIN is `DnsError::NotFound`.
struct Answer {
    ips: Vec<IpAddr>,
    truncated: bool,
}

fn parse_response(id: u16, msg: &[u8]) -> Result<Answer, DnsError> {
    if msg.len() < 12 || read_u16(msg, 0)? != id || msg[2] & 0x80 == 0 {
        return Err(bad("unexpected DNS response"));
    }
    let truncated = msg[2] & 0x02 != 0;
    match msg[3] & 0x0F {
        0 => {}
        3 => return Err(DnsError::NotFound),
        _ => return Err(bad("DNS server failure")),
    }
    let questions = read_u16(msg, 4)?;
    let answers = read_u16(msg, 6)?;
    let mut pos = 12;
    for _ in 0..questions {
        pos = skip_name(msg, pos)? + 4;
    }
    let mut ips = Vec::new();
    for _ in 0..answers {
        pos = skip_name(msg, pos)?;
        let rtype = read_u16(msg, pos)?;
        let class = read_u16(msg, pos + 2)?;
        let len = read_u16(msg, pos + 8)? as usize;
        pos += 10;
        let data = msg.get(pos..pos + len).ok_or_else(|| bad("truncated record"))?;
        if class == CLASS_IN {
            match (rtype, len) {
                (TYPE_A, 4) => ips.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
                (TYPE_AAAA, 16) => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(data);
                    ips.push(IpAddr::V6(Ipv6Addr::from(o)));
                }
                _ => {}
            }
        }
        pos += len;
    }
    Ok(Answer { ips, truncated })
}

/// Merges the A and AAAA results like Go's resolver: any address wins over a
/// failed family; no address at all is "not found" unless both failed.
fn merge(results: Vec<Result<Vec<IpAddr>, DnsError>>) -> Result<Vec<IpAddr>, DnsError> {
    let mut ips = Vec::new();
    let mut not_found = false;
    let mut last = None;
    for r in results {
        match r {
            Ok(found) => {
                not_found |= found.is_empty();
                ips.extend(found);
            }
            Err(DnsError::NotFound) => not_found = true,
            Err(e) => last = Some(e),
        }
    }
    if !ips.is_empty() {
        return Ok(ips);
    }
    match (not_found, last) {
        (true, _) | (false, None) => Err(DnsError::NotFound),
        (false, Some(e)) => Err(e),
    }
}

fn bind_if_remote<S: platform::AsSocket>(b: &Bypass, socket: &S, server: SocketAddr) -> io::Result<()> {
    if server.ip().is_loopback() {
        return Ok(());
    }
    platform::bind(socket, server.is_ipv6(), &b.pick()?)
}

/// A and AAAA over one UDP socket; a truncated answer moves both to TCP.
async fn udp_query(b: &Bypass, server: SocketAddr, host: &str) -> Result<Vec<IpAddr>, DnsError> {
    let local: SocketAddr = if server.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = UdpSocket::bind(local).await?;
    bind_if_remote(b, &socket, server)?;
    socket.connect(server).await?;
    let ids = [query_id(), query_id().wrapping_add(1)];
    for (id, qtype) in ids.iter().zip(TYPES) {
        socket.send(&build_query(*id, host, qtype)?).await?;
    }
    let mut results: [Option<Result<Vec<IpAddr>, DnsError>>; 2] = [None, None];
    let mut buf = [0u8; 1500];
    while results.iter().any(Option::is_none) {
        let n = socket.recv(&mut buf).await?;
        let msg = &buf[..n];
        // Stray datagrams with another id are ignored.
        let Some(slot) = read_u16(msg, 0).ok().and_then(|id| ids.iter().position(|x| *x == id)) else { continue };
        if results[slot].is_some() {
            continue;
        }
        results[slot] = Some(match parse_response(ids[slot], msg) {
            Ok(Answer { truncated: true, .. }) => return tcp_query(b, server, host).await,
            Ok(a) => Ok(a.ips),
            Err(e) => Err(e),
        });
    }
    merge(results.into_iter().flatten().collect())
}

async fn tcp_query(b: &Bypass, server: SocketAddr, host: &str) -> Result<Vec<IpAddr>, DnsError> {
    let socket = if server.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    bind_if_remote(b, &socket, server)?;
    let mut stream = socket.connect(server).await?;
    stream_lookup(&mut stream, host).await
}

/// A then AAAA over one length-prefixed stream (DNS over TCP and over TLS).
async fn stream_lookup<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, host: &str) -> Result<Vec<IpAddr>, DnsError> {
    let mut results = Vec::with_capacity(2);
    for qtype in TYPES {
        results.push(stream_query(stream, host, qtype).await);
    }
    merge(results)
}

async fn stream_query<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    qtype: u16,
) -> Result<Vec<IpAddr>, DnsError> {
    let id = query_id();
    let q = build_query(id, host, qtype)?;
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    stream.write_all(&framed).await?;
    stream.flush().await?;
    let len = stream.read_u16().await? as usize;
    let mut msg = vec![0u8; len];
    stream.read_exact(&mut msg).await?;
    parse_response(id, &msg).map(|a| a.ips)
}

/// Asks every server at once and returns the first answer, so one blocked
/// public resolver does not cost the whole plain-DNS budget.
pub(super) async fn lookup_plain(b: &Bypass, host: &str) -> Result<Vec<IpAddr>, DnsError> {
    let mut racing: FuturesUnordered<_> = b.dns.iter().map(|server| udp_query(b, *server, host)).collect();
    let mut last = DnsError::Other(io::Error::new(io::ErrorKind::NotConnected, "no DNS servers"));
    while let Some(r) = racing.next().await {
        match r {
            Ok(ips) => return Ok(ips),
            Err(DnsError::NotFound) => return Err(DnsError::NotFound),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Every server is tried at once on port 853 and the first handshake wins:
/// networks commonly drop DoT to one provider.
pub(super) async fn lookup_tls(b: &Bypass, host: &str) -> Result<Vec<IpAddr>, DnsError> {
    let config = tls::default_client_config();
    let mut racing = FuturesUnordered::new();
    for server in &b.dns {
        let addr = SocketAddr::new(server.ip(), 853);
        let config = config.clone();
        racing.push(async move {
            let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
            bind_if_remote(b, &socket, addr)?;
            let stream = tokio::time::timeout(Duration::from_secs(5), socket.connect(addr))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            let name = tls::server_name(&addr.ip().to_string()).map_err(io::Error::other)?;
            TlsConnector::from(config).connect(name, stream).await
        });
    }
    let mut last = io::Error::new(io::ErrorKind::NotConnected, "no DNS over TLS server");
    while let Some(r) = racing.next().await {
        match r {
            Ok(mut stream) => {
                drop(racing);
                return stream_lookup(&mut stream, host).await;
            }
            Err(e) => last = e,
        }
    }
    Err(DnsError::Other(last))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(id: u16, rcode: u8, answers: &[(u16, &[u8])]) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        m.extend_from_slice(&[0x81, 0x80 | rcode, 0, 1]);
        m.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(b"\x05proxy\x07example\x00\x00\x01\x00\x01");
        for (rtype, data) in answers {
            m.extend_from_slice(&[0xC0, 12]);
            m.extend_from_slice(&rtype.to_be_bytes());
            m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            m.extend_from_slice(&(data.len() as u16).to_be_bytes());
            m.extend_from_slice(data);
        }
        m
    }

    #[test]
    fn parses_a_and_aaaa() {
        let v6 = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
        let msg = response(7, 0, &[(TYPE_A, &[192, 0, 2, 1]), (TYPE_AAAA, &v6), (5, b"\x00")]);
        let a = parse_response(7, &msg).ok().unwrap();
        assert_eq!(a.ips, vec!["192.0.2.1".parse::<IpAddr>().unwrap(), "2001:db8::1".parse().unwrap()]);
        assert!(matches!(parse_response(7, &response(7, 3, &[])), Err(DnsError::NotFound)));
        assert!(matches!(parse_response(8, &msg), Err(DnsError::Other(_))));
    }

    #[test]
    fn merge_like_go() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let other = || Err(DnsError::Other(io::ErrorKind::TimedOut.into()));
        assert_eq!(merge(vec![Ok(vec![ip]), other()]).ok(), Some(vec![ip]));
        assert!(matches!(merge(vec![Ok(vec![]), Ok(vec![])]), Err(DnsError::NotFound)));
        assert!(matches!(merge(vec![Ok(vec![]), other()]), Err(DnsError::NotFound)));
        assert!(matches!(merge(vec![other(), other()]), Err(DnsError::Other(_))));
    }
}
