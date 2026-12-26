//! Reads the Proxy Protocol header playit puts in front of each connection, which carries the real IP.
use crate::wire::{Bad, Conn, Res};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

const V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
const V1: &[u8] = b"PROXY ";

#[derive(Debug, PartialEq)]
enum Parsed {
    More,
    None,
    /// Header length, and the client's address when the header has one.
    Header(usize, Option<SocketAddr>),
}

fn parse(b: &[u8]) -> Res<Parsed> {
    let starts = |sig: &[u8]| b.iter().zip(sig).all(|(a, s)| a == s);
    if b.is_empty() {
        return Ok(Parsed::More);
    }
    if starts(V2) {
        if b.len() < 16 {
            return Ok(Parsed::More);
        }
        let end = 16 + u16::from_be_bytes([b[14], b[15]]) as usize;
        if end > 1024 || b[12] >> 4 != 2 {
            return Err(Bad);
        }
        if b.len() < end {
            return Ok(Parsed::More);
        }
        let a = &b[16..end];
        let port = |i: usize| u16::from_be_bytes([a[i], a[i + 1]]);
        let from = match (b[12] & 15, b[13] >> 4) {
            (1, 1) if a.len() >= 12 => Some((IpAddr::from(<[u8; 4]>::try_from(&a[..4]).unwrap()), port(8))),
            (1, 2) if a.len() >= 36 => Some((IpAddr::from(<[u8; 16]>::try_from(&a[..16]).unwrap()), port(32))),
            _ => None,
        };
        return Ok(Parsed::Header(end, from.map(|(ip, p)| SocketAddr::new(ip.to_canonical(), p))));
    }
    if starts(V1) {
        let Some(nl) = b.windows(2).position(|w| w == b"\r\n") else {
            return if b.len() > 107 { Err(Bad) } else { Ok(Parsed::More) };
        };
        let line = std::str::from_utf8(&b[..nl]).map_err(|_| Bad)?;
        let part: Vec<&str> = line.split(' ').collect();
        let from = match part.as_slice() {
            ["PROXY", "TCP4", ip, _, port, _] => Some((IpAddr::V4(ip.parse::<Ipv4Addr>().map_err(|_| Bad)?), port)),
            ["PROXY", "TCP6", ip, _, port, _] => Some((IpAddr::V6(ip.parse::<Ipv6Addr>().map_err(|_| Bad)?), port)),
            _ => None,
        };
        let from = match from {
            Some((ip, port)) => Some(SocketAddr::new(ip.to_canonical(), port.parse().map_err(|_| Bad)?)),
            None => None,
        };
        return Ok(Parsed::Header(nl + 2, from));
    }
    Ok(Parsed::None)
}

pub fn read(conn: &mut Conn, until: Instant) -> Res<Option<SocketAddr>> {
    loop {
        match parse(&conn.pending)? {
            Parsed::None => return Ok(None),
            Parsed::Header(len, from) => {
                conn.pending.drain(..len);
                return Ok(from);
            }
            Parsed::More => {
                if !conn.fill(until)? && Instant::now() >= until {
                    return Err(Bad);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(cmd: u8, family: u8, addresses: &[u8]) -> Vec<u8> {
        let mut b = V2.to_vec();
        b.extend([0x20 | cmd, family]);
        b.extend((addresses.len() as u16).to_be_bytes());
        b.extend(addresses);
        b
    }

    #[test]
    fn reads_both_versions() {
        let four = v2(1, 0x11, &[203, 0, 113, 7, 127, 0, 0, 1, 0xf5, 0xa5, 0x63, 0xdf]);
        assert_eq!(parse(&four), Ok(Parsed::Header(28, Some("203.0.113.7:62885".parse().unwrap()))));
        let mut six = [0u8; 36];
        six[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        six[15] = 9;
        six[32..34].copy_from_slice(&1234u16.to_be_bytes());
        assert_eq!(parse(&v2(1, 0x21, &six)), Ok(Parsed::Header(52, Some("[2001:db8::9]:1234".parse().unwrap()))));
        let line = b"PROXY TCP4 203.0.113.7 10.0.0.1 62885 25565\r\nrest";
        assert_eq!(parse(line), Ok(Parsed::Header(45, Some("203.0.113.7:62885".parse().unwrap()))));
    }

    #[test]
    fn waits_for_the_rest_and_ignores_plain_connections() {
        let full = v2(1, 0x11, &[1; 12]);
        for n in 0..full.len() {
            assert_eq!(parse(&full[..n]), Ok(Parsed::More));
        }
        assert_eq!(parse(&v2(0, 0, &[])), Ok(Parsed::Header(16, None)));
        assert_eq!(parse(b"PROXY UNKNOWN\r\n"), Ok(Parsed::Header(15, None)));
        assert_eq!(parse(&[0x10, 0x00, 0x2f]), Ok(Parsed::None));
        assert_eq!(parse(b"PROXY TCP4 nonsense x 1 2\r\n"), Err(Bad));
        assert_eq!(parse(&[b"PROXY ".as_slice(), &[b'a'; 120]].concat()), Err(Bad));
    }
}
