//! Keeps the server small under abuse: caps on connections, per-address logins and Mojang lookups.
use crate::Server;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_CONNECTIONS: usize = 128;
const PER_ADDRESS: usize = 8;
const LOGINS_PER_MINUTE: usize = 10;
const LOOKUP_BURST: f64 = 10.0;
const LOOKUPS_PER_SECOND: f64 = 2.0;

#[derive(Default)]
pub struct Limits(Mutex<Inner>);

#[derive(Default)]
struct Inner {
    connections: usize,
    addresses: HashMap<IpAddr, Address>,
    lookups: Option<(f64, Instant)>,
}

#[derive(Default)]
struct Address {
    open: usize,
    logins: Vec<Instant>,
}

/// One open connection. Dropping it gives the place back.
pub struct Slot {
    pub server: Arc<Server>,
}

/// One open connection from a known address.
pub struct Seat<'a> {
    limits: &'a Limits,
    key: IpAddr,
}

/// Home IPv6 users hold a whole /64, so that counts as one address.
fn key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !(u64::MAX as u128))),
        v4 => v4,
    }
}

impl Limits {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn slot(server: &Arc<Server>) -> Option<Slot> {
        let mut inner = server.limits.inner();
        if inner.connections >= MAX_CONNECTIONS {
            return None;
        }
        inner.connections += 1;
        Some(Slot { server: server.clone() })
    }

    pub fn seat(&self, ip: IpAddr) -> Option<Seat<'_>> {
        let key = key(ip);
        let mut inner = self.inner();
        let a = inner.addresses.entry(key).or_default();
        if a.open >= PER_ADDRESS {
            return None;
        }
        a.open += 1;
        Some(Seat { limits: self, key })
    }

    /// Whether another Mojang lookup fits the budget right now.
    pub fn lookup(&self) -> bool {
        let now = Instant::now();
        let mut inner = self.inner();
        let (left, at) = inner.lookups.unwrap_or((LOOKUP_BURST, now));
        let left = (left + (now - at).as_secs_f64() * LOOKUPS_PER_SECOND).min(LOOKUP_BURST);
        let ok = left >= 1.0;
        inner.lookups = Some((if ok { left - 1.0 } else { left }, now));
        ok
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.server.limits.inner().connections -= 1;
    }
}

impl Seat<'_> {
    pub fn login(&self) -> bool {
        let now = Instant::now();
        let mut inner = self.limits.inner();
        let logins = &mut inner.addresses.entry(self.key).or_default().logins;
        logins.retain(|t| now - *t < Duration::from_secs(60));
        let ok = logins.len() < LOGINS_PER_MINUTE;
        if ok {
            logins.push(now);
        }
        ok
    }
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        let now = Instant::now();
        let mut inner = self.limits.inner();
        if let Some(a) = inner.addresses.get_mut(&self.key) {
            a.open -= 1;
        }
        // Forget addresses as soon as their last login is a minute old.
        inner.addresses.retain(|_, a| a.open > 0 || a.logins.iter().any(|t| now - *t < Duration::from_secs(60)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_one_address_but_not_its_neighbours() {
        let limits = Limits::default();
        let ip = "203.0.113.7".parse().unwrap();
        let seats: Vec<_> = (0..PER_ADDRESS).map(|_| limits.seat(ip).unwrap()).collect();
        assert!(limits.seat(ip).is_none());
        assert!(limits.seat("203.0.113.8".parse().unwrap()).is_some());
        drop(seats);
        let seat = limits.seat(ip).unwrap();
        assert_eq!((0..20).filter(|_| seat.login()).count(), LOGINS_PER_MINUTE);
        assert_eq!(key("2001:db8::1".parse().unwrap()), key("2001:db8::ffff".parse().unwrap()));
        assert_ne!(key("2001:db8:0:1::1".parse().unwrap()), key("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn forgets_addresses_and_caps_lookups() {
        let limits = Limits::default();
        drop(limits.seat("203.0.113.7".parse().unwrap()));
        assert!(limits.inner().addresses.is_empty());
        assert_eq!((0..50).filter(|_| limits.lookup()).count(), LOOKUP_BURST as usize);
    }
}
