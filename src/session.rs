//! One connection from first byte to last: server list ping, login, then a quiet stay in the void.
use crate::auth::{self, Check, Profile};
use crate::limits::{Slot, MAX_CONNECTIONS};
use crate::report::{self, Seen};
use crate::wire::{Bad, Conn, Got, Reader, Res, Writer};
use crate::{proxy, Server};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

const PROTOCOL: i32 = 47;
const SPECTATOR: u8 = 3;
const STAY: Duration = Duration::from_secs(600);
const SILENCE: Duration = Duration::from_secs(30);
/// How long the report waits for a client that hasn't sent everything yet.
const PATIENCE: Duration = Duration::from_secs(8);
const PACKETS_PER_SECOND: u32 = 400;

pub fn favicon() -> String {
    format!("data:image/png;base64,{}", STANDARD.encode(include_bytes!("../assets/icon.png")))
}

pub fn run(stream: TcpStream, slot: &Slot) -> Res<()> {
    let server = &*slot.server;
    let mut conn = Conn::new(stream)?;
    let until = Instant::now() + Duration::from_secs(15);
    let from = proxy::read(&mut conn, until)?;
    let _seat = match from {
        Some(a) => Some(server.limits.seat(a.ip()).ok_or(Bad)?),
        None => None,
    };

    let (id, body) = conn.expect(until)?;
    let mut r = Reader(&body);
    let protocol = r.varint()?;
    let host = r.string(1024)?;
    let port = r.u16()?;
    let next = r.varint()?;
    match (id, next) {
        (0, 1) => status(conn, server, until),
        (0, 2 | 3) => {
            if _seat.as_ref().is_some_and(|s| !s.login()) {
                return refuse(conn, "Too many joins in a minute. Wait a moment, then try again.".into());
            }
            if protocol != PROTOCOL {
                return refuse(
                    conn,
                    format!("ac.fvtvrc.com is for Minecraft 1.8.9.\nYour game uses protocol {protocol}; 1.8.9 uses {PROTOCOL}."),
                );
            }
            let profile = match login(&mut conn, server)? {
                Ok(p) => p,
                Err(why) => return refuse(conn, why),
            };
            play(conn, server, Seen::new(from, host, port, protocol, profile))
        }
        _ => Err(Bad),
    }
}

fn status(mut conn: Conn, server: &Server, until: Instant) -> Res<()> {
    loop {
        let (id, body) = conn.expect(until)?;
        match id {
            0 => {
                let reply = json!({
                    "version": {"name": "1.8.9", "protocol": PROTOCOL},
                    "players": {"max": MAX_CONNECTIONS, "online": server.playing.load(Relaxed)},
                    "description": {"text": "", "extra": [
                        {"text": "ac.fvtvrc.com", "color": "aqua", "bold": true},
                        {"text": "\nJoin to see what a server sees about you", "color": "gray"},
                    ]},
                    "favicon": server.favicon,
                });
                conn.send(0, Writer::default().string(&reply.to_string()))?;
            }
            1 => {
                conn.send(1, Writer::default().raw(Reader(&body).take(8)?))?;
                conn.finish();
                return Ok(());
            }
            _ => return Err(Bad),
        }
    }
}

/// Ends a login with a message on the player's screen.
fn refuse(mut conn: Conn, why: String) -> Res<()> {
    conn.send(0, Writer::default().string(&json!({"text": why}).to_string()))?;
    conn.finish();
    Ok(())
}

fn valid_name(name: &str) -> bool {
    (1..=16).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The inner Err is a message for the player.
fn login(conn: &mut Conn, server: &Server) -> Res<Result<Profile, String>> {
    let until = Instant::now() + Duration::from_secs(25);
    let (id, body) = conn.expect(until)?;
    let name = Reader(&body).string(64)?;
    if id != 0 {
        return Err(Bad);
    }
    if !valid_name(&name) {
        return Ok(Err("That username isn't one Minecraft allows.".into()));
    }
    let profile = if server.offline {
        Profile::unverified(name, Check::Skipped)
    } else {
        if !server.limits.lookup() {
            return Ok(Err("Lots of people are joining right now. Try again in a few seconds.".into()));
        }
        let token = auth::token();
        conn.send(1, Writer::default().string("").bytes(&server.keys.public_der).bytes(&token))?;
        let (id, body) = conn.expect(until)?;
        if id != 1 {
            return Err(Bad);
        }
        let mut r = Reader(&body);
        let secret = server.keys.decrypt(r.bytes(256)?).ok_or(Bad)?;
        let echoed = server.keys.decrypt(r.bytes(256)?).ok_or(Bad)?;
        let secret: [u8; 16] = secret.try_into().map_err(|_| Bad)?;
        if echoed != token {
            return Err(Bad);
        }
        conn.encrypt(&secret);
        auth::has_joined(&name, &auth::server_hash(&[b"", &secret, &server.keys.public_der]))
    };
    conn.send(2, Writer::default().string(&auth::dashed(&profile.id())).string(&profile.name))?;
    Ok(Ok(profile))
}

struct Counted<'a>(&'a AtomicUsize);
impl<'a> Counted<'a> {
    fn new(n: &'a AtomicUsize) -> Self {
        n.fetch_add(1, Relaxed);
        Counted(n)
    }
}
impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

fn say(conn: &mut Conn, line: &Value) -> Res<()> {
    conn.send(0x02, Writer::default().string(&line.to_string()).u8(0))
}

fn plugin(conn: &mut Conn, channel: &str, data: &[u8]) -> Res<()> {
    conn.send(0x3f, Writer::default().string(channel).raw(data))
}

/// Puts the player in an empty End, floating and unable to move or be hurt.
fn enter(conn: &mut Conn, me: &Profile) -> Res<()> {
    let w = Writer::default;
    conn.send(0x01, w().raw(&1i32.to_be_bytes()).u8(SPECTATOR).u8(1).u8(0).u8(1).string("flat").u8(0))?;
    plugin(conn, "MC|Brand", &w().string("ac.fvtvrc.com").0)?;
    conn.send(0x05, w().raw(&((100i64 & 0xfff) << 26).to_be_bytes()))?;
    let mut entry = w().varint(0).varint(1).raw(&me.id()).string(&me.name);
    entry = match &me.textures {
        None => entry.varint(0),
        Some((value, signature)) => {
            let e = entry.varint(1).string("textures").string(value).u8(signature.is_some() as u8);
            signature.iter().fold(e, |e, s| e.string(s))
        }
    };
    conn.send(0x38, entry.varint(SPECTATOR as i32).varint(0).u8(0))?;
    conn.send(0x39, w().u8(0b111).raw(&0f32.to_be_bytes()).raw(&0.1f32.to_be_bytes()))?;
    let spot = [0.5f64, 100.0, 0.5].iter().fold(w(), |p, v| p.raw(&v.to_be_bytes()));
    conn.send(0x08, spot.raw(&[0; 8]).u8(0))?;
    // Lunar Client answers this by registering its own channel. Other clients ignore it.
    plugin(conn, "REGISTER", b"lunar:apollo")?;
    // Forge has now settled in as if this were a vanilla server, so no mod can refuse to join.
    // Starting its handshake again makes it send the mod list. Other clients ignore this too.
    plugin(conn, "FML|HS", &[0xfe, 0x00])?;
    plugin(conn, "FML|HS", &[0x00, 0x01])
}

fn play(mut conn: Conn, server: &Server, mut seen: Seen) -> Res<()> {
    let _counted = Counted::new(&server.playing);
    enter(&mut conn, &seen.profile)?;

    let start = Instant::now();
    let mut shown: Option<Instant> = None;
    let mut whole: Option<Instant> = None;
    let mut ping: Option<(i32, Instant)> = None;
    let (mut ping_id, mut next_ping, mut heard) = (0, start, start);
    let mut window = (start, 0);
    loop {
        let now = Instant::now();
        if now - start > STAY {
            let why = json!({"text": "That's 10 minutes, so this spot is free again.\nRejoin any time."});
            conn.send(0x40, Writer::default().string(&why.to_string()))?;
            conn.finish();
            return Ok(());
        }
        if now - heard > SILENCE {
            return Err(Bad);
        }
        if now >= next_ping {
            // Overlapping pings would only measure the same delay twice.
            if ping.is_none() {
                ping_id += 1;
                ping = Some((ping_id, now));
                conn.send(0x00, Writer::default().varint(ping_id))?;
            }
            next_ping = now + if shown.is_some() { Duration::from_secs(10) } else { Duration::from_millis(200) };
        }
        if whole.is_none() && seen.complete() {
            whole = Some(now);
        }
        // A second also catches what clients send unasked. A slow computer or a big modpack takes longer,
        // and then gets half a second more, or its ping would include the time the game spent loading.
        let due = match whole {
            Some(t) => (start + Duration::from_secs(1)).max(t + Duration::from_millis(500)),
            None => start + PATIENCE,
        };
        if shown.is_none() && now >= due {
            report::lines(&seen).iter().try_for_each(|l| say(&mut conn, l))?;
            shown = Some(now);
            next_ping = now + Duration::from_secs(5);
        }
        let until = if shown.is_none() { next_ping.min(due) } else { next_ping };
        let Got::Packet(id, body) = conn.recv(until)? else { continue };

        let now = Instant::now();
        if now - window.0 > Duration::from_secs(1) {
            window = (now, 0);
        }
        window.1 += 1;
        if window.1 > PACKETS_PER_SECOND {
            return Err(Bad);
        }
        let mut r = Reader(&body);
        match id {
            0x00 => {
                let answer = r.varint()?;
                if let Some((_, sent)) = ping.take_if(|(id, _)| *id == answer) {
                    heard = now;
                    let ms = (now - sent).as_millis() as u32;
                    seen.ping = Some(seen.ping.map_or(ms, |best| best.min(ms)));
                }
            }
            0x01 => {
                let text = r.string(400)?;
                if text == "/ip" {
                    say(&mut conn, &report::ip_in_chat(&seen))?;
                } else if text == "/again" && shown.is_some_and(|t| now - t > Duration::from_secs(1)) {
                    report::lines(&seen).iter().try_for_each(|l| say(&mut conn, l))?;
                    shown = Some(now);
                }
            }
            0x15 => {
                let changed = seen.settings(&mut r)?;
                if changed && shown.is_some() {
                    say(&mut conn, &report::settings_line(&seen, "Your client just sent new settings: "))?;
                }
            }
            0x17 => {
                let had = seen.mods.is_some();
                seen.plugin(&mut r)?;
                if !had && seen.mods.is_some() && shown.is_some() {
                    report::mod_lines(&seen).iter().try_for_each(|l| say(&mut conn, l))?;
                }
            }
            _ => {}
        }
    }
}
