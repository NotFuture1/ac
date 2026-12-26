//! What a connection revealed, and how it reads in chat.
use crate::auth::{dashed, Check, Profile};
use crate::wire::{Reader, Res};
use serde_json::{json, Value};
use std::net::SocketAddr;

const MAX_CHANNELS: usize = 256;
const MAX_MODS: usize = 1500;
const MODS_PER_LINE: usize = 40;
/// Parts of the loader itself, shown on the client line instead.
const LOADER: [&str; 4] = ["mcp", "FML", "Forge", "minecraft"];

#[derive(PartialEq)]
pub struct Settings {
    language: String,
    view: i8,
    chat: i8,
    colours: bool,
    layers: u8,
}

pub struct Seen {
    from: Option<SocketAddr>,
    host: String,
    forge_marker: bool,
    port: u16,
    protocol: i32,
    pub profile: Profile,
    pub ping: Option<u32>,
    brand: Option<String>,
    settings: Option<Settings>,
    channels: Vec<String>,
    /// Plugin messages that are neither the brand nor Forge's handshake: channel and size.
    messages: Vec<(String, usize)>,
    pub mods: Option<Vec<(String, String)>>,
}

/// Makes text a client sent safe to show: no colour codes, no control characters, not endless.
fn clean(s: &str, max: usize) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control() && *c != '§').take(max + 1).collect();
    if out.chars().count() > max {
        out = out.chars().take(max - 1).collect::<String>() + "…";
    }
    out
}

impl Seen {
    pub fn new(from: Option<SocketAddr>, host: String, port: u16, protocol: i32, profile: Profile) -> Self {
        // Forge adds "\0FML\0" to the address so servers can recognise it.
        let mut parts = host.split('\0');
        let name = clean(parts.next().unwrap_or(""), 80);
        let forge_marker = parts.any(|p| p.starts_with("FML"));
        Seen {
            from, host: name, forge_marker, port, protocol, profile,
            ping: None, brand: None, settings: None, channels: vec![], messages: vec![], mods: None,
        }
    }

    /// True once everything this client is expected to send has arrived.
    pub fn complete(&self) -> bool {
        self.settings.is_some() && self.brand.is_some() && (self.mods.is_some() || !self.forge_marker)
    }

    /// True when these settings differ from the ones already known.
    pub fn settings(&mut self, r: &mut Reader) -> Res<bool> {
        let new = Settings {
            language: clean(&r.string(64)?, 16),
            view: r.u8()? as i8,
            chat: r.u8()? as i8,
            colours: r.u8()? != 0,
            layers: r.u8()?,
        };
        let changed = self.settings.as_ref() != Some(&new);
        self.settings = Some(new);
        Ok(changed)
    }

    pub fn plugin(&mut self, r: &mut Reader) -> Res<()> {
        let channel = clean(&r.string(80)?, 40);
        match channel.as_str() {
            "MC|Brand" => self.brand = Some(clean(&r.string(400)?, 80)),
            "REGISTER" => {
                for name in r.0.split(|b| *b == 0).filter(|n| !n.is_empty()) {
                    let name = clean(&String::from_utf8_lossy(name), 40);
                    if self.channels.len() < MAX_CHANNELS && !self.channels.contains(&name) {
                        self.channels.push(name);
                    }
                }
            }
            "FML|HS" => {
                if r.0.first() == Some(&2) {
                    r.u8()?;
                    let count = r.varint()?.max(0) as usize;
                    let mut mods = Vec::new();
                    for _ in 0..count.min(MAX_MODS) {
                        mods.push((clean(&r.string(1024)?, 60), clean(&r.string(1024)?, 40)));
                    }
                    self.mods = Some(mods);
                }
            }
            _ => {
                if self.messages.len() < 32 && !self.messages.iter().any(|(c, _)| *c == channel) {
                    self.messages.push((channel, r.0.len()));
                }
            }
        }
        Ok(())
    }

    fn version_of(&self, id: &str) -> Option<&str> {
        self.mods.as_ref()?.iter().find(|m| m.0 == id).map(|m| m.1.as_str())
    }

    /// The client's name, but only when it says so itself.
    fn client(&self) -> String {
        let brand = self.brand.as_deref().unwrap_or("").to_lowercase();
        let named = [("lunar", "Lunar Client"), ("feather", "Feather"), ("labymod", "LabyMod"), ("badlion", "Badlion Client")];
        let known = named.iter().find(|(word, _)| brand.contains(word)).map(|(_, name)| *name);
        let lunar = self.channels.iter().any(|c| c == "lunar:apollo").then_some("Lunar Client");
        let forge = match self.version_of("Forge") {
            Some(v) => Some(format!("Forge {v}")),
            None => (self.forge_marker || brand.contains("fml") || brand.contains("forge")).then(|| "Forge".into()),
        };
        match (known.or(lunar), forge) {
            (Some(name), Some(forge)) => format!("{name} with {forge}"),
            (Some(name), None) => name.into(),
            (None, Some(forge)) => forge,
            (None, None) if brand == "vanilla" => "Vanilla, or a client that says it is".into(),
            (None, None) => "Unknown".into(),
        }
    }
}

fn label(s: &str) -> Value {
    json!({"text": s, "color": "gray"})
}
fn value(s: impl Into<String>) -> Value {
    json!({"text": s.into(), "color": "white"})
}
fn quiet(s: impl Into<String>) -> Value {
    json!({"text": s.into(), "color": "gray"})
}
fn hover(mut part: Value, text: &str) -> Value {
    part["hoverEvent"] = json!({"action": "show_text", "value": {"text": text}});
    part
}
fn click(mut part: Value, action: &str, target: &str) -> Value {
    part["clickEvent"] = json!({"action": action, "value": target});
    part["color"] = json!("aqua");
    part
}
/// The game drops a line whose list of parts is empty, and everything after it.
fn line(parts: Vec<Value>) -> Value {
    debug_assert!(!parts.is_empty());
    json!({"text": "", "extra": parts})
}
fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

pub fn settings_line(seen: &Seen, title: &str) -> Value {
    let Some(s) = &seen.settings else { return line(vec![label(title), quiet("not sent")]) };
    let chat = match s.chat {
        0 => "chat on",
        1 => "commands only in chat",
        _ => "chat hidden",
    };
    let colours = if s.colours { "colours on" } else { "colours off" };
    line(vec![label(title), value(format!("{}, render distance {}, {chat}, {colours}", s.language, s.view))])
}

fn layers_line(s: &Settings) -> Value {
    const NAMES: [&str; 7] = ["cape", "jacket", "left sleeve", "right sleeve", "left leg", "right leg", "hat"];
    let off: Vec<&str> = (0..7).filter(|i| s.layers >> i & 1 == 0).map(|i| NAMES[i]).collect();
    let text = match off.len() {
        0 => "all on".into(),
        7 => "all off".into(),
        _ => format!("all on except {}", off.join(", ")),
    };
    line(vec![label("Skin layers: "), value(text)])
}

fn skin_line(p: &Profile) -> Value {
    let link = |text: &str, url: &Option<String>| match url {
        // Only Mojang's own texture host becomes a link.
        Some(u) if u.starts_with("http://textures.minecraft.net/") || u.starts_with("https://textures.minecraft.net/") => {
            hover(click(value(text), "open_url", u), "Open the image")
        }
        _ => value(text),
    };
    let skin = match (&p.skin, p.slim) {
        (None, _) => "default",
        (_, true) => "custom, slim arms",
        (_, false) => "custom, classic arms",
    };
    let cape = if p.cape.is_some() { "yes" } else { "none" };
    line(vec![label("Skin: "), link(skin, &p.skin), label("  Cape: "), link(cape, &p.cape)])
}

pub fn mod_lines(seen: &Seen) -> Vec<Value> {
    let Some(all) = &seen.mods else {
        let why = if seen.forge_marker { "this Forge client didn't send its list" } else { "none sent (only Forge clients send a list)" };
        return vec![line(vec![label("Mods: "), value(why)])];
    };
    let mut mods: Vec<_> = all.iter().filter(|m| !LOADER.contains(&m.0.as_str())).collect();
    mods.sort_by_key(|m| m.0.to_lowercase());
    if mods.is_empty() {
        return vec![line(vec![label("Mods: "), value("none besides Forge itself")])];
    }
    let mut out = Vec::new();
    for (i, group) in mods.chunks(MODS_PER_LINE).enumerate() {
        let mut parts = vec![];
        if i == 0 {
            parts.push(label(&format!("Mods ({}): ", mods.len())));
        }
        for (j, (id, version)) in group.iter().enumerate() {
            if i + j > 0 {
                parts.push(quiet(", "));
            }
            parts.push(hover(value(id.as_str()), &format!("{id}\nversion {version}")));
            parts.push(quiet(format!(" {}", clean(version, 14))));
        }
        out.push(line(parts));
    }
    out
}

pub fn ip_in_chat(seen: &Seen) -> Value {
    line(vec![label("IP: "), value(seen.from.map_or("not passed on by the tunnel".into(), |a| a.ip().to_string()))])
}

pub fn lines(seen: &Seen) -> Vec<Value> {
    let p = &seen.profile;
    let mut out = vec![
        json!({"text": " "}),
        json!({"text": "What this server can see about you", "color": "aqua", "bold": true}),
        line(vec![label("Version: "), value(format!("1.8 to 1.8.9 (protocol {})", seen.protocol))]),
        settings_line(seen, "Settings: "),
    ];
    out.extend(seen.settings.as_ref().map(layers_line));
    if !seen.channels.is_empty() {
        let names = clean(&seen.channels.join(", "), 400);
        let all = clean(&seen.channels.join("\n"), 4000);
        out.push(line(vec![label(&format!("{}: ", plural(seen.channels.len(), "plugin channel"))), hover(value(names), &all)]));
    }
    if !seen.messages.is_empty() {
        let list: Vec<_> = seen.messages.iter().map(|(c, n)| format!("{c} ({})", plural(*n, "byte"))).collect();
        out.push(line(vec![label("Other messages from your client: "), value(list.join(", "))]));
    }
    if p.check == Check::Verified {
        out.push(skin_line(p));
    }
    let mut connection = vec![label("Connection: "), value(format!("asked for {}:{}", seen.host, seen.port))];
    if let Some(a) = seen.from {
        connection.push(value(format!(", your port {}, IPv{}", a.port(), if a.is_ipv4() { 4 } else { 6 })));
    }
    if let Some(ms) = seen.ping {
        connection.push(value(format!(", ping {ms} ms")));
    }
    out.push(line(connection));
    out.extend(mod_lines(seen));

    let brand = seen.brand.as_deref().map_or("no brand sent".into(), |b| format!("says \"{b}\""));
    let mut client = vec![label("Client: "), value(seen.client()), quiet(format!("  {brand}"))];
    let parts: Vec<_> = ["FML", "mcp"].iter().filter_map(|id| Some(format!("{id} {}", seen.version_of(id)?))).collect();
    if !parts.is_empty() {
        client[1] = hover(client[1].take(), &parts.join("\n"));
    }
    out.push(line(client));

    let (checked, uuid) = match p.check {
        Check::Verified => ("  verified by Mojang", p.uuid.map(|u| dashed(&u))),
        Check::Refused => ("  Mojang did not confirm this account", None),
        Check::Unreachable => ("  not checked, Mojang didn't answer", None),
        Check::Skipped => ("  not checked, test mode", None),
    };
    out.push(line(vec![label("Username: "), value(p.name.as_str()), quiet(checked)]));
    out.push(line(vec![
        label("UUID: "),
        match &uuid {
            Some(u) => hover(click(value(u.as_str()), "suggest_command", u), "Click to put it in your chat box to copy"),
            None => value("unknown without that check"),
        },
    ]));
    out.push(line(vec![
        label("IP: "),
        match seen.from {
            Some(a) => hover(click(value("[hover to see it]"), "run_command", "/ip"), &format!("{}\n\nClick to print it in chat", a.ip())),
            None => value("not passed on by the tunnel"),
        },
    ]));
    out.push(line(vec![
        quiet("Only you see this. Press T to scroll. "),
        hover(click(value("[show again]"), "run_command", "/again"), "Print everything again"),
    ]));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    fn seen(host: &str) -> Seen {
        let mut p = Profile::unverified("Steve".into(), Check::Verified);
        p.uuid = Some([7; 16]);
        Seen::new(Some("203.0.113.7:62885".parse().unwrap()), host.into(), 25565, 47, p)
    }
    fn plugin(s: &mut Seen, channel: &str, data: &[u8]) -> Res<()> {
        s.plugin(&mut Reader(&Writer::default().string(channel).raw(data).0))
    }
    /// What the line reads as in the chat window, without hovers.
    fn text(v: &Value) -> String {
        let extra = v["extra"].as_array().map(|a| a.iter().map(text).collect::<String>());
        v["text"].as_str().unwrap().to_owned() + &extra.unwrap_or_default()
    }
    fn mod_list(n: usize) -> Vec<u8> {
        (0..n).fold(Writer::default().u8(2).varint(n as i32), |w, i| w.string(&format!("mod{i:04}")).string("1.0")).0
    }

    #[test]
    fn the_five_things_come_last_and_the_ip_stays_hidden() {
        let mut s = seen("ac.fvtvrc.com\0FML\0");
        plugin(&mut s, "MC|Brand", &Writer::default().string("fml,forge").0).unwrap();
        plugin(&mut s, "FML|HS", &Writer::default().u8(2).varint(2).string("Forge").string("11.15.1.2318").string("skyblockaddons").string("1.6").0).unwrap();
        let all: Vec<_> = lines(&s).iter().map(text).collect();
        let tail = &all[all.len() - 6..];
        for (line, start) in tail.iter().zip(["Mods (1): skyblockaddons 1.6", "Client: Forge 11.15.1.2318", "Username: Steve", "UUID: 07070707-", "IP: [hover", "Only you"]) {
            assert!(line.starts_with(start), "{line}");
        }
        assert!(!all.join("\n").contains("203.0.113.7"));
        assert!(text(&ip_in_chat(&s)).contains("203.0.113.7"));
    }

    #[test]
    fn hostile_text_is_defused() {
        assert_eq!(clean("a§4b\u{0}c\nd", 10), "a4bcd");
        assert_eq!(clean(&"x".repeat(50), 10), "xxxxxxxxx…");
        let mut s = seen("h");
        plugin(&mut s, "MC|Brand", &Writer::default().string("\"},{\"text\":\"x").0).unwrap();
        lines(&s).iter().for_each(|l| assert!(serde_json::from_str::<Value>(&l.to_string()).is_ok()));
        let names = (0..5000).map(|i| format!("c{i}")).collect::<Vec<_>>().join("\0");
        plugin(&mut s, "REGISTER", names.as_bytes()).unwrap();
        assert_eq!(s.channels.len(), MAX_CHANNELS);
        assert!(plugin(&mut s, "FML|HS", &[2, 0xff, 0xff, 0xff, 0x7f]).is_err());
    }

    #[test]
    fn every_line_fits_in_a_chat_packet() {
        let mut s = seen("h");
        plugin(&mut s, "FML|HS", &mod_list(900)).unwrap();
        let mods = mod_lines(&s);
        assert_eq!(mods.len(), 23);
        assert!(mods.iter().all(|l| l.to_string().len() < 32_000));
        assert!(text(&mods[1]).starts_with(", mod0040"));
    }
}
