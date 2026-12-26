//! The normal online-mode login check: proves the player owns the account and returns their profile.
use base64::{engine::general_purpose::STANDARD, Engine};
use rsa::{pkcs8::EncodePublicKey, rand_core::OsRng, rand_core::RngCore, Pkcs1v15Encrypt, RsaPrivateKey};
use serde_json::Value;
use sha1::{Digest, Sha1};
use std::io::Read;
use std::time::Duration;

const SESSION: &str = "https://sessionserver.mojang.com/session/minecraft/hasJoined";

pub struct Keys {
    private: RsaPrivateKey,
    pub public_der: Vec<u8>,
}

impl Keys {
    pub fn generate() -> Self {
        let private = RsaPrivateKey::new(&mut OsRng, 1024).expect("make a login key");
        let public_der = private.to_public_key().to_public_key_der().expect("encode the login key").into_vec();
        Keys { private, public_der }
    }
    pub fn decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        self.private.decrypt_blinded(&mut OsRng, Pkcs1v15Encrypt, data).ok()
    }
}

pub fn token() -> [u8; 4] {
    let mut t = [0; 4];
    OsRng.fill_bytes(&mut t);
    t
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Check {
    Verified,
    /// Mojang said this session isn't logged in to that account.
    Refused,
    Unreachable,
    /// Test mode only.
    Skipped,
}

pub struct Profile {
    pub check: Check,
    pub name: String,
    pub uuid: Option<[u8; 16]>,
    /// The signed skin property, passed back so the client can draw it in the tab list.
    pub textures: Option<(String, Option<String>)>,
    pub skin: Option<String>,
    pub slim: bool,
    pub cape: Option<String>,
}

impl Profile {
    pub fn unverified(name: String, check: Check) -> Self {
        Profile { check, name, uuid: None, textures: None, skin: None, slim: false, cape: None }
    }
    /// The UUID to log in with. Unverified players get a made-up one, which the report never shows.
    pub fn id(&self) -> [u8; 16] {
        self.uuid.unwrap_or_else(|| {
            let mut id: [u8; 16] = Sha1::digest(&self.name)[..16].try_into().unwrap();
            id[6] = id[6] & 0x0f | 0x50;
            id[8] = id[8] & 0x3f | 0x80;
            id
        })
    }
}

pub fn dashed(id: &[u8; 16]) -> String {
    let h: String = id.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let s = s.replace('-', "");
    if s.len() != 32 || !s.is_ascii() {
        return None;
    }
    let mut out = [0; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Minecraft's odd hash format: SHA-1 read as a signed number, in hex.
pub fn server_hash(parts: &[&[u8]]) -> String {
    let mut sha = Sha1::new();
    parts.iter().for_each(|p| sha.update(p));
    let mut d: [u8; 20] = sha.finalize().into();
    let negative = d[0] & 0x80 != 0;
    if negative {
        let mut carry = true;
        for b in d.iter_mut().rev() {
            let (v, c) = (!*b).overflowing_add(carry as u8);
            *b = v;
            carry = c;
        }
    }
    let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}{}", if negative { "-" } else { "" }, hex.trim_start_matches('0'))
}

fn parse_profile(json: &Value) -> Option<Profile> {
    let mut p = Profile::unverified(json["name"].as_str()?.to_owned(), Check::Verified);
    p.uuid = Some(parse_uuid(json["id"].as_str()?)?);
    let textures = json["properties"].as_array().and_then(|a| a.iter().find(|x| x["name"] == "textures"));
    if let Some((prop, value)) = textures.and_then(|t| Some((t, t["value"].as_str()?))) {
        p.textures = Some((value.to_owned(), prop["signature"].as_str().map(str::to_owned)));
        let decoded = STANDARD.decode(value).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        if let Some(t) = decoded.as_ref().map(|d| &d["textures"]) {
            p.skin = t["SKIN"]["url"].as_str().map(str::to_owned);
            p.slim = t["SKIN"]["metadata"]["model"] == "slim";
            p.cape = t["CAPE"]["url"].as_str().map(str::to_owned);
        }
    }
    Some(p)
}

pub fn has_joined(name: &str, hash: &str) -> Profile {
    let url = std::env::var("AC_SESSION_URL").unwrap_or_else(|_| SESSION.into());
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(8)).max_idle_connections(0).build();
    // Only the name and the login hash go to Mojang. The optional ip field is left out on purpose.
    let reply = match agent.get(&url).query("username", name).query("serverId", hash).call() {
        Ok(r) => r,
        Err(e) => {
            // The full error holds the URL and so the player's name: log only what kind it was.
            let kind = match &e {
                ureq::Error::Status(code, _) => format!("status {code}"),
                ureq::Error::Transport(t) => format!("{:?}", t.kind()),
            };
            eprintln!("Mojang login check failed: {kind}");
            return Profile::unverified(name.into(), Check::Unreachable);
        }
    };
    if reply.status() == 204 {
        return Profile::unverified(name.into(), Check::Refused);
    }
    let mut body = Vec::new();
    let read = reply.into_reader().take(64 * 1024).read_to_end(&mut body);
    let parsed = read.ok().and_then(|_| serde_json::from_slice(&body).ok()).as_ref().and_then(parse_profile);
    parsed.unwrap_or_else(|| Profile::unverified(name.into(), Check::Unreachable))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_match_the_published_examples() {
        assert_eq!(server_hash(&[b"Notch"]), "4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48");
        assert_eq!(server_hash(&[b"jeb_"]), "-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1");
        assert_eq!(server_hash(&[b"simon"]), "88e16a1019277b15d58faf0541e11910eb756f6");
    }

    #[test]
    fn reads_a_profile() {
        let textures = STANDARD.encode(
            r#"{"textures":{"SKIN":{"url":"http://textures.minecraft.net/texture/a","metadata":{"model":"slim"}}}}"#,
        );
        let p = parse_profile(&serde_json::json!({
            "id": "069a79f444e94726a5befca90e38aaf5", "name": "Notch",
            "properties": [{"name": "textures", "value": textures, "signature": "sig"}]
        }))
        .unwrap();
        assert_eq!(dashed(&p.uuid.unwrap()), "069a79f4-44e9-4726-a5be-fca90e38aaf5");
        assert!(p.slim && p.cape.is_none());
        assert_eq!(p.skin.as_deref(), Some("http://textures.minecraft.net/texture/a"));
        assert!(parse_profile(&serde_json::json!({"name": "x", "id": "nope"})).is_none());
    }
}
