//! Minecraft framing: VarInts, strings, packets and the AES/CFB8 stream cipher.
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes128;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Largest packet a 1.8 client legitimately sends (a 32767 byte plugin message plus its header).
const MAX_PACKET: usize = 33_000;

#[derive(Debug, PartialEq)]
pub struct Bad;
pub type Res<T> = Result<T, Bad>;

pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if n > self.0.len() {
            return Err(Bad);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    pub fn u8(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Res<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn varint(&mut self) -> Res<i32> {
        let mut value = 0u32;
        for i in 0..5 {
            let b = self.u8()?;
            value |= ((b & 0x7f) as u32) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(value as i32);
            }
        }
        Err(Bad)
    }
    pub fn bytes(&mut self, max: usize) -> Res<&'a [u8]> {
        let n = usize::try_from(self.varint()?).map_err(|_| Bad)?;
        if n > max {
            return Err(Bad);
        }
        self.take(n)
    }
    pub fn string(&mut self, max: usize) -> Res<String> {
        Ok(String::from_utf8_lossy(self.bytes(max)?).into_owned())
    }
}

/// Builds the body of a packet.
#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    pub fn raw(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(b);
        self
    }
    pub fn u8(self, v: u8) -> Self {
        self.raw(&[v])
    }
    pub fn varint(mut self, v: i32) -> Self {
        push_varint(&mut self.0, v);
        self
    }
    pub fn bytes(self, b: &[u8]) -> Self {
        self.varint(b.len() as i32).raw(b)
    }
    pub fn string(self, s: &str) -> Self {
        self.bytes(s.as_bytes())
    }
}

fn push_varint(out: &mut Vec<u8>, v: i32) {
    let mut v = v as u32;
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// AES-128 in CFB8 mode, with the key doubling as the IV, as Minecraft uses it.
pub struct Cfb8 {
    aes: Aes128,
    iv: [u8; 16],
}

impl Cfb8 {
    pub fn new(key: &[u8; 16]) -> Self {
        Cfb8 { aes: Aes128::new(GenericArray::from_slice(key)), iv: *key }
    }
    fn step(&mut self, byte: u8, decrypt: bool) -> u8 {
        let mut block = GenericArray::from(self.iv);
        self.aes.encrypt_block(&mut block);
        let out = byte ^ block[0];
        self.iv.copy_within(1.., 0);
        self.iv[15] = if decrypt { byte } else { out };
        out
    }
    pub fn encrypt(&mut self, data: &mut [u8]) {
        data.iter_mut().for_each(|b| *b = self.step(*b, false));
    }
    pub fn decrypt(&mut self, data: &mut [u8]) {
        data.iter_mut().for_each(|b| *b = self.step(*b, true));
    }
}

pub enum Got {
    Packet(i32, Vec<u8>),
    /// Nothing complete arrived before the deadline.
    Quiet,
}

pub struct Conn {
    stream: TcpStream,
    pub pending: Vec<u8>,
    ciphers: Option<(Cfb8, Cfb8)>,
}

impl Conn {
    pub fn new(stream: TcpStream) -> Res<Self> {
        stream.set_nodelay(true).map_err(|_| Bad)?;
        stream.set_write_timeout(Some(Duration::from_secs(5))).map_err(|_| Bad)?;
        Ok(Conn { stream, pending: Vec::new(), ciphers: None })
    }

    pub fn encrypt(&mut self, key: &[u8; 16]) {
        let mut read = Cfb8::new(key);
        read.decrypt(&mut self.pending);
        self.ciphers = Some((read, Cfb8::new(key)));
    }

    /// Reads whatever has arrived. Ok(false) means the deadline passed first.
    pub fn fill(&mut self, until: Instant) -> Res<bool> {
        let left = until.saturating_duration_since(Instant::now());
        if left < Duration::from_millis(1) {
            return Ok(false);
        }
        self.stream.set_read_timeout(Some(left)).map_err(|_| Bad)?;
        let mut chunk = [0u8; 2048];
        match self.stream.read(&mut chunk) {
            Ok(0) => Err(Bad),
            Ok(n) => {
                if let Some((read, _)) = &mut self.ciphers {
                    read.decrypt(&mut chunk[..n]);
                }
                self.pending.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => Ok(false),
            Err(_) => Err(Bad),
        }
    }

    pub fn recv(&mut self, until: Instant) -> Res<Got> {
        loop {
            if let Some(frame) = self.frame()? {
                let mut r = Reader(&frame);
                let id = r.varint()?;
                return Ok(Got::Packet(id, r.0.to_vec()));
            }
            if !self.fill(until)? {
                return Ok(Got::Quiet);
            }
        }
    }

    /// Like `recv`, but running out of time ends the connection.
    pub fn expect(&mut self, until: Instant) -> Res<(i32, Vec<u8>)> {
        loop {
            match self.recv(until)? {
                Got::Packet(id, body) => return Ok((id, body)),
                Got::Quiet if Instant::now() >= until => return Err(Bad),
                Got::Quiet => {}
            }
        }
    }

    fn frame(&mut self) -> Res<Option<Vec<u8>>> {
        let mut r = Reader(&self.pending);
        let len = match r.varint() {
            Ok(n) => n,
            Err(_) if self.pending.len() < 5 => return Ok(None),
            Err(_) => return Err(Bad),
        };
        if len < 1 || len as usize > MAX_PACKET {
            return Err(Bad);
        }
        let start = self.pending.len() - r.0.len();
        let end = start + len as usize;
        if self.pending.len() < end {
            return Ok(None);
        }
        let frame = self.pending[start..end].to_vec();
        self.pending.drain(..end);
        if self.pending.is_empty() {
            self.pending.shrink_to(2048);
        }
        Ok(Some(frame))
    }

    pub fn send(&mut self, id: i32, body: Writer) -> Res<()> {
        let mut packet = Vec::with_capacity(body.0.len() + 8);
        let mut head = Vec::with_capacity(5);
        push_varint(&mut head, id);
        push_varint(&mut packet, (head.len() + body.0.len()) as i32);
        packet.extend_from_slice(&head);
        packet.extend_from_slice(&body.0);
        if let Some((_, write)) = &mut self.ciphers {
            write.encrypt(&mut packet);
        }
        self.stream.write_all(&packet).map_err(|_| Bad)
    }

    /// Lets the last packet reach the client before the socket closes.
    pub fn finish(mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Write);
        let until = Instant::now() + Duration::from_secs(1);
        while matches!(self.fill(until), Ok(true)) {
            self.pending.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip() {
        for v in [0, 1, 127, 128, 255, 25565, 2097151, i32::MAX, -1, i32::MIN] {
            let w = Writer::default().varint(v);
            assert_eq!(Reader(&w.0).varint(), Ok(v));
        }
        assert_eq!(Reader(&[0xff; 6]).varint(), Err(Bad));
        assert_eq!(Reader(&[0x80]).varint(), Err(Bad));
    }

    #[test]
    fn strings_respect_their_limit() {
        let w = Writer::default().string("héllo");
        assert_eq!(Reader(&w.0).string(16).unwrap(), "héllo");
        assert_eq!(Reader(&w.0).string(3), Err(Bad));
        assert_eq!(Reader(&[0xff, 0xff, 0xff, 0xff, 0x0f]).string(16), Err(Bad)); // negative length
    }

    #[test]
    fn cfb8_matches_the_nist_vector() {
        // NIST SP 800-38A F.3.7, CFB8-AES128, adapted: run the cipher with its separate IV.
        let key = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c];
        let mut c = Cfb8::new(&key);
        c.iv = core::array::from_fn(|i| i as u8);
        let mut data = [0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96];
        c.encrypt(&mut data);
        assert_eq!(data, [0x3b, 0x79, 0x42, 0x4c, 0x9c, 0x0d, 0xd4, 0x36]);
        let mut d = Cfb8::new(&key);
        d.iv = core::array::from_fn(|i| i as u8);
        d.decrypt(&mut data);
        assert_eq!(data, [0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96]);
    }
}
