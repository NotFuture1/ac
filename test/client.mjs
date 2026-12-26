// A minimal Minecraft 1.8.9 client: joins like the real one and collects what lands in chat.
import net from 'node:net';
import crypto from 'node:crypto';

export const varint = v => { const b = []; v >>>= 0; while (v > 127) { b.push(v & 127 | 128); v >>>= 7; } b.push(v); return Buffer.from(b); };
export const str = s => { const b = Buffer.from(s); return Buffer.concat([varint(b.length), b]); };
const u16 = n => Buffer.from([n >> 8, n & 255]);
const readVarint = (b, at = 0) => { let v = 0, i = 0; for (;;) { if (at + i >= b.length) return null; const x = b[at + i]; v |= (x & 127) << 7 * i++; if (!(x & 128)) return [v, at + i]; if (i > 5) throw Error('bad varint'); } };
const bytes = (b, at) => { const [n, s] = readVarint(b, at); return [b.subarray(s, s + n), s + n]; };
/** What a line reads as. Fails on the two things the real 1.8.9 client refuses: no text, and an empty list of parts. */
export const plain = c => {
  if (typeof c === 'string') return c;
  if (typeof c.text !== 'string') throw Error('chat part without text');
  if (c.extra && !c.extra.length) throw Error('Unexpected empty array of components');
  return c.text + (c.extra ?? []).map(plain).join('');
};
export const serverHash = (...parts) => { const h = crypto.createHash('sha1'); parts.forEach(p => h.update(p)); return BigInt.asIntN(160, BigInt('0x' + h.digest('hex'))).toString(16); };
export const proxyV2 = (ip, port) => Buffer.concat([Buffer.from('\r\n\r\n\0\r\nQUIT\n'), Buffer.from([0x21, 0x11, 0, 12]), Buffer.from(ip.split('.').map(Number)), Buffer.from([127, 0, 0, 1]), u16(port), u16(25565)]);

export function connect({ host = '127.0.0.1', port, proxy, chunked }) {
  const s = net.connect(port, host), queue = [], waiting = [];
  let buffer = Buffer.alloc(0), enc, dec, closed = false;
  const wake = () => { while (waiting.length && (queue.length || closed)) waiting.shift()(queue.shift() ?? null); };
  s.on('data', d => {
    buffer = Buffer.concat([buffer, dec ? dec.update(d) : d]);
    for (let r; (r = readVarint(buffer)) && buffer.length >= r[0] + r[1];) {
      const frame = Buffer.from(buffer.subarray(r[1], r[0] + r[1])); buffer = buffer.subarray(r[0] + r[1]);
      const [id, at] = readVarint(frame); queue.push({ id, body: frame.subarray(at) });
    }
    wake();
  });
  s.on('error', () => {}); s.on('close', () => { closed = true; wake(); });
  const raw = b => { if (enc) b = enc.update(b); if (chunked) for (const x of b) s.write(Buffer.from([x])); else s.write(b); };
  if (proxy) raw(proxy);
  return {
    raw, close: () => s.destroy(),
    send: (id, ...parts) => { const b = Buffer.concat([varint(id), ...parts]); raw(Buffer.concat([varint(b.length), b])); },
    next: () => new Promise(r => { waiting.push(r); wake(); }),
    encrypt: key => { enc = crypto.createCipheriv('aes-128-cfb8', key, key); dec = crypto.createDecipheriv('aes-128-cfb8', key, key); },
  };
}

export const handshake = (c, address, port, next, protocol = 47) => c.send(0, varint(protocol), str(address), u16(port), varint(next));

export async function ping(options, address = 'ac.fvtvrc.com', port = 25565) {
  const c = connect(options); handshake(c, address, port, 1); c.send(0);
  const reply = JSON.parse(bytes((await c.next()).body, 0)[0]);
  const at = performance.now(); c.send(1, Buffer.from('12345678')); const pong = await c.next(); c.close();
  return { ...reply, pong: pong.body.toString(), ms: performance.now() - at };
}

/** Joins, answers like Forge when `mods` is set, and resolves once `until(lines)` is true or the server closes. */
export async function join({ address = 'ac.fvtvrc.com', typedPort = 25565, name = 'Steve', mods, brand = mods ? 'fml,forge' : 'vanilla', channels = mods ? ['FML|HS', 'FML', 'FML|MP', 'FORGE'] : [], protocol = 47, onHash, during, until, late = 0, ...options }) {
  const c = connect(options), seen = { lines: [], packets: [], ids: [], kicked: null, reset: false };
  const plugin = (channel, data) => c.send(0x17, str(channel), data);
  handshake(c, address + (mods ? '\0FML\0' : ''), typedPort, 2, protocol); c.send(0, str(name));
  let state = 'login', p;
  while ((p = await c.next())) {
    if (state === 'login') {
      if (p.id === 0) { seen.kicked = plain(JSON.parse(bytes(p.body, 0)[0])); break; }
      if (p.id === 1) {
        const [id, a] = bytes(p.body, 0), [der, b] = bytes(p.body, a), [token] = bytes(p.body, b);
        const secret = crypto.randomBytes(16), key = { key: crypto.createPublicKey({ key: der, format: 'der', type: 'spki' }), padding: crypto.constants.RSA_PKCS1_PADDING };
        await onHash?.(serverHash(id, secret, der));
        const s = crypto.publicEncrypt(key, secret), t = crypto.publicEncrypt(key, token);
        c.send(1, varint(s.length), s, varint(t.length), t); c.encrypt(secret);
      }
      if (p.id === 2) { const [u, a] = bytes(p.body, 0); seen.uuid = String(u); seen.name = String(bytes(p.body, a)[0]); state = 'play'; }
      continue;
    }
    seen.ids.push(p.id);
    if (p.id === 0x01) {
      // `late` is a computer still busy loading when the server starts talking.
      if (late) await new Promise(r => setTimeout(r, late));
      plugin('MC|Brand', str(brand)); if (channels.length) plugin('REGISTER', Buffer.from(channels.join('\0')));
      c.send(0x15, str('en_US'), Buffer.from([12, 0, 1, 0x7e]));
    }
    if (p.id === 0x00) c.send(0, p.body);
    if (p.id === 0x38) seen.tab = p.body;
    if (p.id === 0x40) { seen.kicked = plain(JSON.parse(bytes(p.body, 0)[0])); break; }
    if (p.id === 0x3f) {
      const [ch, a] = bytes(p.body, 0), data = p.body.subarray(a);
      if (mods && String(ch) === 'FML|HS') {
        if (data[0] === 0xfe) seen.reset = true;
        if (data[0] === 0) {
          if (!seen.reset) throw Error('hello before reset');
          plugin('FML|HS', Buffer.from([1, 2]));
          plugin('FML|HS', Buffer.concat([Buffer.from([2]), varint(mods.length), ...mods.flatMap(m => m.map(str))]));
        }
      }
    }
    if (p.id === 0x02) {
      const json = bytes(p.body, 0)[0].toString(); seen.packets.push(JSON.parse(json)); seen.lines.push(plain(JSON.parse(json)));
      during?.(seen, { ...c, say: t => c.send(1, str(t)), plugin });
      if ((until ?? (l => l.at(-1).startsWith('Only you')))(seen.lines)) break;
    }
  }
  c.close(); return seen;
}
