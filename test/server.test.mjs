import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { connect, handshake, join, ping, proxyV2, str, varint } from './client.mjs';

const BIN = process.env.AC_BIN ?? new URL('../target/debug/ac-mirror', import.meta.url).pathname;
const UUID = '069a79f444e94726a5befca90e38aaf5';
const known = new Map(); let mojang, queries = [], output = '';
const servers = [];

async function start(port, env) {
  const p = spawn(BIN, { env: { AC_LISTEN: `127.0.0.1:${port}`, ...env } }); servers.push(p);
  p.stderr.on('data', d => output += d);
  await new Promise(r => p.stdout.on('data', d => { output += d; r(); }));
  return port;
}
let online, offline, n = 0;
const from = () => proxyV2(`203.0.113.${++n}`, 62885);

before(async () => {
  mojang = http.createServer((q, s) => {
    const u = new URL(q.url, 'http://x'); queries.push([...u.searchParams.keys()]);
    if (u.searchParams.get('username') === 'Dinnerbone') return s.writeHead(503).end();
    if (known.get(u.searchParams.get('username')) !== u.searchParams.get('serverId')) return s.writeHead(204).end();
    const value = Buffer.from(JSON.stringify({ textures: { SKIN: { url: 'http://textures.minecraft.net/texture/abc', metadata: { model: 'slim' } }, CAPE: { url: 'http://evil.example/x' } } })).toString('base64');
    s.end(JSON.stringify({ id: UUID, name: u.searchParams.get('username'), properties: [{ name: 'textures', value, signature: 'c2ln' }] }));
  });
  await new Promise(r => mojang.listen(0, '127.0.0.1', r));
  [online, offline] = await Promise.all([start(25701, { AC_SESSION_URL: `http://127.0.0.1:${mojang.address().port}/hasJoined` }), start(25702, { AC_OFFLINE: '1' })]);
});
after(() => { servers.forEach(p => p.kill()); mojang.close(); });
const own = name => hash => known.set(name, hash);

describe('joining', { concurrency: true }, () => {
test('answers the server list', async () => {
  const s = await ping({ port: online, proxy: from() });
  assert.deepEqual([s.version.protocol, s.version.name, s.pong], [47, '1.8.9', '12345678']);
  assert.match(s.favicon, /^data:image\/png;base64,iVBOR/);
});

test('a verified Forge player sees everything, one byte at a time on the wire', async () => {
  const mods = [['mcp', '9.19'], ['FML', '8.0.99.99'], ['Forge', '11.15.1.2318'], ['patcher', '1.8.9'], ['Chatting', '2.0.6']];
  const r = await join({ port: online, proxy: from(), chunked: true, name: 'Notch', mods, onHash: own('Notch') });
  const all = r.lines.join('\n');
  console.log(all);
  assert.equal(r.uuid.replaceAll('-', ''), UUID);
  assert.match(all, /Mods \(2\): Chatting 2\.0\.6, patcher 1\.8\.9/);
  assert.match(all, /Client: Forge 11\.15\.1\.2318  says "fml,forge"$/m);
  assert.match(all, /Version: 1\.8 to 1\.8\.9 \(protocol 47\)/);
  assert.match(all, /Username: Notch  verified by Mojang/);
  assert.match(all, /UUID: 069a79f4-44e9-4726-a5be-fca90e38aaf5/);
  assert.match(all, /Settings: en_US, render distance 12, chat on, colours on/);
  assert.match(all, /all on except cape/);
  assert.match(all, /Skin: custom, slim arms  Cape: yes/);
  assert.match(all, /asked for ac\.fvtvrc\.com:25565, your port 62885, IPv4, ping \d+ ms/);
  assert.ok(!all.includes('203.0.113.'), 'the IP only shows on hover');
  const raw = JSON.stringify(r.packets);
  assert.ok(raw.includes('203.0.113.') && !raw.includes('evil.example'));
  assert.ok(r.tab.includes(Buffer.from('c2ln')), 'skin signature goes to the tab list');
  assert.deepEqual(r.ids.slice(0, 7), [0x01, 0x3f, 0x05, 0x38, 0x39, 0x08, 0x3f]);
});

test('vanilla and Lunar players get a report without mods', async () => {
  const [v, l] = await Promise.all([
    join({ port: offline, proxy: from(), name: 'Steve' }),
    join({ port: offline, proxy: from(), name: 'Alex', brand: 'lunarclient:v2.20', channels: ['lunar:apollo'] }),
  ]);
  assert.match(v.lines.join('\n'), /Mods: none sent[^]*Client: Vanilla, or a client that says it is/);
  assert.match(l.lines.join('\n'), /1 plugin channel: lunar:apollo[^]*Client: Lunar Client/);
});

test('a slow computer still gets a full report', async () => {
  const r = await join({ port: offline, proxy: from(), mods: [['Forge', '11.15.1.2318'], ['patcher', '1.8.9']], late: 4000 });
  const all = r.lines.join('\n');
  assert.match(all, /Settings: en_US[^]*Mods \(1\): patcher 1\.8\.9[^]*says "fml,forge"/);
  assert.ok(+all.match(/ping (\d+) ms/)[1] < 1000, 'loading time is not ping');
});

test('/ip, /again and changed settings are answered', async () => {
  let step = 0;
  const r = await join({ port: offline, proxy: proxyV2('198.51.100.9', 1), during: (s, c) => {
    const last = s.lines.at(-1);
    if (step === 0 && last.startsWith('Only you')) { step = 1; c.say('/ip'); }
    if (step === 1 && last === 'IP: 198.51.100.9') { step = 2; c.send(0x15, str('de_DE'), Buffer.from([2, 2, 0, 0x7f])); }
    if (step === 2 && last.startsWith('Your client just')) { step = 3; setTimeout(() => c.say('/again'), 1100); }
  }, until: l => step === 3 && l.at(-1).startsWith('Only you') });
  assert.ok(r.lines.some(l => l === 'Your client just sent new settings: de_DE, render distance 2, chat hidden, colours off'));
  assert.equal(r.lines.filter(l => l.startsWith('What this server')).length, 2);
});

test('someone else\'s name is not verified, and a Mojang outage is said plainly', async () => {
  const [fake, down] = await Promise.all(['jeb_', 'Dinnerbone'].map(name => join({ port: online, proxy: from(), name })));
  assert.match(fake.lines.join('\n'), /Username: jeb_  Mojang did not confirm[^]*UUID: unknown/);
  assert.match(down.lines.join('\n'), /Dinnerbone  not checked, Mojang didn't answer/);
});

test('other versions and odd names are told why', async () => {
  const other = await join({ port: online, proxy: from(), protocol: 767 });
  assert.match(other.kicked, /for Minecraft 1\.8\.9[^]*protocol 767/);
  assert.match((await join({ port: online, proxy: from(), name: 'a b' })).kicked, /username/);
});

test('joins from one address are limited, and garbage does no harm', async () => {
  const proxy = proxyV2('198.51.100.77', 5);
  const kicks = [];
  for (let i = 0; i < 12; i++) kicks.push((await join({ port: online, proxy, protocol: 5 })).kicked);
  assert.equal(kicks.filter(k => /Too many joins/.test(k)).length, 2);
  await Promise.all([Buffer.from([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), Buffer.from('GET / HTTP/1.1\r\n\r\n'), varint(40000), Buffer.concat([from(), Buffer.from([0])])]
    .map(async b => { const c = connect({ port: online }); c.raw(b); assert.equal(await c.next(), null); }));
  const c = connect({ port: offline, proxy: from() }); handshake(c, 'x', 1, 2); c.send(0, str('Flood'));
  for (let p; (p = await c.next()) && p.id !== 1;); for (let i = 0; i < 1000; i++) c.send(3, Buffer.from([1]));
  while (await c.next());
});
});

test('everyone has left the player count', async () => {
  assert.equal((await ping({ port: online, proxy: from() })).players.online, 0);
});

test('Mojang gets only the name and hash, and nothing about players is printed', () => {
  assert.ok(queries.length >= 3 && queries.every(q => q.join() === 'username,serverId'));
  assert.doesNotMatch(output, /Notch|jeb_|Dinnerbone|203\.0|198\.51/);
  console.log(output.trim());
});
