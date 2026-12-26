# ac.fvtvrc.com

A Minecraft 1.8 to 1.8.9 server that shows you, in chat, everything a server can see about you: client, Forge mods, username, UUID, IP, connection, settings, skin and plugin channels. You stand in an empty void. Nothing is saved or logged. The only outside call is the normal login check, which gives Mojang your username.

It is one small Rust program, not Paper or Forge, so it uses 1 to 3 MB of memory.

## In game

- Hover the IP line to see your address. It stays hidden so streams are safe. Click it to print it.
- `/again` shows the report again, `/ip` prints your address.
- You are sent off after 10 minutes, so nobody idles here.

## Run

```sh
cargo run                          # 127.0.0.1:25567, checks accounts with Mojang
AC_OFFLINE=1 cargo run             # local testing without an account
```

`AC_LISTEN` changes the address and port.

## Test

```sh
cargo test
cargo build && node --test --test-timeout=60000 test/server.test.mjs
```

## Hosting

`cargo build --release` gives you `target/release/ac-mirror`; run it under whatever keeps services alive on your machine.
It reads a Proxy Protocol header when there is one, so behind a tunnel or proxy that sends Proxy Protocol v2 it can show
the player's real address.

## What it can't do

- The mod list and client brand come from the player's game, so a client can lie about both.
- Only clients that answer Forge's handshake send a mod list. Vanilla never does.
- A tunnel or proxy in front of it may keep its own log of addresses. This program doesn't.

## Licence

MIT (see `LICENSE`).
