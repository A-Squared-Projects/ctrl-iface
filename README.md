# ctrl-iface

A Rust client for the wpa_supplicant / hostapd control interface.

No `wpa_cli` subprocess and no `libwpa_client`: the control interface is a
UNIX datagram socket carrying one command or event per datagram, so a client
is a socket.

```rust
use ctrl_iface::{Buf, Client};

let mut buf = Buf::new();
let mut wpa = Client::open("wlan0")?;
println!("{:?}", wpa.status(&mut buf)?.wpa_state());
```

One protocol serves both daemons — upstream implements it once, in
`src/common/wpa_ctrl.c`, which is what `wpa_cli` and `hostapd_cli` both link.
Point the client at hostapd's directory and everything works the same way.

## Replies borrow the caller's buffer

Every reply is a view over the datagram still sitting in the [`Buf`] the
caller passed in, not a copy and not a map. Nothing the daemon sent is
discarded, and a walk can hold one reply while issuing the next command:

```rust
let mut walk = wpa.bss_walk(Some(BssMask::SSID | BssMask::LEVEL));
while let Some(bss) = walk.next(&mut buf)? {
    println!("{:?} {:?}", bss.ssid()?, bss.signal_level()?);
}
```

Walking is the point, not a convenience. A reply is one datagram, so asking
for the whole table at once is answered with as many entries as fit and no
sign that the rest exist.

## SSIDs are octet strings

802.11 says nothing about what the 0–32 bytes of an SSID mean, and the daemon
prints them printf-escaped, so `Café` arrives as `Caf\xc3\xa9`. `Ssid` holds
the octets — `Copy`, no allocation — and reads as text only where the octets
really are UTF-8:

```rust
ssid.as_bytes()             // what the air carried
ssid.to_str()               // Some("Café"), or None for bytes that are not UTF-8
ssid.escaped().to_string()  // the daemon's own printable spelling
```

It is deliberately not `Display`: a lossy rendering would make two different
networks look identical.

## Events

A connection receives unsolicited events only after `ATTACH`. Use a second
connection for them, as the protocol documentation recommends, so a command's
reply is never interleaved with an event — though one connection works too,
since an event arriving mid-command is set aside rather than mistaken for the
reply.

## Design

The library never retries and never decides policy: what to do when the daemon
is unreachable is the caller's call, because only the caller knows whether a
repeat is safe. Values passed to the daemon are used verbatim — the case and
encoding of a credential are meaningful.

## Licence

MIT — see [LICENSE](LICENSE). This is an independent implementation containing
no hostap code; the event names and BSS mask values come from
`src/common/wpa_ctrl.h` and some test fixtures from `doc/ctrl_iface.doxygen`.
hostap's notice is reproduced in [NOTICE](NOTICE).
