# ctrl-iface

[![CI](https://github.com/A-Squared-Projects/ctrl-iface/actions/workflows/ci.yml/badge.svg)](https://github.com/A-Squared-Projects/ctrl-iface/actions/workflows/ci.yml)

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

## Two daemons

One protocol serves wpa_supplicant and hostapd — the same datagram socket,
the same framing, the same event stream — but not with one vocabulary. The
command surface is split to match: 47 methods reach either daemon, 167 only
wpa_supplicant and 46 only hostapd.

```rust
use ctrl_iface::hostapd::Hostapd;

let mut ap = Hostapd::open("wlan0")?;   // hostapd's control directory
ap.enable(&mut buf)?;
ap.set_neighbor(report, &mut buf)?;
```

hostapd's multi-link socket is a router rather than a vocabulary of its own:
it reads `LINKID <n>` off the front and hands the rest to the ordinary
per-BSS dispatcher, so every command works against one link.

```rust
ap.link(LinkId::try_from(2)?).status(&mut buf)?;
```

Without the prefix the daemon picks the first link BSS *silently* — a debug
line and nothing else — so a caller that means one link has to say which.
`PING`, `ATTACH` and `DETACH` the MLD socket answers itself, which is why
they stay on `Hostapd`: a monitor attached there hears every link.

A global socket — the one `-g` opens, on either daemon — routes the same
way, one layer out: `IFNAME=<name>` picks an interface of a daemon where
`LINKID` picks a link of a device.

```rust
let mut global = Client::builder().open_path(Path::new("/var/run/wpa_supplicant-global"))?;
global.interface("wlan0").status(&mut buf)?;
global.interface("wlan1").scan(&mut buf)?;
```

One connection reaches every interface, so a supervisor does not need a
socket each. A name the daemon does not hold is `FAIL-NO-IFNAME-MATCH` from
the router, which comes back as `Error::Refused` naming the whole command —
the interface never saw it. The global verbs read the other way round:
`INTERFACE_ADD`, `INTERFACES` and the rest are the global socket's own, so
they stay on the client.

`Hostapd` is a wrapper over `Client` rather than a reimplementation: one
socket loop, one set of parsers, one place for a framing bug to live. The
command list is split three ways and each client expands the two halves that
apply to it, so a method exists exactly where the daemon behind it does —
you cannot call `p2p_find()` on an access point or `enable()` on a station.

Walks, `ATTACH`, the typestate and the borrow rules are identical on both.
wpa_supplicant running its own access point proxies a few verbs
(`DEAUTHENTICATE`, the ACL pair, `CHAN_SWITCH`) to the hostapd code inside
it, which is why those appear on both clients.

Every verb either dispatcher matches is covered, bar what needs a build
this crate cannot assume: the 47 behind `CONFIG_TESTING_OPTIONS`, which
export live key material or inject raw frames; `COOKIE` and `GET_COOKIE`,
which belong to the UDP control interface; `DRIVER`, which is Android-only;
`MODULE_TESTS`; and `BLACKLIST`, a deprecated alias upstream keeps for
`BSSID_IGNORE`.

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

The daemon spells a name three ways in its config, and only one of them is
escaped: `"..."` is taken verbatim between the opening quote and the *last*
quote in the value, `P"..."` is printf-decoded, and a bare hex string is
whatever it decodes to. `quote` therefore wraps and does not escape, and
`config_value` picks the form that survives. Escaping a `"..."` value sends
the backslashes to the daemon as content — a passphrase one character too
long, and an association that fails with nothing said about why.

## Events

A connection receives unsolicited events only after `ATTACH`. Use a second
connection for them, as the protocol documentation recommends, so a command's
reply is never interleaved with an event — though one connection works too,
since an event arriving mid-command is set aside rather than mistaken for the
reply.

`Event::parse` splits the priority prefix, the name and the payload; `kind()`
matches the name against the 276 the header declares. An event whose payload
is `key=value` pairs also has a typed view in `event::views`:

```rust
match event.kind() {
    EventKind::CtrlEventSignalChange => {
        let signal = SignalChange::from_event(&event)?;
        println!("{:?} dBm", signal.signal());
    }
    _ => {}
}
```

There are 191 of them, from a sweep of every `wpa_msg*` site in hostap. A
view is a newtype over the payload and nothing else, so reading one
allocates nothing and parses only the field asked for. Every accessor answers `Option`, because the daemon
writes several forms of some events and a field one form omits is not an
error. Where a numeric field is sometimes a word — `status_code=timedout`
when an AP never answered — the typed accessor is `None` and `variables()`
still has the text.

Where one name covers several shapes the view is an enum, because the
pairs mean nothing until the shape is known. `CTRL-EVENT-DSCP-POLICY
policy_id=3` means install this policy or forget that one depending on a
leading keyword that is not a field. The `DFS-*` events are the sharper
case: each is also written as `Ignoring since freq=... info is out of own
range` for a channel this interface does not have, and that text parses as
a `freq` — so reading it as variables reports a radar detection on a
channel the interface is not even on.

```rust
match Dfs::<RadarDetected>::from_event(&event)? {
    Dfs::Own(radar) => react(radar.freq()),
    Dfs::OutOfRange { .. } => {}   // another interface's channel
}
```

Events written as an unnamed list have views too, reading their fields by
position — which is the whole of what the daemon promised, so the index is
written out in the declaration. `WPS-REG-SUCCESS` leads with the enrollee
and `WPS-ER-ENROLLEE-REMOVE` with the UUID, and nothing in either payload
says which way round it is.

A few are both: `AP-STA-CONNECTED` leads with a positional address and
appends `ip_addr=`, `keyid=`, `dpp_pkhash=` and `vlanid=` only where the
daemon has them.

What has no view is prose. `DPP-FAIL` is an English sentence in twenty
spellings, and `params` is the honest answer for it.

## Event levels

An attached connection can ask to be told less. `LEVEL <priority>` drops
events below the priority given — the `<n>` prefix `event` already parses
— and it does so *per connection*, so a second attached connection keeps its
own setting.

```rust
let mut monitor = Client::open("wlan0")?.attach(&mut buf).map_err(|e| e.source)?;
monitor.level(Priority::INFO, &mut buf)?;
```

It lives on `Attached` rather than `Client` because the daemon looks the
sender up among its attached monitors and refuses one that is not there:
there is nothing to set the level of until `ATTACH` has been sent, which the
typestate says rather than the documentation. Distinct from `LOG_LEVEL`,
which sets what the daemon writes to its own log rather than what it sends
you.

wpa_supplicant answers `LEVEL` in `ctrl_iface_unix.c`, before its command
dispatcher sees it, which is why it does not appear in `ctrl_iface.c`'s table
of commands.

## Asking for a credential

A network whose secret is not in the configuration — an enterprise password
kept out of a file, a SIM response, a token's one-time code — stalls
mid-authentication while the daemon asks for it. It asks with a `CTRL-REQ-`
event and waits.

```rust
if let Some(request) = Request::parse(&event) {
    wpa.ctrl_rsp(&request, &password_for(request.prompt), &mut buf)?;
}
```

This is the one place in the interface where a command is an event's reply,
and the only one the crate could *see* without being able to answer. The
field and network come from the request rather than from the caller, because
a right value against a wrong id is a refusal that reads like a rejected
credential.

`Request::parse` rather than the `View` trait: `Event::parse` splits a
message at its first space, and in `CTRL-REQ-PASSWORD-1:Password needed for
SSID foo` that falls in the middle of the prompt — so the field, the network
and the first word of the prompt are all inside what `Event` calls the name.

A field this crate does not know yields `None` rather than a best guess: the
daemon keeps waiting either way, and a wrong field is a `FAIL` that looks
like the credential was refused. `EXT_CERT_CHECK` takes `good` or `bad` and
nothing else, so it has its own `Verdict` and its own method.

## What an AP offers

The `flags` column of a scan result is a compact spelling of the BSS's
RSN/WPA information elements. `Security` reads it:

```rust
for result in wpa.scan_results(&mut buf)?.iter() {
    let security = result.security();
    if security.transition_mode() {
        println!("WPA2 and WPA3 together");
    } else if security.sae_only() {
        println!("WPA3 only");
    } else if security.psk() {
        println!("WPA2");
    } else if security.is_open() {
        println!("open");
    }
}
```

`transition_mode` and `sae_only` distinguish the two ways an AP can present
SAE, which is the distinction that decides how a network has to be
configured. A group this crate has never heard of stays in `other_flags()`
rather than being dropped — and a protocol whose only suite is one it cannot
name never reads as open, which would be the worst wrong answer the type
could give.

Two vocabularies are in play and they are not the same. A scan result spells
WPA2 Personal `PSK`, while the `key_mgmt` variable spells it `WPA-PSK`.
`Security` reports the first; `KeyMgmt` holds the second, for configuring:

```rust
if wpa.capability("key_mgmt", false, &mut buf)?.contains(KeyMgmt::Sae.as_str()) {
    wpa.set_network(id, "key_mgmt", "WPA-PSK SAE", &mut buf)?;
    wpa.set_network(id, "ieee80211w", Pmf::Optional.as_str(), &mut buf)?;
}
```

## WPS

Push-button and PIN enrolment, NFC, and the External Registrar. Four build
options nest here, so which of these a daemon answers varies more than in any
other family: `CONFIG_WPS` is the module, `CONFIG_WPS_NFC` adds the NFC
commands, `CONFIG_AP` adds `WPS_AP_PIN`, and `CONFIG_WPS_ER` the `er_*` set.

```rust
// The daemon generates a PIN and answers with it, to read out at the AP
let pin = wpa.wps_pin(Target::Any, None, &mut buf)?;
```

Most of the interface answers `OK` or a bare `FAIL`. WPS is where that stops
being true, and the exceptions are the useful part:

- `FAIL-PBC-OVERLAP` means more than one access point had its button pressed,
  so neither could be told from the other. That is the specification working,
  not the daemon failing, and the remedy — wait and retry — is nothing like
  the one for `FAIL-UNKNOWN-UUID` or `FAIL-NO-AP-SETTINGS`. `Refusal::of`
  reads a named refusal back out of the error.
- `WPS_CHECK_PIN` answers `FAIL-CHECKSUM` on *success*: the command worked and
  the verdict is that the digits do not check out. A bare `FAIL` there means
  the length was wrong, which is the command failing. So it returns a
  `PinCheck` rather than an error, and only the second case is an `Err`.
- `WPS_PIN` answers the PIN either way — generated when none was given, echoed
  when one was. `WPS_PIN get` generates one and starts nothing at all.

## Wi-Fi Direct

The P2P commands take the parameters `ctrl_iface.doxygen` documents, typed
where the document states a range or a closed set:

```rust
let pin = wpa.p2p_connect(
    Connect::new(peer, Method::GeneratedPin)
        .pin_role(PinRole::Display)
        .go_intent(GoIntent::try_from(7)?),
    &mut buf,
)?;
```

A GO Intent outside 0–15 and an extended-listen timing of zero are both
refusals the daemon would otherwise only make at run time.

`P2P_SET` is one command over twenty-eight variables, each with its own
parser and its own value shape — a plain integer, `count,start,duration`,
three space-separated numbers, `class:channel`. The daemon answers a bare
`FAIL` both for a name it does not know and for a value in the wrong shape,
so the shapes are named rather than spelled by the caller:

```rust
wpa.p2p_set(Setting::ListenChannel { channel: 6, op_class: None }, &mut buf)?;
wpa.p2p_set(Setting::Noa { count: 3, start_ms: 50, duration_ms: 20 }, &mut buf)?;
wpa.p2p_set(Setting::DisallowFreq(&[FreqRange::between(5000, 6000)]), &mut buf)?;
```

Services are the other half of discovery. The `P2P_SERV_DISC_*` commands ask;
`P2P_SERVICE_ADD` is what makes the daemon answer, and without it (or
`P2P_SERV_DISC_EXTERNAL`) it refuses every query it receives. Three kinds,
with fields that differ between advertising and withdrawing:

```rust
wpa.p2p_service_add(Service::Upnp { version: 0x10, service }, &mut buf)?;
wpa.p2p_service_del(ServiceKey::Bonjour { query }, &mut buf)?;
```

A UPnP version is read with `hexstr2bin`, so 1.0 is `0x10` — a decimal `10`
registers a different service. An ASP advertisement takes one decimal field
and three hexadecimal ones in a fixed order, and its `svc_info` runs to the
first *bare* `'`, so an apostrophe truncates the description rather than
failing the command; `escape_service_info` handles that.

`P2P_GROUP_MEMBER` is the only command that crosses between a peer's two
addresses. Events and the peer table name a device by its device address;
the station table of a group this device owns is keyed by the client's
interface address, and nothing else connects them. `P2P_REMOVE_CLIENT` takes
either, and has to be told which — `PeerAddress::Interface` writes the
`iface=` prefix that stops the daemon reading an interface address as a
device address and finding no such peer.

Every P2P verb the dispatcher matches is covered bar two that exist only
under `CONFIG_TESTING_OPTIONS`, which export live key material. A few of the
rest are shaped by their parsers rather than by their meaning:

- `P2P_PRESENCE_REQ` takes two values or four, never one or three: a client
  says what it would like *and* what it would settle for, and the daemon
  reads the pairs by walking spaces, so an odd count runs off the end.
  `PresenceRequest` makes the second half a pair or nothing.
- `P2P_LO_START` is four positional integers read with one `sscanf` — no
  names to get wrong, only an order.
- The ASP provisioning commands find every field with `os_strstr` over the
  whole command rather than by tokenising it, so `info=` must be last and
  nothing may follow: a parameter written after it is found *inside* its
  text. `status=` is required by the response and absent from the request,
  and is the one field there read as decimal rather than hex.
- `P2P_VALIDATE_DIRA` checks a peer's identity attribute against the stored
  ones and answers the identity it matched — how a peer behind a randomised
  address is recognised as one already paired with. `P2P_GET_DIRA` is the
  other half; an empty reply means this device is not configured for
  pairing, which it reports by writing nothing rather than by refusing.

## DPP (Wi-Fi Easy Connect)

Both daemons implement DPP, and the control interface reports almost none of
what goes wrong with it: a command with an empty or unencoded field is
accepted, and the exchange is torn down later with no event and no log line.
So the types refuse what the daemon would take and then fail silently over:

```rust
use ctrl_iface::dpp::{self, Params};
use ctrl_iface::{Credential, DppConf, OperatingChannel};

let channel = OperatingChannel::try_from(2412)?;   // 81/1
let bootstrap = Params::new()
    .set("type", "qrcode")
    .set("mac", "001122334455")
    .set("chan", channel);

let id = wpa.send(dpp::bootstrap_gen(&bootstrap), &mut buf)?;
println!("{}", wpa.send(dpp::bootstrap_get_uri(id), &mut buf)?);
```

`Credential` is a sum type rather than two optional arguments, because
exactly one of them is right. SAE derives its key from the password, so a
passphrase serves WPA2 and WPA3 while a derived key can only ever serve WPA2
— and only the passphrase is hex-encoded, the key being hex already:

```rust
let params = Params::new()
    .set("peer", peer)
    .network(DppConf::StaPskSae, &ssid, Credential::Passphrase(passphrase))?;
wpa.send(dpp::auth_init(&params), &mut buf)?;
```

Supplying both secrets, neither, or a key where a passphrase belongs does not
compile. A frequency with no global operating class is refused rather than
rounded to a neighbour: a peer announces on the channel its own URI names, so
a listener anywhere else hears nothing — indistinguishable from a peer that
never announced.

A PKEX code is an argument to `dpp::pkex_add` rather than a parameter,
because it cannot go anywhere but last: the daemon reads it with
`os_strdup(pos + 6)`, taking the rest of the command, spaces included. A
parameter written after it is swallowed into the code and the exchange then
fails as a code *mismatch*. `identifier=` in the same parser has the
opposite rule — delimited by a space, and the command refused outright
without one — so neither end of the command is free.

`examples/dpp` is both halves of an onboarding, an Enrollee and a
Configurator:

```sh
dpp --iface wlan0 --qr enrollee qr              # draws a QR code, waits
dpp --iface wlan0 enrollee pkex                 # shows a code, waits
dpp --iface wlan0 configurator --code 123456 \
    --ssid "Café" --passphrase hunter2hunter2   # hands the network over
```

It also has the pair for a device nobody is standing in front of, which
cannot be shown a code at all. That one announces an identity it published
while it was still reachable, and a device that stored the identity answers:

```sh
dpp --iface wlan0 announce --key 30770201…      # the device that lost its network
dpp --iface wlan0 rescue --peer-uri "DPP:C:81/6;M:…;K:…;;" \
    --ssid "Café" --passphrase hunter2hunter2
```

`DPP-CHIRP-RX` fires for every announcement heard, with `id=-1` where the
identity is one this device does not hold — so the event is not the signal,
the id is.

`--qr` draws the URI on stderr while stdout still gets the URI by itself,
so a script can read one while a person scans the other. The colours are
forced to black on white rather than left to the terminal: the renderer
draws a dark module as a block glyph, which takes the foreground colour,
so on a dark theme the code would come out inverted — and the one thing it
has to do is scan.

Most of what goes wrong with DPP is a timing problem rather than a refused
command, and the example's comments say which parts are load-bearing: the
`DPP_STOP_LISTEN` that clears a stale exchange nothing else expires, the
`DPP-TX` frame type that has to be remembered because the transmit status
does not carry it, and the join that waits for the Configuration Result to
leave the radio — associating earlier takes the radio off channel and the
other side reports a failure over a device that has just joined.

## NAN (Neighbor Awareness Networking)

Two features under one prefix, which is why a daemon can answer some of these
and `UNKNOWN COMMAND` to the rest. `CONFIG_NAN_USD` builds Unsynchronized
Service Discovery — publish a service, subscribe to one, send a follow-up —
and needs no cluster; `CONFIG_NAN` adds joining a cluster, data paths and
pairing. All 25 verbs the dispatcher matches are here.

```rust
use ctrl_iface::nan::{self, Publish, Subscribe};

let id = wpa.send(nan::publish(&Publish::new("_chat").ttl(60).build()), &mut buf)?;
let found = wpa.send(nan::subscribe(&Subscribe::new("_chat").active().build()), &mut buf)?;
```

Like DPP these are values sent with `send` rather than methods, because the
parameter sets are large and mostly optional. Unlike DPP, the daemon here
*refuses* a token it does not recognise and fails the whole command, so the
builders emit only spellings its parser matches. Three are easy to get wrong
by hand:

- `p2p=1`, `solicited=0`, `fsd=0` and the rest of that group are compared as
  whole tokens, so `p2p=0` is not "off" — it is an invalid parameter. They are
  present-or-absent here (`.p2p()`, `.no_solicited()`), not booleans.
- `pairing_setup_info=` is found by searching the whole command and takes
  *everything after it* as its value, so anything placed after it is eaten.
  It is set by `build_with_pairing_setup_info`, which nothing can follow.
- `NAN_PUBLISH_STOP_LISTEN` spells its argument `id=`, alone among the
  instance commands.

`NAN_STATUS` puts three shapes in one datagram: the cluster's fields one per
line, then a line per peer and a line per service carrying several pairs each.
`Vars` would read `peer=02:00:.. paired=1` as one field whose value happens to
contain spaces, so the per-line records are read as `Pairs`. A daemon with NAN
not started answers `FAIL`, which is a state rather than an error — `started()`
reads it back as false.

## Interworking and Hotspot 2.0

Picking a network by what it offers rather than by its name. A station
normally chooses from a list of SSIDs; Interworking asks each access point,
*before* associating, what realms it can authenticate against and what
networks it reaches — so a credential matches an access point never seen
before. The asking is ANQP over GAS, which is most of these commands.

```rust
use ctrl_iface::interworking as iw;

// Answers as soon as it starts; matches arrive as INTERWORKING-AP events
wpa.interworking_select(true, &[], &mut buf)?;
wpa.anqp_get(bssid, None, &[Element::Id(263), Element::Hs20(3)], &mut buf)?;
```

`CONFIG_INTERWORKING` builds eight of the ten; `HS20_ANQP_GET` and
`HS20_GET_NAI_HOME_REALM_LIST` need `CONFIG_HS20`, so that pair is the one a
daemon can answer half of.

Nearly everything here answers as soon as the query is *sent* — the results
come back as `ANQP-QUERY-DONE`, `RX-ANQP`, `GAS-RESPONSE-INFO` and
`INTERWORKING-AP` events, so a caller that wants them needs an attached
connection. `INTERWORKING_ADD_NETWORK` is the exception: it does the same
work as `INTERWORKING_CONNECT` and stops one step short, answering the
network id, which is how you inspect what Interworking would have joined
before it joins it.

Two details worth knowing. An ANQP query is comma-separated with **no
spaces** — a space ends the list and what follows is not read — and mixes
three vocabularies, plain Info IDs alongside `hs20:` and `mbo:` prefixed
subtypes, which `Element` carries. And **reading a GAS response to its end
frees it**: the daemon drops the response once the last octet has been
fetched, so a caller reading in pieces gets one pass and a reply lost to a
short buffer is a response gone.

## Acting as an access point

`CONFIG_AP` builds wpa_supplicant's ability to *be* an access point — a
`mode=2` network, a P2P group owner, a softAP — and every one of these seven
is refused unless one is actually running. Most hand straight over to
hostapd's own handlers, which is what "one protocol, two daemons" looks like
from inside: the same verbs reach a hostapd control socket, alongside a much
larger set this crate does not cover.

```rust
wpa.acl(Acl::Deny, AclAction::add(station), &mut buf)?;
wpa.deauthenticate(Eviction::new(station).reason(3), &mut buf)?;
```

`DEAUTHENTICATE` and `DISASSOCIATE` take the same options in the same order —
upstream parses them with the same code, and only the frame differs — so one
`Eviction` builds both. A broadcast address evicts everyone: the daemon checks
the first octet's group bit and frees every station.

The ACL subcommands are upper case, alone among the interface's argument
vocabularies, and `VLAN_ID=` is found *without* a leading space where every
other field in these commands has one. Three of the six list changes also
evict whoever is now disallowed, unasked — removing from the allowlist,
clearing it, and adding to the blocklist — while the other three only widen
who may connect, so there is nobody to evict.

In `CHAN_SWITCH`, `ht`, `vht`, `he` and `eht` are bare tokens found by
searching for a leading space. Only `eht` carries another: the daemon sets HE
from `" he"` **or** `eht_enabled`. `" ht"` is not found inside `" vht"` or
`" eht"`, so neither of those implies it.

## WNM

Two halves under two build options, facing opposite ways. `CONFIG_WNM` is
the station side — `WNM_SLEEP`, `WNM_BSS_QUERY`, `COLOC_INTF_REPORT` — which
this device sends to the access point it is associated to. `CONFIG_WNM_AP`
is the other side — `DISASSOC_IMMINENT`, `ESS_DISASSOC`, `BSS_TM_REQ` — sent
to a station of *this* device's access point, and refused unless it is
running one. The station side asks to be moved; the access point side does
the moving.

```rust
// Ask where else to go, offering what this device has scanned
wpa.wnm_bss_query(16, Candidates::Scanned, &mut buf)?;
```

`BSS_TM_REQ` is searched rather than tokenised, and has one sharp edge worth
knowing before you put a query string in a URL: `mbo=` is looked for
**without** a leading space, unlike every other field, so a URL containing
`mbo=` is read as the MBO fields. Nothing the builder can do prevents that.
Two smaller ones: `url=` is read to the next space, so a URL containing one
is truncated rather than refused — and setting it changes what the message
*means*, since the daemon marks the request ESS-disassociation-imminent
because a URL was given.

A `Neighbor` is the same five comma-separated fields for both
`WNM_BSS_QUERY` and `BSS_TM_REQ` — upstream parses them with one function, so
they are one type here. Its BSSID Information field is read with base-zero
`strtol`, which is why it goes out as `0x`-prefixed hex.

## TDLS

A direct link to another station on the same access point. Both stay
associated throughout — TDLS only moves their traffic off the access point —
so there is no group, no role and nothing to join, which is why all six
commands are a peer address and little else.

```rust
wpa.tdls_setup(peer, &mut buf)?;
assert_eq!(wpa.tdls_link_status(peer, &mut buf)?.status(), LinkStatus::Connected);
```

All six need `CONFIG_TDLS`; the two channel-switch commands need more,
and are refused unless TDLS is in external-setup mode — wpa_supplicant
driving the exchange rather than the driver.

`TDLS_LINK_STATUS` is prose behind a fixed prefix, so unlike `WMM_AC_STATUS`
there is something to read reliably: the wording after `TDLS link status: `
is a closed set, and anything else is kept whole rather than guessed at. Two
of its four answers are worth reading carefully — `peer does not exist` is
also what an address never heard of gives, so it is not evidence a link went
away, and `disabled` is answered for *any* address, so checking one peer
tells you about all of them.

`TDLS_TEARDOWN *` spells its wildcard as an asterisk, where the rest of the
interface uses `all` or `any`. In `TDLS_CHAN_SWITCH`, `ht` and `vht` are
found by searching for a leading space, so they are present-or-absent rather
than booleans — and setting `vht` does not imply `ht`, since `" ht"` is not
found inside `" vht"`.

## Mesh

802.11s. Every node forwards for the others and peering is largely
autonomous, so the eight commands are setup and exceptions — a caller spends
most of its time reading `MESH-PEER-CONNECTED`, `MESH-SAE-AUTH-FAILURE` and
the rest.

```rust
// The daemon names the interface when the caller does not, and that name is
// what leaving needs back
let ifname = wpa.mesh_interface_add(None, &mut buf)?.to_owned();
wpa.mesh_group_add(NetworkId(0), &mut buf)?;
wpa.mesh_group_remove(&ifname, &mut buf)?;
```

A mesh is joined by network id and left by interface name — the one
asymmetry in the pair, and why that reply is worth keeping. `MESH_GROUP_ADD`
takes no parameters of its own: the daemon looks the id up and refuses it
unless the network is a mesh with `key_mgmt` of `NONE`, `SAE` or
`SAE-EXT-KEY`, so the mesh is described with `SET_NETWORK` first.

`MESH_PMKSA_GET` and `MESH_PMKSA_ADD` need `CONFIG_PMKSA_CACHE_EXTERNAL` on
top of `CONFIG_MESH`, so a daemon can answer the other six and
`UNKNOWN COMMAND` to those two — which is a build this crate cannot use
rather than a request the daemon declined, and the two now read as different
errors.

## PASN

Pre-Association Security Negotiation: a key with an access point this device
never associates to, established over authentication frames alone. It is what
secure FTM ranging and 802.11az are built on, and the keys it produces live
in a cache nothing else in the interface exposes.

```rust
use ctrl_iface::pasn::{Akm, Cipher, Start};

wpa.pasn_start(Start::new(bssid, Akm::Pasn, Cipher::Ccmp, 19), &mut buf)?;
for entry in wpa.ptksa_cache_list(&mut buf)?.iter() {
    println!("{} {} {}s", entry.address, entry.cipher, entry.expiration);
}
```

`akmp=` and `cipher=` are matched as whole tokens against closed lists, so a
name spelled differently is an invalid parameter rather than a near miss —
`Akm` and `Cipher` carry the eight and four the daemon knows. Which of them a
given build accepts is narrower still: `FT-*` needs `CONFIG_IEEE80211R`,
`SAE*` needs `CONFIG_SAE`, `FILS-*` needs `CONFIG_FILS`.

`PTKSA_CACHE_LIST` is the one table in the interface separated by spaces and
headed by a sentence rather than by its column names, so it gets its own
parser rather than `table()`. A row whose exchange derived no KDK is a field
short rather than malformed — the daemon writes the separator either way.

It is also the one command that answers with live temporal keys. Worth
deciding deliberately what a caller does with the reply.

## Quality of service

WMM admission control and the newer stream classification. Unlike the other
optional families these are in a stock daemon: their guards are `#ifndef
CONFIG_NO_WMM_AC` and `#ifndef CONFIG_NO_ROBUST_AV`, so they are compiled
*out* rather than in.

```rust
use ctrl_iface::qos::{Direction, Traffic, Tsid, UserPriority};

wpa.wmm_ac_addts(
    Traffic::new(Tsid::try_from(5)?, UserPriority::try_from(6)?, Direction::Uplink)
        .nominal_msdu_size(1500, false)
        .mean_data_rate(1_000_000),
    &mut buf,
)?;
```

A TSID and a user priority are both three bits, and the daemon answers the
same bare `FAIL` for one out of range as for a stream the access point
refused — the one thing worth telling apart before the command goes out. The
direction is a bare word rather than a `key=value`, and so is
`fixed_nominal_msdu`, which the daemon has no way to spell as off.

`MSCS add` and `change` require all four of `up_bitmap`, `up_limit`,
`stream_timeout` and `frame_classifier` — each is looked up with `os_strstr`
and its absence fails the command. `up_bitmap` goes through `hex2byte`, so
it is always written as two digits. `MSCS remove` is matched on its own and
takes none of them, which `MscsRequest` makes structural.

`WMM_AC_STATUS` is the one reply in the interface that is prose rather than
a machine format — a sentence, a line per access category, then tab-indented
blocks per stream. It is kept as text with an `enabled()` for the single fact
it states plainly; a parser for the rest would report a reworded line as an
absent stream.

`SCS` is the one command in the interface that batches several operations
into a single datagram, and the only one with two levels of nesting: each
descriptor carries a list of TCLAS classifiers and a block of QoS
characteristics.

```rust
let classifiers = [Classifier::Ip(Ip {
    destination: Some("198.51.100.7"),
    destination_port: NonZeroU16::new(5004),
    protocol: Some(Protocol::Udp),
    ..Ip::v4()
})];
wpa.scs(
    &[Descriptor::Add { scs_id: 1, stream: Stream::classified(up, &classifiers) }],
    &mut buf,
)?;
```

Nothing in it is tokenised — every field is an `os_strstr` scanning forward
— so the order is the parser's, not the caller's. The four required QoS
fields are each searched for from where the last was found, which makes
`min_si max_si min_data_rate delay_bound` the only order that parses; the
eight optional ones are all searched from the last of those, so they may
follow in any order. `tclas_processing` is required with more than one
classifier and never read with one, so it is written on exactly that
boundary. A port or DSCP of zero is read, found to be zero and dropped, so
those fields are `NonZeroU16`/`NonZeroU8` rather than types that would let
you send something with no effect. A descriptor with neither classifiers nor
characteristics is refused, which is why `Stream` starts from one half and
gains the other.

## Async

The `async` feature adds `AsyncClient`, a tokio driver over the same commands,
parsers and walk rules:

```toml
ctrl-iface = { version = "0.1", features = ["async"] }
```

```rust
let mut wpa = AsyncClient::open("wlan0")?;
let status = wpa.status(&mut buf).await?;
```

It is off by default: tokio is by far the largest thing in the dependency
tree, and a blocking caller should not pay for it. Waiting for an event is
cancel-safe — a datagram arrives whole or not at all — while a request is not,
since the command has already gone out.

## An example client

`examples/wpa` is a working client: it scans, classifies what is on air,
configures a network for whichever variant the AP advertises, and watches the
join happen.

```
$ cargo run --example wpa -- --iface wlan0 scan
SSID                               dBm     MHz  BSSID              security
home                               -40    2412  02:00:00:00:01:00  WPA2/WPA3
modern                             -55    2437  02:00:00:00:02:00  WPA3
cafe                               -60    5180  02:00:00:00:03:00  OWE
guest                              -66    5200  02:00:00:00:04:00  open
corp                               -70    2462  02:00:00:00:05:00  unsupported: 802.1X
ancient                            -75    2412  02:00:00:00:06:00  unsupported: WEP

$ WPA_PASSPHRASE=hunter2hunter2 cargo run --example wpa -- --iface wlan0 join home --save
home is WPA2/WPA3
connected: - Connection to 02:00:00:00:01:00 completed
configuration written
```

Nothing writes the configuration file unless asked: `--save` on `join` and
`forget`, or the `save` command on its own. The daemon refuses `SAVE_CONFIG`
unless its own configuration carries `update_config=1`, and says why only in
its debug log — so the example says it instead.

`--passphrase` is accepted too, but the environment variable is better: a
command line is readable by any process on the machine. A name that is not
text is given as `--hex 436166c3a9` rather than typed.

The example uses [clap](https://docs.rs/clap) — a dev-dependency, so it is
not in the tree a consumer of the library gets, which stays at four crates.

The decision of *what to configure* lives in the example, not the library —
whether to touch WEP, what to do about an enterprise network, and which of
two workable settings to prefer are all policy. Each variant wants something
different:

| advertised | `key_mgmt` | secret | `ieee80211w` |
|---|---|---|---|
| open | `NONE` | — | — |
| OWE | `OWE` | — | required |
| WPA2 | `WPA-PSK` | `psk`, quoted | — |
| WPA2/WPA3 | `WPA-PSK SAE` | `psk`, quoted | optional |
| WPA3 | `SAE` | `sae_password` | required |

Two of those rows are easy to get wrong. A **derived 64-hex key** can only
ever serve WPA2 — SAE derives its own key from the password — so offering it
alongside SAE advertises something the station cannot do; the example
configures WPA2 alone instead. And WPA3 uses `sae_password` rather than
`psk`, so the 8–63 character limit does not apply and a longer or non-ASCII
password is perfectly good.

## Joining can strand a device

`SELECT_NETWORK` disables every other network — `wpa_supplicant.c` sets
`other_ssid->disabled` for all of them — so between selecting a network and
learning whether it associated, the daemon has nothing else it may use. If
the attempt fails, the example puts back what it disabled. If the *client*
dies first, nothing does.

That window is the join timeout, and no client can close it: the control
interface has no transaction, and a `SIGKILL`, an OOM kill or a power cut
cannot be caught. The example narrows it as far as it can — it writes nothing
to stdout between selecting and knowing, so a closed pipe cannot panic it —
but the hole is real.

So the way back is a command:

```
$ wpa --iface wlan0 recover
every configured network enabled; the daemon will choose
```

`SELECT_NETWORK any` clears both the disable and the temporary disable a
failed authentication adds. Anything calling `join` unsupervised on a device
reached over the air should be paired with a watchdog that can run this.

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
