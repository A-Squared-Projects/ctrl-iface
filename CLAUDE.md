# CLAUDE.md

Guidance for Claude Code (claude.ai/code) working in this repository.

## Commands

```sh
cargo test --workspace --all-features              # the whole suite
cargo test --test hostapd                          # one file
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
cargo run -p xtask -- gen-events <path/to/wpa_ctrl.h> --version <tag>
```

`--workspace` is not decoration: `xtask` is a workspace member with tests of
its own, and without it the generator's tests never run.

`.github/workflows/ci.yml` runs all of the above on every push and pull
request, plus `cargo +1.75 check` for the MSRV, so they pass on every
commit. The doc build is in there because intra-doc links are the only
machine-checkable part of the prose, and the two command lists make them
easy to get wrong: a method on `Client` need not exist on `Hostapd`.

The lint job floats on stable and is not pinned. A Rust release can
therefore turn a green tree red without anything here changing, and the
fix is to take the lint's advice, not to pin the toolchain: the first run
found a `sort_by` that 1.94 had no opinion about and 1.98 does. The
compatibility guarantee is pinned separately, in the MSRV job. A local
toolchain older than the runner's will not reproduce these - `rustup
update stable` before concluding that a lint failure is spurious.

`cargo fmt` reflows code between edits, so run it *after* a batch of
patches rather than between them — it has silently defeated anchored
`replace` edits here before.

## Hard constraints

- **`#![forbid(unsafe_code)]`.** Sockets go through `std::os::unix::net`, and
  abstract-namespace binding through `SocketAddrExt::from_abstract_name`.
  `AsFd`, never `AsRawFd`.
- **`rust-version = "1.75"`**, edition 2021. The GAT in `Command::Output<'a>`
  is why; nothing may need newer.
- **Four runtime dependencies** — `thiserror`, `log`, `bitflags`, `hex` —
  plus optional `tokio` behind the `async` feature. Dev-dependencies do not
  reach consumers; `cargo tree --edges normal --depth 1` is the check.
- **`missing_docs = "warn"`** and every public item documents *why*, not
  what. A doc comment that restates the signature is noise; one that says
  what the daemon does with the value is the point.

## The rule that matters most

**Read hostap's source before writing a command.** Not `wpa_cli`'s help, not
`ctrl_iface.doxygen`, not memory. This has been wrong in every direction:

- `wpa_cli`'s table omits verbs the dispatcher has — four NAN ones, six WPS
  ones, `P2P_GET_DIRA`.
- The doxygen documents `LEVEL` as "change debug level"; it is the
  per-connection event filter, and `LOG_LEVEL` is the daemon's log level.
- A comment above `p2p_ctrl_asp_provision` names parameters (`id=`, `mac=`,
  `conncap=`) its own parser does not read.

**A dispatch entry need not be a string literal.** `CTRL-RSP-` is matched
as `os_strncmp(buf, WPA_CTRL_RSP, ...)` — a macro — so a regex over quoted
strings misses it entirely. That one was found by reading the dispatcher,
not by grepping it.

**Grep the whole implementation, not one file.** Three bugs here came from
stopping at `ctrl_iface.c`:

- `LEVEL` is dispatched in `ctrl_iface_unix.c`, before the command reaches
  `wpa_supplicant_ctrl_iface_process`.
- `STATUS`'s fields are assembled from three files; `pairwise_cipher` and
  `key_mgmt` come from `src/rsn_supp/wpa.c`.
- There are **five** dispatchers, not two: per-interface and global for
  wpa_supplicant, per-BSS, MLD and global for hostapd.

The mirror is at https://github.com/akiernan/hostap.git.

## What the daemons do that types must capture

The recurring failures are all the same shape — the daemon accepts something
and does not do what the caller meant:

- **Whole-token flags.** `p2p=1`, `solicited=0`, `ht`, `auth`, `stat` are
  compared entire, so `p2p=0` is an *invalid parameter*, not "off". Model
  these as present-or-absent methods, never as `bool`.
- **Values silently dropped.** A `dscp=0` or `src_port=0` is read, found to
  be zero and discarded. `NonZeroU8`/`NonZeroU16` say so.
- **Leading spaces.** Most optional fields are found as `" name="`, so the
  positional argument must come first. `mbo=` in `BSS_TM_REQ` is searched
  *without* one, which a URL can trip.
- **Fields that eat the rest.** `info=`, `pairing_setup_info=` and `svc_info`
  take everything after them. They go last, and by a build method rather
  than a setter where nothing may follow.
- **Bases.** hostapd's `VENDOR` reads its two adjacent numbers in hex and
  decimal. ASP takes one decimal field then three `%x`. UPnP versions are
  hex. `sscanf %i` reads a leading `0` as octal, so nothing is zero-padded.
- **Search order.** Fields found by scanning forward from the last match
  must be emitted in the parser's order, not the caller's — `min_si max_si
  min_data_rate delay_bound` in SCS is the only order that parses.

State these in the doc comment and assert them in a test. The test is the
only thing standing between a wrong guess and a bare `FAIL` on a device.

## What the daemons do to an event payload

- **A quoted config value is not escaped.** `wpa_config_parse_string` reads
  the `"..."` form verbatim, from the opening quote to the *last* quote in
  the value; the printf escapes live in `P"..."` and only there. `psk=`
  has its own parser with the same rule. So `quote` wraps and does not
  escape — a value quoted with `\"` reaches the daemon with the backslash
  still in it.
- **Both quote characters appear.** `ssid="..."` in the supplicant's network
  events, `subject='...'` in the EAP ones. A quote opens a span only where a
  value begins, so an apostrophe inside a value is content.
- **A field can be a bare word.** `CTRL-EVENT-ASSOC-REJECT ... timeout` and
  `NAN-DISCOVERY-RESULT ... proxied` have no `=`, so iterating the pairs
  cannot see them — `Variables::has` is the whole-token check.
- **A numeric field is sometimes a word.** `status_code=timedout`,
  `status=N/A`. The typed accessor answers `None` and the raw value is still
  there.
- **Some values carry a trailing comma.** `akmp=%s,` in `NAN-PAIRING-STATUS`,
  `locally_generated=%d,` in `NAN-NDP-DISCONNECTED`. The numeric accessors
  strip it.
- **A name can be written in several forms.** `DPP-CONF-SENT` spells its
  status `conf_status` or `conf_resp_status` depending on the caller. Where
  a leading keyword picks the shape (`CTRL-EVENT-DSCP-POLICY add` against
  `clear_all`) the pairs mean nothing until it is read, so those are enums
  rather than views.
- **A prose form can carry a field.** Each `DFS-*` event is also written as
  `Ignoring since freq=%d info is out of own range` for a channel this
  interface does not have — and that `freq=` parses. Read as variables it
  reports a radar detection on a channel the interface is not on, which is
  why `Dfs<E>` makes the two shapes separate variants.
- **`wpa_cli.c` and `hostapd_cli.c` match events, they do not send them.**
  A sweep of emission sites has to exclude them or every name the CLI
  handles acquires a spurious payload-free form.
- **Three declared names are never emitted** (`RX-HS20-ICON`,
  `RX-HS20-ANQP-ICON`, `WPS-AP-PIN-ENABLED`) and one emitted name was never
  declared (`EAPOL-4WAY-HS-COMPLETED`). The header is not the list of what
  arrives.

## Architecture

Sans-io: a pure codec with thin drivers. Proven twice — adding the tokio
driver changed nothing in `command`, and adding `Hostapd` changed nothing
either.

- `transport.rs` — socket mechanics only. `Buf` (64 KiB), `Transport`,
  `ClientAddress`. `SO_RCVTIMEO` makes `recv` non-restartable, so every
  send and receive retries on `EINTR`; Python's PEP 475 does this for you
  and Rust does not.
- `command.rs` — the `Command` trait (`to_command` + `parse`), the shared
  reply shapes (`Words`, `Vars`, `Frequencies`), and the readers. **Use
  `read_text` and `read_id`**; four sites once hand-rolled the
  `UNKNOWN COMMAND` check and drifted from `classify`.
- `macros.rs` — the command lists, split three ways: 47 methods both daemons
  answer, 167 wpa_supplicant-only, 46 hostapd-only. (Method counts, not verb
  counts: some methods emit two verbs, some verbs have two methods.) A test
  in that file asserts these three numbers, so a command added without the
  documentation being told fails the build rather than rotting quietly.
  `Client` expands the first two,
  `Hostapd` and `Link` the first and third. There are two emitters, not one
  per type: `blocking_commands` serves every type that reaches a daemon by a
  blocking `send` — both clients and all three routed handles — and
  `asynchronous.rs` has the only one that differs, because `.await` cannot
  be written into a body shared with a blocking caller. The lifetime is
  passed *in* to dodge `macro_rules` hygiene.
- `client.rs` / `asynchronous.rs` — the drivers. Typestate `Client` →
  `Attached`; `AttachError` carries the client back rather than losing it.
- `hostapd.rs` — `Hostapd` wraps `Client`. `Link` routes through `LINKID`,
  `hostapd::Interface` and `client::Interface` through `IFNAME=` on each
  daemon's global socket. All three are `command::Routed<R, C>`: a `Router`
  supplies the prefix and the refusals that are its own rather than the
  dispatcher's, and `Routed` classifies those before the wrapped command
  parses them, then renames the error to the text that went out. Without
  that check a permissive parser reads `FAIL-NO-IFNAME-MATCH` as a block of
  no fields — an empty status rather than an error.
- `ssid.rs` — the spelling of octet strings and secrets on the wire:
  `printf_decode`, the `Ssid` type (octets first, `.text` strict UTF-8 or
  nothing), `quote` and the psk helpers. A name is hostile input arriving
  over the air; nothing here decides how to show one.
- `reply.rs` — the reply types and the two parsers (`parse_variables`,
  `parse_table`). Dict-shaped types keep every field the daemon sent and
  typed accessors answer `None` for what a mask or an older daemon left
  out.
- `eap.rs` — the `CTRL-REQ-`/`CTRL-RSP-` exchange, which is an event in
  and a command out rather than a request and a reply, so it is neither a
  `Command` nor a `View`.
- `params.rs` — `Params` builds the `key=value` tail (and the bare tokens)
  that most richer commands take, with `command`/`command_with` to join it
  to a verb. Reach for it rather than hand-rolling `push_str`: it gets the
  separators and the no-parameters case right, and the order it emits is
  the order it is called in, which is what the parser-mandated orderings
  need.
- `event/views.rs` — a typed view per event that carries anything worth
  reading: `views!` for the ones written as `key=value` pairs, `listed!` for
  the ones written as an unnamed list, and enums where a leading keyword
  picks the shape. `View::from_payload` takes the raw payload rather than
  its variables, because position is the contract for half of them. The
  field lists come from a sweep of every `wpa_msg*` site with the
  `wpa_ctrl.h` macros resolved: an event's format string usually *begins*
  with one, so reading the literals alone finds nothing, and the name is
  sometimes an argument (`cond ? EVENT_A : EVENT_B`) rather than the
  format's head. Events with a positional, prose or keyword-led payload
  have no view.
- Per-subject modules (`p2p`, `nan`, `wps`, `dpp`, `qos`, …) hold the big
  parameter sets as builders and free functions sent with `send()`.

Replies borrow the caller's `Buf`, not the client, which is what lets a walk
hold one reply while issuing the next command.

## Tests

`tests/support/mod.rs` is a `FakeSupplicant` over a **real** UNIX datagram
socket, not a mock — the framing is the part most likely to be wrong, and a
mock would assert the implementation's assumptions back at itself.

Assert the **exact command text**. Most of these parsers fail with a bare
`FAIL` that says nothing about which of thirty parameters was wrong, so the
test is where the wire format is pinned. Name tests after the fact they
establish, not the function they call.

`FakeSupplicant` proves the wire format and the parse. It cannot prove the
daemon agrees. Only the station path (scan, status, join, SAE, wrong
passphrase) has met real hardware.

**Every command method has a test asserting its text.** `tests/surface.rs`
holds the ones no family test reaches, so the count stays at zero; the
check is a few lines of grep over `macros.rs` against `tests/`. Line
coverage is 84% and is the wrong number to chase — most of the remainder
is generated one-line methods and view accessors, where a call adds a
covered line and no information. What is worth checking is that no command
goes out unasserted, and that the parsers have a case each.

## The examples

They are the crate's own first caller, and they have found real bugs in it
(`pkex_add`'s trailing code, `dpp::Only`, the sign of `DppChirpRx::id`).
Two rules follow.

Reach for the library's own function before writing one: the `--hex` SSID
flags go through `Ssid::from_config`, which already reads the three
spellings the daemon writes, rather than decoding hex by hand.

Reach for a dev-dependency before hand-rolling something whose easy
version is subtly wrong. `clap`, `qrcode`, `getrandom` and
`unicode-width` are there for that reason, and a dev-dependency changes
nothing a consumer of the library builds - the four runtime dependencies
are the whole of it.

A PKEX code comes from `getrandom` and not from the clock: the five
guesses the responder allows are a budget against a code drawn evenly
from a million, and a clock-derived one hands most of that away. The
crate is doing more than wrapping a file read - on Linux it calls
`getrandom(2)` with flags of 0, which blocks until the pool is seeded,
where opening `/dev/urandom` returns unseeded output early in boot.

## Secrets

A passphrase, a PSK and a DPP configuration all travel through this crate,
and the one place they can leak without anyone deciding to log them is
`Debug`. `Psk` and `Credential` print `<redacted>`, `Params` hides the
values of the names in its `SECRETS` list, and `Buf` prints its length and
never its bytes — the bytes being the daemon's last reply, which may be a
`GET_NETWORK psk`. `Display` and `as_str` are unaffected: those are the
wire form and the whole point.

Adding a parameter that carries a secret means adding its name to
`SECRETS`. Nothing infers it from the value.

## Excluded on purpose

- **`CONFIG_TESTING_OPTIONS`** — 47 verbs across both daemons (33 in
  wpa_supplicant, 26 in hostapd, 12 of them shared). They need a testing
  build, and several export live key material or inject raw frames.
- **`BLACKLIST`** — the deprecated alias for `BSSID_IGNORE`.
- **`COOKIE` / `GET_COOKIE`** — `CONFIG_CTRL_IFACE_UDP`; this crate is
  UNIX-datagram only.
- **`DRIVER`** — Android-only on both daemons.
- **`MODULE_TESTS`** — `CONFIG_MODULE_TESTS`, and it runs the daemon's own
  unit tests rather than doing anything to the interface.

Everything else either dispatcher matches is covered. Re-check with a
per-dispatcher diff after pulling hostap, not a whole-file grep.

## Events

`src/event/generated.rs` is generated by `cargo xtask gen-events` from
`src/common/wpa_ctrl.h` *and* the `UNDECLARED` supplement in `xtask`, for
the names the daemons emit without declaring. **Regenerate, never
hand-edit.** The header comment carries the upstream version. `Event::parse`
copes with names the list does not have, and `EventKind` is
`#[non_exhaustive]` with an `Other(&str)`.

`event/views.rs` has a typed view for every event that carries anything
worth reading — 191 of them, plus the enums. Three declared names are never
emitted anywhere (`RX-HS20-ICON`, `RX-HS20-ANQP-ICON`,
`WPS-AP-PIN-ENABLED`); they stay in the list, because a name upstream
declares costs nothing to keep.

## Commit messages

Subject is the *what*; body is the *why*, written as facts about the final
state — the constraint or protocol fact that decided the shape. Never
narrate the change ("was this, is now", "used to"): the reader has the final
state in front of them, and a story about a defunct one makes them
reconstruct history to understand the present. A plain status note
("No behaviour change") is fine. Say what was read from upstream to justify
a decision. Do not name the model.
