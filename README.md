# CesaConn

<div align="center">
  <img src="./image2.webp" alt="CesaConn Logo" width="200"/>
  
  ### Ready. Set. Connect.
  
  *CesaConn — connecting all your devices together securely.*

  ![Status](https://img.shields.io/badge/status-in%20development-yellow)
  ![License](https://img.shields.io/badge/license-AGPL%203.0-blue)
  ![Language](https://img.shields.io/badge/language-Rust-orange)
  ![Coming](https://img.shields.io/badge/coming-2026%2F2027-gold)
</div>

---

## What is CesaConn?

CesaConn is a **secure, serverless, cross-platform device synchronization application** built by CesaSec.

Sync your files, clipboard, notifications, and more — across all your devices — without any central server ever seeing your data. Your data stays yours. Always.

---

## Why CesaConn?

Most sync solutions force you to trust a third party with your data. CesaConn is different:

- **No central server** — data travels directly between your devices
- **End-to-end encrypted** — nobody can read your data, not even us
- **Two independent keys** — one for authentication, one for data
- **You are in full control** — every feature can be turned on or off
- **Zero data collection** — we don't know who you are, and we don't want to
- **Every feature is off by default after updates** — you decide what to enable

---

### Two Independent Keys

CesaConn uses **two completely separate passwords and keys**:

```
Password 1 (auth)   → Argon2 → Auth Key    → used ONLY for authentication & discovery
Password 2 (data)   → Argon2 → Data Key    → used ONLY for data transfer
```

If one key is compromised — the other remains secure. Both must be broken simultaneously for an attacker to succeed.

---

## Philosophy

> Every feature is **off by default** after updates. You decide what to enable. We don't decide for you.

CesaConn is built on the belief that software should serve the user — not the developer. No forced features. No hidden telemetry. No dark patterns.

---

## Privacy

CesaConn is designed with privacy as a core principle, not an afterthought:

- **No account required** to use the application
- **No telemetry** — we don't collect usage data
- **No analytics** — we don't track you
- **No servers** — there is nothing to breach
- **Open source** — verify our claims yourself

---

## Status / try it

CesaConn is in development. What works today (macOS; Linux keeps its keys
too but has no clipboard sync or automatic login yet, Windows isn't
supported yet, see `docs/design/daemon.md`):

- the daemon keeps both keys in an encrypted vault file that doesn't depend
  on the OS: after a restart the UI asks for the data password right away
  (or turn on the optional automatic login through the OS keychain, macOS);
- **Enhanced security** (recommended, off by default): Settings > Enhanced
  security. Both passwords at every start, and the auth key is no longer
  saved in this device's vault. It can't be on together with automatic
  login. An older Standard copy of the vault (a backup, a disk image) still
  opens with the data password alone and gives the group's auth key (a new
  device still needs your approval to pair): if such copies may exist,
  change the auth password afterwards;
- two of your devices find each other on the local network, authenticate
  (SPAKE2 + post-quantum hybrid key exchange + Noise) and pair once after
  you compare an 8-emoji code on both screens;
- a new device joins your group with the two passwords and gets the group's
  salts from a device that has "Add device" open;
- **clipboard sync** (text, off by default): copy on one device, paste on
  the others. Text a password manager marks as concealed is never synced;
- if two paired devices have different passwords (you changed one on one
  device only), both show **incorrect password** for each other on the
  Devices tab and in the log.

Run it (one terminal for the daemon, one for the UI):

```
cargo run --release -p cesa_conn_networker   # the daemon
cargo run --release -p cesa_conn_tui         # the terminal UI
```

Pair two devices on the same network:

1. first device: Settings > set both passwords, turn **Sync** on, then
   Devices > `n` (Add device, open for 2 minutes; `x` stops it early);
2. new device: Devices > `n` (Join a group), enter the same two passwords;
3. both show the same 8 emoji with names: press `y` on both.

Set the passwords on the **first device only**. A device where you set them
yourself starts its own group and can't pair with the others; Add device
then says "a device nearby is in a different group". Reset that device
(Settings > **Reset this device**, type `RESET`) and press `n` there to join.

Clipboard sync: Settings > **Clipboard sync** on, on every device that
should take part (Sync must be on too). Copied text then goes to every
paired device within a second. A device paired before this version doesn't
know the others' addresses yet: open Add device (`n`) on both at the same
time once. From then on they find each other by themselves, as long as one
of the two keeps its network address between restarts.

Devices on another network (a VPN, another subnet), or ones that don't
find each other: on the first device press `n` (Add device) as usual; on
the **new** device press `a` on Devices instead of `n`, type the first
device's IPv4 address (e.g. its VPN address), then the two passwords. Two
devices that are both in the group already: `a` on one of them with the
other's address, `n` on the other. They connect as soon as both are
ready. TCP ports 3232 and 3233 must be reachable between them.

Changing a password: set the same new password on every device. Until you
have, the devices that still use the old one show "incorrect password".

Updating from a version before the vault kept its own salts: the old saved
keys can't be opened (the TUI says so). Reset the device (below) and join
your group again; the reset also removes the old keychain item (macOS)
that held the salts. If you have a backup of the vault made by the new
version, restoring it unlocks without a reset.
Joining needs a device that is already in the group, so update one device
first, reset it and set both passwords again (that starts a new group with
new salts), then reset each other device and join it to that one, pairing
again. If every device was updated and reset before any rejoined, there is
no member of the old group left: do the same, the first device starts the
new group.

Managing devices:

- **Forget a device:** Devices, select it, `d`, then `y`. It can no longer
  connect to this device, but it still knows the group passwords: it can
  ask to pair again during Add device (press `n` on the prompt to refuse).
- **Reset this device:** Settings > Reset this device, type `RESET`. Deletes
  both keys, the encrypted vault, the automatic-login key and every paired
  device on this device only; it also works when you forgot a password.
  Forget it on the other devices too.

Allow incoming connections when macOS asks (UDP 3636, TCP 3232 and 3233).
The full design, threat model and known limits are in
[`docs/design/daemon.md`](docs/design/daemon.md).
Diagrams of how it works (architecture, handshake, joining, Add device,
clipboard sync, keys and storage, and more) are in
[`docs/diagrams/`](docs/diagrams/README.md).

---

## License

CesaConn is licensed under [AGPL 3.0](LICENSE).

This means any modified version of CesaConn must also be released under AGPL 3.0, including when run over a network.

CesaConn application — Proprietary (CesaSec)

---

## About CesaSec

**CesaSec** — *Where Innovation Meets Security.*

CesaConn is a product of CesaSec, an independent security-focused software company.

---

<div align="center">
  <i>Built with ❤️ and Rust 🦀</i>
</div>
