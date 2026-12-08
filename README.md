<p align="center">
  <img src="docs/assets/images/logoo.svg" alt="Holavo logo" width="96" height="96">
</p>

<h1 align="center">Holavo</h1>

<p align="center">Open-source fork of <a href="https://github.com/lucasapolinarioo/zapfast-plus">ZapFast Plus</a> with GB-inspired privacy, productivity, media, status, and interface features.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Built_with-Rust-e01616" alt="Built with Rust">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-111114" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/Platforms-Windows_%7C_Linux_%7C_macOS-8035e5" alt="Windows, Linux and macOS">
</p>

> **Unofficial project.** Holavo is not affiliated with, endorsed by, or connected to WhatsApp, Meta, ZapFast, or ZapFast Plus. WhatsApp is a trademark of WhatsApp LLC. Using an unofficial WhatsApp client may violate WhatsApp's terms of service and can lead to account restrictions or suspension. Use it at your own risk.

## Download

Prebuilt desktop releases for **Windows**, **Linux**, and **macOS** are on the [Releases](https://github.com/OWNER/holavo/releases) page.

Holavo is a free, non-commercial hobby project. It is not published on any app store.

## About

Holavo is a personal, open-source fork of [ZapFast Plus](https://github.com/lucasapolinarioo/zapfast-plus), which is itself a fork of [ZapFast](https://github.com/crmne/zapfast) by [Carmine Paolino](https://paolino.me). It is a desktop application written in Rust with [egui](https://www.egui.rs), [fastframe](https://fastframe.dev), and [whatsapp-rust](https://github.com/oxidezap/whatsapp-rust).

Original copyright, license terms, and third-party notices are kept in [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

### What Holavo changes

- [ ] Name, logo, and branding
- [ ] Update channel: the auto-updater checks this repository's releases, so upstream builds never overwrite Holavo
- [ ] Turkish localization
- [ ] Other changes: _add here_

Everything else comes from ZapFast Plus and ZapFast, summarized below.

## Features

All extra controls live under the GB sections in **Settings** and in chat and message context menus.

### Privacy and discretion
- **Ghost mode** master switch: freezes online presence, hides the second tick and typing indicator, and blocks read, played, and status receipts
- Freeze last seen and online presence, hide the second tick, and send read receipts only after you reply
- **Anti-delete** for messages and statuses (keeps a local copy and marks the bubble)
- **View-Once preservation** with unlimited replay and one-click save. Preserved files are stored unencrypted in the local media cache, and you can remove them by deleting the message, clearing the cache in **Settings > Storage**, or deleting the local data folder
- Optional Android pairing mode for View-Once compatibility (requires unlinking and scanning the QR code again)
- Anonymous status viewing
- Screen privacy blur mode (`Ctrl+Shift+B`)
- Per-contact and per-group privacy overrides
- Per-contact call blocker and optional unknown-caller blocking
- Always-online mode, and an internal Do Not Disturb mode that pauses the connection and silences notifications
- Notification protection: hide sender name, message preview, or caller identity
- App Lock and Locked Chats with password, PIN (4 to 8 digits), or 3x3 pattern, plus configurable inactivity auto-lock

### Messaging and productivity
- Scheduled messages (sent while the app is open) and keyword or time-window auto-replies
- Quick message to an unsaved number and multi-chat broadcast
- Quick reply `/shortcut` templates
- Inline message translation
- Message reminders with desktop notifications
- Forward without the forwarded tag, and forward audio as a freshly recorded voice note
- Voice changer for voice notes with 8 built-in presets (Robot, Deep, Chipmunk, Echo, Slow, Fast, Underwater, Helium)
- Selective message cleanup by chat, media type, and age
- Built-in HTTP/HTTPS link reader
- Advanced group management: member search and filters, `@all` and `@admins` mentions, bulk admin actions, join request handling, invite QR preview, CSV export
- Local backup and restore (`.zfbackup`) and encrypted device-to-device history transfer (`.zftransfer`)

### Media, stickers, and status
- Built-in status viewer with one-click download, HD status publishing, and automatic splitting of long status videos
- Native in-app video viewer with automatic FFmpeg transcoding for HEVC, VP9, AV1, `.mov`, `.mkv`, and `.webm`
- Bulk export of downloaded media from a conversation
- Custom voice playback speeds up to 2.5x
- Full audio sticker support and continuous animated stickers
- Built-in Video / Audio Sticker Maker with cropping, preview, optional audio extraction, and a 500 KB mobile-compliance limit
- Files up to 2 GB and batch sending of up to 90 photos
- Per-chat media visibility controls
- Advanced download manager with per-media-type rules, size limits, concurrency limits, and a pausable queue
- Automatic sticker synchronization on login, plus a manual sync button
- Save stickers as PNG or original WebP

### Interface and updates
- Runtime emoji style switcher (System, Noto, Monochrome, Twemoji, OpenMoji, Apple, Facebook, or a custom local folder)
- Optional top filter tabs (Chats, Unread, Groups, Favorites) with unread counters
- Unlimited local pinned chats
- Contact online alerts
- Bubble corner radius, message font scale, and monospace message toggle
- Per-chat wallpaper overrides
- Update notification with one-click install that preserves your login, chats, stickers, and settings
- Localization in 12 languages

## Build from source

Requirements: Rust toolchain (edition 2024, `rust-version = 1.98`), `cmake`, and on Linux the standard audio and window development libraries (`libasound2-dev` or `alsa-lib`, Wayland/X11, `pkg-config`).

```sh
cargo build --release --locked
```

On Linux, `./packaging/install-user.sh` installs the binary, icon, and launcher entry for the current user.

To preview the interface without linking an account:

```sh
cargo run --features demo -- --demo
```

## Contributing

Bug reports and pull requests are welcome. Please open an issue first for larger changes.

## Credits

- **[Carmine Paolino](https://paolino.me)** and all [crmne/zapfast](https://github.com/crmne/zapfast) contributors, creators of ZapFast
- **[Lucas Apolinário](https://github.com/lucasapolinarioo)** and the ZapFast Plus contributors, creators of the fork Holavo is based on
- Everyone who contributes to Holavo

## License

Licensed under the [MIT License](LICENSE). Original copyright notices are retained. Notification sounds in `assets/sounds/` come from [Pidgin](https://pidgin.im) under the GPL-2.0 (see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)).
