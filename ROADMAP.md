# Roadmap

## Phase 1: pair and connect (built)

Search, code, key exchange, pinned host keys, marked entries, list, undo, repair after a crash, MCP with one read-only tool.

Still open: a run on two real computers over Wi-Fi; a run on Windows; an outside look at the SPAKE2 code. CPace is close to becoming an RFC; when an audited Go library exists, switch to it and drop our own code.

## Install and connect with one click (built)

Mac package, Debian packages for ARM and Intel/AMD, an archive for other Linux systems, a window with buttons on Mac and Linux, and one-click MCP setup, and a one-line installer that builds from source until there is a release.

Why this UI technology: one web page inside the Go program serves every system, with no download and no second language to keep in step. On the Mac about 100 lines of Swift give it a real window.

Still open: a run on a real Debian desktop; an Apple Developer ID, so that other Macs open the installer without a warning; an apt repository, so that `apt upgrade` brings new versions; Windows.

## Phase 2: agent permissions

- A second key only for AI use, off by default. In `authorized_keys` it gets `restrict` and a forced command, so the **receiving** computer decides.
- The forced command checks an approved list with exact programs and exact arguments. No shell, no "run any script", no wildcards that reach a shell. Programs that can start other programs (`git`, `find`, `less`, `tar`, editors) need special care.
- Changes to the list are approved at the receiving computer, not over SSH.
- The receiving computer keeps the log, where the agent cannot edit it.
- The owner's key: Touch ID through the Secure Enclave, a security key (`ed25519-sk`), or a passphrase. Check what works on each system.
- The hard question to answer honestly: the agent and the owner are the same user on the sending computer. What stops the agent from using the owner's key there?

## Phase 3: fast file transfer

Measure before building: `scp`, `sftp`, `rsync` against our own way, for one big file, many small files, and a second copy with few changes. Also measure the raw network and the disk, because those are the ceiling. Ideas: many small files as one stream, several streams, only changed parts, compression only when it helps, resume, checksums. No transfer for agent keys unless allowed, and then only in chosen folders.

## Phase 4: more in the window

A log of what agents ran, a stop button, and files by dragging. Each needs phase 2 or 3 first.

## Phone: scan and control the laptop (on hold)

`sshlink phone` would show a QR code. The phone's camera opens a page in the browser, the laptop asks for a yes, and the phone can use sessions on the laptop.

- **Not a shrunken terminal.** Sessions are cards, commands are blocks with wrapped text and a Copy button.
- **A touch on the screen never sends an answer.** Only buttons do.
- Buttons are at least 44 points, and the keys that phones lack are one tap away.
- Everything must still fit with the phone's keyboard open.

Limits: a connected phone can do everything the owner can. The browser warns about the laptop's certificate, and an attacker on the same Wi-Fi could misuse that, so home Wi-Fi only.
