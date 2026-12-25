<p align="center"><a href="https://abhishek-punhani.github.io/sshlink/"><img src="docs/preview.jpg" alt="sshlink: your computers, one click apart" width="860"></a></p>

<h1 align="center">sshlink</h1>

<p align="center">Pair two of your own computers once with a six-digit code.<br>After that, SSH between them takes one click. Free and open source, for <b>macOS</b> and <b>Linux</b>.</p>

<p align="center">
<a href="https://github.com/Abhishek-Punhani/sshlink/actions/workflows/ci.yml"><img src="https://github.com/Abhishek-Punhani/sshlink/actions/workflows/ci.yml/badge.svg" alt="Tests"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License"></a>
</p>

<p align="center"><a href="https://abhishek-punhani.github.io/sshlink/">Website</a> · <a href="#install">Install</a> · <a href="#use">Use</a> · <a href="#ai-apps">AI apps</a> · <a href="#security">Security</a> · <a href="#build-and-test">Build and test</a></p>

> **Young project.** Nobody outside it has reviewed the security yet. Before you pair a work computer, check the rules: pairing gives it, and whoever manages it, a way into your own machines. `--outgoing-only` on your personal computer prevents that.

## Install

The same line works on macOS 13 or later and on Linux. Run it on both computers:

```sh
curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/sshlink/main/install.sh | sh
```

It installs for your user only and asks for no password. You can [read the script](install.sh) first.

**There is no release yet**, so for now it builds sshlink on your computer. That needs [Go](https://go.dev/dl) 1.21 or later, and on a Mac also Apple's Command Line Tools (`xcode-select --install`). Once there is a release, the same line downloads it and compares its checksum.

You need OpenSSH, which macOS and most Linux systems include. The computer you log in **to** also needs its SSH server switched on. sshlink shows you how, but never does it for you.

To remove it, take out the pairings first, so that no login stays behind:

```sh
sshlink remove --all
curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/sshlink/main/install.sh | sh -s uninstall
```

## Use

1. Open **sshlink** on both computers and click **Add a computer**.
2. One shows a code. Type it on the other, then click **Allow** on both.
3. Click **Connect**. A terminal opens, already logged in. Plain `ssh old-laptop` works too.

In a terminal, or on a computer without a screen:

```sh
sshlink listen                 # on one computer: shows the code
sshlink pair                   # on the other: finds it and asks for the code
sshlink connect old-laptop
```

If the search finds nothing (guest and office Wi-Fi often hides computers from each other), use the address that `listen` shows: `sshlink pair 192.168.1.5:47822`.

| Command | What it does |
|---|---|
| `sshlink list` | Paired computers and what each may do |
| `sshlink connect NAME [COMMAND]` | Open a session or run one command |
| `sshlink address NAME ADDRESS` | The computer has a new address |
| `sshlink remove NAME` | Undo on this computer. Do it on the other one too |
| `sshlink remove --all` | Take out everything, including this computer's sshlink key |
| `sshlink agent allow NAME` / `deny NAME` | Whether the MCP server gives out its ssh command |
| `sshlink doctor` | Check the SSH setup and finish a change that was cut off |

### What it changes

| Place | Change |
|---|---|
| `~/.ssh/sshlink/` | Its own folder: login key, list, pinned host keys, settings |
| `~/.ssh/config` | One marked block at the top, with one `Include` line |
| `~/.ssh/authorized_keys` | One marked line for each computer that may log in |
| `~/.ssh/known_hosts` | Nothing |

## AI apps

sshlink includes an MCP server with one read-only tool, `ssh_command`. It returns, for example, `ssh old-laptop`, and only for computers you allowed. It never returns keys or addresses, and it cannot be reached from the network.

The window adds it to supported apps with one click. For any other MCP client, the command to start is `sshlink mcp`.

It is **not a wall**. An AI app that can run commands is running as you, so it can run `ssh` to any paired computer without asking the MCP server. A real limit, enforced by the receiving computer, is [next on the roadmap](ROADMAP.md).

## Security

- **The code** goes into SPAKE2 (RFC 9382). Someone who listens or stands in between cannot test guesses later. Each code allows one guess and lives two minutes.
- **Nothing is written** until both computers proved they know the code and both people said yes.
- **Only public keys** are exchanged, and the host key is pinned. A fake computer at the same address is refused.
- **The window** talks to a small server that only this computer can reach. It needs a secret that works once, and refuses other web pages and other users.

Known limits:

- Anyone on your network can use up a code by guessing wrong. That blocks the pairing; it does not let them in.
- `remove` works on one side only, and open sessions stay open until they end.
- If the network drops at the very last step, one computer can be finished and the other not. sshlink says so. Pair again.

More, and how to report a problem: [SECURITY.md](SECURITY.md).

## Build and test

```sh
git clone https://github.com/Abhishek-Punhani/sshlink && cd sshlink
go build -o sshlink .              # the program
go run ./packaging/linux/pack      # .deb and .tar.gz for Linux, into dist/
packaging/mac/build.sh             # .pkg and .zip, on a Mac
```

```sh
go test -race ./...                # attacks on pairing, crashes, the window
scripts/e2e-mac.sh                 # two test homes and real SSH servers on a Mac
scripts/e2e-linux.sh               # the same in containers
scripts/install-linux.sh           # Linux packages in containers
scripts/install-oneline.sh         # install.sh in an empty home
```

Run them one after the other. None of them touches your real `~/.ssh`. The container tests need Docker and an image with OpenSSH.

| Folder | What is in it |
|---|---|
| `internal/pair`, `internal/spake2` | The pairing and its cryptography |
| `internal/store` | Changing SSH files safely, and repairing after a crash |
| `internal/discover` | Finding computers on the network |
| `ui/`, `app.go` | The window |
| `packaging/` | The Mac app and the Linux packages |
| `notebook/` | [A notebook](notebook/notebook.pdf) that explains the ideas and how each test works |
| `docs/` | The website |

### Tested where

| System | State |
|---|---|
| macOS on Apple silicon | Tested with real OpenSSH, including the window and Connect |
| Linux | Pairing and packages tested in containers. The window has **not** been tried on a real desktop |
| Two real computers over Wi-Fi | **Not tested yet** |
| Windows | **Only compiles.** Never run |

Reports are welcome: [open an issue](https://github.com/Abhishek-Punhani/sshlink/issues).

[MIT License](LICENSE)
