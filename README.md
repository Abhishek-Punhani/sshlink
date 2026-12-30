<p align="center"><a href="https://abhishek-punhani.github.io/sshlink/"><img src="docs/preview.jpg" alt="sshlink: your computers, one click apart" width="860"></a></p>

<h1 align="center">sshlink</h1>

<p align="center">Pair your computers with a six-digit code, or add any server with its ssh command.<br>Then connect, open ports, and move files with one click. Free and open source, for <b>macOS</b> and <b>Linux</b>.</p>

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

It downloads the [latest release](https://github.com/Abhishek-Punhani/sshlink/releases/latest) and compares its checksum. You can also take a file from there yourself: `.pkg` for macOS, `.deb` for Debian and Ubuntu, `.tar.gz` for other Linux systems. The `.pkg` is not signed with an Apple certificate, so macOS warns about it; the line above avoids that.

You need OpenSSH, which macOS and most Linux systems include. The computer you log in **to** also needs its SSH server switched on. sshlink shows you how, but never does it for you.

To remove it, take out the pairings first, so that no login stays behind:

```sh
sshlink remove --all
curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/sshlink/main/install.sh | sh -s uninstall
```

## Use

Open **sshlink** from your apps, or type `sshlink` in a terminal for the same in full screen.

**A server you already use.** Click **Add server** and paste your command, for example `ssh -i key.pem ubuntu@203.0.113.7` or `gcloud compute ssh web-1 --zone us-central1-a --project my-project`. sshlink reads the command, shows the server's key, and saves it under a short name. It never runs the pasted text.

**Two computers of your own.** Click **Pair computer** on both. One shows a code, you type it on the other, and both ask before they save anything.

After that, everything goes by name:

```sh
sshlink connect web                     # log in. Plain "ssh web" works too
sshlink forward web 8080:3000           # port 3000 of web, as localhost:8080 here
sshlink send web ./site --to ~/www      # copy a folder there
sshlink get web /var/log/app.log        # copy a file here
sshlink clip send web                   # your clipboard goes there, once
```

| Command | What it does |
|---|---|
| `sshlink` | The full-screen view. `sshlink app` opens the window |
| `sshlink add "ssh ..."` | Add a server. `--as NAME` before the command picks the name |
| `sshlink listen`, `sshlink pair [ADDRESS]` | Pair two computers in a terminal |
| `sshlink list` | Everything you have, and what each may do |
| `sshlink forward NAME PORT` | Open a port. `--reverse` for the other way, `--save` to keep it |
| `sshlink send`, `sshlink get` | Files and folders. They go to Downloads, or to `--to FOLDER` |
| `sshlink clip send`, `clip get` | Text, a picture or copied files |
| `sshlink address NAME ADDRESS` | The computer has a new address |
| `sshlink remove NAME` | Forget it. For a paired computer, do it on the other one too |
| `sshlink remove --all` | Take out everything, including this computer's sshlink key |
| `sshlink agent allow NAME` / `deny NAME` | Whether the MCP server gives out its ssh command |
| `sshlink doctor` | Check the SSH setup and finish a change that was cut off |
| `sshlink licenses` | The licences of sshlink and the libraries inside it |

If `pair` finds nothing (guest and office Wi-Fi often hides computers from each other), use the address that `listen` shows: `sshlink pair 192.168.1.5:47822`.

### Files

With sshlink on both sides, a copy goes on after a broken connection, sends only the changed parts of a file, compresses only what shrinks, and checks the result with SHA-256. A server without sshlink needs only `tar`.

| Inside one Mac, seconds | sshlink on both | Plain server | `scp` |
|---|---|---|---|
| 500 MB of random bytes | 0.9 | 1.8 | 1.9 |
| 168 MB log file | 0.4 | 0.5 | 0.8 |
| 3000 small files | 1.2 | 0.7 | 1.3 |

This measures the programs, not a network. Over Wi-Fi the radio is the limit, and only sending less helps: after a change of one byte in that log, 61 KB were sent.

### Clipboard

It moves only when you ask. sshlink never prints or stores what is on it, and does not send what a password manager marks as secret. Both computers need sshlink; a Linux desktop also needs `wl-clipboard` or `xclip`.

### Google Cloud

You need Google's `gcloud` and must be signed in there. sshlink starts it for you and never sees your Google login. The first connection makes an SSH key, and `gcloud` stores its public half in your project or account.

### What it changes

| Place | Change |
|---|---|
| `~/.ssh/sshlink/` | Its own folder: login key, list, pinned host keys, settings |
| `~/.ssh/config` | One marked block at the top, with one `Include` line |
| `~/.ssh/authorized_keys` | One marked line for each computer that may log in |
| `~/.ssh/known_hosts` | Nothing |

## AI apps

sshlink includes an MCP server with one read-only tool, `ssh_command`. It returns, for example, `ssh old-laptop`, and only for computers you allowed. For a Google Cloud server it returns the `gcloud` command. It never returns keys, it has no tool for files or the clipboard, and it cannot be reached from the network.

The window adds it to supported apps with one click. For any other MCP client, the command to start is `sshlink mcp`.

It is **not a wall**. An AI app that can run commands is running as you, so it can run `ssh` to any paired computer without asking the MCP server. A real limit, enforced by the receiving computer, is [next on the roadmap](ROADMAP.md).

## Security

- **The code** goes into SPAKE2 (RFC 9382). Someone who listens or stands in between cannot test guesses later. Each code allows one guess and lives two minutes.
- **Nothing is written** until both computers proved they know the code and both people said yes.
- **Only public keys** are exchanged, and the host key is pinned. A fake computer at the same address is refused.
- **A pasted command is read, not run.** Options that start programs, such as `ProxyCommand`, are refused.
- **Forwarded ports** listen on this computer only, and close when sshlink ends.
- **Received files** stay in the folder you chose, whatever names the other side sends.
- **The window** talks to a small server that only this computer can reach. It needs a secret that works once, and refuses other web pages and other users.

Known limits:

- For a server that you add, the first look at its key is only as safe as your own check of the fingerprint.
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
scripts/e2e-servers.sh             # servers, ports, files, clipboard over real SSH
python3 scripts/e2e-screen.py      # the full-screen view in a real terminal
scripts/install-linux.sh           # Linux packages in containers
scripts/install-oneline.sh         # install.sh in an empty home, after the packages
scripts/licenses.sh                # after a change in go.mod
```

Run them one after the other. None of them touches your real `~/.ssh`. The container tests need Docker and an image with OpenSSH.

| Folder | What is in it |
|---|---|
| `internal/pair`, `internal/spake2` | The pairing and its cryptography |
| `internal/store` | Changing SSH files safely, and repairing after a crash |
| `internal/server` | Reading a pasted ssh or gcloud command |
| `internal/files`, `transfer.go` | Copying files |
| `internal/clip` | The clipboard |
| `forward.go`, `tui.go` | Ports, and the full-screen view |
| `internal/discover` | Finding computers on the network |
| `ui/`, `app.go` | The window |
| `packaging/` | The Mac app and the Linux packages |
| `notebook/` | [A notebook](notebook/notebook.pdf) that explains the ideas and how each test works |
| `docs/` | The website |

### Tested where

| System | State |
|---|---|
| macOS on Apple silicon | Tested with real OpenSSH: everything above, in the window and in the terminal |
| Linux | Tested in containers with real OpenSSH. The clipboard and the new window have **not** been tried on a real desktop |
| Two real computers over Wi-Fi | Pairing and login work (Mac to Pop!_OS). File speed is not measured yet |
| Google Cloud | Tested with a stand-in for `gcloud`. **Not** with a real server yet |
| Windows | **Only compiles.** Never run. No files or clipboard |

Reports are welcome: [open an issue](https://github.com/Abhishek-Punhani/sshlink/issues).

[MIT License](LICENSE)
