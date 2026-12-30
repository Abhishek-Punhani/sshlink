# Security

sshlink handles SSH access, so problems here matter. Nobody outside the project has reviewed it yet.

## Reporting a problem

Please do not open a public issue for something that could let somebody in. Use [a private report](https://github.com/Abhishek-Punhani/sshlink/security/advisories/new) and say what an attacker could do and how to repeat it.

Only the newest version gets fixes.

## What it should withstand

- Somebody on the same network who listens, changes, replays or guesses during pairing.
- Another computer that takes over the address of a paired one.
- Another user of the same computer, or a web page in your browser, that tries to use the sshlink window.
- Hostile names and addresses sent by the other computer.
- A pasted ssh command that tries to run a program on your computer.
- A server that sends other files than you asked for, or names that lead out of the folder.
- Another computer on the network that tries to use a port you forwarded.

## What it does not protect against

- Programs that run as you, AI apps included. They can use your key and run `ssh` themselves. The "AI apps may connect" switch only decides what the MCP server answers.
- Other users and programs on this computer. They can use a port while you forward it.
- A clipboard secret from a program that does not mark it as secret.
- A paired computer that is taken over. It can log in wherever you allowed it.
- Somebody on your network who wastes a pairing code by guessing wrong. That blocks the pairing and lets nobody in.

## The cryptography

Pairing uses SPAKE2 (RFC 9382, P-256, SHA-256) written on top of Go's standard library, because no audited Go library was found. It matches all four official test sets of the RFC. The code is stretched with scrypt first. Everything after that goes through AES-256-GCM. Logins are plain OpenSSH with Ed25519 keys and a pinned host key.
