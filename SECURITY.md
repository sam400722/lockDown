# Security

lockDown is experimental and hasn't been audited. Please don't trust it with anything you can't afford to lose yet.

## Reporting a vulnerability

Report it privately, not in a public issue. Use GitHub's **Report a vulnerability** button on the
[Security tab](https://github.com/sam400722/lockDown/security). Please include:
- the version;
- the platform: Windows, Linux or Android;
- what an attacker needs, for example a copy of the vault file, or a program running as the user;
- the steps to reproduce it.

You'll get a reply within a week. Fixes go out as a patch release, with an advisory that credits you unless you'd
rather it didn't.

## What's in scope

- Reading or changing a vault without the master password and the key file.
- Getting secrets out of the running app from another program, as a normal user (not an administrator).
- The page reaching commands or data it shouldn't.
- Crashes or hangs from crafted vault, export or key files.

The limits we already know about are in the README's **Known weaknesses** and in
[docs/WINDOWS-HARDENING.md](docs/WINDOWS-HARDENING.md) and [docs/HARDENING-NIGHT.md](docs/HARDENING-NIGHT.md).

What we do when a vulnerability or an infected dependency turns up is in [docs/CONTINGENCY.md](docs/CONTINGENCY.md).
