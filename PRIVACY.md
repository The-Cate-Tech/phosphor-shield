# Phosphor Shield: Privacy

- **Telemetry:** none. No analytics, no crash reporter, no update pings.
- **Network:** a scan makes no connection. It reads the lists dnf already fetched (`dnf -C`). Two fixes use dnf, which contacts the software sources this PC already uses: "Look for updates now" and "Install the security updates". Links open in your browser, only when you click them.
- **AI:** Shield has none inside. If you switch Phosphor Link on, Phosphor Local AI can read findings with your names and addresses taken out. It never gets keys, passwords or password hashes, because Shield never collects them.
- **Proof:** CI runs `phosphor-shield --selftest` and the main flows inside `unshare -rn` (no network at all), so the offline claim is tested, not just stated.
- **Your data:** stays in the paths listed in [ARCHITECTURE.md](ARCHITECTURE.md). Deleting those folders removes everything the app stored.
- **Passwords and keys:** Shield looks at who may read a file, and at how a private key begins to see whether it has a passphrase. It never shows or keeps what's inside.
- **The report** says where your PC is weak. It's saved only where you put it. Share it with people you trust, not in public.
