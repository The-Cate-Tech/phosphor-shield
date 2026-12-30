# Phosphor Shield: Open questions

Each answer moves into [DECISIONS.md](DECISIONS.md) as a new numbered entry, and is deleted here.

1. Should the panic switch also drop Tailscale, or keep it as a lifeline? (Suggested: keep it.)
2. Who phoned home: sampling (simple) or eBPF (accurate, needs privileges)?
3. Does it live in Shield, Phosphor Network, or a shared crate both use?
