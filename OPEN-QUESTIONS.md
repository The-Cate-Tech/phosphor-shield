# Phosphor Shield: Open questions

Answer these before code. Each answer moves into [DECISIONS.md](DECISIONS.md) as a new numbered entry, and is deleted here.

1. For who phoned home: sampling (simple) or eBPF (accurate, privileged)?
2. Should the panic switch also drop Tailscale, or keep it as a lifeline?
3. Does who-phoned-home live in Shield, Phosphor Network, or a shared crate both use?
