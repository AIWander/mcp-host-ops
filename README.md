# mcp-host-ops

Policy-gated host operations MCP server for on-droplet AI agents. Provides safe-by-default shell execution, file I/O, git, cargo, systemctl, and tmux management with tiered confirmation gates and path allowlists. Designed for [Qwen3-Coder](https://huggingface.co/Qwen/Qwen3-Coder) (or any agent) running on an AMD GPU droplet to maintain its own infrastructure without an unsandboxed escape hatch.

## Install

```bash
cargo build --release
cp target/release/mcp-host-ops /opt/cpc/servers/
```

### Register in mcpconfig

```toml
[[mcp_servers]]
name = "host-ops"
command = "/opt/cpc/servers/mcp-host-ops"
transport = "stdio"
```

## Tools (8)

| Tool | Description | Confirm? |
|------|-------------|----------|
| `host_shell` | Run `bash -c <cmd>` on host | Tier-2: `confirm: true`. Tier-3: `allow_destructive: true` |
| `host_read_file` | Read a file from host | No |
| `host_write_file` | Write a file to host | Some paths require `confirm: true` |
| `host_list` | Directory listing | No |
| `host_git` | Run git commands | Force push, reset --hard, etc. require `confirm: true` |
| `host_cargo` | Run cargo build/test/clippy/fmt | No |
| `host_systemctl` | Manage systemd services | `restart`/`stop`/`start` require `confirm: true` |
| `host_tmux` | Manage tmux sessions | `kill-session` requires `confirm: true` |

## Security Model

### What's allowed without confirmation

- `host_shell`: Normal commands (`ls`, `cat`, `grep`, `cargo build`, etc.)
- `host_read_file`: Files under `/root/`, `/opt/cpc/`, `/var/log/`, `/etc/`, `/tmp/` (excluding sensitive files)
- `host_write_file`: Files under `/root/workflow/`, `/root/mcpconfig/`, `/root/mcp-*/`, `/opt/cpc/`, `/tmp/`
- `host_git`: `status`, `log`, `diff`, `pull`, `push` (non-force), `commit`, etc.
- `host_cargo`: All cargo subcommands (non-destructive by nature)
- `host_systemctl`: `status`, `is-active`
- `host_tmux`: `list`, `new`, `send-keys`

### What requires `confirm: true` (Tier 2)

- Shell commands containing: `systemctl`, `iptables`, `mount`, `kill`, `pkill`, `apt-get install/remove`, `docker rm/stop`, `chown`, `chmod 7xx`, `chgrp`
- File writes to: `/opt/cpc/scripts/*.sh`, `/root/mcpconfig/config/models.toml`, `/root/.cpc/graduated/*`
- Git: `push --force`, `reset --hard`, `clean -fdx`, `branch -D`
- Systemctl: `restart`, `stop`, `start`
- Tmux: `kill-session`

### What requires `allow_destructive: true` (Tier 3)

- Shell commands containing: `rm -rf /`, `mkfs`, `dd of=/dev/`, `useradd -u 0`, `passwd`, references to `/etc/shadow`, `/etc/passwd`, `/boot/`

### What's NEVER allowed

- **Read**: `/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d/`, `/root/.ssh/`, `/root/.cargo/credentials.toml`, `/opt/cpc/env/cpc.env`
- **Write**: `/etc/`, `/var/`, `/usr/`, `/boot/`, `/sys/`, `/proc/`, `/dev/`, `/lib/`, `/lib64/`, `/sbin/`, `/bin/`
- **Systemctl**: Services not in whitelist (`docker`, `cron`, `sshd`, `nginx`, `aiwander-*`)

## When NOT to use this

Use [mcp-container-exec](https://github.com/AIWander/mcp-container-exec) instead when:
- Running untrusted or experimental code
- The agent is exploring/learning (sandboxed code experimentation)
- You want resource limits (CPU, RAM, PIDs) and network isolation

`mcp-host-ops` is for **trusted agent operations on the host itself** — rebuilds, deploys, service restarts, config edits. The agent acting as sysadmin, not as sandbox explorer.

## License

MIT - Joseph Wander 2026
