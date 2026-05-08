use serde_json::{json, Value};

use crate::{policy, shell};

// ---------------------------------------------------------------------------
// Tool definitions (JSON Schema for MCP tools/list)
// ---------------------------------------------------------------------------

pub fn get_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "host_shell",
            "description": "Run a shell command on the droplet host via `bash -c`. Tier-2 commands (systemctl, kill, docker stop, etc.) require `confirm: true`. Tier-3 commands (rm -rf /, mkfs, dd, etc.) require `allow_destructive: true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command to execute" },
                    "timeout_secs": { "type": "integer", "description": "Timeout in seconds (default 60)", "default": 60 },
                    "working_dir": { "type": "string", "description": "Working directory (default /root)", "default": "/root" },
                    "confirm": { "type": "boolean", "description": "Set true to allow tier-2 commands", "default": false },
                    "allow_destructive": { "type": "boolean", "description": "Set true to allow tier-3 destructive commands", "default": false }
                },
                "required": ["command"]
            }
        }),
        json!({
            "name": "host_read_file",
            "description": "Read a file from the droplet host. Path must be under /root/, /opt/cpc/, /var/log/, /etc/, or /tmp/. Sensitive files (/etc/shadow, .ssh/, etc.) are blocked.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Absolute path to the file" },
                    "max_kb": { "type": "integer", "description": "Maximum file size to read in KB (default 512)", "default": 512 }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "host_write_file",
            "description": "Write content to a file on the droplet host. Path must be under allowed directories (/root/workflow/, /root/mcpconfig/, /root/mcp-*/, /opt/cpc/, /tmp/, etc.). Some paths require `confirm: true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Absolute path to write to" },
                    "content": { "type": "string", "description": "File content" },
                    "mode": { "type": "string", "description": "File permissions in octal (default 0644)", "default": "0644" },
                    "confirm": { "type": "boolean", "description": "Set true for sensitive write paths", "default": false }
                },
                "required": ["path", "content"]
            }
        }),
        json!({
            "name": "host_list",
            "description": "List files and directories on the droplet host. Path must be under the read allowlist.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory to list" },
                    "recursive": { "type": "boolean", "description": "List recursively (default false)", "default": false },
                    "max_depth": { "type": "integer", "description": "Max depth for recursive listing (default 3)", "default": 3 }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "host_git",
            "description": "Run a git command on the droplet host. Working dir must be under write-allowed paths. Force push, reset --hard, clean -fdx, and branch -D require `confirm: true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "args": { "type": "array", "items": { "type": "string" }, "description": "Git arguments (e.g. [\"status\"])" },
                    "working_dir": { "type": "string", "description": "Git repository directory" },
                    "confirm": { "type": "boolean", "description": "Set true for destructive git operations", "default": false }
                },
                "required": ["args", "working_dir"]
            }
        }),
        json!({
            "name": "host_cargo",
            "description": "Run cargo (build/test/clippy/fmt) on the droplet host. Non-destructive, no tier gating. PATH includes ~/.cargo/bin.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "args": { "type": "array", "items": { "type": "string" }, "description": "Cargo arguments (e.g. [\"build\", \"--release\"])" },
                    "working_dir": { "type": "string", "description": "Project directory" },
                    "timeout_secs": { "type": "integer", "description": "Timeout in seconds (default 600)", "default": 600 }
                },
                "required": ["args", "working_dir"]
            }
        }),
        json!({
            "name": "host_systemctl",
            "description": "Manage systemd services. Status/is-active need no confirm. restart/stop/start require `confirm: true`. Only whitelisted services: docker, cron, sshd, nginx, aiwander-*.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["status", "restart", "stop", "start", "is-active"], "description": "Systemctl action" },
                    "unit": { "type": "string", "description": "Service unit name (e.g. docker, aiwander-node-ui)" },
                    "confirm": { "type": "boolean", "description": "Set true for restart/stop/start", "default": false }
                },
                "required": ["action", "unit"]
            }
        }),
        json!({
            "name": "host_tmux",
            "description": "Manage tmux sessions on the host. list needs no confirm. kill-session requires confirm. new and send-keys allowed without confirm.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "kill-session", "new", "send-keys"], "description": "Tmux action" },
                    "session": { "type": "string", "description": "Session name (required for kill-session, new, send-keys)" },
                    "command": { "type": "string", "description": "Command for send-keys action" },
                    "confirm": { "type": "boolean", "description": "Set true for kill-session", "default": false }
                },
                "required": ["action"]
            }
        }),
    ]
}

// ---------------------------------------------------------------------------
// Tool dispatcher
// ---------------------------------------------------------------------------

pub async fn execute_tool(name: &str, args: &Value) -> Value {
    match name {
        "host_shell" => host_shell(args).await,
        "host_read_file" => host_read_file(args).await,
        "host_write_file" => host_write_file(args).await,
        "host_list" => host_list(args).await,
        "host_git" => host_git(args).await,
        "host_cargo" => host_cargo(args).await,
        "host_systemctl" => host_systemctl(args).await,
        "host_tmux" => host_tmux(args).await,
        _ => json!({"error": format!("Unknown tool: {}", name)}),
    }
}

// ---------------------------------------------------------------------------
// Tool implementations
// ---------------------------------------------------------------------------

async fn host_shell(args: &Value) -> Value {
    let command = match args.get("command").and_then(|v| v.as_str()) {
        Some(c) => c,
        None => return json!({"error": "Missing required parameter: command"}),
    };

    let timeout = args
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(60)
        .min(600);

    let working_dir = args
        .get("working_dir")
        .and_then(|v| v.as_str())
        .unwrap_or("/root");

    let confirm = args
        .get("confirm")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let allow_destructive = args
        .get("allow_destructive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    // Validate working directory.
    if let Err(e) = policy::validate_working_dir(working_dir) {
        return json!({"error": format!("Working directory rejected: {}", e)});
    }

    // Scan command for embedded path violations.
    if let Some(violation) = policy::scan_command_for_path_violations(command) {
        return json!({"error": format!("Command rejected: {}", violation)});
    }

    // Classify and gate.
    let tier = policy::classify_command(command);
    match tier {
        policy::Tier::Rejected => {
            return json!({"error": "Command unconditionally rejected"});
        }
        policy::Tier::Destructive => {
            if !allow_destructive {
                return json!({
                    "error": "Tier-3 destructive command — requires allow_destructive: true",
                    "tier": "destructive",
                    "command": command
                });
            }
        }
        policy::Tier::Confirm => {
            if !confirm {
                return json!({
                    "error": "Tier-2 command — requires confirm: true",
                    "tier": "confirm",
                    "command": command
                });
            }
        }
        policy::Tier::Open => {}
    }

    match shell::run_shell(command, working_dir, timeout, None).await {
        Ok(r) => json!({
            "stdout": r.stdout,
            "stderr": r.stderr,
            "exit_code": r.exit_code,
            "duration_ms": r.duration_ms,
        }),
        Err(e) => json!({"error": e}),
    }
}

async fn host_read_file(args: &Value) -> Value {
    let path = match args.get("path").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return json!({"error": "Missing required parameter: path"}),
    };

    let max_kb = args.get("max_kb").and_then(|v| v.as_u64()).unwrap_or(512) as usize;

    let validated = match policy::validate_read_path(path) {
        Ok(p) => p,
        Err(e) => return json!({"error": format!("Path rejected: {}", e)}),
    };

    // Read up to max_kb via head -c.
    let cmd = format!("head -c {} '{}'", max_kb * 1024, validated);
    match shell::run_shell(&cmd, "/", 30, None).await {
        Ok(r) if r.exit_code == 0 => json!({
            "content": r.stdout,
            "path": validated,
            "bytes": r.stdout.len(),
        }),
        Ok(r) => json!({
            "error": format!("Read failed (exit {}): {}", r.exit_code, r.stderr.trim()),
        }),
        Err(e) => json!({"error": e}),
    }
}

async fn host_write_file(args: &Value) -> Value {
    let path = match args.get("path").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return json!({"error": "Missing required parameter: path"}),
    };
    let content = match args.get("content").and_then(|v| v.as_str()) {
        Some(c) => c,
        None => return json!({"error": "Missing required parameter: content"}),
    };

    let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("0644");

    let confirm = args
        .get("confirm")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let validated = match policy::validate_write_path(path) {
        Ok(p) => p,
        Err(e) => return json!({"error": format!("Path rejected: {}", e)}),
    };

    if policy::write_needs_confirm(&validated) && !confirm {
        return json!({
            "error": "This write path requires confirm: true",
            "path": validated
        });
    }

    // Validate mode is a sane octal string.
    if !mode.chars().all(|c| c.is_ascii_digit()) || mode.len() > 4 {
        return json!({"error": format!("Invalid mode: {}", mode)});
    }

    let parent = std::path::Path::new(&validated)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "/".into());

    let bytes = content.len();

    // Encode content as base64 to avoid shell escaping issues.
    let encoded = base64_encode(content.as_bytes());
    let cmd = format!(
        "mkdir -p '{}' && echo '{}' | base64 -d > '{}' && chmod {} '{}'",
        parent, encoded, validated, mode, validated
    );

    match shell::run_shell(&cmd, "/", 30, None).await {
        Ok(r) if r.exit_code == 0 => json!({
            "bytes_written": bytes,
            "path": validated,
            "mode": mode,
        }),
        Ok(r) => json!({
            "error": format!("Write failed (exit {}): {}", r.exit_code, r.stderr.trim()),
        }),
        Err(e) => json!({"error": e}),
    }
}

async fn host_list(args: &Value) -> Value {
    let path = match args.get("path").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return json!({"error": "Missing required parameter: path"}),
    };

    let recursive = args
        .get("recursive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let max_depth = args
        .get("max_depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(3)
        .min(10);

    let validated = match policy::validate_read_path(path) {
        Ok(p) => p,
        Err(e) => return json!({"error": format!("Path rejected: {}", e)}),
    };

    let cmd = if recursive {
        format!(
            "find '{}' -maxdepth {} -type f -o -type d | head -500",
            validated, max_depth
        )
    } else {
        format!("ls -la '{}'", validated)
    };

    match shell::run_shell(&cmd, "/", 30, None).await {
        Ok(r) if r.exit_code == 0 => json!({
            "listing": r.stdout,
            "path": validated,
        }),
        Ok(r) => json!({
            "error": format!("List failed (exit {}): {}", r.exit_code, r.stderr.trim()),
        }),
        Err(e) => json!({"error": e}),
    }
}

async fn host_git(args: &Value) -> Value {
    let git_args: Vec<String> = match args.get("args").and_then(|v| v.as_array()) {
        Some(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        None => return json!({"error": "Missing required parameter: args"}),
    };

    let working_dir = match args.get("working_dir").and_then(|v| v.as_str()) {
        Some(d) => d,
        None => return json!({"error": "Missing required parameter: working_dir"}),
    };

    let confirm = args
        .get("confirm")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if let Err(e) = policy::validate_git_working_dir(working_dir) {
        return json!({"error": format!("Working directory rejected: {}", e)});
    }

    let tier = policy::classify_git_args(&git_args);
    if tier == policy::Tier::Confirm && !confirm {
        return json!({
            "error": "Destructive git operation — requires confirm: true",
            "args": git_args,
        });
    }

    match shell::run_git(&git_args, working_dir).await {
        Ok(r) => json!({
            "stdout": r.stdout,
            "stderr": r.stderr,
            "exit_code": r.exit_code,
            "duration_ms": r.duration_ms,
        }),
        Err(e) => json!({"error": e}),
    }
}

async fn host_cargo(args: &Value) -> Value {
    let cargo_args: Vec<String> = match args.get("args").and_then(|v| v.as_array()) {
        Some(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        None => return json!({"error": "Missing required parameter: args"}),
    };

    let working_dir = match args.get("working_dir").and_then(|v| v.as_str()) {
        Some(d) => d,
        None => return json!({"error": "Missing required parameter: working_dir"}),
    };

    let timeout = args
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(600)
        .min(1800);

    // Cargo working dir validated against write allowlist (building modifies target/).
    if let Err(e) = policy::validate_git_working_dir(working_dir) {
        return json!({"error": format!("Working directory rejected: {}", e)});
    }

    match shell::run_cargo(&cargo_args, working_dir, timeout).await {
        Ok(r) => json!({
            "stdout": r.stdout,
            "stderr": r.stderr,
            "exit_code": r.exit_code,
            "duration_ms": r.duration_ms,
        }),
        Err(e) => json!({"error": e}),
    }
}

async fn host_systemctl(args: &Value) -> Value {
    let action = match args.get("action").and_then(|v| v.as_str()) {
        Some(a) => a,
        None => return json!({"error": "Missing required parameter: action"}),
    };

    let unit = match args.get("unit").and_then(|v| v.as_str()) {
        Some(u) => u,
        None => return json!({"error": "Missing required parameter: unit"}),
    };

    let confirm = args
        .get("confirm")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    // Validate action.
    let valid_actions = ["status", "restart", "stop", "start", "is-active"];
    if !valid_actions.contains(&action) {
        return json!({"error": format!("Invalid action: {}. Valid: {:?}", action, valid_actions)});
    }

    // Validate service unit.
    if let Err(e) = policy::validate_service_unit(unit) {
        return json!({"error": e});
    }

    // Gate mutating actions.
    let needs_confirm = matches!(action, "restart" | "stop" | "start");
    if needs_confirm && !confirm {
        return json!({
            "error": format!("systemctl {} requires confirm: true", action),
            "action": action,
            "unit": unit,
        });
    }

    let cmd = format!("systemctl {} {}", action, unit);
    match shell::run_shell(&cmd, "/", 30, None).await {
        Ok(r) => json!({
            "stdout": r.stdout,
            "stderr": r.stderr,
            "exit_code": r.exit_code,
            "action": action,
            "unit": unit,
        }),
        Err(e) => json!({"error": e}),
    }
}

async fn host_tmux(args: &Value) -> Value {
    let action = match args.get("action").and_then(|v| v.as_str()) {
        Some(a) => a,
        None => return json!({"error": "Missing required parameter: action"}),
    };

    let session = args.get("session").and_then(|v| v.as_str());
    let command = args.get("command").and_then(|v| v.as_str());

    let confirm = args
        .get("confirm")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    // Validate session name if provided (no shell metacharacters).
    if let Some(s) = session {
        if s.chars()
            .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$' | '\'' | '"' | '\\'))
        {
            return json!({"error": format!("Invalid session name: {}", s)});
        }
    }

    match action {
        "list" => match shell::run_tmux(&["list-sessions"]).await {
            Ok(r) => json!({
                "stdout": r.stdout,
                "stderr": r.stderr,
                "exit_code": r.exit_code,
            }),
            Err(e) => json!({"error": e}),
        },

        "kill-session" => {
            let session = match session {
                Some(s) => s,
                None => return json!({"error": "kill-session requires session parameter"}),
            };
            if !confirm {
                return json!({
                    "error": "tmux kill-session requires confirm: true",
                    "session": session,
                });
            }
            match shell::run_tmux(&["kill-session", "-t", session]).await {
                Ok(r) => json!({
                    "stdout": r.stdout,
                    "stderr": r.stderr,
                    "exit_code": r.exit_code,
                    "session": session,
                }),
                Err(e) => json!({"error": e}),
            }
        }

        "new" => {
            let session = match session {
                Some(s) => s,
                None => return json!({"error": "new requires session parameter"}),
            };
            let mut tmux_args = vec!["new-session", "-d", "-s", session];
            if let Some(cmd) = command {
                tmux_args.push(cmd);
            }
            match shell::run_tmux(&tmux_args).await {
                Ok(r) => json!({
                    "stdout": r.stdout,
                    "stderr": r.stderr,
                    "exit_code": r.exit_code,
                    "session": session,
                }),
                Err(e) => json!({"error": e}),
            }
        }

        "send-keys" => {
            let session = match session {
                Some(s) => s,
                None => return json!({"error": "send-keys requires session parameter"}),
            };
            let command = match command {
                Some(c) => c,
                None => return json!({"error": "send-keys requires command parameter"}),
            };
            match shell::run_tmux(&["send-keys", "-t", session, command, "Enter"]).await {
                Ok(r) => json!({
                    "stdout": r.stdout,
                    "stderr": r.stderr,
                    "exit_code": r.exit_code,
                    "session": session,
                }),
                Err(e) => json!({"error": e}),
            }
        }

        _ => {
            json!({"error": format!("Invalid tmux action: {}. Valid: list, kill-session, new, send-keys", action)})
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    let chunks = data.chunks(3);
    for chunk in chunks {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        result.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        result.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            result.push(CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(CHARS[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }
    result
}
