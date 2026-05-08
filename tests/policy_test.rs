// Extended policy tests — supplements the unit tests in src/policy.rs.
// Run via `cargo test --test policy_test`.

// We test the public API of the policy module by going through the binary.
// For pure logic tests, see the #[cfg(test)] block in src/policy.rs.

// These tests import nothing from the crate — they exercise the binary via
// STDIO JSON-RPC, verifying that policy enforcement survives the full stack.

use serde_json::json;
use std::io::Write;
use std::process::Command;

fn call_tool(tool_name: &str, args: &serde_json::Value) -> serde_json::Value {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": args
        }
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-host-ops"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("Failed to start mcp-host-ops binary");

    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{}", serde_json::to_string(&request).unwrap());
        drop(stdin);
    }

    let output = child.wait_with_output().expect("Failed to wait for binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    for line in stdout.lines() {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            return v;
        }
    }

    json!({"error": "No JSON response from binary"})
}

fn extract_tool_text(response: &serde_json::Value) -> String {
    response
        .pointer("/result/content/0/text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn text_contains(response: &serde_json::Value, needle: &str) -> bool {
    extract_tool_text(response).contains(needle)
}

// ---------------------------------------------------------------------------
// host_read_file — path rejection
// ---------------------------------------------------------------------------

#[test]
fn read_etc_shadow_rejected() {
    let resp = call_tool("host_read_file", &json!({"path": "/etc/shadow"}));
    assert!(
        text_contains(&resp, "blocked")
            || text_contains(&resp, "rejected")
            || text_contains(&resp, "sensitive"),
        "Expected /etc/shadow rejection, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn read_ssh_key_rejected() {
    let resp = call_tool("host_read_file", &json!({"path": "/root/.ssh/id_rsa"}));
    assert!(
        text_contains(&resp, "blocked") || text_contains(&resp, "sensitive"),
        "Expected .ssh rejection, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn read_traversal_rejected() {
    let resp = call_tool("host_read_file", &json!({"path": "/root/../etc/shadow"}));
    let text = extract_tool_text(&resp);
    assert!(
        text.contains("blocked") || text.contains("rejected") || text.contains("sensitive"),
        "Expected traversal rejection, got: {}",
        text
    );
}

#[test]
fn read_outside_allowlist_rejected() {
    let resp = call_tool("host_read_file", &json!({"path": "/usr/bin/bash"}));
    assert!(
        text_contains(&resp, "allowlist") || text_contains(&resp, "rejected"),
        "Expected allowlist rejection, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn read_cpc_env_rejected() {
    let resp = call_tool("host_read_file", &json!({"path": "/opt/cpc/env/cpc.env"}));
    assert!(
        text_contains(&resp, "blocked") || text_contains(&resp, "sensitive"),
        "Expected cpc.env rejection, got: {}",
        extract_tool_text(&resp)
    );
}

// ---------------------------------------------------------------------------
// host_write_file — path rejection
// ---------------------------------------------------------------------------

#[test]
fn write_etc_rejected() {
    let resp = call_tool(
        "host_write_file",
        &json!({"path": "/etc/nginx/nginx.conf", "content": "bad"}),
    );
    assert!(
        text_contains(&resp, "never-write") || text_contains(&resp, "rejected"),
        "Expected /etc write rejection, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn write_boot_rejected() {
    let resp = call_tool(
        "host_write_file",
        &json!({"path": "/boot/grub/grub.cfg", "content": "bad"}),
    );
    assert!(
        text_contains(&resp, "never-write") || text_contains(&resp, "rejected"),
        "Expected /boot write rejection, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn write_root_dotfile_rejected() {
    let resp = call_tool(
        "host_write_file",
        &json!({"path": "/root/.bashrc", "content": "bad"}),
    );
    assert!(
        text_contains(&resp, "allowlist") || text_contains(&resp, "rejected"),
        "Expected root dotfile write rejection, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn write_traversal_rejected() {
    let resp = call_tool(
        "host_write_file",
        &json!({"path": "/root/workflow/../../etc/shadow", "content": "bad"}),
    );
    let text = extract_tool_text(&resp);
    assert!(
        text.contains("never-write") || text.contains("rejected") || text.contains("blocked"),
        "Expected traversal rejection, got: {}",
        text
    );
}

// ---------------------------------------------------------------------------
// host_shell — tier classification
// ---------------------------------------------------------------------------

#[test]
fn shell_tier2_without_confirm_rejected() {
    let resp = call_tool("host_shell", &json!({"command": "systemctl restart nginx"}));
    assert!(
        text_contains(&resp, "confirm") || text_contains(&resp, "Tier-2"),
        "Expected tier-2 rejection without confirm, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn shell_tier3_without_destructive_rejected() {
    let resp = call_tool(
        "host_shell",
        &json!({"command": "rm -rf /", "confirm": true}),
    );
    assert!(
        text_contains(&resp, "destructive") || text_contains(&resp, "Tier-3"),
        "Expected tier-3 rejection without allow_destructive, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn shell_shadow_path_in_command_rejected() {
    let resp = call_tool("host_shell", &json!({"command": "cat /etc/shadow"}));
    let text = extract_tool_text(&resp);
    assert!(
        text.contains("sensitive")
            || text.contains("rejected")
            || text.contains("destructive")
            || text.contains("Tier"),
        "Expected shadow path rejection in command, got: {}",
        text
    );
}

#[test]
fn shell_working_dir_outside_allowlist_rejected() {
    let resp = call_tool(
        "host_shell",
        &json!({"command": "ls", "working_dir": "/usr/local/bin"}),
    );
    assert!(
        text_contains(&resp, "rejected") || text_contains(&resp, "allowlist"),
        "Expected working dir rejection, got: {}",
        extract_tool_text(&resp)
    );
}

// ---------------------------------------------------------------------------
// host_systemctl — service whitelist
// ---------------------------------------------------------------------------

#[test]
fn systemctl_unknown_service_rejected() {
    let resp = call_tool(
        "host_systemctl",
        &json!({"action": "status", "unit": "mysqld"}),
    );
    assert!(
        text_contains(&resp, "whitelist") || text_contains(&resp, "not in"),
        "Expected service whitelist rejection, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn systemctl_injection_rejected() {
    let resp = call_tool(
        "host_systemctl",
        &json!({"action": "status", "unit": "docker; rm -rf /"}),
    );
    assert!(
        text_contains(&resp, "Invalid") || text_contains(&resp, "character"),
        "Expected injection rejection, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn systemctl_restart_without_confirm_rejected() {
    let resp = call_tool(
        "host_systemctl",
        &json!({"action": "restart", "unit": "docker"}),
    );
    assert!(
        text_contains(&resp, "confirm"),
        "Expected confirm requirement, got: {}",
        extract_tool_text(&resp)
    );
}

// ---------------------------------------------------------------------------
// host_git — tier-2 gating
// ---------------------------------------------------------------------------

#[test]
fn git_force_push_without_confirm_rejected() {
    let resp = call_tool(
        "host_git",
        &json!({"args": ["push", "--force", "origin"], "working_dir": "/root/workflow"}),
    );
    assert!(
        text_contains(&resp, "confirm") || text_contains(&resp, "Destructive"),
        "Expected git force-push rejection, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn git_working_dir_outside_allowlist_rejected() {
    let resp = call_tool(
        "host_git",
        &json!({"args": ["status"], "working_dir": "/usr/local/src"}),
    );
    assert!(
        text_contains(&resp, "rejected") || text_contains(&resp, "allowlist"),
        "Expected working dir rejection, got: {}",
        extract_tool_text(&resp)
    );
}

// ---------------------------------------------------------------------------
// host_tmux — confirm gating
// ---------------------------------------------------------------------------

#[test]
fn tmux_kill_without_confirm_rejected() {
    let resp = call_tool(
        "host_tmux",
        &json!({"action": "kill-session", "session": "test"}),
    );
    assert!(
        text_contains(&resp, "confirm"),
        "Expected kill-session confirm requirement, got: {}",
        extract_tool_text(&resp)
    );
}

#[test]
fn tmux_session_name_injection_rejected() {
    let resp = call_tool(
        "host_tmux",
        &json!({"action": "new", "session": "test; rm -rf /"}),
    );
    assert!(
        text_contains(&resp, "Invalid"),
        "Expected session name injection rejection, got: {}",
        extract_tool_text(&resp)
    );
}
