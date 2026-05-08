// Integration tests that exercise the full STDIO MCP protocol.
// These test the JSON-RPC wire format, initialize handshake, and tools/list.
//
// Tool execution tests that need actual shell access are in policy_test.rs
// (they start the binary and feed it JSON-RPC via stdin).

use serde_json::json;
use std::io::Write;
use std::process::Command;

fn send_request(request: &serde_json::Value) -> serde_json::Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-host-ops"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("Failed to start mcp-host-ops binary");

    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{}", serde_json::to_string(request).unwrap());
        drop(stdin);
    }

    let output = child.wait_with_output().expect("Failed to wait for binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    for line in stdout.lines() {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            return v;
        }
    }

    json!({"error": "No JSON response"})
}

fn send_multi(requests: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-host-ops"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("Failed to start mcp-host-ops binary");

    if let Some(mut stdin) = child.stdin.take() {
        for req in requests {
            let _ = writeln!(stdin, "{}", serde_json::to_string(req).unwrap());
        }
        drop(stdin);
    }

    let output = child.wait_with_output().expect("Failed to wait for binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .collect()
}

// ---------------------------------------------------------------------------
// Protocol tests
// ---------------------------------------------------------------------------

#[test]
fn initialize_returns_server_info() {
    let resp = send_request(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    }));

    assert_eq!(resp["jsonrpc"], "2.0");
    assert_eq!(resp["id"], 1);

    let server_info = &resp["result"]["serverInfo"];
    assert_eq!(server_info["name"], "mcp-host-ops");
    assert!(server_info["version"].as_str().is_some());
}

#[test]
fn tools_list_returns_all_tools() {
    let resp = send_request(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));

    let tools = resp["result"]["tools"]
        .as_array()
        .expect("tools should be an array");
    assert_eq!(tools.len(), 8, "Expected 8 tools, got {}", tools.len());

    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();

    assert!(tool_names.contains(&"host_shell"));
    assert!(tool_names.contains(&"host_read_file"));
    assert!(tool_names.contains(&"host_write_file"));
    assert!(tool_names.contains(&"host_list"));
    assert!(tool_names.contains(&"host_git"));
    assert!(tool_names.contains(&"host_cargo"));
    assert!(tool_names.contains(&"host_systemctl"));
    assert!(tool_names.contains(&"host_tmux"));
}

#[test]
fn unknown_method_returns_error() {
    let resp = send_request(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "nonexistent/method",
        "params": {}
    }));

    assert!(resp["error"].is_object());
    assert_eq!(resp["error"]["code"], -32601);
}

#[test]
fn unknown_tool_returns_error() {
    let resp = send_request(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "nonexistent_tool",
            "arguments": {}
        }
    }));

    let text = resp
        .pointer("/result/content/0/text")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(
        text.contains("Unknown tool"),
        "Expected unknown tool error, got: {}",
        text
    );
}

#[test]
fn notification_gets_no_response() {
    let responses = send_multi(&[
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }),
    ]);

    // Should get exactly one response (for tools/list, not for the notification).
    assert_eq!(
        responses.len(),
        1,
        "Expected 1 response (notification should be silent), got {}",
        responses.len()
    );
    assert!(responses[0]["result"]["tools"].is_array());
}

#[test]
fn initialize_then_tools_list_sequential() {
    let responses = send_multi(&[
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    ]);

    assert_eq!(responses.len(), 2, "Expected 2 responses");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "mcp-host-ops");
    assert!(responses[1]["result"]["tools"].is_array());
}

#[test]
fn tool_definitions_have_input_schemas() {
    let resp = send_request(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    }));

    let tools = resp["result"]["tools"].as_array().unwrap();
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(
            tool["inputSchema"].is_object(),
            "Tool {} missing inputSchema",
            name
        );
        assert_eq!(
            tool["inputSchema"]["type"], "object",
            "Tool {} inputSchema type should be object",
            name
        );
    }
}
