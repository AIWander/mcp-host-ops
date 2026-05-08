use std::time::Instant;
use tokio::process::Command;

/// Result of a shell command execution.
#[derive(Debug, Clone)]
pub struct ShellResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub duration_ms: u64,
}

/// Run a command via `bash -c` with a timeout.
///
/// Returns stdout, stderr, exit code, and wall-clock duration.
/// If the process exceeds `timeout_secs`, it is killed and an error is returned.
pub async fn run_shell(
    command: &str,
    working_dir: &str,
    timeout_secs: u64,
    env_path_override: Option<&str>,
) -> Result<ShellResult, String> {
    let start = Instant::now();

    let mut cmd = Command::new("bash");
    cmd.arg("-c").arg(command).current_dir(working_dir);

    // Ensure cargo/rustup are on PATH if requested.
    if let Some(path) = env_path_override {
        cmd.env("PATH", path);
    }

    // Kill on drop ensures cleanup if the future is cancelled.
    cmd.kill_on_drop(true);

    let child = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn process: {}", e))?;

    let timeout = tokio::time::Duration::from_secs(timeout_secs);
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => {
            let duration_ms = start.elapsed().as_millis() as u64;
            Ok(ShellResult {
                stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).to_string(),
                exit_code: output.status.code().unwrap_or(-1),
                duration_ms,
            })
        }
        Ok(Err(e)) => Err(format!("Process error: {}", e)),
        Err(_) => Err(format!("Command timed out after {} seconds", timeout_secs)),
    }
}

/// Run `git <args>` in a working directory.
pub async fn run_git(args: &[String], working_dir: &str) -> Result<ShellResult, String> {
    let start = Instant::now();

    let child = Command::new("git")
        .args(args)
        .current_dir(working_dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Failed to spawn git: {}", e))?;

    let timeout = tokio::time::Duration::from_secs(120);
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => {
            let duration_ms = start.elapsed().as_millis() as u64;
            Ok(ShellResult {
                stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).to_string(),
                exit_code: output.status.code().unwrap_or(-1),
                duration_ms,
            })
        }
        Ok(Err(e)) => Err(format!("Git error: {}", e)),
        Err(_) => Err("Git command timed out after 120 seconds".into()),
    }
}

/// Run `cargo <args>` in a working directory with a custom timeout.
pub async fn run_cargo(
    args: &[String],
    working_dir: &str,
    timeout_secs: u64,
) -> Result<ShellResult, String> {
    let start = Instant::now();

    let mut cmd = Command::new("cargo");
    cmd.args(args).current_dir(working_dir);

    // Ensure ~/.cargo/bin is on PATH.
    if let Ok(current_path) = std::env::var("PATH") {
        let cargo_path = format!("{}/.cargo/bin:{}", env_home(), current_path);
        cmd.env("PATH", cargo_path);
    } else {
        cmd.env(
            "PATH",
            format!("{}/.cargo/bin:/usr/local/bin:/usr/bin:/bin", env_home()),
        );
    }

    cmd.kill_on_drop(true);

    let child = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn cargo: {}", e))?;

    let timeout = tokio::time::Duration::from_secs(timeout_secs);
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => {
            let duration_ms = start.elapsed().as_millis() as u64;
            Ok(ShellResult {
                stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).to_string(),
                exit_code: output.status.code().unwrap_or(-1),
                duration_ms,
            })
        }
        Ok(Err(e)) => Err(format!("Cargo error: {}", e)),
        Err(_) => Err(format!(
            "Cargo command timed out after {} seconds",
            timeout_secs
        )),
    }
}

/// Run a tmux command.
pub async fn run_tmux(args: &[&str]) -> Result<ShellResult, String> {
    let start = Instant::now();

    let child = Command::new("tmux")
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Failed to spawn tmux: {}", e))?;

    let timeout = tokio::time::Duration::from_secs(10);
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => {
            let duration_ms = start.elapsed().as_millis() as u64;
            Ok(ShellResult {
                stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).to_string(),
                exit_code: output.status.code().unwrap_or(-1),
                duration_ms,
            })
        }
        Ok(Err(e)) => Err(format!("Tmux error: {}", e)),
        Err(_) => Err("Tmux command timed out after 10 seconds".into()),
    }
}

fn env_home() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/root".into())
}
