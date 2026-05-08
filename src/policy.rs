// ---------------------------------------------------------------------------
// Path allowlists
// ---------------------------------------------------------------------------

const HOST_PATHS_READ: &[&str] = &["/root/", "/opt/cpc/", "/var/log/", "/etc/", "/tmp/"];

const HOST_PATHS_WRITE: &[&str] = &[
    "/root/workflow/",
    "/root/mcpconfig/",
    "/root/hands/",
    "/root/aiwander-node-ui/",
    "/root/mcp-",
    "/root/.cpc/graduated/",
    "/opt/cpc/",
    "/tmp/",
];

const NEVER_READ: &[&str] = &[
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d/",
    "/root/.ssh/",
    "/root/.cargo/credentials.toml",
    "/opt/cpc/env/cpc.env",
];

const NEVER_WRITE: &[&str] = &[
    "/etc/", "/var/", "/usr/", "/boot/", "/sys/", "/proc/", "/dev/", "/lib/", "/lib64/", "/sbin/",
    "/bin/",
];

// ---------------------------------------------------------------------------
// Command tier patterns
// ---------------------------------------------------------------------------

const TIER2_PATTERNS: &[&str] = &[
    "systemctl",
    "iptables",
    "mount ",
    "umount ",
    "kill ",
    "pkill ",
    "apt-get install",
    "apt-get remove",
    "docker rm ",
    "docker stop ",
    "chown ",
    "chmod 7",
    "chgrp ",
];

const TIER3_PATTERNS: &[&str] = &[
    "rm -rf /",
    "mkfs",
    "of=/dev/",
    "useradd -u 0",
    "passwd ",
    "/etc/shadow",
    "/etc/passwd",
    "/boot/",
];

// ---------------------------------------------------------------------------
// Tier-2 write paths (require confirm even within WRITE allowlist)
// ---------------------------------------------------------------------------

const TIER2_WRITE_PATTERNS: &[&str] = &[
    "/opt/cpc/scripts/",
    "/root/mcpconfig/config/models.toml",
    "/root/.cpc/graduated/",
];

// ---------------------------------------------------------------------------
// Systemctl service whitelist
// ---------------------------------------------------------------------------

const SERVICE_WHITELIST: &[&str] = &["docker", "cron", "sshd", "nginx"];
const SERVICE_PREFIX_WHITELIST: &[&str] = &["aiwander-"];

// ---------------------------------------------------------------------------
// Git tier-2 subcommands
// ---------------------------------------------------------------------------

const GIT_TIER2_PATTERNS: &[&str] = &[
    "push --force",
    "push -f",
    "reset --hard",
    "clean -fdx",
    "clean -fxd",
    "branch -d",
];

// ---------------------------------------------------------------------------
// Confirmation tier
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Tier {
    /// No confirmation needed.
    Open,
    /// Requires `confirm: true`.
    Confirm,
    /// Requires `allow_destructive: true` — extremely dangerous.
    Destructive,
    /// Unconditionally rejected.
    Rejected,
}

// ---------------------------------------------------------------------------
// Path validation
// ---------------------------------------------------------------------------

fn normalize_path(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("Path cannot be empty".into());
    }
    if raw.contains('\0') {
        return Err("Null bytes not allowed in path".into());
    }
    if !raw.starts_with('/') {
        return Err(format!("Path must be absolute, got: {}", raw));
    }

    // Resolve .. and . components lexically (no filesystem access — this runs
    // on the build machine, the paths refer to the droplet).
    let mut parts: Vec<&str> = Vec::new();
    for component in raw.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err("Path traversal beyond root".into());
                }
            }
            _ => parts.push(component),
        }
    }

    let canonical = format!("/{}", parts.join("/"));
    // Preserve trailing slash if original had one (matters for directory checks).
    if raw.ends_with('/') && !canonical.ends_with('/') {
        Ok(format!("{}/", canonical))
    } else {
        Ok(canonical)
    }
}

fn matches_never_list<'a>(path: &str, never: &[&'a str]) -> Option<&'a str> {
    for blocked in never {
        // If blocked ends with /, it's a prefix match (directory block).
        // Otherwise exact match or "path starts with blocked".
        if blocked.ends_with('/') {
            if path.starts_with(blocked) || path == blocked.trim_end_matches('/') {
                return Some(blocked);
            }
        } else if path == *blocked || path.starts_with(&format!("{}/", blocked)) {
            return Some(blocked);
        }
    }
    None
}

fn path_under_allowlist(path: &str, allow: &[&str]) -> bool {
    for prefix in allow {
        // Prefix that ends with - is a special prefix match (e.g. /root/mcp-).
        if prefix.ends_with('-') {
            if path.starts_with(prefix) {
                return true;
            }
        } else if prefix.ends_with('/') {
            if path.starts_with(prefix) || path == prefix.trim_end_matches('/') {
                return true;
            }
        } else if path == *prefix || path.starts_with(&format!("{}/", prefix)) {
            return true;
        }
    }
    false
}

/// Validate a path for reading. Returns the normalized path.
pub fn validate_read_path(raw: &str) -> Result<String, String> {
    let path = normalize_path(raw)?;
    if let Some(blocked) = matches_never_list(&path, NEVER_READ) {
        return Err(format!("Path blocked (sensitive): {}", blocked));
    }
    if !path_under_allowlist(&path, HOST_PATHS_READ) {
        return Err(format!(
            "Path not in read allowlist: {}. Allowed prefixes: {:?}",
            path, HOST_PATHS_READ
        ));
    }
    Ok(path)
}

/// Validate a path for writing. Returns the normalized path.
pub fn validate_write_path(raw: &str) -> Result<String, String> {
    let path = normalize_path(raw)?;
    if let Some(blocked) = matches_never_list(&path, NEVER_WRITE) {
        return Err(format!("Path blocked (never-write): {}", blocked));
    }
    if !path_under_allowlist(&path, HOST_PATHS_WRITE) {
        return Err(format!(
            "Path not in write allowlist: {}. Allowed prefixes: {:?}",
            path, HOST_PATHS_WRITE
        ));
    }
    Ok(path)
}

/// Check if a write path requires tier-2 confirmation.
pub fn write_needs_confirm(path: &str) -> bool {
    let normalized = normalize_path(path).unwrap_or_default();
    for pattern in TIER2_WRITE_PATTERNS {
        if normalized.starts_with(pattern) {
            return true;
        }
    }
    false
}

/// Validate a working directory path (for shell/git/cargo).
pub fn validate_working_dir(raw: &str) -> Result<String, String> {
    let path = normalize_path(raw)?;
    if !path_under_allowlist(&path, HOST_PATHS_READ) {
        return Err(format!("Working directory not in allowlist: {}", path));
    }
    Ok(path)
}

/// Validate a working directory specifically for git operations.
pub fn validate_git_working_dir(raw: &str) -> Result<String, String> {
    let path = normalize_path(raw)?;
    if !path_under_allowlist(&path, HOST_PATHS_WRITE) {
        return Err(format!(
            "Git working directory not in write allowlist: {}",
            path
        ));
    }
    Ok(path)
}

// ---------------------------------------------------------------------------
// Command classification
// ---------------------------------------------------------------------------

/// Classify a shell command into a confirmation tier.
pub fn classify_command(command: &str) -> Tier {
    let lower = command.to_lowercase();

    // Tier 3 first (most dangerous).
    for pat in TIER3_PATTERNS {
        if lower.contains(pat) {
            return Tier::Destructive;
        }
    }

    // Tier 2.
    for pat in TIER2_PATTERNS {
        if lower.contains(pat) {
            return Tier::Confirm;
        }
    }

    Tier::Open
}

/// Classify a git argument list.
pub fn classify_git_args(args: &[String]) -> Tier {
    let joined = args.join(" ").to_lowercase();
    for pat in GIT_TIER2_PATTERNS {
        if joined.contains(pat) {
            return Tier::Confirm;
        }
    }
    Tier::Open
}

/// Validate a systemctl unit name against the whitelist.
pub fn validate_service_unit(unit: &str) -> Result<(), String> {
    let unit = unit.trim();
    if unit.is_empty() {
        return Err("Service unit name cannot be empty".into());
    }
    // Reject shell metacharacters in unit name.
    if unit.chars().any(|c| {
        matches!(
            c,
            ';' | '|'
                | '&'
                | '`'
                | '$'
                | '('
                | ')'
                | '{'
                | '}'
                | '<'
                | '>'
                | '\''
                | '"'
                | '\\'
                | ' '
        )
    }) {
        return Err(format!("Invalid characters in unit name: {}", unit));
    }
    // Strip .service suffix for matching.
    let base = unit.strip_suffix(".service").unwrap_or(unit);

    if SERVICE_WHITELIST.contains(&base) {
        return Ok(());
    }
    for prefix in SERVICE_PREFIX_WHITELIST {
        if base.starts_with(prefix) {
            return Ok(());
        }
    }
    Err(format!(
        "Service '{}' not in whitelist. Allowed: {:?}, prefixes: {:?}",
        unit, SERVICE_WHITELIST, SERVICE_PREFIX_WHITELIST
    ))
}

/// Check if a file path looks like it should not be in a command.
/// This is a best-effort heuristic for commands that embed paths.
pub fn scan_command_for_path_violations(command: &str) -> Option<String> {
    let lower = command.to_lowercase();
    for blocked in NEVER_READ {
        if lower.contains(&blocked.to_lowercase()) {
            return Some(format!("Command references sensitive path: {}", blocked));
        }
    }
    // Check for writes to system directories embedded in commands.
    let write_targets = ["> /etc/", "> /boot/", "> /sys/", "> /proc/", "> /dev/"];
    for target in write_targets {
        if lower.contains(target) {
            return Some(format!("Command writes to system path: {}", target.trim()));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ---- normalize_path ----

    #[test]
    fn normalize_simple() {
        assert_eq!(normalize_path("/root/foo").unwrap(), "/root/foo");
    }

    #[test]
    fn normalize_removes_dotdot() {
        assert_eq!(normalize_path("/root/foo/../bar").unwrap(), "/root/bar");
    }

    #[test]
    fn normalize_removes_dot() {
        assert_eq!(normalize_path("/root/./foo").unwrap(), "/root/foo");
    }

    #[test]
    fn normalize_rejects_traversal_beyond_root() {
        assert!(normalize_path("/../../etc/passwd").is_err());
    }

    #[test]
    fn normalize_rejects_null() {
        assert!(normalize_path("/root/\0bad").is_err());
    }

    #[test]
    fn normalize_rejects_relative() {
        assert!(normalize_path("relative/path").is_err());
    }

    #[test]
    fn normalize_rejects_empty() {
        assert!(normalize_path("").is_err());
    }

    // ---- validate_read_path ----

    #[test]
    fn read_under_root_ok() {
        assert!(validate_read_path("/root/workflow/config.toml").is_ok());
    }

    #[test]
    fn read_var_log_ok() {
        assert!(validate_read_path("/var/log/syslog").is_ok());
    }

    #[test]
    fn read_etc_hostname_ok() {
        assert!(validate_read_path("/etc/hostname").is_ok());
    }

    #[test]
    fn read_etc_shadow_blocked() {
        assert!(validate_read_path("/etc/shadow").is_err());
    }

    #[test]
    fn read_sudoers_blocked() {
        assert!(validate_read_path("/etc/sudoers").is_err());
    }

    #[test]
    fn read_sudoers_d_blocked() {
        assert!(validate_read_path("/etc/sudoers.d/custom").is_err());
    }

    #[test]
    fn read_ssh_blocked() {
        assert!(validate_read_path("/root/.ssh/id_rsa").is_err());
    }

    #[test]
    fn read_cargo_credentials_blocked() {
        assert!(validate_read_path("/root/.cargo/credentials.toml").is_err());
    }

    #[test]
    fn read_cpc_env_blocked() {
        assert!(validate_read_path("/opt/cpc/env/cpc.env").is_err());
    }

    #[test]
    fn read_outside_allowlist() {
        assert!(validate_read_path("/usr/bin/bash").is_err());
    }

    #[test]
    fn read_traversal_escape() {
        assert!(validate_read_path("/root/../etc/shadow").is_err());
    }

    // ---- validate_write_path ----

    #[test]
    fn write_workflow_ok() {
        assert!(validate_write_path("/root/workflow/flow.json").is_ok());
    }

    #[test]
    fn write_mcpconfig_ok() {
        assert!(validate_write_path("/root/mcpconfig/config/servers.toml").is_ok());
    }

    #[test]
    fn write_mcp_prefix_ok() {
        assert!(validate_write_path("/root/mcp-host-ops/src/main.rs").is_ok());
    }

    #[test]
    fn write_opt_cpc_ok() {
        assert!(validate_write_path("/opt/cpc/scripts/deploy.sh").is_ok());
    }

    #[test]
    fn write_tmp_ok() {
        assert!(validate_write_path("/tmp/scratch.txt").is_ok());
    }

    #[test]
    fn write_etc_blocked() {
        assert!(validate_write_path("/etc/nginx/nginx.conf").is_err());
    }

    #[test]
    fn write_var_blocked() {
        assert!(validate_write_path("/var/www/html/index.html").is_err());
    }

    #[test]
    fn write_boot_blocked() {
        assert!(validate_write_path("/boot/grub/grub.cfg").is_err());
    }

    #[test]
    fn write_root_dotfiles_blocked() {
        // /root/.bashrc is not under any write-allowed prefix
        assert!(validate_write_path("/root/.bashrc").is_err());
    }

    #[test]
    fn write_traversal_escape() {
        assert!(validate_write_path("/root/workflow/../../etc/shadow").is_err());
    }

    // ---- write_needs_confirm ----

    #[test]
    fn confirm_cpc_script() {
        assert!(write_needs_confirm("/opt/cpc/scripts/rebuild.sh"));
    }

    #[test]
    fn confirm_models_toml() {
        assert!(write_needs_confirm("/root/mcpconfig/config/models.toml"));
    }

    #[test]
    fn confirm_graduated() {
        assert!(write_needs_confirm("/root/.cpc/graduated/pattern.md"));
    }

    #[test]
    fn no_confirm_workflow() {
        assert!(!write_needs_confirm("/root/workflow/flow.json"));
    }

    // ---- classify_command ----

    #[test]
    fn tier_open_normal() {
        assert_eq!(classify_command("ls -la /root"), Tier::Open);
    }

    #[test]
    fn tier_open_cargo() {
        assert_eq!(classify_command("cargo build --release"), Tier::Open);
    }

    #[test]
    fn tier2_systemctl() {
        assert_eq!(classify_command("systemctl restart nginx"), Tier::Confirm);
    }

    #[test]
    fn tier2_kill() {
        assert_eq!(classify_command("kill 1234"), Tier::Confirm);
    }

    #[test]
    fn tier2_docker_stop() {
        assert_eq!(classify_command("docker stop mycontainer"), Tier::Confirm);
    }

    #[test]
    fn tier2_chmod_7() {
        assert_eq!(classify_command("chmod 777 /tmp/file"), Tier::Confirm);
    }

    #[test]
    fn tier3_rm_rf_root() {
        assert_eq!(classify_command("rm -rf /"), Tier::Destructive);
    }

    #[test]
    fn tier3_mkfs() {
        assert_eq!(classify_command("mkfs.ext4 /dev/sda1"), Tier::Destructive);
    }

    #[test]
    fn tier3_dd_dev() {
        assert_eq!(
            classify_command("dd if=/dev/zero of=/dev/sda"),
            Tier::Destructive
        );
    }

    #[test]
    fn tier3_useradd_root_uid() {
        assert_eq!(classify_command("useradd -u 0 backdoor"), Tier::Destructive);
    }

    #[test]
    fn tier3_etc_shadow_in_command() {
        assert_eq!(
            classify_command("cat /etc/shadow | grep root"),
            Tier::Destructive
        );
    }

    #[test]
    fn tier3_via_cd_indirection() {
        // "cd /etc && rm -rf /" should still be caught
        assert_eq!(classify_command("cd /etc && rm -rf /"), Tier::Destructive);
    }

    #[test]
    fn tier2_apt_install() {
        assert_eq!(classify_command("apt-get install -y curl"), Tier::Confirm);
    }

    // ---- classify_git_args ----

    #[test]
    fn git_open_push() {
        let args: Vec<String> = vec!["push".into(), "origin".into(), "main".into()];
        assert_eq!(classify_git_args(&args), Tier::Open);
    }

    #[test]
    fn git_tier2_force_push() {
        let args: Vec<String> = vec!["push".into(), "--force".into(), "origin".into()];
        assert_eq!(classify_git_args(&args), Tier::Confirm);
    }

    #[test]
    fn git_tier2_reset_hard() {
        let args: Vec<String> = vec!["reset".into(), "--hard".into(), "HEAD~1".into()];
        assert_eq!(classify_git_args(&args), Tier::Confirm);
    }

    #[test]
    fn git_tier2_branch_delete() {
        let args: Vec<String> = vec!["branch".into(), "-D".into(), "feature".into()];
        assert_eq!(classify_git_args(&args), Tier::Confirm);
    }

    // ---- validate_service_unit ----

    #[test]
    fn service_docker_ok() {
        assert!(validate_service_unit("docker").is_ok());
    }

    #[test]
    fn service_docker_with_suffix_ok() {
        assert!(validate_service_unit("docker.service").is_ok());
    }

    #[test]
    fn service_aiwander_prefix_ok() {
        assert!(validate_service_unit("aiwander-node-ui").is_ok());
    }

    #[test]
    fn service_nginx_ok() {
        assert!(validate_service_unit("nginx").is_ok());
    }

    #[test]
    fn service_random_rejected() {
        assert!(validate_service_unit("mysqld").is_err());
    }

    #[test]
    fn service_injection_rejected() {
        assert!(validate_service_unit("docker; rm -rf /").is_err());
    }

    // ---- scan_command_for_path_violations ----

    #[test]
    fn scan_clean_command() {
        assert!(scan_command_for_path_violations("ls /root").is_none());
    }

    #[test]
    fn scan_shadow_ref() {
        assert!(scan_command_for_path_violations("cat /etc/shadow").is_some());
    }

    #[test]
    fn scan_write_to_etc() {
        assert!(scan_command_for_path_violations("echo bad > /etc/hosts").is_some());
    }
}
