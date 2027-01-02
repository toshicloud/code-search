//! Environment defaults for sidecar startup and shared daemon discovery.

use std::path::{Path, PathBuf};

use crate::{ClientConfig, SpawnLimits, default_user_socket_path};

/// Default idle timeout in seconds before the search server sidecar exits and releases its RAM.
pub const DEFAULT_SIDECAR_IDLE_SECS: u64 = 600;
pub const IDLE_TTL_ENV: &str = "TOSHI_CODE_SEARCH_IDLE_TTL_SECS";
/// Default number of warm workspace indexes retained in the server's LRU pool.
pub const DEFAULT_POOL_CAPACITY: usize = 8;
pub const MIN_POOL_CAPACITY: usize = 1;
pub const MAX_POOL_CAPACITY: usize = 16;
pub const POOL_CAPACITY_ENV: &str = "TOSHI_CODE_SEARCH_POOL_CAPACITY";
/// Default byte ceiling for a background prewarm walk (`256 MiB`, clamped `1 MiB..=512 MiB`).
pub const DEFAULT_PREWARM_MAX_BYTES: usize = 256 * 1024 * 1024;
pub const MIN_PREWARM_MAX_BYTES: usize = 1024 * 1024;
pub const MAX_PREWARM_MAX_BYTES: usize = 512 * 1024 * 1024;
pub const PREWARM_MAX_BYTES_ENV: &str = "TOSHI_CODE_SEARCH_PREWARM_MAX_BYTES";
pub const PREWARM_ENV: &str = "TOSHI_CODE_SEARCH_PREWARM";
pub const SHARED_DAEMON_ENV: &str = "TOSHI_CODE_SEARCH_SHARED_DAEMON";
pub const SHARED_SOCKET_SUBDIR: &str = "toshi-index";

pub fn sidecar_idle_secs_for(raw: Option<&str>) -> u64 {
    match raw.map(str::trim).and_then(|s| s.parse::<u64>().ok()) {
        Some(0) | None => DEFAULT_SIDECAR_IDLE_SECS,
        Some(secs) => secs,
    }
}

pub fn pool_capacity_for(raw: Option<&str>) -> usize {
    match raw.map(str::trim).and_then(|s| s.parse::<usize>().ok()) {
        Some(0) | None => DEFAULT_POOL_CAPACITY,
        Some(cap) => cap.clamp(MIN_POOL_CAPACITY, MAX_POOL_CAPACITY),
    }
}

pub fn prewarm_max_bytes_for(raw: Option<&str>) -> usize {
    match raw.map(str::trim).and_then(|s| s.parse::<usize>().ok()) {
        Some(0) | None => DEFAULT_PREWARM_MAX_BYTES,
        Some(bytes) => bytes.clamp(MIN_PREWARM_MAX_BYTES, MAX_PREWARM_MAX_BYTES),
    }
}

pub fn spawn_limits_for(
    pool_capacity_raw: Option<&str>,
    prewarm_max_bytes_raw: Option<&str>,
) -> SpawnLimits {
    SpawnLimits::default()
        .with_pool_capacity(pool_capacity_for(pool_capacity_raw))
        .with_prewarm_max_bytes(prewarm_max_bytes_for(prewarm_max_bytes_raw))
}

pub fn spawn_limits_from_env() -> SpawnLimits {
    spawn_limits_for(
        std::env::var(POOL_CAPACITY_ENV).ok().as_deref(),
        std::env::var(PREWARM_MAX_BYTES_ENV).ok().as_deref(),
    )
}

fn flag_enabled_default_true(raw: Option<&str>) -> bool {
    !raw.is_some_and(|s| {
        ["0", "false", "no", "off"]
            .iter()
            .any(|v| s.trim().eq_ignore_ascii_case(v))
    })
}

pub fn prewarm_enabled_for(raw: Option<&str>) -> bool {
    flag_enabled_default_true(raw)
}

pub fn prewarm_enabled_from_env() -> bool {
    prewarm_enabled_for(std::env::var(PREWARM_ENV).ok().as_deref())
}

pub fn shared_daemon_enabled_for(raw: Option<&str>) -> bool {
    flag_enabled_default_true(raw)
}

pub fn shared_socket_path_for(
    enabled_raw: Option<&str>,
    xdg_runtime_dir: Option<&Path>,
) -> Option<PathBuf> {
    if !shared_daemon_enabled_for(enabled_raw) {
        return None;
    }
    default_user_socket_path(xdg_runtime_dir, SHARED_SOCKET_SUBDIR)
}

pub fn shared_socket_path_from_env() -> Option<PathBuf> {
    let enabled = std::env::var(SHARED_DAEMON_ENV).ok();
    let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    shared_socket_path_for(enabled.as_deref(), xdg_runtime_dir.as_deref())
}

impl ClientConfig {
    /// Use the sidecar idle timeout from the environment, defaulting to 600 seconds.
    pub fn from_env(
        binary_label: impl Into<String>,
        missing_binary_hint: impl Into<String>,
    ) -> Self {
        Self::from_env_value(
            binary_label,
            missing_binary_hint,
            std::env::var(IDLE_TTL_ENV).ok().as_deref(),
        )
    }

    /// Apply the sidecar defaults without accessing the process environment.
    pub fn from_env_value(
        binary_label: impl Into<String>,
        missing_binary_hint: impl Into<String>,
        idle_ttl_raw: Option<&str>,
    ) -> Self {
        Self {
            binary_label: binary_label.into(),
            missing_binary_hint: missing_binary_hint.into(),
            idle_secs: sidecar_idle_secs_for(idle_ttl_raw),
            ..Self::default()
        }
    }
}

impl SpawnLimits {
    /// Read and clamp both sidecar memory limits.
    pub fn from_env() -> Self {
        spawn_limits_from_env()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_config_for(raw: Option<&str>) -> ClientConfig {
        ClientConfig::from_env_value("search", "search not found", raw)
    }

    #[test]
    fn sidecar_idle_secs_defaults_to_600_and_honors_env_override() {
        assert_eq!(client_config_for(None).idle_secs, 600);
        assert_eq!(client_config_for(Some("")).idle_secs, 600);
        assert_eq!(client_config_for(Some("invalid")).idle_secs, 600);
        assert_eq!(client_config_for(Some("0")).idle_secs, 600);
        assert_eq!(client_config_for(Some(" 0 ")).idle_secs, 600);
        assert_eq!(client_config_for(Some("2")).idle_secs, 2);
        assert_eq!(client_config_for(Some("60")).idle_secs, 60);
    }

    #[test]
    fn pool_capacity_defaults_to_8_honors_env_override_and_clamps_range() {
        for fallback in [
            None,
            Some(""),
            Some(" "),
            Some("invalid"),
            Some("-1"),
            Some("0"),
            Some(" 0 "),
        ] {
            assert_eq!(pool_capacity_for(fallback), 8, "{fallback:?}");
            assert_eq!(
                spawn_limits_for(fallback, None).pool_capacity,
                Some(8),
                "{fallback:?}"
            );
            assert_eq!(
                prewarm_max_bytes_for(fallback),
                DEFAULT_PREWARM_MAX_BYTES,
                "{fallback:?}"
            );
            assert_eq!(
                spawn_limits_for(None, fallback).prewarm_max_bytes,
                Some(DEFAULT_PREWARM_MAX_BYTES),
                "{fallback:?}"
            );
        }
        assert_eq!(pool_capacity_for(Some("1")), 1);
        assert_eq!(pool_capacity_for(Some("4")), 4);
        assert_eq!(pool_capacity_for(Some(" 12 ")), 12);
        assert_eq!(pool_capacity_for(Some("16")), 16);
        assert_eq!(pool_capacity_for(Some("17")), 16);
        assert_eq!(pool_capacity_for(Some("999")), 16);
        assert_eq!(spawn_limits_for(Some("999"), None).pool_capacity, Some(16));
        assert_eq!(prewarm_max_bytes_for(Some("1")), MIN_PREWARM_MAX_BYTES);
        assert_eq!(prewarm_max_bytes_for(Some("134217728")), 134_217_728);
        assert_eq!(
            prewarm_max_bytes_for(Some("9999999999")),
            MAX_PREWARM_MAX_BYTES
        );
        assert_eq!(
            spawn_limits_for(None, Some("9999999999")).prewarm_max_bytes,
            Some(MAX_PREWARM_MAX_BYTES)
        );
    }

    #[test]
    fn prewarm_defaults_on_and_honors_opt_out() {
        assert!(prewarm_enabled_for(None));
        assert!(prewarm_enabled_for(Some("1")));
        assert!(prewarm_enabled_for(Some("true")));
        for off in ["0", "false", "FALSE", "no", "off", " off "] {
            assert!(!prewarm_enabled_for(Some(off)), "{off}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn shared_socket_path_defaults_on_honors_opt_out_and_validates_xdg_runtime_dir() {
        let runtime_dir = Path::new("/runtime");
        let expected = PathBuf::from("/runtime/toshi-index/v1.sock");

        for enabled in [
            None,
            Some(""),
            Some("1"),
            Some("true"),
            Some("yes"),
            Some("on"),
        ] {
            assert!(shared_daemon_enabled_for(enabled), "{enabled:?}");
            assert_eq!(
                shared_socket_path_for(enabled, Some(runtime_dir)),
                Some(expected.clone()),
                "{enabled:?}"
            );
        }

        for off in ["0", "false", "FALSE", "no", "NO", "off", " off "] {
            assert!(!shared_daemon_enabled_for(Some(off)), "{off}");
            assert_eq!(
                shared_socket_path_for(Some(off), Some(runtime_dir)),
                None,
                "{off}"
            );
        }

        assert_eq!(shared_socket_path_for(None, None), None);
        for invalid in [
            Path::new(""),
            Path::new("runtime"),
            Path::new("/runtime/../other"),
        ] {
            assert_eq!(
                shared_socket_path_for(None, Some(invalid)),
                None,
                "{invalid:?}"
            );
        }

        let overlong = PathBuf::from(format!("/{}", "a".repeat(90)));
        assert_eq!(shared_socket_path_for(None, Some(&overlong)), None);
    }
}
