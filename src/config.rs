use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use http::HeaderValue;
use serde::Deserialize;

use crate::schedule::{default_min_owner_reserve, Mode};

const MAX_BODY_LIMIT: usize = 64 * 1024 * 1024;
/// Upper bound for every duration setting; larger values would overflow clock arithmetic.
const MAX_SECS: u64 = 365 * 24 * 60 * 60;

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: Vec<SocketAddr>,
    pub upstream_addr: SocketAddr,
    pub upstream_authority: HeaderValue,
    pub idle_hold: Duration,
    pub lend_after: Duration,
    pub guest_queue_limit: usize,
    pub owner_queue_limit: usize,
    pub parallelism: usize,
    /// Owner slots held back from guest borrowing in `fair` mode.
    pub min_owner_reserve: usize,
    pub mode: Mode,
    pub max_connections: usize,
    /// The most connections one remote peer may hold at once.
    pub max_connections_per_peer: usize,
    /// Refuse peers that are neither loopback nor a Tailscale address.
    pub tailnet_only: bool,
    pub body_limit: usize,
    pub upstream_connect_timeout: Duration,
    pub upstream_headers_timeout: Duration,
    pub upstream_idle_timeout: Duration,
    pub upstream_total_timeout: Duration,
    pub drain: Duration,
    pub client_stall: Duration,
    /// The most tokens a guest's generation may produce; 0 leaves it unbounded.
    pub guest_max_output_tokens: u64,
    pub owner_logins: Vec<String>,
    pub owner_node_names: Vec<String>,
    pub guest_node_names: Vec<String>,
    pub tailscale_socket: String,
    /// The inference server's own API key. When set, every proxied request
    /// is sent with `Authorization: Bearer <this>` and any client-supplied
    /// credential is discarded, so guests never need (or can present) it.
    /// `PRIORITY_GATEWAY_UPSTREAM_API_KEY` overrides the file value at load.
    pub upstream_api_key: Option<String>,
    /// Guest API tokens: `(name, token)`. When non-empty, a non-owner peer
    /// must present one as `Authorization: Bearer <token>` (or `x-api-key`)
    /// or every proxied route answers 401. Empty keeps the historical
    /// behaviour: Tailscale identity alone classifies guests.
    pub guest_tokens: Vec<(String, String)>,
    /// Settings that were adjusted at load time, to log once logging is up.
    pub warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct FileConfig {
    listen: Vec<String>,
    upstream: String,
    #[serde(default = "default_idle_hold_secs")]
    idle_hold_secs: u64,
    #[serde(default = "default_lend_after_secs")]
    lend_after_secs: u64,
    #[serde(default = "default_guest_queue_limit")]
    guest_queue_limit: usize,
    #[serde(default = "default_owner_queue_limit")]
    owner_queue_limit: usize,
    #[serde(default = "default_parallelism")]
    parallelism: usize,
    #[serde(default)]
    min_owner_reserve: Option<usize>,
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default = "default_max_connections")]
    max_connections: usize,
    #[serde(default = "default_max_connections_per_peer")]
    max_connections_per_peer: usize,
    #[serde(default = "default_true")]
    tailnet_only: bool,
    #[serde(default = "default_body_limit")]
    body_limit_bytes: usize,
    #[serde(default = "default_connect_timeout")]
    upstream_connect_timeout_secs: u64,
    #[serde(default = "default_headers_timeout")]
    upstream_headers_timeout_secs: u64,
    #[serde(default = "default_idle_timeout")]
    upstream_idle_timeout_secs: u64,
    #[serde(default = "default_total_timeout")]
    upstream_total_timeout_secs: u64,
    #[serde(default = "default_drain_secs")]
    drain_secs: u64,
    #[serde(default = "default_client_stall_secs")]
    client_stall_secs: u64,
    #[serde(default = "default_guest_max_output_tokens")]
    guest_max_output_tokens: u64,
    #[serde(default)]
    owner_logins: Vec<String>,
    #[serde(default)]
    owner_node_names: Vec<String>,
    #[serde(default)]
    guest_node_names: Vec<String>,
    #[serde(default = "default_tailscale_socket")]
    tailscale_socket: String,
    #[serde(default)]
    upstream_api_key: Option<String>,
    #[serde(default)]
    guest_tokens: Vec<GuestToken>,
}

#[derive(Debug, Deserialize)]
struct GuestToken {
    name: String,
    token: String,
}

fn default_idle_hold_secs() -> u64 {
    45
}
fn default_lend_after_secs() -> u64 {
    5
}
fn default_guest_queue_limit() -> usize {
    4
}
fn default_owner_queue_limit() -> usize {
    16
}
fn default_parallelism() -> usize {
    1
}
fn default_mode() -> String {
    Mode::Priority.as_str().to_string()
}
fn default_max_connections() -> usize {
    64
}
/// A tailnet node connects from an IPv4 and an IPv6 address, counted apart, so
/// two of these plus spare connections must fit in `max_connections`.
fn default_max_connections_per_peer() -> usize {
    24
}
fn default_true() -> bool {
    true
}
fn default_body_limit() -> usize {
    32 * 1024 * 1024
}
fn default_connect_timeout() -> u64 {
    5
}
fn default_headers_timeout() -> u64 {
    30 * 60
}
fn default_idle_timeout() -> u64 {
    30 * 60
}
fn default_total_timeout() -> u64 {
    2 * 60 * 60
}
fn default_drain_secs() -> u64 {
    180
}
/// How long a response may wait on a client that accepts no bytes before the
/// connection is cut and its slot released.
fn default_client_stall_secs() -> u64 {
    60
}
/// Well past any answer a guest has asked for, and short enough that a reply
/// the model never ends gives the slot back within a couple of minutes.
fn default_guest_max_output_tokens() -> u64 {
    65_536
}
fn default_tailscale_socket() -> String {
    "/run/tailscale/tailscaled.sock".to_string()
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let text = fs::read_to_string(path.as_ref())
            .map_err(|err| format!("read {}: {err}", path.as_ref().display()))?;
        let file: FileConfig = toml::from_str(&text).map_err(|err| format!("parse: {err}"))?;
        let mut config = Self::from_file(file)?;
        // The upstream key is a secret; prefer the environment so it need
        // not live in the config file at all.
        if let Ok(value) = std::env::var("PRIORITY_GATEWAY_UPSTREAM_API_KEY") {
            if !value.trim().is_empty() {
                config.upstream_api_key = Some(value);
            }
        }
        Ok(config)
    }

    fn from_file(file: FileConfig) -> Result<Self, String> {
        if file.listen.is_empty() {
            return Err("listen must contain at least one address".into());
        }
        let mut listen = Vec::with_capacity(file.listen.len());
        for raw in &file.listen {
            let addr: SocketAddr = raw.parse().map_err(|err| format!("listen {raw}: {err}"))?;
            if listen.contains(&addr) {
                return Err(format!("listen address {addr} is repeated"));
            }
            listen.push(addr);
        }

        let upstream = parse_upstream(&file.upstream)?;
        if listen.iter().any(|addr| addr.port() == upstream.port()) {
            return Err("upstream port must not be one of the listen ports".into());
        }
        if !upstream.ip().is_loopback() {
            return Err("upstream host must be a loopback address".into());
        }

        if file.guest_queue_limit == 0 || file.owner_queue_limit == 0 {
            return Err("queue limits must be at least 1".into());
        }
        if file.parallelism < 1 {
            return Err("parallelism must be at least 1".into());
        }
        let mode = Mode::parse(&file.mode)
            .ok_or_else(|| format!("mode {:?} is not \"priority\" or \"fair\"", file.mode))?;
        let mut warnings = Vec::new();
        let mode = if mode == Mode::Fair && file.parallelism < 2 {
            // Refusing to start would take the model offline for everyone; one
            // slot cannot be split, so serve in priority mode instead.
            warnings.push(
                "mode \"fair\" needs parallelism of at least 2; running in priority mode"
                    .to_string(),
            );
            Mode::Priority
        } else {
            mode
        };
        let owner_share = file.parallelism - file.parallelism / 2;
        let max_reserve = if file.parallelism >= 2 { owner_share } else { 0 };
        let min_owner_reserve = match file.min_owner_reserve {
            None => default_min_owner_reserve(file.parallelism),
            Some(requested) if requested > max_reserve => {
                warnings.push(format!(
                    "min_owner_reserve ({requested}) exceeds owner fair share ({max_reserve}); clamping to {max_reserve}"
                ));
                max_reserve
            }
            Some(requested) => requested,
        };
        for (name, secs) in [
            ("idle_hold_secs", file.idle_hold_secs),
            ("lend_after_secs", file.lend_after_secs),
            (
                "upstream_connect_timeout_secs",
                file.upstream_connect_timeout_secs,
            ),
            (
                "upstream_headers_timeout_secs",
                file.upstream_headers_timeout_secs,
            ),
            (
                "upstream_idle_timeout_secs",
                file.upstream_idle_timeout_secs,
            ),
            (
                "upstream_total_timeout_secs",
                file.upstream_total_timeout_secs,
            ),
            ("drain_secs", file.drain_secs),
            ("client_stall_secs", file.client_stall_secs),
        ] {
            if secs > MAX_SECS {
                return Err(format!("{name} must be at most {MAX_SECS} (one year)"));
            }
        }
        if file.max_connections < file.guest_queue_limit + file.owner_queue_limit + 8 {
            return Err(
                "max_connections is smaller than the queue limits plus spare connections".into(),
            );
        }
        if file.max_connections_per_peer < file.guest_queue_limit + 2
            || 2 * file.max_connections_per_peer + 8 > file.max_connections
        {
            return Err(
                "max_connections_per_peer must be at least guest_queue_limit + 2, and twice it plus 8 at most max_connections (one node has an IPv4 and an IPv6 address)"
                    .into(),
            );
        }
        if file.body_limit_bytes < 1024 || file.body_limit_bytes > MAX_BODY_LIMIT {
            return Err(format!(
                "body_limit_bytes must be between 1024 and {MAX_BODY_LIMIT}"
            ));
        }
        if file.upstream_connect_timeout_secs == 0
            || file.upstream_headers_timeout_secs == 0
            || file.upstream_idle_timeout_secs == 0
            || file.upstream_total_timeout_secs == 0
            || file.client_stall_secs == 0
        {
            return Err("upstream timeouts must be at least 1 second".into());
        }
        if file.upstream_total_timeout_secs < file.upstream_headers_timeout_secs {
            return Err("upstream total timeout is shorter than the headers timeout".into());
        }
        if file.tailscale_socket.is_empty() || file.tailscale_socket.contains('\0') {
            return Err("tailscale_socket is empty".into());
        }
        for login in &file.owner_logins {
            if login.is_empty() || login.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(format!(
                    "owner login {login:?} is empty or contains whitespace"
                ));
            }
        }
        for name in file
            .owner_node_names
            .iter()
            .chain(file.guest_node_names.iter())
        {
            if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(format!(
                    "node name {name:?} is empty or contains whitespace"
                ));
            }
        }

        if let Some(key) = &file.upstream_api_key {
            if key.trim().is_empty() || key.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err("upstream_api_key is empty or contains whitespace".into());
            }
        }
        let mut seen_tokens: Vec<&str> = Vec::with_capacity(file.guest_tokens.len());
        let mut guest_tokens = Vec::with_capacity(file.guest_tokens.len());
        for entry in &file.guest_tokens {
            if entry.name.is_empty() || entry.name.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(format!(
                    "guest token name {:?} is empty or contains whitespace",
                    entry.name
                ));
            }
            if entry.token.len() < 16 || entry.token.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(format!(
                    "guest token {:?} must be at least 16 characters with no whitespace",
                    entry.name
                ));
            }
            if seen_tokens.contains(&entry.token.as_str()) {
                return Err("guest token values must be unique".into());
            }
            seen_tokens.push(&entry.token);
            guest_tokens.push((entry.name.clone(), entry.token.clone()));
        }

        let authority = HeaderValue::from_str(&upstream.to_string())
            .map_err(|err| format!("upstream authority: {err}"))?;

        Ok(Config {
            listen,
            upstream_addr: upstream,
            upstream_authority: authority,
            idle_hold: Duration::from_secs(file.idle_hold_secs),
            lend_after: Duration::from_secs(file.lend_after_secs),
            guest_queue_limit: file.guest_queue_limit,
            owner_queue_limit: file.owner_queue_limit,
            parallelism: file.parallelism,
            min_owner_reserve,
            mode,
            max_connections: file.max_connections,
            max_connections_per_peer: file.max_connections_per_peer,
            tailnet_only: file.tailnet_only,
            body_limit: file.body_limit_bytes,
            upstream_connect_timeout: Duration::from_secs(file.upstream_connect_timeout_secs),
            upstream_headers_timeout: Duration::from_secs(file.upstream_headers_timeout_secs),
            upstream_idle_timeout: Duration::from_secs(file.upstream_idle_timeout_secs),
            upstream_total_timeout: Duration::from_secs(file.upstream_total_timeout_secs),
            drain: Duration::from_secs(file.drain_secs),
            client_stall: Duration::from_secs(file.client_stall_secs),
            guest_max_output_tokens: file.guest_max_output_tokens,
            owner_logins: file.owner_logins,
            owner_node_names: file.owner_node_names,
            guest_node_names: file.guest_node_names,
            tailscale_socket: file.tailscale_socket,
            upstream_api_key: file.upstream_api_key,
            guest_tokens,
            warnings,
        })
    }
}

fn parse_upstream(raw: &str) -> Result<SocketAddr, String> {
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| "upstream must be http://<loopback-ip>:<port>".to_string())?;
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return Err(
            "upstream must be http://<loopback-ip>:<port> with no path, query, or userinfo".into(),
        );
    }
    let addr: SocketAddr = rest
        .parse()
        .map_err(|_| "upstream host must be a literal ip:port, not a hostname".to_string())?;
    if addr.port() == 0 {
        return Err("upstream port is 0".into());
    }
    let _: IpAddr = addr.ip();
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> FileConfig {
        FileConfig {
            listen: vec!["127.0.0.1:8081".into(), "[::1]:8081".into()],
            upstream: "http://127.0.0.1:18081".into(),
            idle_hold_secs: 45,
            lend_after_secs: 5,
            guest_queue_limit: 4,
            owner_queue_limit: 16,
            parallelism: 1,
            min_owner_reserve: None,
            mode: "priority".into(),
            max_connections: 64,
            max_connections_per_peer: 24,
            tailnet_only: true,
            body_limit_bytes: 32 * 1024 * 1024,
            upstream_connect_timeout_secs: 5,
            upstream_headers_timeout_secs: 1800,
            upstream_idle_timeout_secs: 1800,
            upstream_total_timeout_secs: 7200,
            drain_secs: 180,
            client_stall_secs: 60,
            guest_max_output_tokens: 65_536,
            owner_logins: vec!["alice@github".into()],
            owner_node_names: vec![],
            guest_node_names: vec![],
            tailscale_socket: "/run/tailscale/tailscaled.sock".into(),
            upstream_api_key: None,
            guest_tokens: vec![],
        }
    }

    #[test]
    fn one_peer_cannot_hold_the_remote_pool_from_two_addresses() {
        let mut file = base();
        file.max_connections_per_peer = 32;
        assert!(Config::from_file(file).is_err());
        let mut file = base();
        file.max_connections_per_peer = 28;
        assert!(Config::from_file(file).is_ok());
    }

    #[test]
    fn accepts_loopback_upstream() {
        let config = Config::from_file(base()).unwrap();
        assert_eq!(config.upstream_addr.port(), 18081);
        assert_eq!(config.idle_hold, Duration::from_secs(45));
    }

    #[test]
    fn rejects_non_loopback_upstream() {
        let mut file = base();
        file.upstream = "http://100.98.0.1:18081".into();
        assert!(Config::from_file(file).is_err());
    }

    #[test]
    fn rejects_hostname_and_https() {
        let mut host = base();
        host.upstream = "http://localhost:18081".into();
        assert!(Config::from_file(host).is_err());
        let mut https = base();
        https.upstream = "https://127.0.0.1:18081".into();
        assert!(Config::from_file(https).is_err());
    }

    #[test]
    fn rejects_proxy_loop() {
        let mut file = base();
        file.upstream = "http://127.0.0.1:8081".into();
        assert!(Config::from_file(file).is_err());
    }

    #[test]
    fn mode_defaults_to_priority_and_accepts_fair_with_two_slots() {
        assert_eq!(Config::from_file(base()).unwrap().mode, Mode::Priority);
        let mut file = base();
        file.parallelism = 2;
        file.mode = "fair".into();
        assert_eq!(Config::from_file(file).unwrap().mode, Mode::Fair);
    }

    #[test]
    fn fair_with_one_slot_falls_back_to_priority_and_unknown_modes_are_refused() {
        let mut one = base();
        one.mode = "fair".into();
        let config = Config::from_file(one).unwrap();
        assert_eq!(config.mode, Mode::Priority);
        assert_eq!(config.warnings.len(), 1);
        let mut unknown = base();
        unknown.parallelism = 2;
        unknown.mode = "Fair".into();
        assert!(Config::from_file(unknown).is_err());
    }

    #[test]
    fn mode_parses_from_toml() {
        let text = r#"
            listen = ["127.0.0.1:8081"]
            upstream = "http://127.0.0.1:18081"
            parallelism = 2
            mode = "fair"
        "#;
        let file: FileConfig = toml::from_str(text).unwrap();
        let config = Config::from_file(file).unwrap();
        assert_eq!(config.mode, Mode::Fair);
        assert_eq!(config.lend_after, Duration::from_secs(5));
    }

    #[test]
    fn rejects_durations_that_would_overflow_the_clock() {
        let mut file = base();
        file.lend_after_secs = i64::MAX as u64;
        assert!(Config::from_file(file).is_err());
        let mut file = base();
        file.idle_hold_secs = MAX_SECS;
        assert!(Config::from_file(file).is_ok());
    }

    #[test]
    fn rejects_zero_parallelism() {
        let mut file = base();
        file.parallelism = 0;
        assert!(Config::from_file(file).is_err());
    }

    #[test]
    fn min_owner_reserve_defaults_by_parallelism() {
        let one = Config::from_file(base()).unwrap();
        assert_eq!(one.min_owner_reserve, 0);
        assert!(one.warnings.is_empty());

        let mut two = base();
        two.parallelism = 2;
        let two = Config::from_file(two).unwrap();
        assert_eq!(two.min_owner_reserve, 1);
        assert!(two.warnings.is_empty());

        let mut eight = base();
        eight.parallelism = 8;
        let eight = Config::from_file(eight).unwrap();
        assert_eq!(eight.min_owner_reserve, 1);
        assert!(eight.warnings.is_empty());
    }

    #[test]
    fn min_owner_reserve_parses_from_toml_and_is_optional() {
        let omitted = r#"
            listen = ["127.0.0.1:8081"]
            upstream = "http://127.0.0.1:18081"
            parallelism = 8
            mode = "fair"
        "#;
        let cfg = Config::from_file(toml::from_str(omitted).unwrap()).unwrap();
        assert_eq!(cfg.min_owner_reserve, 1);
        assert!(cfg.warnings.is_empty());

        let explicit_zero = r#"
            listen = ["127.0.0.1:8081"]
            upstream = "http://127.0.0.1:18081"
            parallelism = 8
            mode = "fair"
            min_owner_reserve = 0
        "#;
        let cfg = Config::from_file(toml::from_str(explicit_zero).unwrap()).unwrap();
        assert_eq!(cfg.min_owner_reserve, 0);
        assert!(cfg.warnings.is_empty());

        let explicit_two = r#"
            listen = ["127.0.0.1:8081"]
            upstream = "http://127.0.0.1:18081"
            parallelism = 8
            mode = "fair"
            min_owner_reserve = 2
        "#;
        let cfg = Config::from_file(toml::from_str(explicit_two).unwrap()).unwrap();
        assert_eq!(cfg.min_owner_reserve, 2);
        assert!(cfg.warnings.is_empty());
    }

    #[test]
    fn min_owner_reserve_clamps_above_owner_fair_share_with_warning() {
        let mut eight = base();
        eight.parallelism = 8;
        eight.min_owner_reserve = Some(5);
        let cfg = Config::from_file(eight).unwrap();
        assert_eq!(cfg.min_owner_reserve, 4);
        assert_eq!(cfg.warnings.len(), 1);

        let mut one = base();
        one.parallelism = 1;
        one.min_owner_reserve = Some(2);
        let cfg = Config::from_file(one).unwrap();
        assert_eq!(cfg.min_owner_reserve, 0);
        assert_eq!(cfg.warnings.len(), 1);
    }

    #[test]
    fn guest_tokens_and_upstream_api_key_parse_from_toml() {
        let text = r#"
            listen = ["127.0.0.1:8081"]
            upstream = "http://127.0.0.1:18081"
            upstream_api_key = "upstream-secret"
            [[guest_tokens]]
            name = "guest-one"
            token = "guest-one-token-1234"
            [[guest_tokens]]
            name = "guest-two"
            token = "guest-two-token-5678"
        "#;
        let cfg = Config::from_file(toml::from_str(text).unwrap()).unwrap();
        assert_eq!(cfg.upstream_api_key.as_deref(), Some("upstream-secret"));
        assert_eq!(
            cfg.guest_tokens,
            vec![
                (
                    "guest-one".to_string(),
                    "guest-one-token-1234".to_string()
                ),
                (
                    "guest-two".to_string(),
                    "guest-two-token-5678".to_string()
                ),
            ]
        );
    }

    #[test]
    fn rejects_short_duplicate_and_blank_guest_tokens() {
        let mut short = base();
        short.guest_tokens = vec![GuestToken {
            name: "g".into(),
            token: "too-short".into(),
        }];
        assert!(Config::from_file(short).is_err());

        let mut dup = base();
        dup.guest_tokens = vec![
            GuestToken {
                name: "a".into(),
                token: "shared-token-value".into(),
            },
            GuestToken {
                name: "b".into(),
                token: "shared-token-value".into(),
            },
        ];
        assert!(Config::from_file(dup).is_err());

        let mut blank_key = base();
        blank_key.upstream_api_key = Some("  ".into());
        assert!(Config::from_file(blank_key).is_err());
    }
}
