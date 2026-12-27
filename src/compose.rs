//! The opt-in compose mode (Linux only): the agent runs in an outer bubblewrap box, and its shell
//! commands run one level further in, in the sandbox that Claude Code builds itself. `THREAT_MODEL.md`
//! section 5 says what that gives and what it gives up.
//!
//! So far this module decides whether a session may ask for that mode, and generates the settings
//! that turn the vendor's sandbox on. No session can start in it yet.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::{AuthMode, Config, SandboxMode};
use crate::error::{Result, TaintLockError};
use crate::hook_guard::HookLaunch;
use crate::hook_policy::HookVendor;
use crate::sandbox::{expand_path, resolve_canonical_path, resolved_deny_read};

/// Paths under the home directory that hold credentials or an agent's own state. The shell never
/// sees them, and no policy entry can bind one of them into the box for it.
pub const COMPOSE_SENSITIVE_HOME: [&str; 17] = [
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".netrc",
    ".git-credentials",
    ".config/gh",
    ".config/gcloud",
    ".azure",
    ".docker/config.json",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".claude",
    ".claude.json",
    ".codex",
];

/// Ports on the loopback of the box. It has a network namespace of its own, so they cannot collide
/// with the host, and they lie below the range the kernel hands out by itself. Being fixed, they can
/// stand in settings that are pinned by digest.
pub const BOX_AGENT_PORT: u16 = 28771;
pub const BOX_SHELL_PORT: u16 = 28772;
pub const BOX_SOCKS_PORT: u16 = 28773;

pub(crate) const NOTICE: &str =
    "taintlock notice: compose mode: the agent's shell runs inside Claude Code's sandbox and \
     reaches the network only through TaintLock's shell door; see THREAT_MODEL.md section 5";
pub(crate) const DENY_NOTICE: &str =
    "taintlock notice: compose mode: the agent's shell runs inside Claude Code's sandbox and \
     reaches the network only through TaintLock's shell door; see THREAT_MODEL.md section 5; \
     shell_network_write: deny closes that door from the first call on";

/// A refusal before the command started.
pub(crate) fn refuse(why: impl std::fmt::Display) -> TaintLockError {
    TaintLockError::Sandbox(format!("compose mode: {why}; the command was not started"))
}

/// What a caller can choose about a session in compose mode.
#[derive(Debug, Clone, Default)]
pub struct ComposeOptions {}

/// The mode of a session, from the command line and the policy. `None` is the default mode.
pub fn requested(flag: Option<SandboxMode>, policy: SandboxMode) -> Result<Option<ComposeOptions>> {
    match (flag, policy) {
        (Some(SandboxMode::Default), SandboxMode::ComposeBwrap) => Err(refuse(
            "the policy asks for it and --sandbox-mode default would turn it off",
        )),
        (Some(SandboxMode::ComposeBwrap), _) | (None, SandboxMode::ComposeBwrap) => {
            Ok(Some(ComposeOptions::default()))
        }
        (_, SandboxMode::Default) => Ok(None),
    }
}

/// Told when a policy has settings that only compose mode reads and the session does not use it.
pub(crate) fn unused_keys_notice(cfg: &Config) -> Option<&'static str> {
    let set = !cfg.egress.shell_hosts.is_empty() || !cfg.sandbox.compose_read_paths.is_empty();
    set.then_some(
        "taintlock notice: egress.shell_hosts and sandbox.compose_read_paths have no effect \
         without --sandbox-mode compose-bwrap",
    )
}

/// Checks of a launch that need nothing but its description.
pub struct ComposePlan;

impl ComposePlan {
    pub fn platform(os: &str) -> Result<()> {
        if os == "linux" {
            return Ok(());
        }
        Err(refuse(
            "built and checked on Linux only; macOS is UNVERIFIED and refused",
        ))
    }

    /// Refuse a launch that could not keep the vendor's sandbox on and strict.
    pub fn check(hooks: Option<(HookVendor, HookLaunch)>, enable_shims: bool) -> Result<()> {
        Self::platform(std::env::consts::OS)?;
        match hooks {
            None => Err(refuse(
                "needs --require-hooks claude with a pinned Claude Code binary",
            )),
            Some((HookVendor::Codex, _)) => Err(refuse("is not available for Codex")),
            Some((_, HookLaunch::ArbitraryCommand)) => {
                Err(refuse("starts only the pinned Claude Code binary"))
            }
            Some(_) if enable_shims => {
                Err(refuse("replaces the shims; do not pass --enable-shims"))
            }
            Some(_) => Ok(()),
        }
    }

    /// The last check, for as long as the box itself does not exist.
    pub(crate) fn available() -> Result<()> {
        Err(refuse("not available in this build"))
    }
}

/// What the pinned vendor settings deny to the shell: absolute paths, sorted, each once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeRender {
    pub deny_read: Vec<PathBuf>,
    pub deny_write: Vec<PathBuf>,
}

impl ComposeRender {
    /// The lists for one policy, home and workspace. `base_dir` is the directory of the policy file
    /// and `manifest` the hook manifest, which tells where everything else is.
    pub fn from_policy(
        cfg: &Config,
        workspace: &Path,
        base_dir: &Path,
        home: &Path,
        manifest: &Path,
    ) -> Result<Self> {
        let home = resolve_canonical_path(home);
        let resolved =
            |entry: &String| resolve_canonical_path(&expand_path(entry, workspace, &home));
        let mut deny_read = BTreeSet::from([manifest.to_path_buf()]);
        deny_read.extend(COMPOSE_SENSITIVE_HOME.map(|p| resolve_canonical_path(&home.join(p))));
        deny_read.extend(resolved_deny_read(cfg, workspace, base_dir, &home));
        if cfg.profile.auth_mode == AuthMode::OauthCompat {
            deny_read.extend(cfg.sandbox.allow_oauth_paths.iter().map(resolved));
        }
        let deny_write: BTreeSet<_> = cfg.sandbox.deny_write.iter().map(resolved).collect();
        for path in deny_read.iter().chain(&deny_write) {
            // The vendor skips what looks like a pattern to it, and then nothing denies the path.
            let plain = path
                .to_str()
                .is_some_and(|p| !p.contains(['*', '?', '[', ']']));
            if !plain {
                return Err(refuse(format!(
                    "the denied path {} looks like a pattern to the vendor sandbox",
                    path.display()
                )));
            }
        }
        Ok(Self {
            deny_read: deny_read.into_iter().collect(),
            deny_write: deny_write.into_iter().collect(),
        })
    }

    /// The `sandbox` entry of the pinned settings: on, strict, and without a way around it.
    pub(crate) fn vendor_sandbox(&self) -> Value {
        json!({
            "enabled": true,
            "failIfUnavailable": true,
            "allowUnsandboxedCommands": false,
            "autoAllowBashIfSandboxed": false,
            "excludedCommands": [],
            "network": {"httpProxyPort": BOX_SHELL_PORT, "socksProxyPort": BOX_SOCKS_PORT},
            "filesystem": {"denyRead": self.deny_read, "denyWrite": self.deny_write},
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_linux_is_supported_and_macos_is_named() {
        ComposePlan::platform("linux").unwrap();
        for os in ["macos", "windows", "freebsd"] {
            let refused = ComposePlan::platform(os).unwrap_err().to_string();
            assert!(refused.contains("macOS is UNVERIFIED and refused"), "{os}");
            assert!(refused.ends_with("; the command was not started"), "{os}");
        }
    }

    #[test]
    fn the_flag_and_the_policy_decide_the_mode() {
        use SandboxMode::{ComposeBwrap, Default};
        for (flag, policy, compose) in [
            (None, Default, false),
            (None, ComposeBwrap, true),
            (Some(ComposeBwrap), Default, true),
            (Some(ComposeBwrap), ComposeBwrap, true),
            (Some(Default), Default, false),
        ] {
            let chosen = requested(flag, policy).unwrap();
            assert_eq!(chosen.is_some(), compose, "{flag:?} {policy:?}");
        }
        let refused = requested(Some(Default), ComposeBwrap).unwrap_err();
        assert!(refused.to_string().contains("would turn it off"));
    }

    #[test]
    fn a_plan_names_the_first_thing_that_is_missing() {
        use HookLaunch::{ArbitraryCommand, PinnedVendor};
        let pinned = Some((HookVendor::Claude, PinnedVendor));
        ComposePlan::check(pinned, false).unwrap();
        for (hooks, shims, why) in [
            (None, false, "needs --require-hooks claude"),
            (
                Some((HookVendor::Codex, PinnedVendor)),
                false,
                "not available for Codex",
            ),
            (
                Some((HookVendor::Claude, ArbitraryCommand)),
                false,
                "starts only the pinned",
            ),
            (pinned, true, "replaces the shims"),
        ] {
            let refused = ComposePlan::check(hooks, shims).unwrap_err().to_string();
            assert!(
                refused.starts_with("sandbox error: compose mode: "),
                "{refused}"
            );
            assert!(refused.contains(why), "{refused}");
        }
    }
}
