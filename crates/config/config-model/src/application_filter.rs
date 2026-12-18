use crate::BackendKind;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ApplicationFilterMode {
    #[default]
    All,
    Include,
    Exclude,
}

/// Include and exclude lists are stored separately; only the list for the active mode takes effect.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplicationFilter {
    pub mode: ApplicationFilterMode,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl ApplicationFilter {
    pub fn is_all(&self) -> bool {
        self.mode == ApplicationFilterMode::All
    }

    /// Active process list for the current mode; empty when mode is `All`.
    pub fn names(&self) -> &[String] {
        match self.mode {
            ApplicationFilterMode::All => &[],
            ApplicationFilterMode::Include => &self.include,
            ApplicationFilterMode::Exclude => &self.exclude,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        for names in [&self.include, &self.exclude] {
            if names.len() > 256 {
                return Err("Application filter supports at most 256 process names".into());
            }
            for name in names {
                if name.trim().is_empty()
                    || name != name.trim()
                    || name.contains(['/', '\\', '*', '?', '\0'])
                    || name.chars().any(char::is_control)
                    || name.encode_utf16().count() + 1 >= 260
                {
                    return Err(format!("Invalid application filter process name '{name}'"));
                }
            }
        }
        Ok(())
    }

    /// Treated as not matching the list when process identity is unavailable; case-insensitive on Windows.
    pub fn captures(&self, process_name: Option<&str>, ignore_case: bool) -> bool {
        let matched = process_name.is_some_and(|name| {
            self.names().iter().any(|candidate| {
                if ignore_case {
                    candidate.eq_ignore_ascii_case(name)
                } else {
                    candidate == name
                }
            })
        });
        match self.mode {
            ApplicationFilterMode::All => true,
            ApplicationFilterMode::Include => matched,
            ApplicationFilterMode::Exclude => !matched,
        }
    }

    pub fn validate_backend(&self, backend: BackendKind) -> Result<(), String> {
        if backend == BackendKind::Linux && self.names().iter().any(|name| name.len() > 255) {
            return Err("Linux application filter process name must be at most 255 UTF-8 bytes".into());
        }
        if !self.is_all()
            && !matches!(
                backend,
                BackendKind::Netfilter
                    | BackendKind::Macos
                    | BackendKind::Linux
                    | BackendKind::Listeners
            )
        {
            if matches!(backend, BackendKind::Packet | BackendKind::MacosPacket) {
                return Err("Per-application routing is not supported in VPN mode".into());
            }
            return Err(format!("Per-application routing is not supported by the {backend} backend"));
        }
        Ok(())
    }

    pub fn backend_warning(&self, backend: BackendKind) -> Option<String> {
        (!self.is_all() && backend == BackendKind::Listeners)
            .then(|| "Per-application routing is not supported by the listeners backend; ignoring application filter".into())
    }
}
