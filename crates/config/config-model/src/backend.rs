use std::fmt;

/// Traffic capture backend. Configuration and control protocols use stable string names, while the core uses this enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendKind {
    Listeners,
    Linux,
    Netfilter,
    Macos,
    MacosPacket,
    Packet,
    Windows,
}

impl BackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Listeners => "listeners",
            Self::Linux => "linux",
            Self::Netfilter => "netfilter",
            Self::Macos => "macos",
            Self::MacosPacket => "macos-packet",
            Self::Packet => "packet",
            Self::Windows => "windows",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::Listeners,
            Self::Linux,
            Self::Netfilter,
            Self::Macos,
            Self::MacosPacket,
            Self::Packet,
            Self::Windows,
        ]
        .into_iter()
        .find(|kind| kind.as_str() == name)
    }

    pub const fn is_macos(self) -> bool {
        matches!(self, Self::Macos | Self::MacosPacket)
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}
