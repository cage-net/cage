use crate::TLS_FINGERPRINT_SUPPORTED;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FingerprintProfile {
    Chromium(ChromiumProfile),
    Firefox(FirefoxProfile),
    Safari(SafariProfile),
    OkHttp(OkHttpProfile),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChromiumProfile {
    Legacy,
    V100,
    V105,
    V106,
    V116,
    V124,
    V131,
    V132,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FirefoxProfile {
    LegacyFirefox,
    Ff109,
    Ff128,
    Ff133,
    Ff135,
    Private135,
    Android135,
    Ff150,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SafariProfile {
    LegacySafari,
    Safari15,
    Safari16,
    Safari18,
    Safari26,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OkHttpProfile {
    OkHttp39,
    OkHttp311,
    OkHttp314,
    OkHttp49,
}

use ChromiumProfile::*;
use FingerprintProfile::*;
use FirefoxProfile::*;
use OkHttpProfile::*;
use SafariProfile::*;

// TLS sharing follows the wreq-util profiles at 917d2581d6761a94db66466caa6c2eb4d4cdbd43.
// Application protocols and session reuse are managed by the transport.
pub(crate) const VERSIONED_PROFILES: &[(FingerprintProfile, &[&str])] = &[
    (
        Chromium(V100),
        &[
            "chrome_100",
            "chrome_101",
            "chrome_104",
            "chrome_110",
            "edge_101",
        ],
    ),
    (Chromium(V105), &["chrome_105"]),
    (
        Chromium(V106),
        &[
            "chrome_106",
            "chrome_107",
            "chrome_108",
            "chrome_109",
            "chrome_114",
        ],
    ),
    (
        Chromium(V116),
        &[
            "chrome_116",
            "chrome_117",
            "chrome_118",
            "chrome_119",
            "chrome_120",
            "chrome_123",
            "edge_122",
        ],
    ),
    (
        Chromium(V124),
        &[
            "chrome_124",
            "chrome_126",
            "chrome_127",
            "chrome_128",
            "chrome_129",
            "chrome_130",
            "edge_127",
        ],
    ),
    (
        Chromium(V131),
        &[
            "chrome_131",
            "edge_131",
            "edge_134",
            "opera_116",
            "opera_117",
            "opera_118",
            "opera_119",
            "opera_120",
            "opera_121",
            "opera_122",
            "opera_123",
            "opera_124",
            "opera_125",
            "opera_126",
            "opera_127",
            "opera_128",
            "opera_129",
            "opera_130",
            "opera_131",
        ],
    ),
    (
        Chromium(V132),
        &[
            "chrome_132",
            "chrome_133",
            "chrome_134",
            "chrome_135",
            "chrome_136",
            "chrome_137",
            "chrome_138",
            "chrome_139",
            "chrome_140",
            "chrome_141",
            "chrome_142",
            "chrome_143",
            "chrome_144",
            "chrome_145",
            "chrome_146",
            "chrome_147",
            "chrome_148",
            "chrome_149",
            "edge_135",
            "edge_136",
            "edge_137",
            "edge_138",
            "edge_139",
            "edge_140",
            "edge_141",
            "edge_142",
            "edge_143",
            "edge_144",
            "edge_145",
            "edge_146",
            "edge_147",
            "edge_148",
        ],
    ),
    (Firefox(Ff109), &["firefox_109", "firefox_117"]),
    (Firefox(Ff128), &["firefox_128"]),
    (Firefox(Ff133), &["firefox_133"]),
    (
        Firefox(Ff135),
        &[
            "firefox_135",
            "firefox_136",
            "firefox_139",
            "firefox_142",
            "firefox_143",
            "firefox_144",
            "firefox_145",
            "firefox_146",
            "firefox_147",
            "firefox_148",
            "firefox_149",
        ],
    ),
    (
        Firefox(Private135),
        &["firefox_private_135", "firefox_private_136"],
    ),
    (Firefox(Android135), &["firefox_android_135"]),
    (
        Firefox(Ff150),
        &["firefox_150", "firefox_151", "firefox_152"],
    ),
    (
        Safari(Safari16),
        &[
            "safari_ios_17.2",
            "safari_ios_17.4.1",
            "safari_ios_16.5",
            "safari_15.6.1",
            "safari_16",
            "safari_16.5",
            "safari_17.0",
            "safari_17.2.1",
            "safari_17.4.1",
            "safari_17.5",
            "safari_17.6",
            "safari_18",
            "safari_ipad_18",
            "safari_ios_18.1.1",
        ],
    ),
    (Safari(Safari15), &["safari_15.3", "safari_15.5"]),
    (
        Safari(Safari18),
        &[
            "safari_18.2",
            "safari_18.3",
            "safari_18.3.1",
            "safari_18.5",
            "safari_26.1",
            "safari_26.2",
            "safari_26.3",
            "safari_26.4",
        ],
    ),
    (
        Safari(Safari26),
        &[
            "safari_26",
            "safari_ipad_26",
            "safari_ipad_26.2",
            "safari_ios_26",
            "safari_ios_26.2",
        ],
    ),
    (OkHttp(OkHttp39), &["okhttp_3.9"]),
    (OkHttp(OkHttp311), &["okhttp_3.11"]),
    (
        OkHttp(OkHttp314),
        &["okhttp_3.14", "okhttp_4.10", "okhttp_4.12", "okhttp_5"],
    ),
    (OkHttp(OkHttp49), &["okhttp_4.9"]),
];

const SHORT_NAMES: &[(FingerprintProfile, &[&str])] = &[
    (Chromium(Legacy), &["chrome"]),
    (Firefox(LegacyFirefox), &["firefox"]),
    (Safari(LegacySafari), &["safari"]),
    (OkHttp(OkHttp49), &["okhttp"]),
    (Chromium(V132), &["edge"]),
    (Chromium(V131), &["opera"]),
];

impl FingerprintProfile {
    #[cfg(feature = "tls-fingerprint")]
    pub(crate) fn name(self) -> &'static str {
        match self {
            Chromium(_) => "Chrome",
            Firefox(_) => "Firefox",
            Safari(_) => "Safari",
            OkHttp(_) => "OkHttp",
        }
    }

    #[cfg(feature = "tls-fingerprint")]
    pub(crate) fn supports_early_data(self) -> bool {
        !matches!(self, Firefox(Ff128 | Private135))
    }
}

impl std::str::FromStr for FingerprintProfile {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        if let Some(profile) = SHORT_NAMES
            .iter()
            .chain(VERSIONED_PROFILES)
            .find_map(|(profile, names)| names.contains(&name).then_some(*profile))
        {
            return Ok(profile);
        }
        Err(match name {
            "chrome_150" | "chrome_151" | "chrome_152" | "chrome_153" | "chrome_154" => {
                format!("current TLS backend does not support signature algorithms required by \"{name}\"")
            }
            "okhttp_3.13" => format!("current TLS backend does not support cipher suites required by \"{name}\""),
            _ => format!("unsupported TLS fingerprint \"{name}\""),
        })
    }
}

pub fn tls_fingerprint_profiles() -> Vec<String> {
    if !TLS_FINGERPRINT_SUPPORTED {
        return Vec::new();
    }
    let mut names: Vec<_> = VERSIONED_PROFILES
        .iter()
        .flat_map(|(_, names)| names.iter().copied())
        .collect();
    names.sort_unstable();
    SHORT_NAMES
        .iter()
        .flat_map(|(_, names)| names.iter().copied())
        .chain(names)
        .map(str::to_owned)
        .collect()
}
