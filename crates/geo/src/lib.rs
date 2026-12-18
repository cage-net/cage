//! On-demand GEOIP and GEOSITE data loader. Compiles only the domain categories referenced by active rules.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use maxminddb::{LookupResult, PathElement, Reader};
use prost::Message;
use regex::{Regex, RegexSet};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const GEOIP: &str = "geoip.mmdb";
const GEOSITE: &str = "geosite.dat";
const ASN: &str = "asn.mmdb";
pub const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DataFile {
    Ip,
    Site,
    Asn,
}

impl DataFile {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ip => GEOIP,
            Self::Site => GEOSITE,
            Self::Asn => ASN,
        }
    }

    pub fn local_path(self) -> Result<PathBuf, Error> {
        data_file(self.name())
    }

    pub fn default_cache_directory(self) -> Option<PathBuf> {
        Some(data_directory()?.join("providers").join(format!("default-{}", self.name())))
    }

    pub fn validate(self, bytes: &[u8]) -> Result<(), String> {
        let valid = match self {
            Self::Site => SiteCodeList::decode(bytes)
                .is_ok_and(|list| list.entries.iter().any(|site| !site.code.is_empty())),
            Self::Ip | Self::Asn => Reader::from_source(bytes).is_ok_and(|reader| {
                let kind = reader.metadata().database_type.to_ascii_lowercase();
                if self == Self::Asn {
                    kind.contains("asn")
                } else {
                    kind.contains("country") || kind.contains("city") || kind.contains("geoip")
                }
            }),
        };
        if !valid {
            return Err(format!("Invalid geo data file format: {}.", self.name()));
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct DataFiles {
    paths: std::collections::BTreeMap<DataFile, PathBuf>,
}

impl DataFiles {
    pub fn set(&mut self, file: DataFile, path: PathBuf) {
        self.paths.insert(file, path);
    }

    pub fn path(&self, file: DataFile) -> Result<PathBuf, Error> {
        match self.paths.get(&file) {
            Some(path) => Ok(path.clone()),
            None => lookup_path(file),
        }
    }
}

/// Errors returned when locating, loading, or compiling geographic data.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("GEOSITE data unavailable: {0}")]
    SiteRead(#[source] std::io::Error),
    #[error("invalid GEOSITE data: {0}")]
    SiteDecode(#[source] prost::DecodeError),
    #[error("invalid GEOSITE regex: {0}")]
    SiteRegex(#[source] regex::Error),
    #[error("invalid GEOSITE keyword: {0}")]
    SiteKeyword(#[source] aho_corasick::BuildError),
    #[error("invalid GEOSITE domain kind: {0}")]
    InvalidDomainKind(i32),
    #[error("unknown GEOSITE category: {0}")]
    UnknownSiteCategory(String),
    #[error("invalid GEOIP country code: {0}")]
    InvalidCountryCode(String),
    #[error("GEOIP data unavailable: {0}")]
    IpDatabase(#[source] maxminddb::MaxMindDbError),
    #[error("geo data directory cannot be empty")]
    EmptyDataDirectory,
    #[error("failed to locate geo data: {0}")]
    CurrentExecutable(#[source] std::io::Error),
    #[error("missing geo data file: {0}")]
    MissingFile(&'static str),
}

#[derive(Clone, PartialEq, Message)]
struct SiteList {
    #[prost(message, repeated, tag = "1")]
    entries: Vec<Site>,
}

#[derive(Clone, PartialEq, Message)]
struct Site {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(message, repeated, tag = "2")]
    domains: Vec<Domain>,
}

#[derive(Clone, PartialEq, Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attributes: Vec<Attribute>,
}

#[derive(Clone, PartialEq, Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(bool, optional, tag = "2")]
    bool_value: Option<bool>,
}

/// Base and attribute-qualified categories matching the given domain.
pub fn matching_site_categories(domain: &str) -> Result<Vec<String>, Error> {
    matching_site_categories_with(domain, &DataFiles::default())
}

pub fn matching_site_categories_with(domain: &str, files: &DataFiles) -> Result<Vec<String>, Error> {
    let list = SiteList::decode(read_site_bytes(&files.path(DataFile::Site)?)?.as_slice())
        .map_err(Error::SiteDecode)?;
    let name = domain.trim_end_matches('.').to_ascii_lowercase();
    let suffixes: HashSet<_> = name
        .match_indices('.')
        .map(|(index, _)| &name[index + 1..])
        .chain(std::iter::once(name.as_str()))
        .collect();
    let mut codes = Vec::new();
    for site in list.entries {
        let code = site.code.to_ascii_uppercase();
        for domain in site.domains {
            let value = domain.value.to_ascii_lowercase();
            if value.is_empty() {
                continue;
            }
            let matches = match domain.kind {
                0 => name.contains(&value),
                1 => Regex::new(&format!("(?i:{})", domain.value))
                    .is_ok_and(|regex| regex.is_match(&name)),
                2 => suffixes.contains(value.trim_start_matches('.')),
                3 => name == value,
                _ => false,
            };
            if matches {
                codes.push(code.clone());
                codes.extend(
                    domain.attributes.into_iter()
                        .filter(|item| item.bool_value != Some(false))
                        .map(|item| format!("{code}@{}", item.key.to_ascii_uppercase())),
                );
            }
        }
    }
    codes.sort_unstable();
    codes.dedup();
    Ok(codes)
}

fn read_site_bytes(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Error::MissingFile(GEOSITE)
        } else {
            Error::SiteRead(error)
        }
    })
}

/// Decodes only category names, skipping domain lists.
#[derive(Clone, PartialEq, Message)]
struct SiteCodeList {
    #[prost(message, repeated, tag = "1")]
    entries: Vec<SiteCode>,
}

#[derive(Clone, PartialEq, Message)]
struct SiteCode {
    #[prost(string, tag = "1")]
    code: String,
}

/// All categories (uppercase) in the current GEOSITE database, sorted by name.
pub fn site_categories() -> Result<Vec<String>, Error> {
    site_categories_in(&lookup_path(DataFile::Site)?)
}

pub fn site_categories_with(files: &DataFiles) -> Result<Vec<String>, Error> {
    site_categories_in(&files.path(DataFile::Site)?)
}

fn site_categories_in(path: &Path) -> Result<Vec<String>, Error> {
    let bytes = read_site_bytes(path)?;
    let list = SiteCodeList::decode(bytes.as_slice())
        .map_err(Error::SiteDecode)?;
    let mut codes: Vec<_> = list
        .entries
        .into_iter()
        .map(|site| site.code.to_ascii_uppercase())
        .collect();
    codes.sort();
    codes.dedup();
    Ok(codes)
}

#[derive(Default)]
struct SiteMatcher {
    exact: HashSet<String>,
    suffixes: HashSet<String>,
    keywords: Vec<String>,
    regexes: Vec<String>,
    keyword_matcher: Option<AhoCorasick>,
    regex_matcher: Option<RegexSet>,
}

impl SiteMatcher {
    fn estimated_heap_bytes(&self) -> usize {
        let domains = [&self.exact, &self.suffixes].into_iter().map(|set| {
            set.capacity() * (size_of::<String>() + 1)
                + set.iter().map(String::capacity).sum::<usize>()
        }).sum::<usize>();
        domains
            + (self.keywords.capacity() + self.regexes.capacity()) * size_of::<String>()
            + self.keyword_matcher.as_ref().map_or(0, AhoCorasick::memory_usage)
    }

    fn add(&mut self, domain: Domain) -> Result<(), Error> {
        let value = domain.value.to_ascii_lowercase();
        if value.is_empty() {
            return Ok(());
        }
        match domain.kind {
            0 => self.keywords.push(value),
            1 => {
                let expression = format!("(?i:{})", domain.value);
                Regex::new(&expression).map_err(Error::SiteRegex)?;
                self.regexes.push(expression);
            }
            2 => {
                self.suffixes
                    .insert(value.trim_start_matches('.').to_owned());
            }
            3 => {
                self.exact.insert(value);
            }
            _ => return Err(Error::InvalidDomainKind(domain.kind)),
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), Error> {
        if !self.keywords.is_empty() {
            self.keyword_matcher = Some(
                AhoCorasickBuilder::new()
                    .build(&self.keywords)
                    .map_err(Error::SiteKeyword)?,
            );
            self.keywords.clear();
        }
        if !self.regexes.is_empty() {
            self.regex_matcher = Some(
                RegexSet::new(&self.regexes)
                    .map_err(Error::SiteRegex)?,
            );
            self.regexes.clear();
        }
        Ok(())
    }

    fn matches(&self, name: &str) -> bool {
        self.exact.contains(name)
            || name
                .match_indices('.')
                .map(|(index, _)| &name[index + 1..])
                .chain(std::iter::once(name))
                .any(|suffix| self.suffixes.contains(suffix))
            || self
                .keyword_matcher
                .as_ref()
                .is_some_and(|matcher| matcher.is_match(name))
            || self
                .regex_matcher
                .as_ref()
                .is_some_and(|matcher| matcher.is_match(name))
    }
}

static DATABASE_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Total bytes of geographic databases currently loaded on the heap in this process.
pub fn database_memory_bytes() -> usize {
    DATABASE_BYTES.load(Ordering::Relaxed)
}

struct LoadedDatabase(Vec<u8>);

impl LoadedDatabase {
    fn read(path: &Path) -> std::io::Result<Self> {
        let bytes = std::fs::read(path)?;
        DATABASE_BYTES.fetch_add(bytes.capacity(), Ordering::Relaxed);
        Ok(Self(bytes))
    }
}

impl AsRef<[u8]> for LoadedDatabase {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for LoadedDatabase {
    fn drop(&mut self) {
        DATABASE_BYTES.fetch_sub(self.0.capacity(), Ordering::Relaxed);
    }
}

#[cfg(not(target_os = "ios"))]
type DatabaseBytes = LoadedDatabase;

#[cfg(target_os = "ios")]
enum DatabaseBytes {
    Mapped(maxminddb::Mmap),
    File(LoadedDatabase),
}

#[cfg(target_os = "ios")]
impl AsRef<[u8]> for DatabaseBytes {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Mapped(map) => map,
            Self::File(bytes) => bytes.as_ref(),
        }
    }
}

fn open_database(path: &Path) -> Result<Reader<DatabaseBytes>, maxminddb::MaxMindDbError> {
    #[cfg(target_os = "ios")]
    {
        // Managed imports replace files atomically. Arbitrary external files may change in place.
        let bundle = std::env::current_exe().ok().and_then(|exe|
            exe.ancestors().find(|dir| dir.extension().is_some_and(|ext| ext == "app")).and_then(|p| p.canonicalize().ok())
        );
        let path = path.canonicalize()?;
        let managed = std::env::var_os("CAGE_GEO_DIR").is_none()
            && DATA_DIRECTORY.get()
                .and_then(|dir| dir.canonicalize().ok())
                .is_some_and(|dir| path.starts_with(dir));
        let bytes = if managed || bundle.is_some_and(|bundle| path.starts_with(bundle)) {
            DatabaseBytes::Mapped(unsafe { maxminddb::Mmap::map(&std::fs::File::open(path)?)? })
        } else {
            DatabaseBytes::File(LoadedDatabase::read(&path)?)
        };
        Reader::from_source(bytes)
    }
    #[cfg(not(target_os = "ios"))]
    {
        Reader::from_source(LoadedDatabase::read(path)?)
    }
}

fn open_country(path: &Path) -> Result<Reader<DatabaseBytes>, Error> {
    open_database(path).map_err(|error| {
        if matches!(&error, maxminddb::MaxMindDbError::Io(io) if io.kind() == std::io::ErrorKind::NotFound) {
            Error::MissingFile(GEOIP)
        } else {
            Error::IpDatabase(error)
        }
    })
}

pub struct GeoData {
    country: Option<Reader<DatabaseBytes>>,
    sites: HashMap<String, SiteMatcher>,
    site_bytes: std::sync::OnceLock<usize>,
}

impl GeoData {
    /// Estimated bytes held by this instance's domain index. Database memory is tracked process-wide separately.
    pub fn estimated_site_bytes(&self) -> usize {
        *self.site_bytes.get_or_init(|| {
            self.sites.capacity() * (size_of::<(String, SiteMatcher)>() + 1)
                + self
                    .sites
                    .iter()
                    .map(|(name, matcher)| name.capacity() + matcher.estimated_heap_bytes())
                    .sum::<usize>()
        })
    }

    #[cfg(target_os = "android")]
    pub fn shared_android(
        paths: &DataFiles,
        country_codes: &HashSet<String>,
        site_codes: &HashSet<String>,
    ) -> Result<std::sync::Arc<Self>, Error> {
        use std::sync::{Arc, Mutex};

        use std::os::unix::fs::MetadataExt;

        struct Cached {
            files: Vec<(PathBuf, u64, i64, i64, u64)>,
            countries: HashSet<String>,
            sites: HashSet<String>,
            data: Arc<GeoData>,
        }
        static LAST: Mutex<Option<Cached>> = Mutex::new(None);
        if country_codes.iter().all(|code| code == "LAN") && site_codes.is_empty() {
            return Self::from_files(paths, country_codes, site_codes).map(Arc::new);
        }
        let mut files = Vec::new();
        let used = [
            (DataFile::Ip, country_codes.iter().any(|code| code != "LAN")),
            (DataFile::Site, !site_codes.is_empty()),
        ];
        for (file, needed) in used {
            if !needed {
                continue;
            }
            let path = paths.path(file)?;
            let Ok(metadata) = std::fs::metadata(&path) else {
                return Ok(Arc::new(Self::from_files(paths, country_codes, site_codes)?));
            };
            files.push((
                path,
                metadata.ino(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.len(),
            ));
        }
        let mut last = LAST.lock().unwrap();
        if let Some(cached) = last.as_ref().filter(|cached| {
            cached.files == files && &cached.countries == country_codes && &cached.sites == site_codes
        }) {
            return Ok(cached.data.clone());
        }
        let data = Arc::new(Self::from_files(paths, country_codes, site_codes)?);
        *last = Some(Cached {
            files,
            countries: country_codes.clone(),
            sites: site_codes.clone(),
            data: data.clone(),
        });
        Ok(data)
    }

    pub fn new(
        country_codes: &HashSet<String>,
        site_codes: &HashSet<String>,
    ) -> Result<Self, Error> {
        Self::load(country_codes, site_codes, data_file)
    }

    pub fn from_files(
        files: &DataFiles,
        country_codes: &HashSet<String>,
        site_codes: &HashSet<String>,
    ) -> Result<Self, Error> {
        Self::load(country_codes, site_codes, |file| {
            files.path(if file == GEOIP { DataFile::Ip } else { DataFile::Site })
        })
    }

    pub fn from_dir(
        dir: &Path,
        country_codes: &HashSet<String>,
        site_codes: &HashSet<String>,
    ) -> Result<Self, Error> {
        Self::load(country_codes, site_codes, |file| Ok(dir.join(file)))
    }

    fn load(
        country_codes: &HashSet<String>,
        site_codes: &HashSet<String>,
        locate: impl Fn(&'static str) -> Result<PathBuf, Error>,
    ) -> Result<Self, Error> {
        for code in country_codes {
            if code != "LAN"
                && (code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_alphabetic()))
            {
                return Err(Error::InvalidCountryCode(code.clone()));
            }
        }
        let country = if country_codes.iter().any(|code| code != "LAN") {
            Some(open_country(&locate(GEOIP)?)?)
        } else {
            None
        };
        let mut sites = HashMap::new();
        if !site_codes.is_empty() {
            // Length-delimited messages let us inspect category codes without expanding
            // unrelated domain lists. Bytes slices share the single source buffer.
            #[derive(Message)]
            struct SiteMessages {
                #[prost(bytes = "bytes", repeated, tag = "1")]
                entries: Vec<prost::bytes::Bytes>,
            }
            let bytes = read_site_bytes(&locate(GEOSITE)?)?;
            let list = SiteMessages::decode(prost::bytes::Bytes::from(bytes)).map_err(Error::SiteDecode)?;
            for message in list.entries {
                let category = SiteCode::decode(message.clone())
                    .map_err(Error::SiteDecode)?
                    .code
                    .to_ascii_uppercase();
                let requested: Vec<_> = site_codes
                    .iter()
                    .filter(|code| {
                        code.split_once('@').map_or(code.as_str(), |(base, _)| base) == category
                    })
                    .collect();
                if requested.is_empty() { continue; }
                let site = Site::decode(message).map_err(Error::SiteDecode)?;
                for code in requested {
                    let attribute = code.split_once('@').map(|(_, attribute)| attribute);
                    let matcher = sites
                        .entry(code.clone())
                        .or_insert_with(SiteMatcher::default);
                    for domain in &site.domains {
                        if attribute.is_none_or(|attribute| {
                            domain.attributes.iter().any(|item| {
                                item.key.eq_ignore_ascii_case(attribute)
                                    && item.bool_value != Some(false)
                            })
                        }) {
                            matcher.add(domain.clone())?;
                        }
                    }
                }
            }
            for code in site_codes {
                if !sites.contains_key(code) {
                    return Err(Error::UnknownSiteCategory(code.clone()));
                }
            }
            for matcher in sites.values_mut() {
                matcher.finish()?;
            }
        }
        Ok(Self { country, sites, site_bytes: Default::default() })
    }

    pub fn country_matches(&self, code: &str, ip: IpAddr) -> bool {
        if code.eq_ignore_ascii_case("LAN") {
            return is_lan(ip);
        }
        self.country(ip)
            .is_some_and(|country| country.eq_ignore_ascii_case(code))
    }

    /// Country/region code for the address; `None` if country data is not loaded or the address is not found.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        country_code(self.country.as_ref()?, ip)
    }

    pub fn site_matches(&self, code: &str, domain: &str) -> bool {
        self.site_contains(
            &code.to_ascii_uppercase(),
            &domain.trim_end_matches('.').to_ascii_lowercase(),
        )
    }

    /// Like [`Self::site_matches`], except `code` must already be uppercase and `domain` must be lowercase with any trailing dot stripped.
    pub fn site_contains(&self, code: &str, domain: &str) -> bool {
        self.sites
            .get(code)
            .is_some_and(|matcher| matcher.matches(domain))
    }
}

/// Country/region code. Meta databases store either a single code or an unordered list
/// mixing country codes and service tags (e.g. `cloudflare`); MaxMind databases use `country.iso_code`.
fn country_code(reader: &Reader<DatabaseBytes>, ip: IpAddr) -> Option<String> {
    let result = reader.lookup(ip).ok()?;
    geo_ip_codes(&result).into_iter().find(|code| code.len() == 2).or_else(|| {
        result
            .decode_path::<String>(&[PathElement::Key("country"), PathElement::Key("iso_code")])
            .ok()
            .flatten()
    })
}

fn geo_ip_codes(result: &LookupResult<'_, DatabaseBytes>) -> Vec<String> {
    match result.decode::<String>() {
        Ok(code) => code.into_iter().collect(),
        Err(_) => result
            .decode::<Vec<String>>()
            .ok()
            .flatten()
            .unwrap_or_default(),
    }
}

/// GEOIP network CIDR and service tags for diagnostic display.
#[derive(Default)]
pub struct GeoIpEntry {
    pub network: Option<String>,
    pub tags: Vec<String>,
}

/// Attribution metadata for an IP address.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpInfo {
    pub lan: bool,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub organization: Option<String>,
    /// Owning CIDR network: taken from ASN data, or from country data if not present in ASN data.
    pub network: Option<String>,
}

/// Looks up country/region and ASN metadata by IP address for UI display. Fields for missing databases are `None`.
pub struct IpLookup {
    country: Option<Reader<DatabaseBytes>>,
    asn: Option<Reader<DatabaseBytes>>,
}

impl IpLookup {
    pub fn from_files(files: &DataFiles) -> Self {
        let open = |file| files.path(file).ok().and_then(|path| open_database(&path).ok());
        Self {
            country: open(DataFile::Ip),
            asn: open(DataFile::Asn),
        }
    }

    pub fn new() -> Result<Self, Error> {
        configured_directory()?;
        Ok(Self::from_files(&DataFiles::default()))
    }

    pub fn from_dir(dir: &Path) -> Self {
        let open = |name| open_database(&dir.join(name)).ok();
        Self {
            country: open(GEOIP),
            asn: open(ASN),
        }
    }

    /// Loads only country/region data, for statistics that do not require ASN metadata.
    pub fn regions() -> Result<Self, Error> {
        Ok(Self {
            country: Some(open_country(&lookup_path(DataFile::Ip)?)?),
            asn: None,
        })
    }

    pub fn geo_ip_build_epoch(&self) -> Option<u64> {
        self.country.as_ref().map(|reader| reader.metadata().build_epoch)
    }

    /// Looks up only the country/region of a public IP address without resolving CIDR network or ASN.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        if is_lan(ip) {
            return None;
        }
        country_code(self.country.as_ref()?, ip).map(|code| code.to_ascii_uppercase())
    }

    pub fn geo_ip_entry(&self, ip: IpAddr) -> GeoIpEntry {
        let Some(result) = self.country.as_ref()
            .and_then(|reader| reader.lookup(ip).ok())
            .filter(|result| result.has_data())
        else {
            return GeoIpEntry::default();
        };
        GeoIpEntry {
            network: result.network().ok().map(|network| network.to_string()),
            tags: geo_ip_codes(&result)
                .into_iter()
                .filter(|code| code.len() != 2)
                .collect(),
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> IpInfo {
        if is_lan(ip) {
            return IpInfo {
                lan: true,
                ..IpInfo::default()
            };
        }
        let asn = self
            .asn
            .as_ref()
            .and_then(|reader| reader.lookup(ip).ok())
            .filter(|result| result.has_data());
        let asn = asn.as_ref();
        let network = asn
            .and_then(|result| result.network().ok())
            .or_else(|| {
                self.country
                    .as_ref()
                    .and_then(|reader| reader.lookup(ip).ok())
                    .filter(|result| result.has_data())
                    .and_then(|result| result.network().ok())
            })
            .map(|network| network.to_string());
        IpInfo {
            lan: false,
            country: self
                .country
                .as_ref()
                .and_then(|reader| country_code(reader, ip))
                .map(|code| code.to_ascii_uppercase()),
            asn: asn.and_then(|result| {
                result
                    .decode_path(&[PathElement::Key("autonomous_system_number")])
                    .ok()
                    .flatten()
            }),
            organization: asn.and_then(|result| {
                result
                    .decode_path(&[PathElement::Key("autonomous_system_organization")])
                    .ok()
                    .flatten()
            }),
            network,
        }
    }
}

static DATA_DIRECTORY: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Sets the geo data directory for the current process; called by the host before constructing the engine.
pub fn set_data_directory(path: PathBuf) {
    let _ = DATA_DIRECTORY.set(path);
}

pub fn data_directory() -> Option<&'static Path> {
    DATA_DIRECTORY.get().map(PathBuf::as_path)
}

pub fn override_path(file: DataFile) -> Result<Option<PathBuf>, Error> {
    Ok(configured_directory()?.map(|directory| directory.join(file.name())))
}

fn lookup_path(file: DataFile) -> Result<PathBuf, Error> {
    if let Ok(path) = file.local_path()
        && path.is_file()
    {
        return Ok(path);
    }
    if let Some(path) = file.default_cache_directory().map(|dir| dir.join(file.name()))
        && path.is_file()
    {
        return Ok(path);
    }
    file.local_path()
}

/// Validates and atomically replaces a data file in the host directory. Existing engines keep using previously loaded data.
pub fn import_data(name: &str, input: impl Read) -> Result<PathBuf, String> {
    let directory = configured_directory()
        .map_err(|error| error.to_string())?
        .or_else(|| DATA_DIRECTORY.get().cloned())
        .ok_or("Geo data directory is unavailable.")?;
    import_data_to(&directory, name, input)
}

fn import_data_to(directory: &Path, name: &str, mut input: impl Read) -> Result<PathBuf, String> {
    let file = match name.to_ascii_lowercase().as_str() {
        "geoip.mmdb" | "country.mmdb" => DataFile::Ip,
        "geosite.dat" => DataFile::Site,
        "asn.mmdb" | "geolite2-asn.mmdb" => DataFile::Asn,
        _ => return Err("Please select a GeoIP, GeoSite, or ASN data file.".into()),
    };
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take(MAX_IMPORT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Failed to read geo data file.")?;
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err("Geo data file is too large.".into());
    }
    file.validate(&bytes)?;
    let path = directory.join(file.name());
    let save = || -> std::io::Result<()> {
        std::fs::create_dir_all(directory)?;
        let mut staged = tempfile::NamedTempFile::new_in(directory)?;
        staged.write_all(&bytes)?;
        staged.as_file().sync_all()?;
        staged.persist(&path)?;
        Ok(())
    };
    save().map_err(|_| "Failed to save geo data file.")?;
    Ok(path)
}

fn configured_directory() -> Result<Option<PathBuf>, Error> {
    if let Some(directory) = std::env::var_os("CAGE_GEO_DIR") {
        if directory.is_empty() {
            return Err(Error::EmptyDataDirectory);
        }
        return Ok(Some(PathBuf::from(directory)));
    }
    Ok(None)
}

fn data_file(file: &'static str) -> Result<PathBuf, Error> {
    if let Some(directory) = configured_directory()? {
        return Ok(directory.join(file));
    }
    if let Some(path) = DATA_DIRECTORY.get().map(|directory| directory.join(file))
        && path.is_file()
    {
        return Ok(path);
    }
    let executable = std::env::current_exe().map_err(Error::CurrentExecutable)?;
    file_for_executable(&executable, file).ok_or(Error::MissingFile(file))
}

fn file_for_executable(executable: &Path, file: &str) -> Option<PathBuf> {
    let directory = executable.parent()?;
    let nearby = [
        "resources/geo",
        "geo",
        "../Resources/geo",
        "../lib/Cage/geo",
        "../lib/cage/geo",
        "assets/geo",
    ]
        .into_iter()
        .map(|relative| directory.join(relative).join(file))
        .find(|path| path.is_file());
    nearby.or_else(|| {
        let bundle = executable
            .ancestors()
            .find(|path| path.extension().is_some_and(|ext| ext == "app"))?;
        [
            "geo",
            "Contents/Resources/geo",
            "Contents/Library/SystemExtensions/rs.cage.desktop.network-extension.systemextension/Contents/Resources/geo",
        ]
        .into_iter()
        .map(|relative| bundle.join(relative).join(file))
        .find(|path| path.is_file())
    })
}

pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let n = u32::from(ip);
            (n & 0xff00_0000 == 0x0a00_0000)
                || (n & 0xfff0_0000 == 0xac10_0000)
                || (n & 0xffff_0000 == 0xc0a8_0000)
                || (n & 0xff00_0000 == 0x7f00_0000)
                || (n & 0xffff_0000 == 0xa9fe_0000)
                || (n & 0xffc0_0000 == 0x6440_0000)
        }
        IpAddr::V6(ip) => {
            let n = u128::from(ip);
            ip.is_loopback() || n >> 121 == 0x7e || n >> 118 == 0x3fa
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixtures() -> Option<PathBuf> {
        let dir = std::env::var_os("CAGE_GEO_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)?;
        dir.join(GEOSITE).is_file().then_some(dir)
    }

    #[test]
    fn installed_geo_layouts_work_for_desktop_and_runtime() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let legacy = root.join("geo");
        let resources = root.join("resources/geo");
        let archive = root.join("assets/geo");
        std::fs::create_dir_all(&archive).unwrap();
        std::fs::write(archive.join(GEOSITE), []).unwrap();
        assert_eq!(file_for_executable(&root.join("cage"), GEOSITE), Some(archive.join(GEOSITE)));
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join(GEOIP), []).unwrap();
        for name in ["desktop.exe", "cage.exe"] {
            assert_eq!(file_for_executable(&root.join(name), GEOIP), Some(legacy.join(GEOIP)));
        }
        std::fs::create_dir_all(&resources).unwrap();
        // An empty resources directory must not hide the usable legacy layout.
        assert_eq!(
            file_for_executable(&root.join("desktop.exe"), GEOIP),
            Some(legacy.join(GEOIP))
        );
        std::fs::write(resources.join(GEOIP), []).unwrap();
        for name in ["desktop.exe", "cage.exe"] {
            assert_eq!(
                file_for_executable(&root.join(name), GEOIP),
                Some(resources.join(GEOIP))
            );
        }
        assert_eq!(file_for_executable(&root.join("cage"), GEOSITE), Some(archive.join(GEOSITE)));
        assert_eq!(file_for_executable(&root.join("cage"), ASN), None);

        let linux_geo = root.join("usr/lib/Cage/geo");
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::create_dir_all(&linux_geo).unwrap();
        std::fs::write(linux_geo.join(GEOIP), []).unwrap();
        assert_eq!(
            file_for_executable(&root.join("usr/bin/desktop"), GEOIP)
                .and_then(|path| path.canonicalize().ok()),
            linux_geo.join(GEOIP).canonicalize().ok()
        );
        assert_eq!(
            file_for_executable(&root.join("usr/lib/Cage/cage"), GEOIP),
            Some(linux_geo.join(GEOIP))
        );
    }

    #[test]
    fn listed_site_categories_are_usable_in_rules() {
        let Some(fixtures) = fixtures() else {
            return;
        };
        let codes = site_categories_in(&fixtures.join(GEOSITE)).unwrap();
        assert!(codes.windows(2).all(|pair| pair[0] < pair[1]));
        for code in ["CN", "GOOGLE"] {
            assert!(codes.iter().any(|item| item == code), "{code}");
        }
        GeoData::from_dir(&fixtures, &HashSet::new(), &HashSet::from([codes[0].clone()])).unwrap();
    }

    #[test]
    fn external_geo_data_matches_current_rules() {
        let Some(fixtures) = fixtures() else {
            return;
        };
        let geo = GeoData::from_dir(
            &fixtures,
            &HashSet::from(["LAN".into(), "CN".into()]),
            &HashSet::from(["CN".into()]),
        )
        .unwrap();
        assert!(geo.country_matches("LAN", "10.1.2.3".parse().unwrap()));
        assert!(geo.country_matches("LAN", "fd00::1".parse().unwrap()));
        assert!(!geo.country_matches("LAN", "1.1.1.1".parse().unwrap()));
        assert!(geo.country_matches("CN", "223.5.5.5".parse().unwrap()));
        assert!(!geo.country_matches("CN", "1.1.1.1".parse().unwrap()));
        // Still matches by country code when region codes and service tags appear together.
        let regions =
            GeoData::from_dir(&fixtures, &HashSet::from(["US".into(), "NL".into()]), &HashSet::new()).unwrap();
        assert!(regions.country_matches("US", "8.8.8.8".parse().unwrap()));
        assert!(regions.country_matches("NL", "149.154.167.51".parse().unwrap()));
        assert!(!regions.country_matches("US", "149.154.167.51".parse().unwrap()));
        assert!(geo.site_matches("CN", "www.baidu.com"));
        assert!(!geo.site_matches("CN", "www.example.com"));
        assert!(matches!(
            GeoData::from_dir(&fixtures, &HashSet::new(), &HashSet::from(["NO_SUCH_SITE".into()])),
            Err(Error::UnknownSiteCategory(code)) if code == "NO_SUCH_SITE"
        ));
        let attributed = GeoData::from_dir(&fixtures, &HashSet::new(), &HashSet::from(["MICROSOFT@CN".into()]));
        assert!(attributed.is_ok());
    }

    #[test]
    fn external_ip_data_resolves_country_and_asn() {
        let Some(fixtures) = fixtures() else {
            return;
        };
        let lookup = IpLookup::from_dir(&fixtures);
        let info = lookup.lookup("1.1.1.1".parse().unwrap());
        assert_eq!(info.asn, Some(13335));
        assert_eq!(info.network.as_deref(), Some("1.1.1.0/24"));
        assert!(
            info.organization
                .is_some_and(|name| name.contains("Cloudflare"))
        );
        assert_eq!(
            lookup
                .lookup("223.5.5.5".parse().unwrap())
                .country
                .as_deref(),
            Some("CN")
        );
        for (ip, country) in [("8.8.8.8", "US"), ("149.154.167.51", "NL")] {
            assert_eq!(
                lookup.lookup(ip.parse().unwrap()).country.as_deref(),
                Some(country)
            );
        }
        assert!(
            lookup
                .lookup("2001:4860:4860::8888".parse().unwrap())
                .asn
                .is_some()
        );
        assert_eq!(
            lookup.lookup("192.168.1.1".parse().unwrap()),
            IpInfo {
                lan: true,
                ..IpInfo::default()
            }
        );
    }

    #[test]
    fn importing_site_data_enables_original_rules_and_keeps_the_previous_file_on_error() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let countries = HashSet::from(["LAN".to_owned()]);
        let sites = HashSet::from(["CN".to_owned()]);
        let geo = GeoData::from_dir(dir, &countries, &HashSet::new()).unwrap();
        assert!(geo.country_matches("LAN", "10.1.2.3".parse().unwrap()));
        assert!(matches!(
            GeoData::from_dir(dir, &countries, &sites),
            Err(Error::MissingFile(GEOSITE))
        ));

        let Some(fixtures) = fixtures() else {
            return;
        };
        let file = std::fs::File::open(fixtures.join(GEOSITE)).unwrap();
        let path = import_data_to(dir, GEOSITE, file).unwrap();
        assert!(import_data_to(dir, GEOSITE, b"invalid".as_slice()).is_err());
        assert_eq!(path, dir.join(GEOSITE));
        assert!(!dir.join(GEOIP).exists());
        let geo = GeoData::from_dir(dir, &countries, &sites).unwrap();
        assert!(geo.site_matches("CN", "www.baidu.com"));

        let file = std::fs::File::open(fixtures.join(GEOIP)).unwrap();
        let path = import_data_to(dir, "country.mmdb", file).unwrap();
        assert_eq!(path, dir.join(GEOIP));
        let countries = HashSet::from(["CN".to_owned()]);
        let geo = GeoData::from_dir(dir, &countries, &sites).unwrap();
        assert!(geo.country_matches("CN", "223.5.5.5".parse().unwrap()));
    }

    #[test]
    fn site_matcher_respects_each_domain_type() {
        let mut matcher = SiteMatcher::default();
        for (kind, value) in [
            (0, "word"),
            (1, "^r[0-9]+\\.example$"),
            (2, "example.org"),
            (3, "exact.test"),
        ] {
            matcher
                .add(Domain {
                    kind,
                    value: value.into(),
                    attributes: vec![],
                })
                .unwrap();
        }
        matcher.finish().unwrap();
        assert!(matcher.matches("myword.test"));
        assert!(matcher.matches("r12.example"));
        assert!(matcher.matches("a.example.org"));
        assert!(!matcher.matches("notexample.org"));
        assert!(matcher.matches("exact.test"));
        assert!(!matcher.matches("a.exact.test"));
    }
}
