//! Geodata (geosite.dat / geoip.dat) loading with hard caps.
//!
//! Files are v2ray protobuf `GeoSiteList` / `GeoIPList` documents, indexed
//! once per file: the index maps a code to its entry's byte range, so
//! [`GeodataLoader::check_code`] only reads the index and never decodes an
//! entry, while [`GeodataLoader::load_site`] decodes — and validates — the
//! entry at load time.
//!
//! The two caps from the 1.0.2 lesson:
//!
//! - Per-entry 200,000 domains, exact error
//!   `"geosite contains more than 200000 domains"`, validated at **load**
//!   time, not config-check time.
//! - Per-config matcher budgets (250,000 domain / 750,000 IP / 1,000,000
//!   total) enforced by the parser through `load_site_matchers` /
//!   `load_ip_matchers`, which return [`GeodataError::DomainMatcherBudgetExceeded`]
//!   / [`GeodataError::IpMatcherBudgetExceeded`].
//!
//! Files are only ever opened beneath a configured search directory:
//! absolute paths, `..` components and symlink escapes are refused, and
//! FIFOs are never opened for reading.

use std::{
    collections::HashMap,
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use prost::Message;
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use xray_routing::IpMatcherSetBuilder;

use crate::{ConfigModelError, DomainMatcher, IpCidr, RegexMatcher};

pub const MAX_GEODATA_FILE_SIZE: u64 = 128 * 1024 * 1024;
pub const MAX_GEODATA_ENTRY_SIZE: usize = 32 * 1024 * 1024;
pub const MAX_GEODATA_INDEX_ENTRIES: usize = 65_536;
pub const MAX_GEODATA_INDEX_CODE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_GEODATA_CODE_SIZE: usize = 256;
pub const MAX_GEODATA_DOMAINS: usize = 200_000;
pub const MAX_GEODATA_DOMAIN_ATTRIBUTES: usize = 400_000;
pub const MAX_GEODATA_DOMAIN_VALUE_SIZE: usize = 4 * 1024;
pub const MAX_GEODATA_ATTRIBUTE_SIZE: usize = 1024;
pub const MAX_GEODATA_CIDRS: usize = 500_000;
pub const MAX_GEODATA_CIDR_SIZE: usize = 128;

/// The exact per-entry domain cap error, kept verbatim: the app keys its
/// `category-ads` workaround off this string.
pub const GEOSITE_DOMAIN_CAP_MESSAGE: &str = "geosite contains more than 200000 domains";

#[derive(Debug, thiserror::Error)]
pub enum GeodataError {
    #[error("geodata file not found: {file_name}")]
    FileNotFound { file_name: String },
    #[error("geodata code `{code}` not found in {file_name}")]
    CodeNotFound { file_name: String, code: String },
    #[error("invalid geodata file {path}: {message}")]
    InvalidFile { path: PathBuf, message: String },
    #[error("invalid geodata path `{file_name}`: {message}")]
    InvalidPath { file_name: String, message: String },
    #[error("failed to decode geodata entry in {path}: {source}")]
    Decode {
        path: PathBuf,
        #[source]
        source: prost::DecodeError,
    },
    #[error("geodata I/O error for {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("domain matcher budget exceeded for {file_name}:{code}: {expanded} matchers, {remaining} remaining")]
    DomainMatcherBudgetExceeded {
        file_name: String,
        code: String,
        expanded: usize,
        remaining: usize,
    },
    #[error("IP matcher budget exceeded for {file_name}:{code}: {expanded} matchers, {remaining} remaining")]
    IpMatcherBudgetExceeded {
        file_name: String,
        code: String,
        expanded: usize,
        remaining: usize,
    },
    #[error("invalid domain matcher in {file_name}:{code}: {message}")]
    InvalidDomainMatcher {
        file_name: String,
        code: String,
        message: String,
    },
}

impl From<ConfigModelError> for GeodataError {
    fn from(error: ConfigModelError) -> Self {
        Self::InvalidDomainMatcher {
            file_name: String::new(),
            code: String::new(),
            message: error.to_string(),
        }
    }
}

/// A geosite.dat entry as decoded: code + its domains.
#[derive(Debug, Clone)]
pub struct GeoSiteEntry {
    pub code: String,
    pub domains: Vec<GeoDomainEntry>,
}

/// One domain in a geosite entry: type, value, attributes.
#[derive(Debug, Clone)]
pub struct GeoDomainEntry {
    /// 0 = plain, 1 = regex, 2 = domain (suffix), 3 = full.
    pub kind: i32,
    pub value: String,
    pub attributes: Vec<(String, String)>,
}

/// A geoip.dat entry as decoded: code + its CIDRs.
#[derive(Debug, Clone)]
pub struct GeoIpEntry {
    pub code: String,
    pub cidrs: Vec<IpCidr>,
    pub reverse_match: bool,
}

#[derive(Debug)]
pub struct GeodataLoader {
    search_dirs: Vec<PathBuf>,
    files: HashMap<String, IndexedGeodataFile>,
    sites: HashMap<GeodataCacheKey, Arc<GeoSite>>,
    ips: HashMap<GeodataCacheKey, Arc<GeoIp>>,
    site_selections: HashMap<GeositeSelectionKey, Arc<[usize]>>,
}

impl Default for GeodataLoader {
    fn default() -> Self {
        Self::from_dirs(default_geodata_dirs())
    }
}

impl GeodataLoader {
    pub fn from_dirs(search_dirs: Vec<PathBuf>) -> Self {
        Self {
            search_dirs,
            files: HashMap::new(),
            sites: HashMap::new(),
            ips: HashMap::new(),
            site_selections: HashMap::new(),
        }
    }

    pub fn search_dirs(&self) -> &[PathBuf] {
        &self.search_dirs
    }

    /// Loads the domain matchers of `file_name:code`, honouring `max_matchers`
    /// (the parser's remaining domain budget). Attribute filters select only
    /// the domains carrying every attribute in `attrs`.
    pub fn load_site_matchers(
        &mut self,
        file_name: &str,
        code: &str,
        attrs: &[String],
        max_matchers: usize,
    ) -> Result<Vec<DomainMatcher>, GeodataError> {
        let code = normalize_code(code);
        let site = self.load_site(file_name, &code)?;
        if attrs.is_empty() {
            self.ensure_domain_matcher_budget(file_name, &code, site.domain.len(), max_matchers)?;
            let mut matchers = Vec::with_capacity(site.domain.len());
            for domain in &site.domain {
                matchers.push(domain_to_matcher(domain, file_name, &code)?);
            }
            return Ok(matchers);
        }

        let selection_key = GeositeSelectionKey::new(file_name, &code, attrs);
        let selected = match self.site_selections.get(&selection_key) {
            Some(selected) => Arc::clone(selected),
            None => {
                let mut selected = Vec::new();
                for (index, domain) in site.domain.iter().enumerate() {
                    if domain_matches_attrs(domain, attrs) {
                        if selected.len() == max_matchers {
                            return Err(GeodataError::DomainMatcherBudgetExceeded {
                                file_name: file_name.to_owned(),
                                code,
                                expanded: max_matchers.saturating_add(1),
                                remaining: max_matchers,
                            });
                        }
                        selected.push(index);
                    }
                }
                let selected = Arc::<[usize]>::from(selected);
                self.site_selections
                    .insert(selection_key, Arc::clone(&selected));
                selected
            }
        };
        self.ensure_domain_matcher_budget(file_name, &code, selected.len(), max_matchers)?;

        let mut matchers = Vec::with_capacity(selected.len());
        for &index in selected.iter() {
            matchers.push(domain_to_matcher(&site.domain[index], file_name, &code)?);
        }
        Ok(matchers)
    }

    fn ensure_domain_matcher_budget(
        &self,
        file_name: &str,
        code: &str,
        matcher_count: usize,
        max_matchers: usize,
    ) -> Result<(), GeodataError> {
        if matcher_count > max_matchers {
            return Err(GeodataError::DomainMatcherBudgetExceeded {
                file_name: file_name.to_owned(),
                code: code.to_owned(),
                expanded: matcher_count,
                remaining: max_matchers,
            });
        }
        Ok(())
    }

    /// Inserts the routing IP rules of `file_name:code` into `matchers` and
    /// returns how many were inserted.
    pub fn load_ip_matchers(
        &mut self,
        file_name: &str,
        code: &str,
        inverse: bool,
        max_matchers: usize,
        matchers: &mut IpMatcherSetBuilder,
    ) -> Result<usize, GeodataError> {
        self.load_ip_matchers_with_asset_reverse(file_name, code, inverse, max_matchers, true, matchers)
    }

    /// Loads Xray DNS IP rules without the legacy asset-level `reverse_match` flag.
    pub fn load_dns_ip_matchers(
        &mut self,
        file_name: &str,
        code: &str,
        inverse: bool,
        max_matchers: usize,
        matchers: &mut IpMatcherSetBuilder,
    ) -> Result<usize, GeodataError> {
        self.load_ip_matchers_with_asset_reverse(file_name, code, inverse, max_matchers, false, matchers)
    }

    fn load_ip_matchers_with_asset_reverse(
        &mut self,
        file_name: &str,
        code: &str,
        inverse: bool,
        max_matchers: usize,
        apply_asset_reverse: bool,
        matchers: &mut IpMatcherSetBuilder,
    ) -> Result<usize, GeodataError> {
        let code = normalize_code(code);
        let geoip = self.load_ip(file_name, &code)?;
        if geoip.cidr.len() > max_matchers {
            return Err(GeodataError::IpMatcherBudgetExceeded {
                file_name: file_name.to_owned(),
                code,
                expanded: geoip.cidr.len(),
                remaining: max_matchers,
            });
        }
        let inverse = inverse ^ (apply_asset_reverse && geoip.reverse_match);
        for cidr in &geoip.cidr {
            matchers.insert_geoip_cidr(cidr_to_ip_cidr(cidr, file_name, &code)?.cidr(), inverse);
        }
        Ok(geoip.cidr.len())
    }

    /// Loads (and validates) one geosite entry. The 200,000-domain cap is
    /// enforced here, at load time, before the entry is decoded.
    pub fn load_site(&mut self, file_name: &str, code: &str) -> Result<Arc<GeoSite>, GeodataError> {
        let key = GeodataCacheKey::new(file_name, code);
        if let Some(site) = self.sites.get(&key) {
            return Ok(Arc::clone(site));
        }

        let site = Arc::new(self.load_entry::<GeoSite>(
            file_name,
            code,
            validate_geo_site_body,
            |site| &site.code,
        )?);
        self.sites.insert(key, Arc::clone(&site));
        Ok(site)
    }

    /// Loads one geoip entry, validating its body at load time.
    pub fn load_ip(&mut self, file_name: &str, code: &str) -> Result<Arc<GeoIp>, GeodataError> {
        let key = GeodataCacheKey::new(file_name, code);
        if let Some(geoip) = self.ips.get(&key) {
            return Ok(Arc::clone(geoip));
        }

        let geoip = Arc::new(self.load_entry::<GeoIp>(
            file_name,
            code,
            validate_geo_ip_body,
            |geoip| &geoip.code,
        )?);
        self.ips.insert(key, Arc::clone(&geoip));
        Ok(geoip)
    }

    /// Checks that `file_name` holds `code`, as Xray-core's `checkFile` does
    /// for a rule it only validates: the file is indexed, but no entry is
    /// decoded and no matcher is built — so a code over the domain cap still
    /// passes this check and only fails when actually loaded.
    pub fn check_code(&mut self, file_name: &str, code: &str) -> Result<(), GeodataError> {
        let code = normalize_code(code);
        if self.indexed_file(file_name)?.entries.contains_key(&code) {
            return Ok(());
        }
        Err(GeodataError::CodeNotFound {
            file_name: file_name.to_owned(),
            code,
        })
    }

    fn indexed_file(&mut self, file_name: &str) -> Result<&mut IndexedGeodataFile, GeodataError> {
        if !self.files.contains_key(file_name) {
            let (file, path) = self.open_file(file_name)?;
            let indexed = IndexedGeodataFile::new(file, path)?;
            self.files.insert(file_name.to_owned(), indexed);
        }
        Ok(self
            .files
            .get_mut(file_name)
            .expect("geodata file was inserted above"))
    }

    fn load_entry<M>(
        &mut self,
        file_name: &str,
        code: &str,
        validate_body: fn(&[u8]) -> Result<(), String>,
        decoded_code: fn(&M) -> &str,
    ) -> Result<M, GeodataError>
    where
        M: Message + Default,
    {
        let indexed = self.indexed_file(file_name)?;
        let path = indexed.path.clone();
        let body = indexed
            .read_entry(code)?
            .ok_or_else(|| GeodataError::CodeNotFound {
                file_name: file_name.to_owned(),
                code: code.to_owned(),
            })?;
        validate_body(&body).map_err(|message| GeodataError::InvalidFile {
            path: path.clone(),
            message,
        })?;

        let decoded = M::decode(body.as_slice()).map_err(|source| GeodataError::Decode {
            path: path.clone(),
            source,
        })?;
        if decoded_code(&decoded) != code {
            return Err(GeodataError::InvalidFile {
                path,
                message: "decoded geodata code does not match its index entry".to_owned(),
            });
        }
        Ok(decoded)
    }

    fn open_file(&self, file_name: &str) -> Result<(File, PathBuf), GeodataError> {
        let requested = Path::new(file_name);
        if file_name.is_empty()
            || requested.is_absolute()
            || requested
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
        {
            return Err(GeodataError::InvalidPath {
                file_name: file_name.to_owned(),
                message: "path must contain only normal components relative to a configured geodata directory"
                    .to_owned(),
            });
        }
        for dir in &self.search_dirs {
            let candidate = dir.join(requested);
            match open_file_beneath(dir, requested) {
                Ok(file) => return Ok((file, candidate)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(GeodataError::Io {
                        path: candidate,
                        source: error,
                    })
                }
            }
        }
        Err(GeodataError::FileNotFound {
            file_name: file_name.to_owned(),
        })
    }
}

/// Default geodata search directories: the current executable's directory
/// first, then the working directory's `assets` and the working directory.
pub fn default_geodata_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dirs.push(dir.to_path_buf());
        }
    }
    dirs.push(PathBuf::from("assets"));
    dirs.push(PathBuf::from("."));
    dirs
}

/// Opens `requested` (a relative file name) beneath `root`: every component
/// is resolved without following a symlink out of the tree, and FIFOs are
/// refused rather than opened (opening one would block).
fn open_file_beneath(root: &Path, requested: &Path) -> io::Result<File> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let relative = requested;
    let components: Vec<_> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    if components.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "geodata path must name a file",
        ));
    }
    let mut current = root.clone();
    for (index, name) in components.iter().enumerate() {
        let last = index + 1 == components.len();
        current.push(name);
        let metadata = std::fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() {
            let target = std::fs::read_link(&current)?;
            let joined = if target.is_absolute() {
                target
            } else {
                current.parent().unwrap_or(&root).join(target)
            };
            // Canonicalize the link target and require it to stay under root.
            let resolved = joined.canonicalize().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "geodata symlink target does not exist",
                )
            })?;
            if !resolved.starts_with(&root) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "geodata path escapes its directory through a symlink",
                ));
            }
            current = resolved;
        }
        if last && current.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::IsADirectory,
                "geodata path is a directory",
            ));
        }
    }
    let metadata = std::fs::metadata(&current)?;
    if metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::IsADirectory,
            "geodata path is a directory",
        ));
    }
    #[cfg(unix)]
    if metadata.file_type().is_fifo() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "geodata path is a FIFO",
        ));
    }
    if metadata.len() > MAX_GEODATA_FILE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "geodata file exceeds the 128 MiB limit",
        ));
    }
    File::open(&current)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GeodataCacheKey {
    file_name: String,
    code: String,
}

impl GeodataCacheKey {
    fn new(file_name: &str, code: &str) -> Self {
        Self {
            file_name: file_name.to_owned(),
            code: normalize_code(code),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GeositeSelectionKey {
    file_name: String,
    code: String,
    attrs: Vec<String>,
}

impl GeositeSelectionKey {
    fn new(file_name: &str, code: &str, attrs: &[String]) -> Self {
        Self {
            file_name: file_name.to_owned(),
            code: normalize_code(code),
            attrs: attrs.to_vec(),
        }
    }
}

/// A geodata file indexed by code: each entry's byte range, read once.
#[derive(Debug)]
struct IndexedGeodataFile {
    path: PathBuf,
    entries: HashMap<String, (u64, u64)>,
}

impl IndexedGeodataFile {
    fn new(file: File, path: PathBuf) -> Result<Self, GeodataError> {
        let indexed = index_geodata_file(file, &path)?;
        Ok(Self {
            path,
            entries: indexed,
        })
    }

    /// Reads one entry's body, bounded before allocation: the entry size
    /// is known from the index, so an oversized entry is refused without
    /// allocating for it.
    fn read_entry(&mut self, code: &str) -> Result<Option<Vec<u8>>, GeodataError> {
        let Some(&(offset, len)) = self.entries.get(code) else {
            return Ok(None);
        };
        if len as usize > MAX_GEODATA_ENTRY_SIZE {
            return Err(GeodataError::InvalidFile {
                path: self.path.clone(),
                message: format!("geodata entry `{code}` exceeds the 32 MiB limit"),
            });
        }
        let mut file = File::open(&self.path).map_err(|source| GeodataError::Io {
            path: self.path.clone(),
            source,
        })?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|source| GeodataError::Io {
                path: self.path.clone(),
                source,
            })?;
        let mut body = vec![0_u8; len as usize];
        file.read_exact(&mut body).map_err(|source| GeodataError::Io {
            path: self.path.clone(),
            source,
        })?;
        Ok(Some(body))
    }
}

/// Scans a geodata file's protobuf fields for top-level entries
/// (field 1, length-delimited), recording each entry's code (its field-1
/// string) and byte range. Bounded: at most 65,536 entries and 8 MiB of
/// code bytes in total.
fn index_geodata_file(file: File, path: &Path) -> Result<HashMap<String, (u64, u64)>, GeodataError> {
    let mut reader = BufReader::new(file);
    let mut entries: HashMap<String, (u64, u64)> = HashMap::new();
    let mut code_bytes = 0usize;
    let mut offset: u64 = 0;
    loop {
        let field_start = offset;
        let Some((field_number, wire_type, header_len)) = read_field_header(&mut reader, path)? else {
            break;
        };
        offset += header_len;
        if wire_type != 2 {
            let skipped = skip_field(&mut reader, wire_type, path)?;
            offset += skipped;
            continue;
        }
        let (len, varint_len) = read_bounded_varint(&mut reader, path)?;
        offset += varint_len as u64;
        let entry_len = len;
        if entry_len > MAX_GEODATA_ENTRY_SIZE as u64 {
            // Still record the range; the size check fires on read.
        }
        if field_number == 1 {
            let code = scan_entry_code(&mut reader, entry_len, path)?;
            offset += entry_len;
            if entries.len() == MAX_GEODATA_INDEX_ENTRIES {
                return Err(GeodataError::InvalidFile {
                    path: path.to_owned(),
                    message: "geodata file holds more than 65536 entries".to_owned(),
                });
            }
            code_bytes += code.len();
            if code_bytes > MAX_GEODATA_INDEX_CODE_BYTES {
                return Err(GeodataError::InvalidFile {
                    path: path.to_owned(),
                    message: "geodata index holds more than 8 MiB of codes".to_owned(),
                });
            }
            // Duplicate codes: the last entry wins, as protobuf decode does.
            entries.insert(code, (field_start + header_len + varint_len as u64, entry_len));
        } else {
            skip_bytes(&mut reader, entry_len, path)?;
            offset += entry_len;
        }
    }
    Ok(entries)
}

/// Reads one protobuf field header. Returns `None` at EOF.
fn read_field_header(
    reader: &mut impl Read,
    path: &Path,
) -> Result<Option<(u64, u64, u64)>, GeodataError> {
    let mut first = [0_u8; 1];
    match reader.read(&mut first) {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(source) => return Err(GeodataError::Io { path: path.to_owned(), source }),
    }
    let mut tag = first[0] as u64;
    let mut header_len = 1u64;
    if tag & 0x80 != 0 {
        let (rest, len) = read_varint_continuation(reader, tag, path)?;
        tag = rest;
        header_len += len;
    }
    Ok(Some((tag >> 3, tag & 0x07, header_len)))
}

fn read_varint_continuation(
    reader: &mut impl Read,
    first: u64,
    path: &Path,
) -> Result<(u64, u64), GeodataError> {
    let mut value = first & 0x7f;
    let mut shift = 7;
    let mut len = 0u64;
    loop {
        let mut byte = [0_u8; 1];
        reader.read_exact(&mut byte).map_err(|source| GeodataError::Io {
            path: path.to_owned(),
            source,
        })?;
        len += 1;
        value |= ((byte[0] & 0x7f) as u64) << shift;
        if byte[0] & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 70 {
            return Err(GeodataError::InvalidFile {
                path: path.to_owned(),
                message: "varint overflows 64 bits".to_owned(),
            });
        }
    }
    Ok((value, len))
}

fn read_bounded_varint(reader: &mut impl Read, path: &Path) -> Result<(u64, usize), GeodataError> {
    let mut value: u64 = 0;
    let mut shift = 0;
    let mut len = 0usize;
    loop {
        let mut byte = [0_u8; 1];
        reader.read_exact(&mut byte).map_err(|source| GeodataError::Io {
            path: path.to_owned(),
            source,
        })?;
        len += 1;
        value |= ((byte[0] & 0x7f) as u64) << shift;
        if byte[0] & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 70 || len > 10 {
            return Err(GeodataError::InvalidFile {
                path: path.to_owned(),
                message: "varint overflows 64 bits".to_owned(),
            });
        }
    }
    Ok((value, len))
}

fn skip_field(reader: &mut impl Read, wire_type: u64, path: &Path) -> Result<u64, GeodataError> {
    match wire_type {
        0 => {
            let (_, len) = read_bounded_varint(reader, path)?;
            Ok(len as u64)
        }
        1 => {
            skip_bytes(reader, 8, path)?;
            Ok(8)
        }
        5 => {
            skip_bytes(reader, 4, path)?;
            Ok(4)
        }
        _ => Err(GeodataError::InvalidFile {
            path: path.to_owned(),
            message: format!("unsupported protobuf wire type {wire_type}"),
        }),
    }
}

fn skip_bytes(reader: &mut impl Read, mut count: u64, path: &Path) -> Result<(), GeodataError> {
    let mut buf = [0_u8; 8192];
    while count > 0 {
        let want = count.min(buf.len() as u64) as usize;
        let read = reader.read(&mut buf[..want]).map_err(|source| GeodataError::Io {
            path: path.to_owned(),
            source,
        })?;
        if read == 0 {
            return Err(GeodataError::InvalidFile {
                path: path.to_owned(),
                message: "unexpected end of geodata file".to_owned(),
            });
        }
        count -= read as u64;
    }
    Ok(())
}

/// Reads an entry's code: the first field-1 length-delimited string in its
/// body, without decoding the rest. Later field-1 values win, as in
/// protobuf decode.
fn scan_entry_code(
    reader: &mut impl Read,
    entry_len: u64,
    path: &Path,
) -> Result<String, GeodataError> {
    if entry_len > MAX_GEODATA_ENTRY_SIZE as u64 {
        return Err(GeodataError::InvalidFile {
            path: path.to_owned(),
            message: "geodata entry exceeds the 32 MiB limit".to_owned(),
        });
    }
    let mut body = vec![0_u8; entry_len as usize];
    reader.read_exact(&mut body).map_err(|source| GeodataError::Io {
        path: path.to_owned(),
        source,
    })?;
    let mut code = String::new();
    let mut rest = body.as_slice();
    while !rest.is_empty() {
        let Some((tag, used)) = decode_varint_from_slice(rest) else {
            return Err(GeodataError::InvalidFile {
                path: path.to_owned(),
                message: "malformed protobuf tag in geodata entry".to_owned(),
            });
        };
        rest = &rest[used..];
        let wire_type = tag & 0x07;
        let field_number = tag >> 3;
        if wire_type != 2 {
            match skip_bounded(&mut rest, wire_type) {
                Ok(()) => continue,
                Err(message) => {
                    return Err(GeodataError::InvalidFile {
                        path: path.to_owned(),
                        message,
                    })
                }
            }
        }
        let Some((len, used)) = decode_varint_from_slice(rest) else {
            return Err(GeodataError::InvalidFile {
                path: path.to_owned(),
                message: "malformed protobuf length in geodata entry".to_owned(),
            });
        };
        rest = &rest[used..];
        let len = len as usize;
        if rest.len() < len {
            return Err(GeodataError::InvalidFile {
                path: path.to_owned(),
                message: "truncated protobuf field in geodata entry".to_owned(),
            });
        }
        if field_number == 1 {
            let bytes = &rest[..len];
            if bytes.len() > MAX_GEODATA_CODE_SIZE {
                return Err(GeodataError::InvalidFile {
                    path: path.to_owned(),
                    message: "geodata code exceeds 256 bytes".to_owned(),
                });
            }
            code = String::from_utf8_lossy(bytes).into_owned();
        }
        rest = &rest[len..];
    }
    Ok(code)
}

fn decode_varint_from_slice(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
        shift += 7;
        if shift >= 70 {
            return None;
        }
    }
    None
}

fn skip_bounded(rest: &mut &[u8], wire_type: u64) -> Result<(), String> {
    match wire_type {
        0 => {
            decode_varint_from_slice(rest)
                .map(|(_, used)| *rest = &rest[used..])
                .ok_or_else(|| "truncated varint in geodata entry".to_owned())
        }
        1 => {
            if rest.len() < 8 {
                return Err("truncated 64-bit field in geodata entry".to_owned());
            }
            *rest = &rest[8..];
            Ok(())
        }
        5 => {
            if rest.len() < 4 {
                return Err("truncated 32-bit field in geodata entry".to_owned());
            }
            *rest = &rest[4..];
            Ok(())
        }
        _ => Err(format!("unsupported protobuf wire type {wire_type}")),
    }
}

/// Validates a geosite entry body without fully decoding it: counts field-2
/// (domain) entries and refuses the moment the count passes 200,000.
/// This runs at load time, in `load_site`, not at config-check time.
fn validate_geo_site_body(body: &[u8]) -> Result<(), String> {
    let mut total_attributes = 0usize;
    visit_length_delimited_fields(body, |field_number, value| {
        if field_number != 2 {
            return Ok(());
        }
        validate_geo_domain_body(value, &mut total_attributes)
    })?;
    Ok(())
}

fn validate_geo_domain_body(body: &[u8], total_attributes: &mut usize) -> Result<(), String> {
    visit_length_delimited_fields(body, |field_number, value| {
        if field_number == 3 {
            *total_attributes += 1;
            if *total_attributes > MAX_GEODATA_DOMAIN_ATTRIBUTES {
                return Err("geosite contains more than 400000 domain attributes".to_owned());
            }
            if value.len() > MAX_GEODATA_ATTRIBUTE_SIZE {
                return Err("geosite domain attribute exceeds 1024 bytes".to_owned());
            }
        }
        Ok(())
    })
}

fn validate_geo_ip_body(body: &[u8]) -> Result<(), String> {
    let mut cidrs = 0usize;
    visit_length_delimited_fields(body, |field_number, value| {
        if field_number == 2 {
            cidrs += 1;
            if cidrs > MAX_GEODATA_CIDRS {
                return Err("geoip contains more than 500000 CIDRs".to_owned());
            }
            if value.len() > MAX_GEODATA_CIDR_SIZE {
                return Err("geoip CIDR exceeds 128 bytes".to_owned());
            }
        }
        Ok(())
    })
}

/// Walks a protobuf message's length-delimited fields, calling `visit` for
/// each. The geosite domain-count check lives in the caller: `visit` sees
/// field 2 once per domain, so counting there is the cap.
fn visit_length_delimited_fields(
    body: &[u8],
    mut visit: impl FnMut(u64, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let mut rest = body;
    let mut domains = 0usize;
    while !rest.is_empty() {
        let Some((tag, used)) = decode_varint_from_slice(rest) else {
            return Err("malformed protobuf tag in geodata entry".to_owned());
        };
        rest = &rest[used..];
        let wire_type = tag & 0x07;
        let field_number = tag >> 3;
        if wire_type != 2 {
            skip_bounded(&mut rest, wire_type)?;
            continue;
        }
        let Some((len, used)) = decode_varint_from_slice(rest) else {
            return Err("malformed protobuf length in geodata entry".to_owned());
        };
        rest = &rest[used..];
        let len = len as usize;
        if rest.len() < len {
            return Err("truncated protobuf field in geodata entry".to_owned());
        }
        let value = &rest[..len];
        if field_number == 2 {
            domains += 1;
            if domains > MAX_GEODATA_DOMAINS {
                return Err(GEOSITE_DOMAIN_CAP_MESSAGE.to_owned());
            }
        }
        visit(field_number, value)?;
        rest = &rest[len..];
    }
    Ok(())
}

fn domain_matches_attrs(domain: &GeoDomain, attrs: &[String]) -> bool {
    attrs.iter().all(|attr| {
        domain
            .attribute
            .iter()
            .any(|attribute| attribute.key == *attr)
    })
}

fn domain_to_matcher(
    domain: &GeoDomain,
    file_name: &str,
    code: &str,
) -> Result<DomainMatcher, GeodataError> {
    if domain.value.len() > MAX_GEODATA_DOMAIN_VALUE_SIZE {
        return Err(GeodataError::InvalidDomainMatcher {
            file_name: file_name.to_owned(),
            code: code.to_owned(),
            message: "geosite domain value exceeds 4096 bytes".to_owned(),
        });
    }
    let matcher = match domain.r#type {
        0 => DomainMatcher::Keyword(domain.value.clone()),
        1 => RegexMatcher::new(domain.value.clone())
            .map(DomainMatcher::Regex)
            .map_err(|error| GeodataError::InvalidDomainMatcher {
                file_name: file_name.to_owned(),
                code: code.to_owned(),
                message: error.to_string(),
            })?,
        2 => DomainMatcher::Suffix(domain.value.clone()),
        3 => DomainMatcher::Full(domain.value.clone()),
        other => {
            return Err(GeodataError::InvalidDomainMatcher {
                file_name: file_name.to_owned(),
                code: code.to_owned(),
                message: format!("unknown geosite domain type {other}"),
            })
        }
    };
    Ok(matcher)
}

fn cidr_to_ip_cidr(cidr: &GeoCidr, file_name: &str, code: &str) -> Result<IpCidr, GeodataError> {
    let ip = match cidr.ip.len() {
        4 => IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(cidr.ip.as_slice()).map_err(|_| GeodataError::InvalidFile {
                path: PathBuf::from(file_name),
                message: format!("geoip {file_name}:{code} holds a malformed IPv4 address"),
            })?,
        )),
        16 => IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(cidr.ip.as_slice()).map_err(|_| GeodataError::InvalidFile {
                path: PathBuf::from(file_name),
                message: format!("geoip {file_name}:{code} holds a malformed IPv6 address"),
            })?,
        )),
        len => {
            return Err(GeodataError::InvalidFile {
                path: PathBuf::from(file_name),
                message: format!("geoip {file_name}:{code} holds a {len}-byte IP address"),
            })
        }
    };
    let prefix = u8::try_from(cidr.prefix).unwrap_or(u8::MAX);
    IpCidr::new(ip, prefix).map_err(|error| GeodataError::InvalidFile {
        path: PathBuf::from(file_name),
        message: format!("geoip {file_name}:{code} holds an invalid CIDR: {error}"),
    })
}

fn normalize_code(code: &str) -> String {
    code.to_ascii_uppercase()
}

/// v2ray geodata protobuf messages, decoded with prost.
///
/// GeoSiteList { repeated GeoSite entry = 1 }
/// GeoSite { string code = 1; repeated Domain domain = 2 }
/// Domain { DomainType type = 1; string value = 2; repeated Attribute attribute = 3 }
/// Attribute { string key = 1; }
/// GeoIPList { repeated GeoIP entry = 1 }
/// GeoIP { string code = 1; repeated CIDR cidr = 2; bool reverse_match = 3 }
/// CIDR { bytes ip = 1; uint32 prefix = 2 }
#[derive(Clone, PartialEq, prost::Message)]
pub struct GeoSite {
    #[prost(string, tag = "1")]
    pub code: String,
    #[prost(message, repeated, tag = "2")]
    pub domain: Vec<GeoDomain>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GeoDomain {
    #[prost(enumeration = "GeoDomainType", tag = "1")]
    pub r#type: i32,
    #[prost(string, tag = "2")]
    pub value: String,
    #[prost(message, repeated, tag = "3")]
    pub attribute: Vec<GeoDomainAttribute>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum GeoDomainType {
    Plain = 0,
    Regex = 1,
    Domain = 2,
    Full = 3,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GeoDomainAttribute {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GeoIp {
    #[prost(string, tag = "1")]
    pub code: String,
    #[prost(message, repeated, tag = "2")]
    pub cidr: Vec<GeoCidr>,
    #[prost(bool, tag = "3")]
    pub reverse_match: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GeoCidr {
    #[prost(bytes = "vec", tag = "1")]
    pub ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub prefix: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut value: u64, output: &mut Vec<u8>) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                output.push(byte);
                break;
            }
            output.push(byte | 0x80);
        }
    }

    fn write_entry_file(path: &Path, bodies: &[Vec<u8>]) {
        let mut file = Vec::new();
        for body in bodies {
            encode_varint(0x0a, &mut file);
            encode_varint(body.len() as u64, &mut file);
            file.extend_from_slice(body);
        }
        std::fs::write(path, file).unwrap();
    }

    fn site_body(code: &str, domains: usize) -> Vec<u8> {
        let mut body = Vec::new();
        encode_varint(0x0a, &mut body);
        encode_varint(code.len() as u64, &mut body);
        body.extend_from_slice(code.as_bytes());
        for _ in 0..domains {
            let mut domain = Vec::new();
            encode_varint(0x10, &mut domain);
            encode_varint(2, &mut domain);
            encode_varint(0x12, &mut domain);
            encode_varint(9, &mut domain);
            domain.extend_from_slice(b"example.com");
            encode_varint(0x12, &mut body);
            encode_varint(domain.len() as u64, &mut body);
            body.extend_from_slice(&domain);
        }
        body
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dmcore-geodata-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn geosite_over_domain_cap_is_rejected_at_load() {
        let dir = unique_temp_dir("cap");
        let path = dir.join("geosite.dat");
        write_entry_file(&path, &[site_body("CATEGORY-ADS-ALL", MAX_GEODATA_DOMAINS + 1)]);
        let mut loader = GeodataLoader::from_dirs(vec![dir.clone()]);
        let error = loader
            .load_site("geosite.dat", "category-ads-all")
            .expect_err("over-cap entry must fail at load");
        assert!(matches!(error, GeodataError::InvalidFile { message, .. } if message == GEOSITE_DOMAIN_CAP_MESSAGE));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checking_a_code_reads_only_the_index() {
        let dir = unique_temp_dir("check");
        let path = dir.join("geosite.dat");
        write_entry_file(&path, &[site_body("CN", 3)]);
        let mut loader = GeodataLoader::from_dirs(vec![dir.clone()]);
        assert!(loader.check_code("geosite.dat", "cn").is_ok());
        assert!(loader.check_code("geosite.dat", "missing").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn geodata_loader_rejects_absolute_and_parent_paths() {
        let mut loader = GeodataLoader::from_dirs(vec![PathBuf::from("/tmp")]);
        assert!(loader.check_code("/etc/passwd", "x").is_err());
        assert!(loader.check_code("../geosite.dat", "x").is_err());
    }
}
