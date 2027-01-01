use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use super::mmdb::{Mmdb, MmdbKind};
use crate::config::parse_asn_payload;
use crate::error::{AppError, AppResult};

#[derive(Clone, Debug, Default)]
pub struct SiteRule {
    pub domain: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<String>,
}

impl SiteRule {
    pub fn is_empty(&self) -> bool {
        self.domain.is_empty()
            && self.domain_suffix.is_empty()
            && self.domain_keyword.is_empty()
            && self.domain_regex.is_empty()
    }

    fn merge(&mut self, other: SiteRule) {
        self.domain.extend(other.domain);
        self.domain_suffix.extend(other.domain_suffix);
        self.domain_keyword.extend(other.domain_keyword);
        self.domain_regex.extend(other.domain_regex);
    }
}

#[derive(Clone, Debug, Default)]
pub struct GeoStore {
    runtime_dir: PathBuf,
    sites: Arc<OnceLock<Option<BTreeMap<String, SiteRule>>>>,
    ips: Arc<OnceLock<Option<BTreeMap<String, Vec<String>>>>>,
    geoip: Arc<OnceLock<Option<Mmdb>>>,
    asn: Arc<OnceLock<Option<Mmdb>>>,
}

impl GeoStore {
    pub fn load(runtime_dir: &Path) -> Self {
        Self {
            runtime_dir: runtime_dir.to_path_buf(),
            sites: Arc::new(OnceLock::new()),
            ips: Arc::new(OnceLock::new()),
            geoip: Arc::new(OnceLock::new()),
            asn: Arc::new(OnceLock::new()),
        }
    }

    fn sites(&self) -> Option<&BTreeMap<String, SiteRule>> {
        self.sites
            .get_or_init(|| {
                ["GeoSite.dat", "geosite.dat"].iter().find_map(|file| {
                    crate::core::geo::read_verified_geo(&self.runtime_dir, file)
                        .and_then(|bytes| parse_geosite(&bytes).ok())
                })
            })
            .as_ref()
    }

    fn ips(&self) -> Option<&BTreeMap<String, Vec<String>>> {
        self.ips
            .get_or_init(|| {
                ["geoip.dat", "GeoIP.dat"].iter().find_map(|file| {
                    crate::core::geo::read_verified_geo(&self.runtime_dir, file)
                        .and_then(|bytes| parse_geoip(&bytes).ok())
                })
            })
            .as_ref()
    }

    fn geoip_db(&self) -> Option<&Mmdb> {
        self.geoip
            .get_or_init(|| {
                load_mmdb(
                    &self.runtime_dir,
                    &["geoip.metadb", "GeoIP.metadb"],
                    MmdbKind::MetaGeoip,
                )
                .or_else(|| {
                    load_mmdb(
                        &self.runtime_dir,
                        &[
                            "Country.mmdb",
                            "country.mmdb",
                            ".Country.mmdb.legacy",
                            ".country.mmdb.legacy",
                        ],
                        MmdbKind::Country,
                    )
                })
            })
            .as_ref()
    }

    fn asn_db(&self) -> Option<&Mmdb> {
        self.asn
            .get_or_init(|| {
                load_mmdb(
                    &self.runtime_dir,
                    &[
                        "ASN.mmdb",
                        "asn.mmdb",
                        "GeoLite2-ASN.mmdb",
                        "geolite2-asn.mmdb",
                    ],
                    MmdbKind::Asn,
                )
            })
            .as_ref()
    }

    pub fn site(&self, raw: &str) -> Option<&SiteRule> {
        let sites = self.sites()?;
        for name in site_names(raw) {
            if let Some(rule) = sites.get(&name) {
                if !rule.is_empty() {
                    return Some(rule);
                }
            }
        }
        None
    }

    pub fn ip(&self, raw: &str) -> Option<&[String]> {
        let ips = self.ips()?;
        for name in ip_names(raw) {
            if let Some(cidrs) = ips.get(&name) {
                if !cidrs.is_empty() {
                    return Some(cidrs);
                }
            }
        }
        None
    }

    pub fn country_matches(&self, raw: &str, ip: IpAddr) -> Option<bool> {
        let mmdb = self.geoip_db()?;
        let lower = raw.trim().to_ascii_lowercase();
        let code = lower.strip_prefix("geoip:").unwrap_or(&lower).trim();
        if code.is_empty() {
            return Some(false);
        }
        Some(mmdb.matches_geoip(ip, code))
    }

    pub fn asn_matches(&self, raw: &str, ip: IpAddr) -> Option<bool> {
        let mmdb = self.asn_db()?;
        let Some(number) = parse_asn_payload(raw) else {
            return Some(false);
        };
        Some(
            mmdb.autonomous_system_number(ip)
                .is_some_and(|actual| actual == number),
        )
    }
}

fn load_mmdb(runtime_dir: &Path, files: &[&str], kind: MmdbKind) -> Option<Mmdb> {
    files.iter().find_map(|file| {
        crate::core::geo::read_verified_geo(runtime_dir, file)
            .and_then(Mmdb::parse)
            .filter(|mmdb| mmdb.kind() == kind)
    })
}

fn site_names(raw: &str) -> Vec<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let stripped = lower.strip_prefix("geosite:").unwrap_or(&lower).to_string();
    let mut names = Vec::new();
    let mut push = |name: String| {
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    };
    push(stripped.clone());
    if let Some(rest) = stripped.strip_prefix("geosite-") {
        push(rest.to_string());
    }
    if let Some(base) = stripped.strip_suffix("-cn") {
        if !base.is_empty() && !base.contains('!') && !base.contains('@') {
            push(format!("{base}@cn"));
        }
    }
    if stripped.contains('@') {
        push(stripped.replace('@', "-"));
    }
    names
}

fn ip_names(raw: &str) -> Vec<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let stripped = lower.strip_prefix("geoip:").unwrap_or(&lower).to_string();
    let mut names = vec![stripped.clone()];
    if let Some(rest) = stripped.strip_prefix("geoip-") {
        if !rest.is_empty() && !names.iter().any(|name| name == rest) {
            names.push(rest.to_string());
        }
    }
    names
}

struct Proto<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Proto<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn done(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut value: u64 = 0;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.bytes.len() {
                return Err("字段长度不足".to_string());
            }
            let byte = self.bytes[self.pos];
            self.pos += 1;
            if shift >= 64 {
                return Err("varint 溢出".to_string());
            }
            value |= ((byte & 0x7f) as u64) << shift;
            if shift == 63 && byte > 1 {
                return Err("varint 溢出".to_string());
            }
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    fn key(&mut self) -> Result<(u32, u8), String> {
        let key = self.varint()?;
        let field = (key >> 3) as u32;
        let wire = (key & 7) as u8;
        if field == 0 {
            return Err("字段编号为 0".to_string());
        }
        Ok((field, wire))
    }

    fn length_bytes(&mut self) -> Result<&'a [u8], String> {
        let length = self.varint()?;
        let length = usize::try_from(length).map_err(|_| "字段过长".to_string())?;
        let end = self
            .pos
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| "字段长度越界".to_string())?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn skip(&mut self, wire: u8) -> Result<(), String> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => {
                self.pos = self
                    .pos
                    .checked_add(8)
                    .filter(|end| *end <= self.bytes.len())
                    .ok_or_else(|| "定长字段越界".to_string())?;
            }
            2 => {
                self.length_bytes()?;
            }
            5 => {
                self.pos = self
                    .pos
                    .checked_add(4)
                    .filter(|end| *end <= self.bytes.len())
                    .ok_or_else(|| "定长字段越界".to_string())?;
            }
            _ => return Err(format!("不支持的 wire type：{wire}")),
        }
        Ok(())
    }
}

pub fn parse_geosite(bytes: &[u8]) -> AppResult<BTreeMap<String, SiteRule>> {
    let mut map: BTreeMap<String, SiteRule> = BTreeMap::new();
    let mut proto = Proto::new(bytes);
    while !proto.done() {
        let (field, wire) = proto.key().map_err(bad_dat)?;
        if field == 1 && wire == 2 {
            let entry = proto.length_bytes().map_err(bad_dat)?;
            let (code, rule) = parse_geosite_entry(entry).map_err(bad_dat)?;
            let key = code.trim().to_ascii_lowercase();
            if !key.is_empty() && !rule.is_empty() {
                map.entry(key).or_default().merge(rule);
            }
        } else {
            proto.skip(wire).map_err(bad_dat)?;
        }
    }
    if map.is_empty() {
        return Err(bad_dat("GeoSite 数据为空"));
    }
    Ok(map)
}

fn parse_geosite_entry(bytes: &[u8]) -> Result<(String, SiteRule), String> {
    let mut proto = Proto::new(bytes);
    let mut code = String::new();
    let mut rule = SiteRule::default();
    while !proto.done() {
        let (field, wire) = proto.key()?;
        match (field, wire) {
            (1, 2) => {
                let raw = proto.length_bytes()?;
                code = std::str::from_utf8(raw)
                    .map_err(|_| "GeoSite 国家码不是有效 UTF-8".to_string())?
                    .to_string();
            }
            (2, 2) => {
                let domain = proto.length_bytes()?;
                parse_geosite_domain(domain, &mut rule)?;
            }
            _ => proto.skip(wire)?,
        }
    }
    Ok((code, rule))
}

fn parse_geosite_domain(bytes: &[u8], rule: &mut SiteRule) -> Result<(), String> {
    let mut proto = Proto::new(bytes);
    let mut kind = 0u64;
    let mut value: Option<String> = None;
    while !proto.done() {
        let (field, wire) = proto.key()?;
        match (field, wire) {
            (1, 0) => kind = proto.varint()?,
            (2, 2) => {
                let raw = proto.length_bytes()?;
                value = Some(
                    std::str::from_utf8(raw)
                        .map_err(|_| "GeoSite 域名不是有效 UTF-8".to_string())?
                        .trim()
                        .to_string(),
                );
            }
            _ => proto.skip(wire)?,
        }
    }
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(());
    };
    match kind {
        0 => rule.domain_keyword.push(value),
        1 => rule.domain_regex.push(value),
        2 => rule.domain_suffix.push(value),
        3 => rule.domain.push(value),
        other => return Err(format!("不支持的 GeoSite 域名类型：{other}")),
    }
    Ok(())
}

pub fn parse_geoip(bytes: &[u8]) -> AppResult<BTreeMap<String, Vec<String>>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut proto = Proto::new(bytes);
    while !proto.done() {
        let (field, wire) = proto.key().map_err(bad_dat)?;
        if field == 1 && wire == 2 {
            let entry = proto.length_bytes().map_err(bad_dat)?;
            let (code, cidrs) = parse_geoip_entry(entry).map_err(bad_dat)?;
            let key = code.trim().to_ascii_lowercase();
            if !key.is_empty() && !cidrs.is_empty() {
                map.entry(key).or_default().extend(cidrs);
            }
        } else {
            proto.skip(wire).map_err(bad_dat)?;
        }
    }
    if map.is_empty() {
        return Err(bad_dat("GeoIP 数据为空"));
    }
    Ok(map)
}

fn parse_geoip_entry(bytes: &[u8]) -> Result<(String, Vec<String>), String> {
    let mut proto = Proto::new(bytes);
    let mut code = String::new();
    let mut cidrs = Vec::new();
    while !proto.done() {
        let (field, wire) = proto.key()?;
        match (field, wire) {
            (1, 2) => {
                let raw = proto.length_bytes()?;
                code = std::str::from_utf8(raw)
                    .map_err(|_| "GeoIP 国家码不是有效 UTF-8".to_string())?
                    .to_string();
            }
            (2, 2) => {
                let cidr = proto.length_bytes()?;
                cidrs.push(parse_geoip_cidr(cidr)?);
            }
            _ => proto.skip(wire)?,
        }
    }
    Ok((code, cidrs))
}

fn parse_geoip_cidr(bytes: &[u8]) -> Result<String, String> {
    let mut proto = Proto::new(bytes);
    let mut ip: Option<Vec<u8>> = None;
    let mut prefix: Option<u32> = None;
    while !proto.done() {
        let (field, wire) = proto.key()?;
        match (field, wire) {
            (1, 2) => ip = Some(proto.length_bytes()?.to_vec()),
            (2, 0) => {
                let raw = proto.varint()?;
                if raw > 128 {
                    return Err(format!("CIDR 前缀过长：{raw}"));
                }
                prefix = Some(raw as u32);
            }
            _ => proto.skip(wire)?,
        }
    }
    let ip = ip.ok_or_else(|| "CIDR 缺少 IP".to_string())?;
    let prefix = prefix.unwrap_or(0);
    match ip.len() {
        4 if prefix <= 32 => {
            let addr = std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]);
            Ok(format!("{addr}/{prefix}"))
        }
        16 if prefix <= 128 => {
            let octets: [u8; 16] = ip.try_into().map_err(|_| "IPv6 地址长度无效".to_string())?;
            let addr = std::net::Ipv6Addr::from(octets);
            Ok(format!("{addr}/{prefix}"))
        }
        4 | 16 => Err(format!("CIDR 前缀无效：{prefix}")),
        length => Err(format!("CIDR 地址长度无效：{length}")),
    }
}

fn bad_dat(reason: impl Into<String>) -> AppError {
    AppError::unprocessable(format!("Geo 规则数据解析失败：{}", reason.into()))
}
