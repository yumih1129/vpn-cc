use std::net::IpAddr;

const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const METADATA_WINDOW: usize = 128 * 1024;
const DATA_SECTION_SEPARATOR: u64 = 16;
const MAX_DECODE_DEPTH: usize = 32;

#[derive(Debug)]
enum MmdbValue {
    String(String),
    Uint(u64),
    Map(Vec<(String, MmdbValue)>),
    Array(Vec<MmdbValue>),
    Bool,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmdbKind {
    Country,
    MetaGeoip,
    Asn,
    Other,
}

#[derive(Clone, Debug)]
pub struct Mmdb {
    bytes: Vec<u8>,
    node_count: u64,
    record_size: u32,
    record_length: usize,
    tree_size: usize,
    data_start: usize,
    data_end: usize,
    ip_version: u16,
    ipv4_start: Option<u64>,
    database_type: String,
}

impl Mmdb {
    pub fn parse(bytes: Vec<u8>) -> Option<Self> {
        let window_start = bytes.len().saturating_sub(METADATA_WINDOW);
        let marker_pos = bytes[window_start..]
            .windows(METADATA_MARKER.len())
            .rposition(|window| window == METADATA_MARKER)?
            + window_start;
        let metadata_start = marker_pos.checked_add(METADATA_MARKER.len())?;
        let metadata = {
            let metadata_bytes = bytes.get(metadata_start..)?;
            let (metadata, _) = Decoder { buf: metadata_bytes }.decode_at(0, 0)?;
            match metadata {
                MmdbValue::Map(map) => map,
                _ => return None,
            }
        };
        let node_count = map_u64(&metadata, "node_count")?;
        let record_size = u32::try_from(map_u64(&metadata, "record_size")?).ok()?;
        let ip_version = u16::try_from(map_u64(&metadata, "ip_version")?).ok()?;
        let database_type = map_string(&metadata, "database_type")
            .unwrap_or_default()
            .to_string();
        if !matches!(record_size, 24 | 28 | 32) || !matches!(ip_version, 4 | 6) {
            return None;
        }
        let record_length = (record_size as usize * 2) / 8;
        let tree_size = usize::try_from(node_count.checked_mul(record_length as u64)?).ok()?;
        let data_start = tree_size.checked_add(DATA_SECTION_SEPARATOR as usize)?;
        if data_start > marker_pos || marker_pos > bytes.len() {
            return None;
        }
        let mut mmdb = Self {
            bytes,
            node_count,
            record_size,
            record_length,
            tree_size,
            data_start,
            data_end: marker_pos,
            ip_version,
            ipv4_start: None,
            database_type,
        };
        if ip_version == 6 {
            mmdb.ipv4_start = mmdb.find_ipv4_start();
        }
        Some(mmdb)
    }

    pub fn database_type(&self) -> &str {
        &self.database_type
    }

    pub fn kind(&self) -> MmdbKind {
        let lower = self.database_type.to_ascii_lowercase();
        if lower.starts_with("meta-geoip") {
            MmdbKind::MetaGeoip
        } else if lower.contains("asn") {
            MmdbKind::Asn
        } else if lower.is_empty() || lower.contains("country") {
            MmdbKind::Country
        } else {
            MmdbKind::Other
        }
    }

    pub fn country_code(&self, ip: IpAddr) -> Option<String> {
        let value = self.lookup_value(ip)?;
        let MmdbValue::Map(map) = value else {
            return None;
        };
        for key in ["country", "registered_country"] {
            let Some(MmdbValue::Map(country)) = map_get(&map, key) else {
                continue;
            };
            if let Some(MmdbValue::String(code)) = map_get(country, "iso_code") {
                let code = code.trim();
                if !code.is_empty() {
                    return Some(code.to_ascii_uppercase());
                }
            }
        }
        None
    }

    pub fn matches_geoip(&self, ip: IpAddr, code: &str) -> bool {
        let code = code.trim();
        if code.is_empty() {
            return false;
        }
        match self.kind() {
            MmdbKind::MetaGeoip => self
                .lookup_value(ip)
                .is_some_and(|value| record_matches_code(&value, code)),
            MmdbKind::Country => self
                .country_code(ip)
                .is_some_and(|actual| actual.eq_ignore_ascii_case(code)),
            _ => false,
        }
    }

    pub fn autonomous_system_number(&self, ip: IpAddr) -> Option<u32> {
        if self.kind() != MmdbKind::Asn {
            return None;
        }
        let value = self.lookup_value(ip)?;
        let MmdbValue::Map(map) = value else {
            return None;
        };
        match map_get(&map, "autonomous_system_number")? {
            MmdbValue::Uint(number) => u32::try_from(*number).ok(),
            MmdbValue::String(raw) => raw.trim().parse::<u32>().ok(),
            _ => None,
        }
    }

    fn lookup_value(&self, ip: IpAddr) -> Option<MmdbValue> {
        let normalized = match ip {
            IpAddr::V6(addr) => addr.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            other => other,
        };
        let offset = self.lookup_data_offset(normalized)?;
        let decoder = Decoder {
            buf: self.bytes.get(self.data_start..self.data_end)?,
        };
        decoder.decode_at(offset, 0).map(|(value, _)| value)
    }

    fn find_ipv4_start(&self) -> Option<u64> {
        let mut node = 0u64;
        for _ in 0..96 {
            if node >= self.node_count {
                break;
            }
            let (left, _) = self.read_node(node)?;
            node = left;
        }
        Some(node)
    }

    fn lookup_data_offset(&self, ip: IpAddr) -> Option<usize> {
        let (octets, total_bits, mut node): (Vec<u8>, usize, u64) = match ip {
            IpAddr::V4(addr) => {
                let start = if self.ip_version == 6 {
                    self.ipv4_start?
                } else {
                    0
                };
                (addr.octets().to_vec(), 32, start)
            }
            IpAddr::V6(addr) => {
                if self.ip_version != 6 {
                    return None;
                }
                (addr.octets().to_vec(), 128, 0)
            }
        };
        for index in 0..total_bits {
            if node == self.node_count {
                return None;
            }
            if node > self.node_count {
                return self.record_to_data_offset(node);
            }
            let (left, right) = self.read_node(node)?;
            let byte = *octets.get(index / 8)?;
            let bit = (byte >> (7 - (index % 8))) & 1;
            let record = if bit == 0 { left } else { right };
            if record == self.node_count {
                return None;
            }
            if record > self.node_count {
                return self.record_to_data_offset(record);
            }
            node = record;
        }
        None
    }

    fn record_to_data_offset(&self, record: u64) -> Option<usize> {
        let offset = record
            .checked_sub(self.node_count)?
            .checked_sub(DATA_SECTION_SEPARATOR)?;
        let offset = usize::try_from(offset).ok()?;
        let data_len = self.data_end.checked_sub(self.data_start)?;
        (offset < data_len).then_some(offset)
    }

    fn read_node(&self, node: u64) -> Option<(u64, u64)> {
        let offset = usize::try_from(node).ok()?.checked_mul(self.record_length)?;
        let end = offset.checked_add(self.record_length)?;
        if end > self.tree_size {
            return None;
        }
        let slice = self.bytes.get(offset..end)?;
        match self.record_size {
            24 => Some((read_uint(slice, 0, 3)?, read_uint(slice, 3, 3)?)),
            28 => {
                let middle = u64::from(*slice.get(3)?);
                let left = read_uint(slice, 0, 3)? | ((middle & 0xf0) << 20);
                let right = ((middle & 0x0f) << 24) | read_uint(slice, 4, 3)?;
                Some((left, right))
            }
            32 => Some((read_uint(slice, 0, 4)?, read_uint(slice, 4, 4)?)),
            _ => None,
        }
    }
}

struct Decoder<'a> {
    buf: &'a [u8],
}

impl<'a> Decoder<'a> {
    fn decode_at(&self, offset: usize, depth: usize) -> Option<(MmdbValue, usize)> {
        if depth > MAX_DECODE_DEPTH {
            return None;
        }
        let ctrl = *self.buf.get(offset)?;
        let mut pos = offset.checked_add(1)?;
        let type_bits = ctrl >> 5;
        if type_bits == 1 {
            let size_bits = (ctrl >> 3) & 0x03;
            let value_bits = u64::from(ctrl & 0x07);
            let (pointer, next) = match size_bits {
                0 => {
                    let byte = u64::from(*self.buf.get(pos)?);
                    ((value_bits << 8) | byte, pos.checked_add(1)?)
                }
                1 => {
                    let first = u64::from(*self.buf.get(pos)?);
                    let second = u64::from(*self.buf.get(pos + 1)?);
                    (
                        ((value_bits << 16) | (first << 8) | second) + 2048,
                        pos.checked_add(2)?,
                    )
                }
                2 => {
                    let first = u64::from(*self.buf.get(pos)?);
                    let second = u64::from(*self.buf.get(pos + 1)?);
                    let third = u64::from(*self.buf.get(pos + 2)?);
                    (
                        ((value_bits << 24) | (first << 16) | (second << 8) | third)
                            + 526_336,
                        pos.checked_add(3)?,
                    )
                }
                _ => {
                    let slice = self.buf.get(pos..pos.checked_add(4)?)?;
                    (read_uint(slice, 0, 4)?, pos.checked_add(4)?)
                }
            };
            let target = usize::try_from(pointer).ok()?;
            if target >= self.buf.len() {
                return None;
            }
            let (value, _) = self.decode_at(target, depth + 1)?;
            return Some((value, next));
        }
        let mut type_id = type_bits;
        if type_id == 0 {
            let extended = *self.buf.get(pos)?;
            type_id = 7u8.checked_add(extended)?;
            pos = pos.checked_add(1)?;
        }
        let size = Self::read_size(ctrl & 0x1f, &mut pos, self.buf)?;
        match type_id {
            2 => {
                let end = pos.checked_add(size)?;
                let value = String::from_utf8_lossy(self.buf.get(pos..end)?).into_owned();
                Some((MmdbValue::String(value), end))
            }
            3 | 4 | 8 | 15 => {
                let end = pos.checked_add(size)?;
                self.buf.get(pos..end)?;
                Some((MmdbValue::Other, end))
            }
            5 | 6 | 9 | 10 => {
                let end = pos.checked_add(size)?;
                let bytes = self.buf.get(pos..end)?;
                if size > 8 {
                    return Some((MmdbValue::Other, end));
                }
                let mut value = 0u64;
                for &byte in bytes {
                    value = (value << 8) | u64::from(byte);
                }
                Some((MmdbValue::Uint(value), end))
            }
            7 => {
                if size > 10_000 {
                    return None;
                }
                let mut map = Vec::with_capacity(size);
                for _ in 0..size {
                    let (key, next) = self.decode_at(pos, depth + 1)?;
                    pos = next;
                    let key = match key {
                        MmdbValue::String(key) => key,
                        _ => return None,
                    };
                    let (value, next) = self.decode_at(pos, depth + 1)?;
                    pos = next;
                    map.push((key, value));
                }
                Some((MmdbValue::Map(map), pos))
            }
            11 => {
                if size > 10_000 {
                    return None;
                }
                let mut items = Vec::with_capacity(size);
                for _ in 0..size {
                    let (value, next) = self.decode_at(pos, depth + 1)?;
                    pos = next;
                    items.push(value);
                }
                Some((MmdbValue::Array(items), pos))
            }
            14 => Some((MmdbValue::Bool, pos)),
            _ => {
                let end = pos.checked_add(size)?;
                self.buf.get(pos..end)?;
                Some((MmdbValue::Other, end))
            }
        }
    }

    fn read_size(bits: u8, pos: &mut usize, buf: &[u8]) -> Option<usize> {
        let base = usize::from(bits);
        let extra = match bits {
            0..=28 => return Some(base),
            29 => 1,
            30 => 2,
            _ => 3,
        };
        let next = (*pos).checked_add(extra)?;
        let slice = buf.get(*pos..next)?;
        *pos = next;
        let value = usize::try_from(read_uint(slice, 0, extra)?).ok()?;
        Some(
            value
                .checked_add(match bits {
                    29 => 29,
                    30 => 285,
                    _ => 65_821,
                })?,
        )
    }
}

fn map_get<'a>(map: &'a [(String, MmdbValue)], key: &str) -> Option<&'a MmdbValue> {
    map.iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn map_u64(map: &[(String, MmdbValue)], key: &str) -> Option<u64> {
    match map_get(map, key)? {
        MmdbValue::Uint(value) => Some(*value),
        _ => None,
    }
}

fn map_string<'a>(map: &'a [(String, MmdbValue)], key: &str) -> Option<&'a str> {
    match map_get(map, key)? {
        MmdbValue::String(value) => Some(value.as_str()),
        _ => None,
    }
}

fn record_matches_code(value: &MmdbValue, code: &str) -> bool {
    match value {
        MmdbValue::String(entry) => entry.trim().eq_ignore_ascii_case(code),
        MmdbValue::Array(items) => items
            .iter()
            .any(|item| record_matches_code(item, code)),
        _ => false,
    }
}

fn read_uint(bytes: &[u8], start: usize, len: usize) -> Option<u64> {
    let slice = bytes.get(start..start.checked_add(len)?)?;
    let mut value = 0u64;
    for &byte in slice {
        value = (value << 8) | u64::from(byte);
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn simple_country_database(record_size: u8) -> Vec<u8> {
        let mut bytes = if record_size == 28 {
            vec![0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x01]
        } else {
            vec![0x00, 0x00, 0x11, 0x00, 0x00, 0x01]
        };
        bytes.extend_from_slice(&[0u8; 16]);
        bytes.push(0xe1);
        bytes.push(0x47);
        bytes.extend_from_slice(b"country");
        bytes.push(0xe1);
        bytes.push(0x48);
        bytes.extend_from_slice(b"iso_code");
        bytes.push(0x42);
        bytes.extend_from_slice(b"CN");
        bytes.extend_from_slice(METADATA_MARKER);
        bytes.push(0xe3);
        bytes.push(0x4a);
        bytes.extend_from_slice(b"node_count");
        bytes.extend_from_slice(&[0xc1, 0x01]);
        bytes.push(0x4b);
        bytes.extend_from_slice(b"record_size");
        bytes.extend_from_slice(&[0xa1, record_size]);
        bytes.push(0x4a);
        bytes.extend_from_slice(b"ip_version");
        bytes.extend_from_slice(&[0xa1, 4]);
        bytes
    }

    #[test]
    fn parses_simple_country_database() {
        for record_size in [24, 28] {
            let db = Mmdb::parse(simple_country_database(record_size)).expect("解析 MMDB");
            assert_eq!(
                db.country_code("10.0.0.1".parse::<IpAddr>().expect("IPv4")),
                Some("CN".to_string())
            );
            assert_eq!(
                db.country_code("200.0.0.1".parse::<IpAddr>().expect("IPv4")),
                None
            );
        }
    }
}
