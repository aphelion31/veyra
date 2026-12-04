use std::fs::File;
use std::net::IpAddr;
use std::path::Path;

use memmap2::Mmap;

// Standard IP2Location BIN column positions (1-indexed across 1..=26 DB types; 0 = absent).
const COUNTRY_POS: [u8; 27] = [
    0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
];
const REGION_POS: [u8; 27] = [
    0, 0, 0, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
];
const CITY_POS: [u8; 27] = [
    0, 0, 0, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
];
const LAT_POS: [u8; 27] = [
    0, 0, 0, 0, 0, 5, 5, 0, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
];
const LON_POS: [u8; 27] = [
    0, 0, 0, 0, 0, 6, 6, 0, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
];
const ZIP_POS: [u8; 27] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 7, 7, 7, 0, 7, 7, 7, 0, 7, 0, 7, 7, 7, 0, 7, 7, 7,
];

#[derive(Debug, Clone)]
pub struct Ip2LocRecord {
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub postal_code: Option<String>,
}

pub struct Ip2LocReader {
    mmap: Mmap,
    db_type: usize,
    db_column: usize,
    ipv4_count: u32,
    ipv4_base: usize,
    ipv6_count: u32,
    ipv6_base: usize,
    ipv4_index_base: usize,
    ipv6_index_base: usize,
}

impl Ip2LocReader {
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        // SAFETY: read-only memory map of an immutable IP2Location BIN file; replaced atomically on SIGHUP.
        let mmap =
            unsafe { Mmap::map(&file) }.map_err(|e| format!("mmap {}: {e}", path.display()))?;
        if mmap.len() < 64 {
            return Err(format!(
                "{} too small ({} bytes)",
                path.display(),
                mmap.len()
            ));
        }

        let db_type = usize::from(mmap[0]);
        let db_column = usize::from(mmap[1]);
        if db_type == 0 || db_type >= COUNTRY_POS.len() || db_column < 2 {
            return Err(format!(
                "unsupported IP2Location DB header type={db_type} cols={db_column}"
            ));
        }

        let ipv4_count = read_u32(&mmap, 5).unwrap_or(0);
        let ipv4_base = read_u32(&mmap, 9).unwrap_or(0) as usize;
        let ipv6_count = read_u32(&mmap, 13).unwrap_or(0);
        let ipv6_base = read_u32(&mmap, 17).unwrap_or(0) as usize;
        let ipv4_index_base = read_u32(&mmap, 21).unwrap_or(0) as usize;
        let ipv6_index_base = read_u32(&mmap, 25).unwrap_or(0) as usize;

        Ok(Self {
            mmap,
            db_type,
            db_column,
            ipv4_count,
            ipv4_base,
            ipv6_count,
            ipv6_base,
            ipv4_index_base,
            ipv6_index_base,
        })
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<Ip2LocRecord> {
        match ip.to_canonical() {
            IpAddr::V4(v4) => self.lookup_v4(u32::from(v4)),
            IpAddr::V6(v6) => self.lookup_v6(u128::from(v6)),
        }
    }

    fn lookup_v4(&self, ipnum: u32) -> Option<Ip2LocRecord> {
        if self.ipv4_count == 0 || self.ipv4_base == 0 {
            return None;
        }
        let base = self.ipv4_base - 1;
        let row_size = self.db_column * 4;

        let (mut lo, mut hi) = (0u32, self.ipv4_count - 1);
        if self.ipv4_index_base > 0 {
            let idx_bucket = ((ipnum >> 16) as usize) * 8;
            let idx_off = (self.ipv4_index_base - 1) + idx_bucket;
            if let (Some(start), Some(end)) = (
                read_u32(&self.mmap, idx_off),
                read_u32(&self.mmap, idx_off + 4),
            ) && end < self.ipv4_count
                && start <= end
            {
                lo = start;
                hi = end;
            }
        }

        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let off = base + (mid as usize) * row_size;
            let ip_from = read_u32(&self.mmap, off)?;
            let ip_to = if mid + 1 < self.ipv4_count {
                read_u32(&self.mmap, off + row_size).unwrap_or(u32::MAX)
            } else {
                u32::MAX
            };
            if ipnum >= ip_from && ipnum < ip_to {
                return Some(self.decode_row(off, 4));
            } else if ipnum < ip_from {
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            } else {
                lo = mid + 1;
            }
        }
        None
    }

    fn lookup_v6(&self, ipnum: u128) -> Option<Ip2LocRecord> {
        if self.ipv6_count == 0 || self.ipv6_base == 0 {
            return None;
        }
        let base = self.ipv6_base - 1;
        let row_size = 16 + (self.db_column - 1) * 4;

        let (mut lo, mut hi) = (0u32, self.ipv6_count - 1);
        if self.ipv6_index_base > 0 {
            let idx_bucket = ((ipnum >> 112) as usize) * 8;
            let idx_off = (self.ipv6_index_base - 1) + idx_bucket;
            if let (Some(start), Some(end)) = (
                read_u32(&self.mmap, idx_off),
                read_u32(&self.mmap, idx_off + 4),
            ) && end < self.ipv6_count
                && start <= end
            {
                lo = start;
                hi = end;
            }
        }

        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let off = base + (mid as usize) * row_size;
            let ip_from = read_u128(&self.mmap, off)?;
            let ip_to = if mid + 1 < self.ipv6_count {
                read_u128(&self.mmap, off + row_size).unwrap_or(u128::MAX)
            } else {
                u128::MAX
            };
            if ipnum >= ip_from && ipnum < ip_to {
                return Some(self.decode_row(off, 16));
            } else if ipnum < ip_from {
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            } else {
                lo = mid + 1;
            }
        }
        None
    }

    fn decode_row(&self, row_off: usize, ip_bytes: usize) -> Ip2LocRecord {
        let col_offset = |pos_table: &[u8; 27]| -> Option<usize> {
            let pos = usize::from(pos_table[self.db_type]);
            (pos >= 2).then(|| row_off + ip_bytes + (pos - 2) * 4)
        };

        let (country_code, country_name) = if let Some(off) = col_offset(&COUNTRY_POS)
            && let Some(ptr) = read_u32(&self.mmap, off).map(|v| v as usize)
        {
            (self.read_str(ptr), self.read_str(ptr + 3))
        } else {
            (None, None)
        };

        let region = col_offset(&REGION_POS)
            .and_then(|off| read_u32(&self.mmap, off))
            .and_then(|ptr| self.read_str(ptr as usize))
            .map(normalize_region);

        let city = col_offset(&CITY_POS)
            .and_then(|off| read_u32(&self.mmap, off))
            .and_then(|ptr| self.read_str(ptr as usize));

        let latitude = col_offset(&LAT_POS)
            .and_then(|off| read_f32(&self.mmap, off))
            .map(|v| (f64::from(v) * 100_000.0).round() / 100_000.0);

        let longitude = col_offset(&LON_POS)
            .and_then(|off| read_f32(&self.mmap, off))
            .map(|v| (f64::from(v) * 100_000.0).round() / 100_000.0);

        let postal_code = col_offset(&ZIP_POS)
            .and_then(|off| read_u32(&self.mmap, off))
            .and_then(|ptr| self.read_str(ptr as usize));

        Ip2LocRecord {
            country_code,
            country_name,
            region,
            city,
            latitude,
            longitude,
            postal_code,
        }
    }

    fn read_str(&self, pos: usize) -> Option<String> {
        let len = usize::from(*self.mmap.get(pos)?);
        let slice = self.mmap.get(pos + 1..pos + 1 + len)?;
        let s = std::str::from_utf8(slice).ok()?.trim();
        (!s.is_empty() && s != "-").then(|| s.to_owned())
    }
}

fn normalize_region(region: String) -> String {
    match region.as_str() {
        "Jakarta Raya" => "Jakarta".to_owned(),
        "Jawa Barat" => "West Java".to_owned(),
        "Jawa Timur" => "East Java".to_owned(),
        "Jawa Tengah" => "Central Java".to_owned(),
        "Sumatera Utara" => "North Sumatra".to_owned(),
        "Sumatera Selatan" => "South Sumatra".to_owned(),
        "Sumatera Barat" => "West Sumatra".to_owned(),
        "Sulawesi Selatan" => "South Sulawesi".to_owned(),
        "Kalimantan Timur" => "East Kalimantan".to_owned(),
        "Daerah Istimewa Yogyakarta" => "Yogyakarta".to_owned(),
        "Kepulauan Riau" => "Riau Islands".to_owned(),
        _ => region,
    }
}

fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_f32(buf: &[u8], off: usize) -> Option<f32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(f32::from_le_bytes(bytes))
}

fn read_u128(buf: &[u8], off: usize) -> Option<u128> {
    let bytes: [u8; 16] = buf.get(off..off + 16)?.try_into().ok()?;
    Some(u128::from_le_bytes(bytes))
}
