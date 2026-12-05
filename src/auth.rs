use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};

use crate::cache::SqliteCache;

pub struct TokenAuth {
    require_api_key: bool,
    exempt_cit_routes: bool,
    env_hashes: Vec<String>,
    pg_hashes: RwLock<HashSet<String>>,
    cache: Option<Arc<SqliteCache>>,
}

impl TokenAuth {
    #[cfg(test)]
    pub fn disabled() -> Self {
        Self {
            require_api_key: false,
            exempt_cit_routes: false,
            env_hashes: Vec::new(),
            pg_hashes: RwLock::new(HashSet::new()),
            cache: None,
        }
    }

    pub fn new(
        require_api_key: bool,
        exempt_cit_routes: bool,
        raw_api_keys: &str,
        cache: Option<Arc<SqliteCache>>,
    ) -> Self {
        let env_hashes = raw_api_keys
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|k| sha256_hex(k.as_bytes()))
            .collect();
        Self {
            require_api_key,
            exempt_cit_routes,
            env_hashes,
            pg_hashes: RwLock::new(HashSet::new()),
            cache,
        }
    }

    pub fn reload_pg_hashes<I>(&self, hashes: I)
    where
        I: IntoIterator<Item = String>,
    {
        if let Ok(mut guard) = self.pg_hashes.write() {
            *guard = hashes.into_iter().collect();
        }
    }

    pub fn add_pg_hash(&self, hash: String) {
        if let Ok(mut guard) = self.pg_hashes.write() {
            guard.insert(hash);
        }
    }

    pub fn is_required(&self) -> bool {
        self.require_api_key
    }

    pub fn is_cit_exempt(&self) -> bool {
        self.exempt_cit_routes
    }

    pub fn verify(&self, raw: &str) -> bool {
        if !self.require_api_key {
            return true;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let digest = sha256_hex(trimmed.as_bytes());
        if self.env_hashes.iter().any(|h| ct_eq(h, &digest)) {
            return true;
        }
        if let Ok(guard) = self.pg_hashes.read()
            && guard.contains(&digest)
        {
            return true;
        }
        self.cache
            .as_ref()
            .is_some_and(|c| c.has_token_hash(&digest))
    }
}

/// Mint a never-expired API token formatted as `veyra_k_<64 hex chars>`, returning `(raw, prefix, sha256_hex)`.
pub fn mint_token() -> Result<(String, String, String), String> {
    let mut bytes = [0u8; 32];
    fill_random(&mut bytes)?;
    let hex = encode_hex(&bytes);
    let raw = format!("veyra_k_{hex}");
    let prefix = format!("veyra_k_{}", &hex[..8]);
    let hash = sha256_hex(raw.as_bytes());
    Ok((raw, prefix, hash))
}

pub fn mint_session_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    fill_random(&mut bytes)?;
    Ok(format!("vs_{}", encode_hex(&bytes)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrbitSsoTicket {
    pub email: String,
    pub name: String,
    pub role: String,
    pub exp: i64,
    pub nonce: String,
}

pub fn verify_orbit_sso_ticket_stateless(
    secret: &str,
    raw_ticket: &str,
    now_unix: i64,
) -> Option<OrbitSsoTicket> {
    let (payload_b64, sig_hex) = raw_ticket.trim().split_once('.')?;
    if payload_b64.is_empty() || sig_hex.len() != 64 {
        return None;
    }
    let expected = hmac_sha256_hex(secret.as_bytes(), payload_b64.as_bytes());
    if !ct_eq(&expected, &sig_hex.to_ascii_lowercase()) {
        return None;
    }
    let payload_bytes = b64url_decode(payload_b64)?;
    let claims: OrbitSsoTicket = serde_json::from_slice(&payload_bytes).ok()?;
    if claims.exp < now_unix || claims.exp > now_unix + 300 {
        return None;
    }
    if claims.role != "superadmin"
        || claims.email.trim().is_empty()
        || claims.nonce.trim().is_empty()
    {
        return None;
    }
    Some(claims)
}

pub fn verify_orbit_sso_ticket(
    secret: &str,
    raw_ticket: &str,
    now_unix: i64,
    used_nonces: &Mutex<HashMap<String, i64>>,
) -> Option<OrbitSsoTicket> {
    let claims = verify_orbit_sso_ticket_stateless(secret, raw_ticket, now_unix)?;
    let mut guard = used_nonces.lock().ok()?;
    guard.retain(|_, &mut exp| exp >= now_unix);
    if guard.contains_key(&claims.nonce) {
        return None;
    }
    guard.insert(claims.nonce.clone(), claims.exp);
    Some(claims)
}

#[cfg(test)]
pub fn sign_orbit_sso_ticket(secret: &str, claims: &OrbitSsoTicket) -> Result<String, String> {
    let json = serde_json::to_vec(claims).map_err(|e| e.to_string())?;
    let payload_b64 = b64url_encode(&json);
    let sig = hmac_sha256_hex(secret.as_bytes(), payload_b64.as_bytes());
    Ok(format!("{payload_b64}.{sig}"))
}

#[cfg(unix)]
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("open /dev/urandom failed: {e}"))?;
    f.read_exact(buf)
        .map_err(|e| format!("read /dev/urandom failed: {e}"))
}

#[cfg(not(unix))]
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    for chunk in buf.chunks_mut(8) {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(0x9e37_79b9_7f4a_7c15);
        let v = h.finish().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    Ok(())
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() + 8) % 64 != 0 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *slot =
                u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    encode_hex(&sha256_bytes(data))
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256_bytes(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    for b in k {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for b in k {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    encode_hex(&sha256_bytes(&outer))
}

#[cfg(test)]
pub fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

pub fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    let s = input.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}
