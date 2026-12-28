//! MTL-ML-DSA-44 (DNSSEC algorithm 19).
//!
//! Wire and hashing follow draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07:
//! cSHAKE128 with customization `MTLLEAF` / `MTLINT`, binary rung strategy,
//! and RRSIG signature fields that start with a condensed path. Zone and
//! AXFR output append exactly one signed ladder (full signature). Condensed-
//! only signatures are a query-time serving form.

use crate::crypto::awslc::MlDsa44Key;
use crate::crypto::traits::Signer;
use anyhow::{bail, ensure, Context, Result};
use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_44};
use cshake::digest::{CustomizedInit, ExtendableOutput, Update, XofReader};
use cshake::CShake128;
use std::collections::BTreeMap;
use std::sync::Mutex;

pub const ALG: u8 = 19;
pub const HASH_LEN: usize = 16;
pub const SID_LEN: usize = 32;
pub const RANDOMIZER_LEN: usize = 16;
pub const INDEX_LEN: usize = 8;
pub const ML_DSA_SIG_LEN: usize = 2420;

const CUSTOM_LEAF: &[u8] = b"MTLLEAF";
const CUSTOM_INT: &[u8] = b"MTLINT";

/// Worst-case full signature for a 64-level tree (leaf index is `u64`).
/// Condensed (76 + 64×16) + signed ladder (36 + 64×32 + 4 + 2420).
/// Memory estimates use this bound so a raised MTL batch size stays valid.
pub const MAX_TREE_LEVELS: usize = 64;
pub const MAX_SIG_LEN: usize =
    76 + MAX_TREE_LEVELS * HASH_LEN + 36 + MAX_TREE_LEVELS * 32 + 4 + ML_DSA_SIG_LEN;

type Hash = [u8; HASH_LEN];

fn cshake(custom: &[u8], data: &[u8]) -> Hash {
    let mut h = CShake128::new_customized(custom);
    h.update(data);
    let mut out = [0u8; HASH_LEN];
    h.finalize_xof().read(&mut out);
    out
}

pub fn hash_leaf(
    sid: &[u8; SID_LEN],
    randomizer: &[u8; RANDOMIZER_LEN],
    leaf: u64,
    msg: &[u8],
) -> Hash {
    let mut buf = Vec::with_capacity(SID_LEN + RANDOMIZER_LEN + INDEX_LEN + 1 + msg.len());
    buf.extend_from_slice(sid);
    buf.extend_from_slice(randomizer);
    buf.extend_from_slice(&leaf.to_be_bytes());
    buf.push(0); // len(ctx_msg) == 0
    buf.extend_from_slice(msg);
    cshake(CUSTOM_LEAF, &buf)
}

pub fn hash_int(
    sid: &[u8; SID_LEN],
    left: u64,
    right: u64,
    hash_left: &Hash,
    hash_right: &Hash,
) -> Hash {
    let mut buf = Vec::with_capacity(SID_LEN + 2 * INDEX_LEN + 2 * HASH_LEN);
    buf.extend_from_slice(sid);
    buf.extend_from_slice(&left.to_be_bytes());
    buf.extend_from_slice(&right.to_be_bytes());
    buf.extend_from_slice(hash_left);
    buf.extend_from_slice(hash_right);
    cshake(CUSTOM_INT, &buf)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rung {
    pub left: u64,
    pub right: u64,
    pub hash: Hash,
}

#[derive(Clone, Debug)]
pub struct Ladder {
    pub flags: u16,
    pub sid: [u8; SID_LEN],
    pub rungs: Vec<Rung>,
}

impl Ladder {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + SID_LEN + 2 + self.rungs.len() * 32);
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.sid);
        out.extend_from_slice(&(self.rungs.len() as u16).to_be_bytes());
        for r in &self.rungs {
            out.extend_from_slice(&r.left.to_be_bytes());
            out.extend_from_slice(&r.right.to_be_bytes());
            out.extend_from_slice(&r.hash);
        }
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<(Self, usize)> {
        ensure!(buf.len() >= 2 + SID_LEN + 2, "signed ladder too short");
        let flags = u16::from_be_bytes([buf[0], buf[1]]);
        ensure!(flags == 0, "ladder flags must be 0");
        let mut sid = [0u8; SID_LEN];
        sid.copy_from_slice(&buf[2..2 + SID_LEN]);
        let mut off = 2 + SID_LEN;
        let count = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
        off += 2;
        ensure!(count >= 1, "ladder must have at least one rung");
        ensure!(
            buf.len() >= off + count * 32,
            "ladder truncated ({} rungs)",
            count
        );
        let mut rungs = Vec::with_capacity(count);
        for _ in 0..count {
            let left = u64::from_be_bytes(
                buf[off..off + 8]
                    .try_into()
                    .expect("MTL rung left is 8 bytes"),
            );
            let right = u64::from_be_bytes(
                buf[off + 8..off + 16]
                    .try_into()
                    .expect("MTL rung right is 8 bytes"),
            );
            ensure!(right >= left, "rung right < left");
            let width = right - left + 1;
            ensure!(width.is_power_of_two(), "rung width not a power of two");
            ensure!(left % width == 0, "rung misaligned");
            let mut hash = [0u8; HASH_LEN];
            hash.copy_from_slice(&buf[off + 16..off + 32]);
            rungs.push(Rung { left, right, hash });
            off += 32;
        }
        Ok((Self { flags, sid, rungs }, off))
    }
}

#[derive(Clone, Debug)]
pub struct Condensed {
    pub flags: u16,
    pub sid: [u8; SID_LEN],
    pub randomizer: [u8; RANDOMIZER_LEN],
    pub leaf_index: u64,
    pub rung_left: u64,
    pub rung_right: u64,
    pub siblings: Vec<Hash>,
}

impl Condensed {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            2 + SID_LEN + RANDOMIZER_LEN + 3 * INDEX_LEN + 2 + self.siblings.len() * HASH_LEN,
        );
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.sid);
        out.extend_from_slice(&self.randomizer);
        out.extend_from_slice(&self.leaf_index.to_be_bytes());
        out.extend_from_slice(&self.rung_left.to_be_bytes());
        out.extend_from_slice(&self.rung_right.to_be_bytes());
        out.extend_from_slice(&(self.siblings.len() as u16).to_be_bytes());
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<(Self, usize)> {
        let min = 2 + SID_LEN + RANDOMIZER_LEN + 3 * INDEX_LEN + 2;
        ensure!(buf.len() >= min, "condensed signature too short");
        let flags = u16::from_be_bytes([buf[0], buf[1]]);
        ensure!(flags == 0, "condensed flags must be 0");
        let mut sid = [0u8; SID_LEN];
        sid.copy_from_slice(&buf[2..2 + SID_LEN]);
        let mut off = 2 + SID_LEN;
        let mut randomizer = [0u8; RANDOMIZER_LEN];
        randomizer.copy_from_slice(&buf[off..off + RANDOMIZER_LEN]);
        off += RANDOMIZER_LEN;
        let leaf_index = u64::from_be_bytes(
            buf[off..off + 8]
                .try_into()
                .expect("MTL leaf index is 8 bytes"),
        );
        let rung_left = u64::from_be_bytes(
            buf[off + 8..off + 16]
                .try_into()
                .expect("MTL rung left is 8 bytes"),
        );
        let rung_right = u64::from_be_bytes(
            buf[off + 16..off + 24]
                .try_into()
                .expect("MTL rung right is 8 bytes"),
        );
        off += 24;
        let sib_count = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
        off += 2;
        ensure!(
            buf.len() >= off + sib_count * HASH_LEN,
            "condensed siblings truncated"
        );
        let width = rung_right.checked_sub(rung_left).map(|w| w + 1);
        let width = width.context("rung right < left")?;
        ensure!(
            width.is_power_of_two(),
            "target rung width not a power of two"
        );
        ensure!(rung_left % width == 0, "target rung misaligned");
        ensure!(
            sib_count == width.trailing_zeros() as usize,
            "sibling count {} != log2(width {})",
            sib_count,
            width
        );
        ensure!(
            leaf_index >= rung_left && leaf_index <= rung_right,
            "leaf index outside target rung"
        );
        let mut siblings = Vec::with_capacity(sib_count);
        for _ in 0..sib_count {
            let mut h = [0u8; HASH_LEN];
            h.copy_from_slice(&buf[off..off + HASH_LEN]);
            siblings.push(h);
            off += HASH_LEN;
        }
        Ok((
            Self {
                flags,
                sid,
                randomizer,
                leaf_index,
                rung_left,
                rung_right,
                siblings,
            },
            off,
        ))
    }
}

/// Binary-rung node set for one signing batch.
pub struct NodeSet {
    sid: [u8; SID_LEN],
    count: u64,
    hashes: BTreeMap<(u64, u64), Hash>,
    randomizers: Vec<[u8; RANDOMIZER_LEN]>,
}

impl NodeSet {
    pub fn new(sid: [u8; SID_LEN]) -> Self {
        Self {
            sid,
            count: 0,
            hashes: BTreeMap::new(),
            randomizers: Vec::new(),
        }
    }

    pub fn sid(&self) -> &[u8; SID_LEN] {
        &self.sid
    }

    pub fn len(&self) -> u64 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Append a message; returns the leaf index.
    pub fn append(&mut self, msg: &[u8], randomizer: [u8; RANDOMIZER_LEN]) -> u64 {
        let index = self.count;
        let leaf = hash_leaf(&self.sid, &randomizer, index, msg);
        self.hashes.insert((index, index), leaf);
        self.randomizers.push(randomizer);
        self.count += 1;
        // Build internal nodes along the carry chain (binary numeral / history tree).
        let mut i = 1u32;
        while ((index + 1) & ((1u64 << i) - 1)) == 0 {
            let left = index + 1 - (1u64 << i);
            let mid = index + 1 - (1u64 << (i - 1));
            let hl = self.hashes[&(left, mid - 1)];
            let hr = self.hashes[&(mid, index)];
            let h = hash_int(&self.sid, left, index, &hl, &hr);
            self.hashes.insert((left, index), h);
            i += 1;
            if i >= 64 {
                break;
            }
        }
        index
    }

    /// Ladder rungs for the current leaf count (binary rung strategy).
    pub fn ladder(&self) -> Ladder {
        let mut left = 0u64;
        let mut rungs = Vec::new();
        if self.count == 0 {
            return Ladder {
                flags: 0,
                sid: self.sid,
                rungs,
            };
        }
        let msb = 63 - self.count.leading_zeros();
        for bit in (0..=msb).rev() {
            let size = 1u64 << bit;
            if self.count & size != 0 {
                let right = left + size - 1;
                let hash = self.hashes[&(left, right)];
                rungs.push(Rung { left, right, hash });
                left = right + 1;
            }
        }
        Ladder {
            flags: 0,
            sid: self.sid,
            rungs,
        }
    }

    /// Authentication path for `leaf` relative to its covering rung.
    pub fn auth_path(&self, leaf: u64) -> Result<Condensed> {
        ensure!(leaf < self.count, "leaf {leaf} out of range");
        let (rung_left, rung_right) = covering_rung(self.count, leaf);
        let height = (rung_right - rung_left + 1).trailing_zeros() as usize;
        let mut siblings = Vec::with_capacity(height);
        for i in 0..height {
            let span = 1u64 << i;
            let base = leaf & !(span - 1);
            let (sl, sr) = if leaf & span != 0 {
                (base - span, base - 1)
            } else {
                (base + span, base + 2 * span - 1)
            };
            siblings.push(
                *self
                    .hashes
                    .get(&(sl, sr))
                    .with_context(|| format!("missing sibling ({sl},{sr})"))?,
            );
        }
        Ok(Condensed {
            flags: 0,
            sid: self.sid,
            randomizer: self.randomizers[leaf as usize],
            leaf_index: leaf,
            rung_left,
            rung_right,
            siblings,
        })
    }
}

/// Covering perfect-tree rung for `leaf` under a node set of `count` leaves.
pub fn covering_rung(count: u64, leaf: u64) -> (u64, u64) {
    let mut left = 0u64;
    let msb = 63 - count.leading_zeros();
    for bit in (0..=msb).rev() {
        let size = 1u64 << bit;
        if count & size != 0 {
            let right = left + size - 1;
            if leaf <= right {
                return (left, right);
            }
            left = right + 1;
        }
    }
    (leaf, leaf)
}

/// Expected rung layout for N messages (draft §1.3 table, for tests).
pub fn expected_rung_pairs(n: u64) -> Vec<(u64, u64)> {
    let mut left = 0u64;
    let mut out = Vec::new();
    if n == 0 {
        return out;
    }
    let msb = 63 - n.leading_zeros();
    for bit in (0..=msb).rev() {
        let size = 1u64 << bit;
        if n & size != 0 {
            let right = left + size - 1;
            out.push((left, right));
            left = right + 1;
        }
    }
    out
}

fn fold_path(sid: &[u8; SID_LEN], condensed: &Condensed, msg: &[u8]) -> Result<Hash> {
    let mut target = hash_leaf(sid, &condensed.randomizer, condensed.leaf_index, msg);
    let mut leaf = condensed.leaf_index;
    if condensed.siblings.is_empty() {
        ensure!(
            condensed.rung_left == leaf && condensed.rung_right == leaf,
            "empty path must target a singleton rung"
        );
        return Ok(target);
    }
    for (i, sib) in condensed.siblings.iter().enumerate() {
        let level = (i + 1) as u32;
        let span = 1u64 << level;
        let left = leaf & !(span - 1);
        let right = left + span - 1;
        let mid = left + (1u64 << (level - 1));
        target = if leaf < mid {
            hash_int(sid, left, right, &target, sib)
        } else {
            hash_int(sid, left, right, sib, &target)
        };
        leaf = left;
        if left == condensed.rung_left && right == condensed.rung_right {
            return Ok(target);
        }
    }
    bail!("authentication path did not reach target rung");
}

/// Parsed alg 19 RRSIG signature field.
#[derive(Clone, Debug)]
pub struct ParsedSignature {
    pub condensed: Condensed,
    pub condensed_len: usize,
    /// Present on full (zone / AXFR) signatures.
    pub ladder: Option<Ladder>,
    pub signed_ladder: Option<Vec<u8>>,
    pub mldsa_sig: Option<Vec<u8>>,
}

impl ParsedSignature {
    pub fn is_full(&self) -> bool {
        self.ladder.is_some()
    }
}

/// Parse a draft-07 MTL signature: condensed first; leftover bytes, if any,
/// must be exactly one signed ladder.
pub fn parse_signature(signature: &[u8]) -> Result<ParsedSignature> {
    ensure!(!signature.is_empty(), "empty MTL signature");
    let (condensed, c_off) = Condensed::from_bytes(signature)?;
    let rest = &signature[c_off..];
    if rest.is_empty() {
        return Ok(ParsedSignature {
            condensed,
            condensed_len: c_off,
            ladder: None,
            signed_ladder: None,
            mldsa_sig: None,
        });
    }
    let (ladder, l_off) = Ladder::from_bytes(rest)?;
    ensure!(
        rest.len() >= l_off + 4,
        "missing underlying signature length"
    );
    let sig_len = u32::from_be_bytes(
        rest[l_off..l_off + 4]
            .try_into()
            .expect("MTL signature length is 4 bytes"),
    ) as usize;
    ensure!(
        sig_len == ML_DSA_SIG_LEN,
        "unexpected ML-DSA sig_len {sig_len}"
    );
    let sig_start = l_off + 4;
    ensure!(
        rest.len() == sig_start + sig_len,
        "trailing bytes after MTL signature"
    );
    Ok(ParsedSignature {
        condensed,
        condensed_len: c_off,
        ladder: Some(ladder),
        signed_ladder: Some(rest[..l_off].to_vec()),
        mldsa_sig: Some(rest[sig_start..sig_start + sig_len].to_vec()),
    })
}

/// Verify a full MTL RRSIG signature field against `msg` (RFC 4034 TBS).
/// Zone and AXFR signatures must include the signed ladder.
pub fn verify(public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<()> {
    let parsed = parse_signature(signature)?;
    let condensed = parsed.condensed;
    let ladder = parsed
        .ladder
        .context("MTL zone signature must include a signed ladder")?;
    let signed_ladder = parsed
        .signed_ladder
        .context("MTL zone signature missing signed ladder bytes")?;
    let mldsa = parsed
        .mldsa_sig
        .context("MTL zone signature missing ML-DSA signature")?;
    ensure!(
        condensed.sid == ladder.sid,
        "SID mismatch between path and ladder"
    );
    let rung = ladder
        .rungs
        .iter()
        .find(|r| r.left == condensed.rung_left && r.right == condensed.rung_right)
        .context("target rung not present in ladder")?;
    let computed = fold_path(&condensed.sid, &condensed, msg)?;
    ensure!(
        computed == rung.hash,
        "authentication path does not match rung"
    );

    let ladder_bytes = ladder.to_bytes();
    ensure!(
        ladder_bytes == signed_ladder,
        "signed ladder encoding mismatch"
    );
    if !ladder_already_verified(public_key, &ladder_bytes) {
        let pk = UnparsedPublicKey::new(&ML_DSA_44, public_key);
        pk.verify(&ladder_bytes, &mldsa)
            .map_err(|_| anyhow::anyhow!("ML-DSA-44 ladder signature verify failed"))?;
        remember_ladder(public_key, &ladder_bytes);
    }
    Ok(())
}

thread_local! {
    static LAST_LADDER: Mutex<Option<(Vec<u8>, Vec<u8>)>> = const { Mutex::new(None) };
}

fn ladder_already_verified(pk: &[u8], ladder: &[u8]) -> bool {
    LAST_LADDER.with(|cell| {
        cell.lock()
            .ok()
            .and_then(|g| {
                g.as_ref()
                    .map(|(p, l)| p.as_slice() == pk && l.as_slice() == ladder)
            })
            .unwrap_or(false)
    })
}

fn remember_ladder(pk: &[u8], ladder: &[u8]) {
    LAST_LADDER.with(|cell| {
        if let Ok(mut g) = cell.lock() {
            *g = Some((pk.to_vec(), ladder.to_vec()));
        }
    });
}

/// Sign many RFC 4034 TBS messages under one MTL node set / one ML-DSA signature.
pub fn sign_batch(mldsa: &MlDsa44Key, messages: &[&[u8]]) -> Result<Vec<Vec<u8>>> {
    ensure!(
        !messages.is_empty(),
        "MTL sign_batch requires at least one message"
    );
    let mut sid = [0u8; SID_LEN];
    aws_lc_rs::rand::fill(&mut sid).context("SID RNG")?;
    let mut ns = NodeSet::new(sid);
    for msg in messages {
        let mut rand = [0u8; RANDOMIZER_LEN];
        aws_lc_rs::rand::fill(&mut rand).context("randomizer RNG")?;
        ns.append(msg, rand);
    }
    let ladder = ns.ladder();
    let ladder_bytes = ladder.to_bytes();
    let mldsa_sig = mldsa.sign_raw(&ladder_bytes)?;
    ensure!(
        mldsa_sig.len() == ML_DSA_SIG_LEN,
        "unexpected ML-DSA signature length"
    );

    let mut signed_ladder = ladder_bytes;
    signed_ladder.extend_from_slice(&(ML_DSA_SIG_LEN as u32).to_be_bytes());
    signed_ladder.extend_from_slice(&mldsa_sig);

    let mut out = Vec::with_capacity(messages.len());
    for i in 0..messages.len() as u64 {
        let condensed = ns.auth_path(i)?;
        let condensed_bytes = condensed.to_bytes();
        let mut sig = Vec::with_capacity(condensed_bytes.len() + signed_ladder.len());
        sig.extend_from_slice(&condensed_bytes);
        sig.extend_from_slice(&signed_ladder);
        out.push(sig);
    }
    Ok(out)
}

pub struct MtlMlDsa44Key {
    inner: MlDsa44Key,
}

impl MtlMlDsa44Key {
    pub fn from_bind(
        fields: &BTreeMap<String, String>,
        flags: u16,
        public_key: &[u8],
    ) -> Result<Self> {
        Ok(Self {
            inner: MlDsa44Key::from_bind_alg(fields, flags, public_key, ALG)?,
        })
    }

    pub fn from_pkcs8(der: &[u8], flags: u16, public_key: &[u8]) -> Result<Self> {
        Ok(Self {
            inner: MlDsa44Key::from_pkcs8_alg(der, flags, public_key, ALG)?,
        })
    }

    pub fn generate(flags: u16) -> Result<(Self, [u8; 32])> {
        let (inner, seed) = MlDsa44Key::generate_alg(flags, ALG)?;
        Ok((Self { inner }, seed))
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        self.inner.public_key_bytes()
    }

    pub fn key_tag(&self) -> u16 {
        Signer::key_tag(&self.inner)
    }
}

impl Signer for MtlMlDsa44Key {
    fn algorithm(&self) -> u8 {
        ALG
    }
    fn key_tag(&self) -> u16 {
        Signer::key_tag(&self.inner)
    }
    fn flags(&self) -> u16 {
        Signer::flags(&self.inner)
    }
    fn public_key_bytes(&self) -> &[u8] {
        Signer::public_key_bytes(&self.inner)
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut batch = self.sign_batch(&[message])?;
        Ok(batch.pop().expect("sign_batch returned one signature"))
    }
    fn sign_batch(&self, messages: &[&[u8]]) -> Result<Vec<Vec<u8>>> {
        sign_batch(&self.inner, messages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draft_rung_table_1_to_19() {
        let table: &[(u64, &[(u64, u64)])] = &[
            (1, &[(0, 0)]),
            (2, &[(0, 1)]),
            (3, &[(0, 1), (2, 2)]),
            (4, &[(0, 3)]),
            (5, &[(0, 3), (4, 4)]),
            (6, &[(0, 3), (4, 5)]),
            (7, &[(0, 3), (4, 5), (6, 6)]),
            (8, &[(0, 7)]),
            (9, &[(0, 7), (8, 8)]),
            (10, &[(0, 7), (8, 9)]),
            (11, &[(0, 7), (8, 9), (10, 10)]),
            (12, &[(0, 7), (8, 11)]),
            (13, &[(0, 7), (8, 11), (12, 12)]),
            (14, &[(0, 7), (8, 11), (12, 13)]),
            (15, &[(0, 7), (8, 11), (12, 13), (14, 14)]),
            (16, &[(0, 15)]),
            (17, &[(0, 15), (16, 16)]),
            (18, &[(0, 15), (16, 17)]),
            (19, &[(0, 15), (16, 17), (18, 18)]),
        ];
        for &(n, expected) in table {
            assert_eq!(expected_rung_pairs(n), expected, "N={n}");
        }
    }

    #[test]
    fn cshake_leaf_differs_from_int_customization() {
        let sid = [1u8; 32];
        let rand = [2u8; 16];
        let msg = b"hello";
        let leaf = hash_leaf(&sid, &rand, 0, msg);
        // Same bytes under INT customization must differ.
        let mut buf = Vec::new();
        buf.extend_from_slice(&sid);
        buf.extend_from_slice(&rand);
        buf.extend_from_slice(&0u64.to_be_bytes());
        buf.push(0);
        buf.extend_from_slice(msg);
        let as_int = cshake(CUSTOM_INT, &buf);
        assert_ne!(leaf, as_int);
    }

    #[test]
    fn roundtrip_various_batch_sizes() {
        let (key, _) = MtlMlDsa44Key::generate(256).unwrap();
        for n in [1usize, 2, 3, 14, 511, 512, 513] {
            let msgs: Vec<Vec<u8>> = (0..n).map(|i| format!("msg-{i}").into_bytes()).collect();
            let refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
            let sigs = key.sign_batch(&refs).unwrap();
            assert_eq!(sigs.len(), n);
            for (i, sig) in sigs.iter().enumerate() {
                verify(key.public_key_bytes(), refs[i], sig).unwrap_or_else(|e| {
                    panic!("verify failed n={n} i={i}: {e:#}");
                });
            }
        }
    }

    #[test]
    fn reject_bad_flags_and_tampered_path() {
        let (key, _) = MtlMlDsa44Key::generate(256).unwrap();
        let msg = b"rrset-tbs";
        let mut sig = key.sign(msg).unwrap();
        sig[0] = 0x02;
        assert!(verify(key.public_key_bytes(), msg, &sig).is_err());
        sig[0] = 0;
        // Flip one sibling / ladder hash byte.
        let flip = sig.len() - 50;
        sig[flip] ^= 0xff;
        assert!(verify(key.public_key_bytes(), msg, &sig).is_err());
    }

    #[test]
    fn parse_full_and_condensed() {
        let (key, _) = MtlMlDsa44Key::generate(256).unwrap();
        let msg = b"rrset-tbs";
        let full = key.sign(msg).unwrap();
        let parsed = parse_signature(&full).unwrap();
        assert!(parsed.is_full());
        verify(key.public_key_bytes(), msg, &full).unwrap();

        let condensed = &full[..parsed.condensed_len];
        let parsed_c = parse_signature(condensed).unwrap();
        assert!(!parsed_c.is_full());
        assert_eq!(parsed_c.condensed_len, condensed.len());
        assert!(
            verify(key.public_key_bytes(), msg, condensed).is_err(),
            "zone verify must reject condensed-only signatures"
        );
    }

    #[test]
    fn reject_truncated_ladder_and_leftover_bytes() {
        let (key, _) = MtlMlDsa44Key::generate(256).unwrap();
        let msg = b"rrset-tbs";
        let full = key.sign(msg).unwrap();
        let parsed = parse_signature(&full).unwrap();
        assert!(parsed.condensed_len < full.len());

        let truncated = &full[..full.len() - 10];
        assert!(parse_signature(truncated).is_err());
        assert!(verify(key.public_key_bytes(), msg, truncated).is_err());

        let mut leftover = full.clone();
        leftover.push(0xff);
        assert!(parse_signature(&leftover).is_err());
        assert!(verify(key.public_key_bytes(), msg, &leftover).is_err());

        let mut partial_ladder = full[..parsed.condensed_len].to_vec();
        partial_ladder.extend_from_slice(&[0, 0, 0]);
        assert!(parse_signature(&partial_ladder).is_err());
    }
}
