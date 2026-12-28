//! Binary codecs for on-disk zone values.

use crate::inline::diff::{RrChange, SignedDiff};
use crate::inline::state::{Nsec3Node, NsecNode, OwnerData, StoredRrsig};
use crate::name::SortKey;
use crate::rr::types::RrType;
use crate::rr::{RecordRef, TypeBitmap};
use anyhow::{ensure, Context, Result};

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}
fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}

fn take_u16(buf: &[u8], i: &mut usize) -> Result<u16> {
    ensure!(*i + 2 <= buf.len(), "short u16");
    let v = u16::from_be_bytes(buf[*i..*i + 2].try_into().expect("u16 field is 2 bytes"));
    *i += 2;
    Ok(v)
}
fn take_u32(buf: &[u8], i: &mut usize) -> Result<u32> {
    ensure!(*i + 4 <= buf.len(), "short u32");
    let v = u32::from_be_bytes(buf[*i..*i + 4].try_into().expect("u32 field is 4 bytes"));
    *i += 4;
    Ok(v)
}
fn take_bytes<'a>(buf: &'a [u8], i: &mut usize) -> Result<&'a [u8]> {
    let len = take_u32(buf, i)? as usize;
    ensure!(*i + len <= buf.len(), "short bytes");
    let s = &buf[*i..*i + len];
    *i += len;
    Ok(s)
}
fn take_str(buf: &[u8], i: &mut usize) -> Result<String> {
    let b = take_bytes(buf, i)?;
    String::from_utf8(b.to_vec()).context("utf8")
}

pub fn encode_sort_key(key: &SortKey) -> &[u8] {
    key.as_bytes()
}

pub fn encode_rrsig_key(key: &SortKey, rtype: RrType) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.0.len() + 2);
    out.extend_from_slice(&key.0);
    put_u16(&mut out, rtype);
    out
}

pub fn decode_rrsig_key(bytes: &[u8]) -> Result<(SortKey, RrType)> {
    ensure!(bytes.len() >= 2, "short rrsig key");
    let (key_bytes, ty) = bytes.split_at(bytes.len() - 2);
    let rtype = u16::from_be_bytes(ty.try_into().expect("RR type is 2 bytes"));
    Ok((SortKey(key_bytes.to_vec()), rtype))
}

pub fn encode_owner_data(data: &OwnerData) -> Vec<u8> {
    let mut out = Vec::new();
    put_str(&mut out, &data.owner);
    put_u32(&mut out, data.records.len() as u32);
    for r in &data.records {
        put_u16(&mut out, r.rtype);
        put_u32(&mut out, r.ttl);
        put_bytes(&mut out, &r.rdata);
    }
    out
}

pub fn decode_owner_data(buf: &[u8]) -> Result<OwnerData> {
    let mut i = 0;
    let owner = take_str(buf, &mut i)?;
    let n = take_u32(buf, &mut i)? as usize;
    let mut records = Vec::with_capacity(n);
    for _ in 0..n {
        let rtype = take_u16(buf, &mut i)?;
        let ttl = take_u32(buf, &mut i)?;
        let rdata = take_bytes(buf, &mut i)?.to_vec();
        records.push(RecordRef { rtype, ttl, rdata });
    }
    ensure!(i == buf.len(), "trailing owner data");
    Ok(OwnerData { owner, records })
}

pub fn encode_nsec_node(node: &NsecNode) -> Vec<u8> {
    let mut out = Vec::new();
    put_str(&mut out, &node.next);
    put_u32(&mut out, node.ttl);
    put_bytes(&mut out, &node.bitmap.0);
    out
}

pub fn decode_nsec_node(buf: &[u8]) -> Result<NsecNode> {
    let mut i = 0;
    let next = take_str(buf, &mut i)?;
    let ttl = take_u32(buf, &mut i)?;
    let bitmap = TypeBitmap(take_bytes(buf, &mut i)?.to_vec());
    ensure!(i == buf.len(), "trailing nsec");
    Ok(NsecNode { next, bitmap, ttl })
}

pub fn encode_nsec3_node(node: &Nsec3Node) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&node.hash);
    put_str(&mut out, &node.owner);
    out.extend_from_slice(&node.next_hash);
    put_u32(&mut out, node.ttl);
    out.push(u8::from(node.ent));
    put_bytes(&mut out, &node.bitmap.0);
    out
}

pub fn decode_nsec3_node(buf: &[u8]) -> Result<Nsec3Node> {
    ensure!(buf.len() >= 20, "short nsec3");
    let mut i = 0;
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&buf[i..i + 20]);
    i += 20;
    let owner = take_str(buf, &mut i)?;
    ensure!(i + 20 <= buf.len(), "short next_hash");
    let mut next_hash = [0u8; 20];
    next_hash.copy_from_slice(&buf[i..i + 20]);
    i += 20;
    let ttl = take_u32(buf, &mut i)?;
    ensure!(i < buf.len(), "short ent");
    let ent = buf[i] != 0;
    i += 1;
    let bitmap = TypeBitmap(take_bytes(buf, &mut i)?.to_vec());
    ensure!(i == buf.len(), "trailing nsec3");
    Ok(Nsec3Node {
        hash,
        owner,
        next_hash,
        bitmap,
        ttl,
        ent,
    })
}

pub fn encode_rrsigs(sigs: &[StoredRrsig]) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, sigs.len() as u32);
    for s in sigs {
        put_str(&mut out, &s.owner);
        put_u16(&mut out, s.type_covered);
        put_u32(&mut out, s.ttl);
        put_bytes(&mut out, &s.rdata);
    }
    out
}

pub fn decode_rrsigs(buf: &[u8]) -> Result<Vec<StoredRrsig>> {
    let mut i = 0;
    let n = take_u32(buf, &mut i)? as usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let owner = take_str(buf, &mut i)?;
        let type_covered = take_u16(buf, &mut i)?;
        let ttl = take_u32(buf, &mut i)?;
        let rdata = take_bytes(buf, &mut i)?.to_vec();
        out.push(StoredRrsig {
            owner,
            type_covered,
            ttl,
            rdata,
        });
    }
    ensure!(i == buf.len(), "trailing rrsigs");
    Ok(out)
}

pub fn encode_signed_diff(diff: &SignedDiff) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, diff.from_serial);
    put_u32(&mut out, diff.to_serial);
    put_u32(&mut out, diff.changes.len() as u32);
    for c in &diff.changes {
        put_str(&mut out, &c.owner);
        put_u16(&mut out, c.rtype);
        put_u32(&mut out, c.ttl);
        put_bytes(&mut out, &c.rdata);
        out.push(u8::from(c.add));
    }
    out
}

pub fn decode_signed_diff(buf: &[u8]) -> Result<SignedDiff> {
    let mut i = 0;
    let from_serial = take_u32(buf, &mut i)?;
    let to_serial = take_u32(buf, &mut i)?;
    let n = take_u32(buf, &mut i)? as usize;
    let mut changes = Vec::with_capacity(n);
    for _ in 0..n {
        let owner = take_str(buf, &mut i)?;
        let rtype = take_u16(buf, &mut i)?;
        let ttl = take_u32(buf, &mut i)?;
        let rdata = take_bytes(buf, &mut i)?.to_vec();
        ensure!(i < buf.len(), "short add flag");
        let add = buf[i] != 0;
        i += 1;
        changes.push(RrChange {
            owner,
            rtype,
            ttl,
            rdata,
            add,
        });
    }
    ensure!(i == buf.len(), "trailing diff");
    Ok(SignedDiff {
        from_serial,
        to_serial,
        changes,
    })
}
