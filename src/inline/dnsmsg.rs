//! Minimal DNS message codec for TCP AXFR / UPDATE (no compression on output).

use crate::inline::view::WireRr;
use crate::name::wire::to_wire_name;
use anyhow::{bail, ensure, Context, Result};

pub const CLASS_IN: u16 = 1;
pub const OPCODE_QUERY: u8 = 0;
pub const OPCODE_NOTIFY: u8 = 4;
pub const OPCODE_UPDATE: u8 = 5;
pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;
pub const RCODE_YXDOMAIN: u8 = 6;
pub const RCODE_YXRRSET: u8 = 7;
pub const RCODE_NXRRSET: u8 = 8;
pub const RCODE_NOTAUTH: u8 = 9;
/// RFC 2136 / IXFR-ish: no zone
pub const QTYPE_AXFR: u16 = 252;
pub const QTYPE_IXFR: u16 = 251;
pub const QTYPE_SOA: u16 = 6;
pub const TYPE_ANY: u16 = 255;
pub const TYPE_NONE: u16 = 254; // UPDATE delete RRset / name

#[derive(Clone, Debug)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Debug)]
pub struct ParsedRr {
    pub owner: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl ParsedRr {
    pub fn to_wire_rr(&self) -> WireRr {
        WireRr {
            owner: self.owner.clone(),
            rtype: self.rtype,
            ttl: self.ttl,
            rdata: self.rdata.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedMessage {
    pub id: u16,
    pub opcode: u8,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<ParsedRr>,
    pub authority: Vec<ParsedRr>,
    pub additional: Vec<ParsedRr>,
}

pub fn parse_message(buf: &[u8]) -> Result<ParsedMessage> {
    ensure!(buf.len() >= 12, "DNS header truncated");
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let opcode = ((flags >> 11) & 0x0f) as u8;
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let ns = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let ar = u16::from_be_bytes([buf[10], buf[11]]) as usize;
    let mut i = 12;
    let mut questions = Vec::with_capacity(qd);
    for _ in 0..qd {
        let (name, n) = read_name(buf, i)?;
        i = n;
        ensure!(i + 4 <= buf.len(), "question truncated");
        let qtype = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let qclass = u16::from_be_bytes([buf[i + 2], buf[i + 3]]);
        i += 4;
        questions.push(Question {
            name,
            qtype,
            qclass,
        });
    }
    let mut answers = Vec::with_capacity(an);
    for _ in 0..an {
        let (rr, n) = read_rr(buf, i)?;
        i = n;
        answers.push(rr);
    }
    let mut authority = Vec::with_capacity(ns);
    for _ in 0..ns {
        let (rr, n) = read_rr(buf, i)?;
        i = n;
        authority.push(rr);
    }
    let mut additional = Vec::with_capacity(ar);
    for _ in 0..ar {
        let (rr, n) = read_rr(buf, i)?;
        i = n;
        additional.push(rr);
    }
    let _ = i;
    Ok(ParsedMessage {
        id,
        opcode,
        flags,
        questions,
        answers,
        authority,
        additional,
    })
}

pub fn skip_name(buf: &[u8], i: usize) -> Result<usize> {
    Ok(read_name(buf, i)?.1)
}

fn read_name(buf: &[u8], mut i: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = i;
    let mut hops = 0;
    loop {
        ensure!(i < buf.len(), "name truncated");
        let len = buf[i];
        if len & 0xc0 == 0xc0 {
            ensure!(i + 1 < buf.len(), "pointer truncated");
            let off = (((len as usize) & 0x3f) << 8) | buf[i + 1] as usize;
            if !jumped {
                end = i + 2;
                jumped = true;
            }
            i = off;
            hops += 1;
            ensure!(hops < 32, "name pointer loop");
            continue;
        }
        i += 1;
        if len == 0 {
            if !jumped {
                end = i;
            }
            break;
        }
        let n = len as usize;
        ensure!(i + n <= buf.len(), "label truncated");
        labels.push(
            std::str::from_utf8(&buf[i..i + n])
                .context("label utf8")?
                .to_ascii_lowercase(),
        );
        i += n;
        if !jumped {
            end = i;
        }
    }
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        format!("{}.", labels.join("."))
    };
    Ok((name, end))
}

fn read_rr(buf: &[u8], i: usize) -> Result<(ParsedRr, usize)> {
    let (owner, mut j) = read_name(buf, i)?;
    ensure!(j + 10 <= buf.len(), "RR header truncated");
    let rtype = u16::from_be_bytes([buf[j], buf[j + 1]]);
    let class = u16::from_be_bytes([buf[j + 2], buf[j + 3]]);
    let ttl = u32::from_be_bytes([buf[j + 4], buf[j + 5], buf[j + 6], buf[j + 7]]);
    let rdlen = u16::from_be_bytes([buf[j + 8], buf[j + 9]]) as usize;
    j += 10;
    ensure!(j + rdlen <= buf.len(), "RDATA truncated");
    let rdata = buf[j..j + rdlen].to_vec();
    j += rdlen;
    Ok((
        ParsedRr {
            owner,
            rtype,
            class,
            ttl,
            rdata,
        },
        j,
    ))
}

pub fn encode_rr(rr: &WireRr) -> Result<Vec<u8>> {
    let mut out = to_wire_name(&rr.owner)?;
    out.extend_from_slice(&rr.rtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());
    out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rr.rdata);
    Ok(out)
}

pub fn encode_name(name: &str) -> Result<Vec<u8>> {
    to_wire_name(name)
}

/// Build a response with answer RRs (single message; caller splits AXFR).
pub fn build_response(
    id: u16,
    opcode: u8,
    rcode: u8,
    question: Option<&Question>,
    answers: &[WireRr],
) -> Result<Vec<u8>> {
    let mut flags: u16 = 0x8000; // QR
    flags |= (u16::from(opcode) & 0x0f) << 11;
    flags |= u16::from(rcode) & 0x0f;
    // AA for successful zone answers
    if rcode == RCODE_NOERROR {
        flags |= 0x0400;
    }
    let mut body = Vec::new();
    let qd = if let Some(q) = question {
        body.extend(encode_name(&q.name)?);
        body.extend_from_slice(&q.qtype.to_be_bytes());
        body.extend_from_slice(&q.qclass.to_be_bytes());
        1u16
    } else {
        0
    };
    for rr in answers {
        body.extend(encode_rr(rr)?);
    }
    let an = answers.len() as u16;
    let mut msg = Vec::with_capacity(12 + body.len());
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&qd.to_be_bytes());
    msg.extend_from_slice(&an.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&body);
    Ok(msg)
}

pub fn build_error(id: u16, opcode: u8, rcode: u8, question: Option<&Question>) -> Result<Vec<u8>> {
    build_response(id, opcode, rcode, question, &[])
}

/// AXFR: SOA + `rest` (no SOA) + SOA, split across TCP DNS messages.
pub fn axfr_messages(
    id: u16,
    question: &Question,
    soa: &WireRr,
    rest: &[WireRr],
) -> Result<Vec<Vec<u8>>> {
    const MAX: usize = 12_000;
    let mut msgs = Vec::new();
    let mut batch = vec![soa.clone()];
    let mut size = encode_rr(soa)?.len();

    for rr in rest {
        let enc = encode_rr(rr)?;
        if size + enc.len() > MAX && batch.len() > 1 {
            msgs.push(build_response(
                id,
                OPCODE_QUERY,
                RCODE_NOERROR,
                Some(question),
                &batch,
            )?);
            batch.clear();
            size = 0;
        }
        size += enc.len();
        batch.push(rr.clone());
    }
    let enc = encode_rr(soa)?;
    if size + enc.len() > MAX && !batch.is_empty() {
        msgs.push(build_response(
            id,
            OPCODE_QUERY,
            RCODE_NOERROR,
            Some(question),
            &batch,
        )?);
        batch.clear();
    }
    batch.push(soa.clone());
    msgs.push(build_response(
        id,
        OPCODE_QUERY,
        RCODE_NOERROR,
        Some(question),
        &batch,
    )?);
    if msgs.is_empty() {
        bail!("empty AXFR");
    }
    Ok(msgs)
}

/// RFC 1995 IXFR answer: new SOA, then per-diff (old SOA, deletes, new SOA, adds), final new SOA.
pub fn ixfr_messages(
    id: u16,
    question: &Question,
    current_soa: &WireRr,
    client_serial: u32,
    diffs: &[&crate::inline::diff::SignedDiff],
    soa_for_serial: &dyn Fn(u32) -> Result<WireRr>,
) -> Result<Vec<Vec<u8>>> {
    use crate::inline::view::WireRr as W;
    let mut answers: Vec<W> = Vec::new();
    answers.push(current_soa.clone());
    for d in diffs {
        answers.push(soa_for_serial(d.from_serial)?);
        for ch in &d.changes {
            if !ch.add {
                answers.push(W {
                    owner: ch.owner.clone(),
                    rtype: ch.rtype,
                    ttl: ch.ttl,
                    rdata: ch.rdata.clone(),
                });
            }
        }
        answers.push(soa_for_serial(d.to_serial)?);
        for ch in &d.changes {
            if ch.add {
                answers.push(W {
                    owner: ch.owner.clone(),
                    rtype: ch.rtype,
                    ttl: ch.ttl.max(1),
                    rdata: ch.rdata.clone(),
                });
            }
        }
    }
    answers.push(current_soa.clone());
    let _ = client_serial;

    // Pack into TCP-sized messages (first message includes question).
    const MAX: usize = 12_000;
    let mut msgs = Vec::new();
    let mut batch = Vec::new();
    let mut size = 0usize;
    for rr in answers {
        let enc = encode_rr(&rr)?;
        if size + enc.len() > MAX && !batch.is_empty() {
            msgs.push(build_response(
                id,
                OPCODE_QUERY,
                RCODE_NOERROR,
                if msgs.is_empty() {
                    Some(question)
                } else {
                    None
                },
                &batch,
            )?);
            batch.clear();
            size = 0;
        }
        size += enc.len();
        batch.push(rr);
    }
    if !batch.is_empty() {
        msgs.push(build_response(
            id,
            OPCODE_QUERY,
            RCODE_NOERROR,
            if msgs.is_empty() {
                Some(question)
            } else {
                None
            },
            &batch,
        )?);
    }
    Ok(msgs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_question() {
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_AXFR,
            qclass: CLASS_IN,
        };
        let msg = build_response(0x1234, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        let p = parse_message(&msg).unwrap();
        assert_eq!(p.id, 0x1234);
        assert_eq!(p.questions[0].name, "example.com.");
        assert_eq!(p.questions[0].qtype, QTYPE_AXFR);
    }
}
