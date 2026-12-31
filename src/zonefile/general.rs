//! Stateful master-file parser. Consume physical input incrementally; the only
//! text retained between reads is the current (uncommented) logical record.

use crate::name::key::encode_sort_key;
use crate::name::wire::to_wire_name;
use crate::rr::types::{self, RrType};
use crate::zonefile::{fastpath, ParsedRecord};
use anyhow::{bail, ensure, Context, Result};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

// Allow a full 65535-octet RDATA in \DDD notation plus folding whitespace.
fn max_text() -> usize {
    crate::tune::max_zonefile_text()
}
fn max_include_depth() -> usize {
    crate::tune::max_include_depth()
}
pub(super) type Sink<'a> = dyn FnMut(ParsedRecord) -> Result<()> + 'a;

#[derive(Debug, Clone)]
pub struct ParseState {
    pub origin: String,
    pub dollar_ttl: Option<u32>,
    pub last_owner: Option<String>,
    pub last_ttl: Option<u32>,
    pub apex: String,
    pub include_base: PathBuf,
    pub(super) cancelled: Option<Arc<AtomicBool>>,
    pub keep_dnssec: bool,
}

impl ParseState {
    pub fn new(apex: &str, include_base: PathBuf) -> Self {
        let mut origin = apex.to_ascii_lowercase();
        if !origin.ends_with('.') {
            origin.push('.');
        }
        Self {
            origin: origin.clone(),
            dollar_ttl: None,
            last_owner: None,
            last_ttl: None,
            apex: origin,
            include_base,
            cancelled: None,
            keep_dnssec: false,
        }
    }

    fn check_cancelled(&self) -> Result<()> {
        ensure!(
            !self
                .cancelled
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed)),
            "presorted reader cancelled"
        );
        Ok(())
    }
}

/// Collect records from a complete buffer. File readers use `parse_stream`
/// directly so even a single large directive has backpressure from its sink.
pub fn parse_buffer(
    mut data: &[u8],
    state: &mut ParseState,
    out: &mut Vec<ParsedRecord>,
) -> Result<()> {
    parse_stream(
        &mut data,
        state,
        &mut |r| {
            out.push(r);
            Ok(())
        },
        0,
        &mut |_| {},
    )
}

#[derive(Default)]
struct LogicalLine {
    text: Vec<u8>,
    parens: usize,
    quoted: bool,
    escaped: bool,
    comment: bool,
}

impl LogicalLine {
    fn append(&mut self, fragment: &[u8]) -> Result<()> {
        if self.comment {
            return Ok(());
        }
        for &b in fragment {
            let b = match b {
                _ if self.escaped => {
                    self.escaped = false;
                    b
                }
                b'\\' => {
                    self.escaped = true;
                    b
                }
                b'"' => {
                    self.quoted = !self.quoted;
                    b
                }
                b';' if !self.quoted => {
                    self.comment = true;
                    break;
                }
                b'(' if !self.quoted => {
                    self.parens += 1;
                    b' '
                }
                b')' if !self.quoted => {
                    self.parens = self.parens.checked_sub(1).context("unmatched ')'")?;
                    b' '
                }
                b'\r' => continue,
                _ => b,
            };
            ensure!(
                self.text.len() < max_text(),
                "master-file record exceeds {} bytes",
                max_text()
            );
            self.text.push(b);
        }
        Ok(())
    }

    fn end_line(
        &mut self,
        state: &mut ParseState,
        sink: &mut Sink<'_>,
        depth: usize,
    ) -> Result<()> {
        self.comment = false;
        if self.parens > 0 || self.quoted || self.escaped {
            return self.append(b" ");
        }
        let line = std::str::from_utf8(&self.text).context("zone file is not UTF-8")?;
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.starts_with('$') {
            // Do not pin a previous large record's allocation in each parent
            // while recursively reading includes.
            if trimmed
                .get(..8)
                .is_some_and(|d| d.eq_ignore_ascii_case("$INCLUDE"))
            {
                ensure!(trimmed.len() <= 8192, "$INCLUDE directive too long");
                let include = trimmed.to_owned();
                self.text = Vec::new();
                return directive(&include, state, sink, depth);
            }
            directive(trimmed, state, sink, depth)?;
        } else if !trimmed.is_empty() {
            parse_rr(line, state, sink)?;
        }
        self.text.clear();
        Ok(())
    }
}

pub(super) fn parse_stream(
    input: &mut dyn BufRead,
    state: &mut ParseState,
    sink: &mut Sink<'_>,
    depth: usize,
    consumed: &mut dyn FnMut(usize),
) -> Result<()> {
    let mut line = LogicalLine::default();
    loop {
        state.check_cancelled()?;
        let data = input.fill_buf()?;
        if data.is_empty() {
            break;
        }
        let mut start = 0;
        for end in memchr::memchr_iter(b'\n', data) {
            let part = &data[start..end];
            start = end + 1;
            if line.text.is_empty() && !line.comment && part.len() <= max_text() {
                if let Some(record) =
                    fastpath::try_parse_line_keep(part, &state.apex, state.keep_dnssec)
                {
                    let r = record?;
                    state.last_owner = Some(r.owner.clone());
                    state.last_ttl = Some(r.ttl);
                    if !r.strip {
                        ensure!(r.rdata.len() <= u16::MAX as usize, "RDATA too long");
                        sink(r)?;
                    }
                    continue;
                }
            }
            line.append(part)?;
            line.end_line(state, sink, depth)?;
        }
        line.append(&data[start..])?;
        let len = data.len();
        input.consume(len);
        consumed(len);
    }
    ensure!(line.parens == 0, "unterminated parenthesised record");
    ensure!(!line.quoted, "unterminated quoted string");
    ensure!(!line.escaped, "dangling escape");
    line.end_line(state, sink, depth)
}

/// Pop a header field without splitting or rebuilding the RDATA tail.
fn field<'a>(rest: &mut &'a str) -> Result<&'a str> {
    let text = rest.trim_start_matches([' ', '\t']);
    ensure!(!text.is_empty(), "missing master-file field");
    let mut quoted = false;
    let mut escaped = false;
    for (i, b) in text.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => quoted = !quoted,
            b' ' | b'\t' if !quoted => {
                *rest = &text[i..];
                return Ok(&text[..i]);
            }
            _ => {}
        }
    }
    *rest = "";
    Ok(text)
}

fn directive(
    mut rest: &str,
    state: &mut ParseState,
    sink: &mut Sink<'_>,
    depth: usize,
) -> Result<()> {
    let dir = field(&mut rest)?;
    let arg = field(&mut rest).with_context(|| format!("{dir} needs an argument"))?;
    match dir.to_ascii_uppercase().as_str() {
        "$ORIGIN" => state.origin = absolute_name(arg, &state.origin)?,
        "$TTL" => state.dollar_ttl = Some(parse_ttl_token(arg)?),
        "$INCLUDE" => {
            ensure!(depth < max_include_depth(), "$INCLUDE nesting too deep");
            let path = state.include_base.join(arg.trim_matches('"'));
            let mut child = state.clone();
            if !rest.trim().is_empty() {
                child.origin = absolute_name(field(&mut rest)?, &state.origin)?;
            }
            ensure!(rest.trim().is_empty(), "unexpected $INCLUDE argument");
            if let Some(parent) = path.parent() {
                child.include_base = parent.to_path_buf();
            }
            let file = File::open(&path)
                .with_context(|| format!("opening $INCLUDE {}", path.display()))?;
            parse_stream(
                &mut BufReader::new(file),
                &mut child,
                sink,
                depth + 1,
                &mut |_| {},
            )
            .with_context(|| format!("reading $INCLUDE {}", path.display()))?;
            // BIND restores current owner and origin, but TTL state carries on.
            state.dollar_ttl = child.dollar_ttl;
            state.last_ttl = child.last_ttl;
        }
        "$GENERATE" => return generate(arg, rest, state, sink),
        _ => bail!("unknown directive {dir}"),
    }
    ensure!(rest.trim().is_empty(), "unexpected {dir} argument");
    Ok(())
}

fn generate(
    range: &str,
    template: &str,
    state: &mut ParseState,
    sink: &mut Sink<'_>,
) -> Result<()> {
    let (range, step) = range.split_once('/').unwrap_or((range, "1"));
    let (start, end) = range.split_once('-').context("$GENERATE needs start-end")?;
    let (mut i, end, step) = (
        start.parse::<u32>()?,
        end.parse::<u32>()?,
        step.parse::<u32>()?,
    );
    ensure!(i <= end && step > 0, "invalid $GENERATE range or step");
    let template = template.trim_start_matches([' ', '\t']);
    ensure!(!template.is_empty(), "missing $GENERATE template");
    let saved_owner = state.last_owner.take();
    let mut expanded = String::new();
    loop {
        // A whole expansion can be stripped, never reaching the channel.
        state.check_cancelled()?;
        expanded.clear();
        expand_template(template, i, &mut expanded)?;
        parse_rr(&expanded, state, sink)?;
        if step > end - i {
            break;
        }
        i += step;
    }
    // A following blank owner refers to the last non-generated record.
    state.last_owner = saved_owner;
    Ok(())
}

fn expand_template(mut text: &str, n: u32, out: &mut String) -> Result<()> {
    while let Some(i) = text.find('$') {
        ensure!(out.len() + i <= max_text(), "$GENERATE expansion too long");
        out.push_str(&text[..i]);
        text = &text[i + 1..];
        if out.ends_with('\\') {
            out.pop();
            out.push('$');
        } else if let Some(rest) = text.strip_prefix('$') {
            out.push('$');
            text = rest;
        } else if let Some(rest) = text.strip_prefix('{') {
            let (args, rest) = rest
                .split_once('}')
                .context("unterminated $GENERATE modifier")?;
            text = rest;
            let mut parts = args.split(',');
            let offset = parts.next().unwrap_or("0").parse::<i64>()?;
            let width = parts.next().unwrap_or("0").parse::<usize>()?;
            let radix = parts.next().unwrap_or("d");
            ensure!(
                width <= 255 && parts.next().is_none(),
                "invalid $GENERATE modifier"
            );
            let v = offset
                .checked_add(i64::from(n))
                .context("$GENERATE offset overflow")?;
            let value = match radix {
                "d" => format!("{v:0width$}"),
                "x" => format!("{v:0width$x}"),
                "X" => format!("{v:0width$X}"),
                "o" => format!("{v:0width$o}"),
                _ => bail!("unsupported $GENERATE radix {radix}"),
            };
            out.push_str(&value);
        } else {
            out.push_str(&n.to_string());
        }
    }
    ensure!(
        out.len() + text.len() <= max_text(),
        "$GENERATE expansion too long"
    );
    out.push_str(text);
    Ok(())
}

fn parse_rr(mut rest: &str, state: &mut ParseState, sink: &mut Sink<'_>) -> Result<()> {
    // RFC 1035 §5.1: only a leading blank omits the owner. "123", "IN",
    // and even "A" in column one are names, never header fields.
    let owner = if rest.starts_with([' ', '\t']) {
        state
            .last_owner
            .clone()
            .context("blank owner without previous owner")?
    } else {
        let name = absolute_name(field(&mut rest)?, &state.origin)?;
        state.last_owner = Some(name.clone());
        name
    };
    let mut kind = field(&mut rest)?;
    let class_first = kind.eq_ignore_ascii_case("IN");
    if class_first {
        kind = field(&mut rest)?;
    }
    let explicit = if kind.as_bytes()[0].is_ascii_digit() {
        let ttl = parse_ttl_token(kind)?;
        kind = field(&mut rest)?;
        Some(ttl)
    } else {
        None
    };
    if !class_first && kind.eq_ignore_ascii_case("IN") {
        kind = field(&mut rest)?;
    }
    let rtype = types::rr_type_from_str(kind).with_context(|| format!("unknown RR type {kind}"))?;
    let mut ttl = explicit.or(state.dollar_ttl).or(state.last_ttl);
    if types::is_dnssec_meta(rtype) && !state.keep_dnssec {
        state.last_ttl = ttl;
        return Ok(());
    }
    let rdata = parse_rdata_general(rtype, rest.trim_start_matches([' ', '\t']), &state.origin)
        .with_context(|| format!("{owner} {kind}"))?;
    ensure!(
        rdata.len() <= u16::MAX as usize,
        "RDATA too long for {owner} {kind}"
    );
    if ttl.is_none() && rtype == types::T_SOA {
        // Legacy zones without $TTL or an explicit SOA TTL use SOA.MINIMUM.
        ensure!(rdata.len() >= 22, "short SOA RDATA");
        ttl = Some(u32::from_be_bytes(rdata[rdata.len() - 4..].try_into()?));
        state.dollar_ttl = ttl;
    }
    let ttl = ttl.with_context(|| format!("no TTL specified for {owner} {kind}"))?;
    state.last_ttl = Some(ttl);
    let key = encode_sort_key(&owner, &state.apex)
        .with_context(|| format!("name {owner} outside apex"))?;
    sink(ParsedRecord {
        owner,
        key,
        rtype,
        ttl,
        rdata,
        strip: false,
    })
}

fn parse_ttl_token(s: &str) -> Result<u32> {
    let mut total = 0u32;
    let mut rest = s;
    ensure!(!rest.is_empty(), "missing TTL");
    while !rest.is_empty() {
        let n = rest.bytes().take_while(u8::is_ascii_digit).count();
        let value = rest[..n].parse::<u32>().context("invalid TTL")?;
        rest = &rest[n..];
        let scale = match rest.as_bytes().first().map(u8::to_ascii_lowercase) {
            None | Some(b's') => 1,
            Some(b'm') => 60,
            Some(b'h') => 3600,
            Some(b'd') => 86400,
            Some(b'w') => 604800,
            _ => bail!("invalid TTL unit in {s}"),
        };
        total = value
            .checked_mul(scale)
            .and_then(|v| total.checked_add(v))
            .context("TTL overflow")?;
        if !rest.is_empty() {
            rest = &rest[1..];
        }
    }
    Ok(total)
}

pub(crate) fn absolute_name(name: &str, origin: &str) -> Result<String> {
    ensure!(!name.is_empty() && name.len() <= 254, "invalid name length");
    let mut out = if name == "@" { origin } else { name }.to_ascii_lowercase();
    if !out.ends_with('.') {
        out.push('.');
        if origin != "." {
            out.push_str(origin);
        }
    }
    ensure!(
        out.len() <= 254 && crate::simd::name::validate_label_lengths(out.as_bytes()),
        "invalid name {out}"
    );
    Ok(out)
}

pub(crate) fn parse_rdata_general(rtype: RrType, text: &str, origin: &str) -> Result<Vec<u8>> {
    let mut fields = text.split_ascii_whitespace();
    if fields.clone().next() == Some("\\#") {
        fields.next();
        let len = fields.next().context("\\# length")?.parse::<u16>()?;
        let bytes = hex::decode(fields.collect::<String>())?;
        ensure!(bytes.len() == usize::from(len), "\\# length mismatch");
        return Ok(bytes);
    }
    let mut out = Vec::new();
    match rtype {
        types::T_NS
        | types::T_CNAME
        | types::T_PTR
        | types::T_DNAME
        | types::T_MX
        | types::T_SRV => {
            let numbers = match rtype {
                types::T_MX => 1,
                types::T_SRV => 3,
                _ => 0,
            };
            for _ in 0..numbers {
                let v = fields
                    .next()
                    .context("missing numeric field")?
                    .parse::<u16>()?;
                out.extend_from_slice(&v.to_be_bytes());
            }
            let target = fields.next().context("missing target name")?;
            out.extend(to_wire_name(&absolute_name(target, origin)?)?);
        }
        types::T_SOA => {
            for _ in 0..2 {
                let name = fields.next().context("missing SOA name")?;
                out.extend(to_wire_name(&absolute_name(name, origin)?)?);
            }
            let serial = fields
                .next()
                .context("missing SOA serial")?
                .parse::<u32>()?;
            out.extend_from_slice(&serial.to_be_bytes());
            for _ in 0..4 {
                let ttl = parse_ttl_token(fields.next().context("missing SOA timer")?)?;
                out.extend_from_slice(&ttl.to_be_bytes());
            }
        }
        types::T_TXT => return parse_txt(text),
        types::T_APL => return parse_apl(text),
        types::T_A | types::T_AAAA => {
            let addr = fields.next().context("missing address")?;
            out = fastpath::parse_hot_rdata(rtype, &[addr.as_bytes()])?;
        }
        types::T_DS | types::T_CDS | types::T_DNSKEY | types::T_CDNSKEY => {
            let base = match rtype {
                types::T_DS | types::T_CDS => types::T_DS,
                _ => types::T_DNSKEY,
            };
            let mut header: [&[u8]; 4] = [&[]; 4];
            for token in &mut header[..3] {
                *token = fields.next().context("missing DS/DNSKEY field")?.as_bytes();
            }
            let payload = fields.collect::<String>();
            ensure!(!payload.is_empty(), "missing DS/DNSKEY payload");
            header[3] = payload.as_bytes();
            return fastpath::parse_hot_rdata(base, &header);
        }
        types::T_CAA => {
            let mut rest = text;
            let flags = field(&mut rest)?.parse::<u8>()?;
            let tag = field(&mut rest)?;
            let value = rest.trim();
            ensure!(!value.is_empty(), "missing CAA value");
            out.push(flags);
            out.push(u8::try_from(tag.len()).context("CAA tag too long")?);
            out.extend_from_slice(tag.as_bytes());
            out.extend_from_slice(value.trim_matches('"').as_bytes());
            return Ok(out);
        }
        types::T_TLSA | types::T_SSHFP | types::T_ZONEMD => {
            if rtype == types::T_ZONEMD {
                let serial = fields
                    .next()
                    .context("missing ZONEMD serial")?
                    .parse::<u32>()?;
                out.extend_from_slice(&serial.to_be_bytes());
            }
            let count = if rtype == types::T_TLSA { 3 } else { 2 };
            for _ in 0..count {
                out.push(
                    fields
                        .next()
                        .context("missing numeric field")?
                        .parse::<u8>()?,
                );
            }
            let digest = fields.collect::<String>();
            ensure!(!digest.is_empty(), "missing digest");
            out.extend(hex::decode(digest)?);
            return Ok(out);
        }
        types::T_DELEG | types::T_DELEGPARAM => {
            return crate::rr::deleg::parse_presentation(text, origin);
        }
        types::T_DSYNC => {
            // Presentation: <RRtype> <Scheme> <Port> <Target>
            let rrtype_tok = fields.next().context("missing DSYNC RRtype")?;
            let scheme_tok = fields.next().context("missing DSYNC Scheme")?;
            let port_tok = fields.next().context("missing DSYNC Port")?;
            let target = fields.next().context("missing DSYNC Target")?;
            let parsed = crate::inline::dsync::parse_presentation_parts(
                rrtype_tok,
                scheme_tok,
                port_tok,
                &absolute_name(target, origin)?,
            )?;
            return Ok(parsed.encode());
        }
        types::T_NAPTR => {
            return crate::rr::naptr::parse_presentation(text, origin);
        }
        types::T_SVCB | types::T_HTTPS => {
            return crate::rr::svcb::parse_presentation(text, origin);
        }
        types::T_RRSIG | types::T_NSEC | types::T_NSEC3 | types::T_NSEC3PARAM => {
            return parse_dnssec_rdata(rtype, text, origin);
        }
        _ => bail!(
            "unsupported RDATA for type {}",
            types::rr_type_to_str(rtype)
        ),
    }
    ensure!(fields.next().is_none(), "unexpected trailing RDATA");
    Ok(out)
}

fn parse_dnssec_rdata(rtype: RrType, text: &str, origin: &str) -> Result<Vec<u8>> {
    match rtype {
        types::T_RRSIG => parse_rrsig_text(text, origin),
        types::T_NSEC => parse_nsec_text(text, origin),
        types::T_NSEC3 => parse_nsec3_text(text),
        types::T_NSEC3PARAM => parse_nsec3param_text(text),
        _ => bail!("not a DNSSEC meta type"),
    }
}

fn parse_salt(s: &str) -> Result<Vec<u8>> {
    if s == "-" {
        Ok(Vec::new())
    } else if s.len() > 510 {
        bail!("NSEC3 salt longer than 255 octets");
    } else {
        Ok(hex::decode(s)?)
    }
}

fn nsec3_prefix(parts: &mut std::str::SplitWhitespace<'_>) -> Result<Vec<u8>> {
    let hash: u8 = parts.next().context("NSEC3 algorithm")?.parse()?;
    let flags: u8 = parts.next().context("NSEC3 flags")?.parse()?;
    let iter: u16 = parts.next().context("NSEC3 iterations")?.parse()?;
    let salt = parse_salt(parts.next().context("NSEC3 salt")?)?;
    let mut out = Vec::with_capacity(5 + salt.len());
    out.push(hash);
    out.push(flags);
    out.extend_from_slice(&iter.to_be_bytes());
    out.push(salt.len() as u8);
    out.extend_from_slice(&salt);
    Ok(out)
}

fn parse_nsec3param_text(text: &str) -> Result<Vec<u8>> {
    let mut parts = text.split_whitespace();
    let out = nsec3_prefix(&mut parts)?;
    ensure!(parts.next().is_none(), "NSEC3PARAM needs 4 fields");
    Ok(out)
}

fn parse_types<'a>(tokens: impl Iterator<Item = &'a str>) -> Result<Vec<RrType>> {
    tokens
        .map(|t| types::rr_type_from_str(t).with_context(|| format!("unknown type {t} in bitmap")))
        .collect()
}

fn parse_nsec3_text(text: &str) -> Result<Vec<u8>> {
    let mut parts = text.split_whitespace();
    let mut out = nsec3_prefix(&mut parts)?;
    let next = parts.next().context("NSEC3 successor")?;
    ensure!(
        next.len() == 32,
        "NSEC3 requires a 32-character SHA-1 successor hash"
    );
    let next = crate::denial::nsec3::base32hex_decode(next)?;
    let bm = crate::rr::TypeBitmap::from_types(&parse_types(parts)?);
    out.push(next.len() as u8);
    out.extend_from_slice(&next);
    out.extend_from_slice(bm.as_bytes());
    Ok(out)
}

fn parse_nsec_text(text: &str, origin: &str) -> Result<Vec<u8>> {
    let mut parts = text.split_whitespace();
    let next = absolute_name(parts.next().context("NSEC needs a next name")?, origin)?;
    let mut out = to_wire_name(&next)?;
    let bm = crate::rr::TypeBitmap::from_types(&parse_types(parts)?);
    out.extend_from_slice(bm.as_bytes());
    Ok(out)
}

fn parse_rrsig_time(s: &str) -> Result<u32> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid RRSIG time");
    }
    if s.len() == 14 {
        let y: i32 = s[0..4].parse()?;
        let mo: u8 = s[4..6].parse()?;
        let d: u8 = s[6..8].parse()?;
        let h: u8 = s[8..10].parse()?;
        let mi: u8 = s[10..12].parse()?;
        let se: u8 = s[12..14].parse()?;
        let date = time::Date::from_calendar_date(y, time::Month::try_from(mo)?, d)?;
        let tod = time::Time::from_hms(h, mi, se)?;
        return Ok(date.with_time(tod).assume_utc().unix_timestamp() as u32);
    }
    Ok(s.parse()?)
}

fn parse_rrsig_text(text: &str, origin: &str) -> Result<Vec<u8>> {
    let mut parts = text.split_whitespace();
    let covered = parts
        .next()
        .and_then(types::rr_type_from_str)
        .context("RRSIG type covered")?;
    let alg: u8 = parts.next().context("RRSIG algorithm")?.parse()?;
    let labels: u8 = parts.next().context("RRSIG labels")?.parse()?;
    let ottl: u32 = parts.next().context("RRSIG original TTL")?.parse()?;
    let exp = parse_rrsig_time(parts.next().context("RRSIG expiration")?)?;
    let inc = parse_rrsig_time(parts.next().context("RRSIG inception")?)?;
    let tag: u16 = parts.next().context("RRSIG key tag")?.parse()?;
    let signer = absolute_name(parts.next().context("RRSIG signer")?, origin)?;
    let signer = to_wire_name(&signer)?;
    use base64::Engine;
    let sig = base64::engine::general_purpose::STANDARD.decode(parts.collect::<String>())?;
    ensure!(!sig.is_empty(), "missing RRSIG signature");
    let mut out = Vec::with_capacity(18 + signer.len() + sig.len());
    out.extend_from_slice(&covered.to_be_bytes());
    out.push(alg);
    out.push(labels);
    out.extend_from_slice(&ottl.to_be_bytes());
    out.extend_from_slice(&exp.to_be_bytes());
    out.extend_from_slice(&inc.to_be_bytes());
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&signer);
    out.extend_from_slice(&sig);
    Ok(out)
}

/// APL presentation ([RFC 3123](https://www.rfc-editor.org/rfc/rfc3123)): space-separated
/// `[!]<family>:<address>/<prefix>` items (family 1 = IPv4, 2 = IPv6).
fn parse_apl(text: &str) -> Result<Vec<u8>> {
    crate::rr::apl::encode_apl_presentation(text)
}

/// One or more quoted or bare character strings, with \X and \DDD escapes.
fn parse_txt(s: &str) -> Result<Vec<u8>> {
    let mut bytes = s.as_bytes().iter().copied().peekable();
    let mut out = Vec::new();
    while let Some(b) = bytes.peek() {
        if matches!(b, b' ' | b'\t') {
            bytes.next();
            continue;
        }
        let quoted = bytes.next_if_eq(&b'"').is_some();
        let start = out.len();
        out.push(0);
        loop {
            let Some(b) = bytes.next() else {
                ensure!(!quoted, "unterminated quote in TXT");
                break;
            };
            if (quoted && b == b'"') || (!quoted && matches!(b, b' ' | b'\t')) {
                break;
            }
            ensure!(
                out.len() - start <= 255,
                "TXT character-string longer than 255 bytes"
            );
            if b != b'\\' {
                out.push(b);
                continue;
            }
            let next = bytes.next().context("dangling backslash in TXT")?;
            if next.is_ascii_digit() {
                let mut v = u16::from(next - b'0');
                for _ in 0..2 {
                    let d = bytes
                        .next()
                        .filter(u8::is_ascii_digit)
                        .context("bad \\DDD escape in TXT")?;
                    v = v * 10 + u16::from(d - b'0');
                }
                out.push(u8::try_from(v).context("\\DDD escape out of range in TXT")?);
            } else {
                out.push(next);
            }
        }
        out[start] = (out.len() - start - 1) as u8;
    }
    ensure!(!out.is_empty(), "TXT needs at least one character-string");
    Ok(out)
}
