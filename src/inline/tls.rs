//! TLS helpers for XFR-over-TLS (RFC 9103) and DoQ (RFC 9250): PEM load, rustls configs, mTLS.

use anyhow::{bail, ensure, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// ALPN protocol id for DNS-over-TLS / XoT (RFC 7858 / RFC 9103).
pub const ALPN_DOT: &[u8] = b"dot";

/// ALPN protocol id for DNS-over-QUIC / XoQ (RFC 9250).
pub const ALPN_DOQ: &[u8] = b"doq";

/// How inbound server certificates are sourced from disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsMaterial {
    /// Separate chain PEM + private key PEM.
    Separate {
        cert_file: PathBuf,
        key_file: PathBuf,
    },
    /// Single PEM containing certificates and a private key (any order).
    Combined { pem_file: PathBuf },
}

impl TlsMaterial {
    pub fn paths_for_display(&self) -> String {
        match self {
            Self::Separate {
                cert_file,
                key_file,
            } => format!("{} + {}", cert_file.display(), key_file.display()),
            Self::Combined { pem_file } => pem_file.display().to_string(),
        }
    }
}

/// Handshake-level client certificate policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClientAuthMode {
    /// Do not request a client certificate (default).
    #[default]
    None,
    /// Request a client cert; allow connections without one.
    Optional,
    /// Require a valid client cert signed by `client_ca_file`.
    Required,
}

impl ClientAuthMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "off" | "false" => Ok(Self::None),
            "optional" | "request" => Ok(Self::Optional),
            "required" | "require" | "mandatory" => Ok(Self::Required),
            other => bail!("daemon.tls.client_auth: unknown value {other:?}"),
        }
    }
}

/// Server TLS options beyond leaf/chain material.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerTlsOpts {
    pub client_auth: ClientAuthMode,
    pub client_ca_file: Option<PathBuf>,
}

/// Verified client certificate identity (SAN DNS names + optional CN).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerTlsIdentity {
    /// dNSName SANs, lowercase with trailing dot.
    pub dns_names: Vec<String>,
    /// Subject CN fallback when no DNS SAN is present.
    pub cn: Option<String>,
}

impl PeerTlsIdentity {
    /// All names usable for ACL matching (SANs, else CN).
    pub fn match_names(&self) -> Vec<String> {
        if !self.dns_names.is_empty() {
            self.dns_names.clone()
        } else if let Some(cn) = &self.cn {
            vec![normalize_dns_name(cn)]
        } else {
            Vec::new()
        }
    }

    pub fn display(&self) -> String {
        let names = self.match_names();
        if names.is_empty() {
            "(no-name)".into()
        } else {
            names.join(",")
        }
    }
}

/// Hot-reloadable server TLS state shared by the XoT accept loop.
#[derive(Clone)]
pub struct TlsServerState {
    inner: Arc<Mutex<Arc<ServerConfig>>>,
    material: TlsMaterial,
    opts: ServerTlsOpts,
}

impl TlsServerState {
    pub fn load(material: TlsMaterial, opts: ServerTlsOpts) -> Result<Self> {
        let cfg = Arc::new(build_server_config(&material, &opts)?);
        Ok(Self {
            inner: Arc::new(Mutex::new(cfg)),
            material,
            opts,
        })
    }

    pub fn material(&self) -> &TlsMaterial {
        &self.material
    }

    pub fn opts(&self) -> &ServerTlsOpts {
        &self.opts
    }

    pub fn current(&self) -> Arc<ServerConfig> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Re-read PEM paths and swap the active [`ServerConfig`].
    pub fn reload(&self) -> Result<()> {
        let cfg = Arc::new(build_server_config(&self.material, &self.opts)?);
        *self.inner.lock().unwrap_or_else(|p| p.into_inner()) = cfg;
        Ok(())
    }
}

/// Ensure the aws-lc-rs rustls provider is the process default (idempotent).
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Build a rustls server config with ALPN `dot` from PEM material.
pub fn build_server_config(material: &TlsMaterial, opts: &ServerTlsOpts) -> Result<ServerConfig> {
    build_server_config_with_alpn(material, opts, ALPN_DOT, false)
}

/// Build a rustls server config with ALPN `doq` and TLS 1.3 only (QUIC requirement).
pub fn build_quic_server_config(
    material: &TlsMaterial,
    opts: &ServerTlsOpts,
) -> Result<ServerConfig> {
    let mut cfg = build_server_config_with_alpn(material, opts, ALPN_DOQ, true)?;
    // Knot (ngtcp2) can assert on 0-RTT / early-data ticket reuse against quinn.
    cfg.max_early_data_size = 0;
    cfg.send_tls13_tickets = 0;
    Ok(cfg)
}

fn build_server_config_with_alpn(
    material: &TlsMaterial,
    opts: &ServerTlsOpts,
    alpn: &[u8],
    tls13_only: bool,
) -> Result<ServerConfig> {
    ensure_crypto_provider();
    let (certs, key) = load_certs_and_key(material)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = if tls13_only {
        ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("rustls TLS 1.3 only")?
    } else {
        ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .context("rustls protocol versions")?
    };

    let mut cfg = match opts.client_auth {
        ClientAuthMode::None => builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("rustls server cert/key")?,
        ClientAuthMode::Optional | ClientAuthMode::Required => {
            let ca = opts
                .client_ca_file
                .as_ref()
                .context("daemon.tls.client_ca_file required when client_auth is set")?;
            let mut roots = RootCertStore::empty();
            for c in load_certs(ca)? {
                roots
                    .add(c)
                    .map_err(|e| anyhow::anyhow!("add client CA: {e}"))?;
            }
            let mut verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            if opts.client_auth == ClientAuthMode::Optional {
                verifier = verifier.allow_unauthenticated();
            }
            let verifier = verifier
                .build()
                .map_err(|e| anyhow::anyhow!("client cert verifier: {e}"))?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .context("rustls server cert/key")?
        }
    };
    cfg.alpn_protocols = vec![alpn.to_vec()];
    Ok(cfg)
}

/// Parse peer identity from the verified client certificate chain (end-entity first).
pub fn peer_identity_from_certs(certs: &[CertificateDer<'_>]) -> Result<PeerTlsIdentity> {
    let der = certs
        .first()
        .context("empty client certificate chain")?;
    let (_, parsed) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|e| anyhow::anyhow!("parse client x509: {e}"))?;

    let mut dns_names = Vec::new();
    if let Ok(Some(sans)) = parsed.subject_alternative_name() {
        for n in &sans.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(s) = n {
                dns_names.push(normalize_dns_name(s));
            }
        }
    }

    let mut cn = None;
    for attr in parsed.subject().iter_common_name() {
        if let Ok(s) = attr.as_str() {
            cn = Some(normalize_dns_name(s));
            break;
        }
    }

    Ok(PeerTlsIdentity { dns_names, cn })
}

fn normalize_dns_name(s: &str) -> String {
    let mut n = s.trim().to_ascii_lowercase();
    if !n.is_empty() && !n.ends_with('.') {
        n.push('.');
    }
    n
}

fn load_certs_and_key(
    material: &TlsMaterial,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    match material {
        TlsMaterial::Separate {
            cert_file,
            key_file,
        } => {
            let certs = load_certs(cert_file)?;
            let key = load_private_key(key_file)?;
            Ok((certs, key))
        }
        TlsMaterial::Combined { pem_file } => load_combined_pem(pem_file),
    }
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let f = File::open(path).with_context(|| format!("open cert {}", path.display()))?;
    let mut reader = BufReader::new(f);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("parse certs {}", path.display()))?;
    ensure!(
        !certs.is_empty(),
        "no certificates in {}",
        path.display()
    );
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let f = File::open(path).with_context(|| format!("open key {}", path.display()))?;
    let mut reader = BufReader::new(f);
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("parse key {}", path.display()))?
        .with_context(|| format!("no private key in {}", path.display()))
}

fn load_combined_pem(
    path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let f = File::open(path).with_context(|| format!("open pem {}", path.display()))?;
    let mut reader = BufReader::new(f);
    let mut certs = Vec::new();
    let mut key: Option<PrivateKeyDer<'static>> = None;
    for item in rustls_pemfile::read_all(&mut reader) {
        let item = item.with_context(|| format!("parse pem {}", path.display()))?;
        match item {
            rustls_pemfile::Item::X509Certificate(c) => certs.push(c),
            rustls_pemfile::Item::Pkcs8Key(k) => {
                ensure!(key.is_none(), "multiple private keys in {}", path.display());
                key = Some(PrivateKeyDer::Pkcs8(k));
            }
            rustls_pemfile::Item::Pkcs1Key(k) => {
                ensure!(key.is_none(), "multiple private keys in {}", path.display());
                key = Some(PrivateKeyDer::Pkcs1(k));
            }
            rustls_pemfile::Item::Sec1Key(k) => {
                ensure!(key.is_none(), "multiple private keys in {}", path.display());
                key = Some(PrivateKeyDer::Sec1(k));
            }
            _ => {}
        }
    }
    ensure!(!certs.is_empty(), "no certificates in {}", path.display());
    let key = key.with_context(|| format!("no private key in {}", path.display()))?;
    Ok((certs, key))
}

/// Outbound client TLS options for an upstream XoT pull.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientTlsOpts {
    /// SNI / certificate name. Required when connecting by IP.
    pub server_name: Option<String>,
    /// Optional PEM CA / server cert to trust (replaces web PKI when set).
    pub ca_file: Option<PathBuf>,
    /// Lab only: skip server certificate verification.
    pub insecure: bool,
    /// Optional client certificate PEM (mTLS to upstream).
    pub client_cert_file: Option<PathBuf>,
    /// Optional client private key PEM (pairs with `client_cert_file`).
    pub client_key_file: Option<PathBuf>,
}

/// Build a rustls client config for XoT (ALPN `dot`).
pub fn build_client_config(opts: &ClientTlsOpts) -> Result<Arc<ClientConfig>> {
    ensure_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("rustls protocol versions")?;

    let has_client = opts.client_cert_file.is_some() || opts.client_key_file.is_some();
    let client_certs_key = if has_client {
        let cert_path = opts
            .client_cert_file
            .as_ref()
            .context("upstream_tls_cert required with upstream_tls_key")?;
        let key_path = opts
            .client_key_file
            .as_ref()
            .context("upstream_tls_key required with upstream_tls_cert")?;
        Some((load_certs(cert_path)?, load_private_key(key_path)?))
    } else {
        None
    };

    let mut cfg = if opts.insecure {
        let b = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier));
        match client_certs_key {
            Some((certs, key)) => b
                .with_client_auth_cert(certs, key)
                .context("client auth cert")?,
            None => b.with_no_client_auth(),
        }
    } else {
        let mut roots = RootCertStore::empty();
        if let Some(ca) = &opts.ca_file {
            for c in load_certs(ca)? {
                roots
                    .add(c)
                    .map_err(|e| anyhow::anyhow!("add CA: {e}"))?;
            }
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        let b = builder.with_root_certificates(roots);
        match client_certs_key {
            Some((certs, key)) => b
                .with_client_auth_cert(certs, key)
                .context("client auth cert")?,
            None => b.with_no_client_auth(),
        }
    };
    cfg.alpn_protocols = vec![ALPN_DOT.to_vec()];
    Ok(Arc::new(cfg))
}

/// Resolve SNI from explicit option or host portion of `host_port`.
pub fn server_name_for(host_port: &str, explicit: Option<&str>) -> Result<ServerName<'static>> {
    let name = if let Some(s) = explicit {
        s.to_string()
    } else {
        host_from_addr(host_port)?
    };
    ServerName::try_from(name).map_err(|e| anyhow::anyhow!("TLS server name: {e}"))
}

fn host_from_addr(addr: &str) -> Result<String> {
    // [ipv6]:port or host:port or bare host
    if let Some(rest) = addr.strip_prefix('[') {
        let end = rest
            .find(']')
            .context("invalid IPv6 host:port (missing ])")?;
        Ok(rest[..end].to_string())
    } else if let Some((host, _port)) = addr.rsplit_once(':') {
        Ok(host.to_string())
    } else {
        Ok(addr.to_string())
    }
}

/// NotAfter unix seconds of the first certificate in a PEM chain file.
pub fn cert_not_after_unix(cert_file: &Path) -> Result<i64> {
    let certs = load_certs(cert_file)?;
    let der = certs
        .first()
        .context("empty certificate chain")?;
    let (_, parsed) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|e| anyhow::anyhow!("parse x509: {e}"))?;
    let not_after = parsed.validity().not_after.timestamp();
    Ok(not_after)
}

#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Validate TOML-facing TLS material fields into [`TlsMaterial`].
pub fn material_from_paths(
    cert_file: Option<PathBuf>,
    key_file: Option<PathBuf>,
    pem_file: Option<PathBuf>,
) -> Result<TlsMaterial> {
    let has_sep = cert_file.is_some() || key_file.is_some();
    let has_pem = pem_file.is_some();
    match (has_sep, has_pem) {
        (true, true) => bail!("daemon.tls: use either cert_file+key_file or pem_file, not both"),
        (false, false) => bail!("daemon.tls: set cert_file+key_file or pem_file"),
        (true, false) => {
            let cert_file = cert_file.context("daemon.tls.cert_file required with key_file")?;
            let key_file = key_file.context("daemon.tls.key_file required with cert_file")?;
            Ok(TlsMaterial::Separate {
                cert_file,
                key_file,
            })
        }
        (false, true) => Ok(TlsMaterial::Combined {
            pem_file: pem_file.unwrap(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    fn self_signed_pem() -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["xfr.test".into()]).unwrap();
        params
            .key_usages
            .push(rcgen::KeyUsagePurpose::DigitalSignature);
        params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn loads_separate_and_combined() {
        let dir = tempdir().unwrap();
        let (cert_pem, key_pem) = self_signed_pem();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        let combined_path = dir.path().join("combined.pem");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        {
            let mut f = File::create(&combined_path).unwrap();
            write!(f, "{cert_pem}{key_pem}").unwrap();
        }

        let opts = ServerTlsOpts::default();
        let sep = TlsMaterial::Separate {
            cert_file: cert_path.clone(),
            key_file: key_path,
        };
        build_server_config(&sep, &opts).unwrap();

        let comb = TlsMaterial::Combined {
            pem_file: combined_path,
        };
        build_server_config(&comb, &opts).unwrap();

        let not_after = cert_not_after_unix(&cert_path).unwrap();
        assert!(not_after > 0);
    }

    #[test]
    fn material_validation() {
        assert!(material_from_paths(None, None, None).is_err());
        assert!(material_from_paths(
            Some("c".into()),
            Some("k".into()),
            Some("p".into())
        )
        .is_err());
        assert!(matches!(
            material_from_paths(Some("c".into()), Some("k".into()), None).unwrap(),
            TlsMaterial::Separate { .. }
        ));
        assert!(matches!(
            material_from_paths(None, None, Some("p".into())).unwrap(),
            TlsMaterial::Combined { .. }
        ));
    }

    #[test]
    fn client_auth_mode_parse() {
        assert_eq!(ClientAuthMode::parse("none").unwrap(), ClientAuthMode::None);
        assert_eq!(
            ClientAuthMode::parse("optional").unwrap(),
            ClientAuthMode::Optional
        );
        assert_eq!(
            ClientAuthMode::parse("required").unwrap(),
            ClientAuthMode::Required
        );
    }

    #[test]
    fn peer_identity_from_san() {
        use rcgen::{BasicConstraints, DistinguishedName, DnType, IsCa, Issuer, KeyUsagePurpose};

        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "ca");
        ca_params.distinguished_name = dn;
        let _ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, &ca_key);

        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec!["Ns2.Example.NET".into()]).unwrap();
        leaf.extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
        let cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        let der = CertificateDer::from(cert.der().to_vec());
        let id = peer_identity_from_certs(&[der]).unwrap();
        assert_eq!(id.match_names(), vec!["ns2.example.net.".to_string()]);
    }
}
