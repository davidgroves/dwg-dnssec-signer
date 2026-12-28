//! KMIP DNSSEC signer via `kmip-protocol` (TLS + ConnPool).

use super::{read_secret, KmipServerConfig};
use crate::crypto::algorithm::Algorithm;
use crate::crypto::traits::Signer;
use anyhow::{bail, ensure, Context, Result};
use kmip_protocol::net::sync_pool::ConnPool;
use kmip_protocol::net::{ConnectionSettings, TlsClientAuth, TlsServerAuth};
use kmip_protocol::types::common::{
    AttributeName, CryptographicAlgorithm, CryptographicDomainParameters, CryptographicParameters,
    CryptographicUsageMask, Data, HashingAlgorithm, KeyFormatType, KeyMaterial, PaddingMethod,
    RecommendedCurve, UniqueIdentifier,
};
use kmip_protocol::types::request::{
    Attribute, CommonTemplateAttribute, KeyWrappingSpecification, PrivateKeyTemplateAttribute,
    PublicKeyTemplateAttribute, RequestPayload,
};
use kmip_protocol::types::response::{ManagedObject, ResponsePayload};
use std::sync::Arc;
use std::time::Duration;

pub struct KmipPool {
    pub id: String,
    pool: ConnPool,
}

impl std::fmt::Debug for KmipPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KmipPool").field("id", &self.id).finish()
    }
}

/// Result of generating a DNSSEC key pair via KMIP.
pub struct GeneratedKmipKey {
    pub public_key: Vec<u8>,
    pub private_id: String,
    pub public_id: String,
}

impl KmipPool {
    pub fn open(cfg: &KmipServerConfig) -> Result<Self> {
        let (host, port) = parse_endpoint(&cfg.endpoint)?;
        let password = read_secret(cfg.password.as_deref(), cfg.password_file.as_deref())?;
        let tls_server_auth = if cfg.insecure {
            TlsServerAuth::None
        } else if let Some(ca) = &cfg.tls_ca {
            let pem = std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?;
            TlsServerAuth::TrustCertificateAuthority(pem)
        } else {
            TlsServerAuth::Default
        };
        let tls_client_auth = match (&cfg.tls_client_cert, &cfg.tls_client_key) {
            (Some(cert), Some(key)) => {
                let cert_bytes =
                    std::fs::read(cert).with_context(|| format!("reading {}", cert.display()))?;
                let private_key_bytes =
                    std::fs::read(key).with_context(|| format!("reading {}", key.display()))?;
                Some(TlsClientAuth {
                    cert_bytes,
                    private_key_bytes,
                })
            }
            (None, None) => None,
            _ => bail!("KMIP tls_client_cert and tls_client_key must be set together"),
        };
        let settings = ConnectionSettings {
            host,
            port,
            username: cfg.username.clone(),
            password: password.map(|p| p.to_string()),
            tls_client_auth,
            tls_server_auth,
            tls_server_name: cfg.tls_server_name.clone(),
            connect_timeout: Some(Duration::from_secs(cfg.connect_timeout_secs.max(1))),
            read_timeout: Some(Duration::from_secs(cfg.read_timeout_secs.max(1))),
            write_timeout: Some(Duration::from_secs(cfg.write_timeout_secs.max(1))),
            max_response_bytes: Some(1 << 20),
        };
        let pool = ConnPool::new(
            cfg.id.clone(),
            Arc::new(settings),
            u32::try_from(cfg.pool_size.max(1)).unwrap_or(u32::MAX),
            None,
            None,
        )
        .map_err(|e| anyhow::anyhow!("KMIP ConnPool: {e}"))?;
        Ok(Self {
            id: cfg.id.clone(),
            pool,
        })
    }

    /// CreateKeyPair + Activate; return DNSSEC public key octets + KMIP ids.
    pub fn generate_dnssec_keypair(
        &self,
        alg: Algorithm,
        public_name: &str,
        private_name: &str,
        bits: u32,
    ) -> Result<GeneratedKmipKey> {
        let (crypto_alg, length, curve) = match alg {
            Algorithm::Rsasha256 => (
                CryptographicAlgorithm::RSA,
                Some(bits.max(2048) as i32),
                None,
            ),
            Algorithm::Ecdsap256sha256 => (
                CryptographicAlgorithm::ECDSA,
                Some(256),
                Some(RecommendedCurve::P_256),
            ),
            Algorithm::Ecdsap384sha384 => (
                CryptographicAlgorithm::ECDSA,
                Some(384),
                Some(RecommendedCurve::P_384),
            ),
            other => bail!(
                "KMIP keygen does not support algorithm {}",
                other.mnemonic()
            ),
        };

        let mut common = vec![Attribute::CryptographicAlgorithm(crypto_alg)];
        if let Some(len) = length {
            common.push(Attribute::CryptographicLength(len));
        }
        if let Some(curve) = curve {
            let domain = CryptographicDomainParameters::default().with_recommended_curve(curve);
            common.push(Attribute(
                AttributeName("Cryptographic Domain Parameters".into()),
                None,
                domain.into(),
            ));
        }
        let priv_attrs = vec![
            Attribute::Name(private_name.to_owned()),
            Attribute::CryptographicUsageMask(CryptographicUsageMask::Sign),
        ];
        let pub_attrs = vec![
            Attribute::Name(public_name.to_owned()),
            Attribute::CryptographicUsageMask(CryptographicUsageMask::Verify),
        ];

        let mut client = self
            .pool
            .get()
            .map_err(|e| anyhow::anyhow!("KMIP connect: {e}"))?;

        let request = RequestPayload::CreateKeyPair(
            Some(CommonTemplateAttribute::new(common)),
            Some(PrivateKeyTemplateAttribute::new(priv_attrs)),
            Some(PublicKeyTemplateAttribute::new(pub_attrs)),
        );
        let response: ResponsePayload = client
            .do_request_payload(request)
            .map_err(|e| anyhow::anyhow!("KMIP CreateKeyPair: {e}"))?
            .try_into()
            .map_err(|e| anyhow::anyhow!("KMIP CreateKeyPair response: {e}"))?;

        let ResponsePayload::CreateKeyPair(payload) = response else {
            bail!("KMIP response was not CreateKeyPair");
        };
        let private_id = payload.private_key_unique_identifier.0;
        let public_id = payload.public_key_unique_identifier.0;

        // Activate for signing.
        let _ = client.activate_key(&private_id);

        // Cosmian defaults to Transparent EC Public Key (enum 21), which
        // kmip-protocol 0.5 cannot decode — ask for PKCS#8 instead.
        let get_req = RequestPayload::Get(
            Some(UniqueIdentifier(public_id.clone())),
            Some(KeyFormatType::PKCS8),
            None,
            Option::<KeyWrappingSpecification>::None,
        );
        let get_resp: ResponsePayload = client
            .do_request_payload(get_req)
            .map_err(|e| anyhow::anyhow!("KMIP Get public key: {e}"))?
            .try_into()
            .map_err(|e| anyhow::anyhow!("KMIP Get response: {e}"))?;
        let ResponsePayload::Get(get) = get_resp else {
            bail!("KMIP response was not Get");
        };
        let public_key = extract_dnssec_public(alg, &get.cryptographic_object)?;
        Ok(GeneratedKmipKey {
            public_key,
            private_id,
            public_id,
        })
    }

    pub fn destroy_ids(&self, private_id: &str, public_id: Option<&str>) -> Result<()> {
        let mut client = self
            .pool
            .get()
            .map_err(|e| anyhow::anyhow!("KMIP connect: {e}"))?;
        // Revoke then destroy (best-effort revoke).
        let _ = client.revoke_key(private_id);
        client
            .destroy_key(private_id)
            .map_err(|e| anyhow::anyhow!("KMIP Destroy private: {e}"))?;
        if let Some(pid) = public_id {
            let _ = client.revoke_key(pid);
            let _ = client.destroy_key(pid);
        }
        Ok(())
    }
}

fn extract_dnssec_public(alg: Algorithm, object: &ManagedObject) -> Result<Vec<u8>> {
    let ManagedObject::PublicKey(pk) = object else {
        bail!("KMIP Get did not return a PublicKey");
    };
    let material = &pk.key_block.key_value.key_material;
    match material {
        KeyMaterial::Bytes(bytes) => {
            match alg {
                Algorithm::Ecdsap256sha256 => spki_ec_point_to_dnssec(bytes, 32),
                Algorithm::Ecdsap384sha384 => spki_ec_point_to_dnssec(bytes, 48),
                Algorithm::Rsasha256 => {
                    bail!("KMIP RSA public as opaque Bytes is unsupported; need TransparentRSAPublicKey")
                }
                _ => bail!("unexpected algorithm for KMIP public extract"),
            }
        }
        KeyMaterial::TransparentRSAPublicKey(rsa) => {
            ensure!(
                matches!(alg, Algorithm::Rsasha256),
                "TransparentRSAPublicKey for non-RSA algorithm"
            );
            rsa_dnssec_from_kmip(&rsa.modulus, &rsa.public_exponent)
        }
        _ => bail!("unsupported KMIP KeyMaterial for DNSSEC public key"),
    }
}

fn rsa_dnssec_from_kmip(modulus: &[u8], exponent: &[u8]) -> Result<Vec<u8>> {
    let e = strip_leading_zeros(exponent);
    let n = strip_leading_zeros(modulus);
    let mut out = Vec::with_capacity(3 + e.len() + n.len());
    if e.len() <= 255 {
        out.push(e.len() as u8);
    } else {
        out.push(0);
        out.extend_from_slice(&(e.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(e);
    out.extend_from_slice(n);
    Ok(out)
}

fn strip_leading_zeros(v: &[u8]) -> &[u8] {
    let i = v
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(v.len().saturating_sub(1));
    &v[i..]
}

/// Extract uncompressed EC point from X.509 SubjectPublicKeyInfo / raw BIT STRING body.
fn spki_ec_point_to_dnssec(der: &[u8], coord_len: usize) -> Result<Vec<u8>> {
    let want = coord_len * 2;
    // Scan for uncompressed point 0x04 || X || Y.
    if let Some(i) = der.windows(1 + want).position(|w| w[0] == 0x04) {
        return Ok(der[i + 1..i + 1 + want].to_vec());
    }
    if der.len() == want {
        return Ok(der.to_vec());
    }
    bail!("could not locate EC public point in KMIP key bytes")
}

fn parse_endpoint(endpoint: &str) -> Result<(String, u16)> {
    let endpoint = endpoint.trim();
    if let Some((h, p)) = endpoint.rsplit_once(':') {
        if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            let port: u16 = p.parse().context("KMIP port")?;
            return Ok((h.to_owned(), port));
        }
    }
    Ok((endpoint.to_owned(), 5696))
}

pub struct KmipSigner {
    pool: Arc<KmipPool>,
    private_id: String,
    algorithm: Algorithm,
    key_tag: u16,
    flags: u16,
    public_key: Vec<u8>,
}

impl KmipSigner {
    pub fn new(
        pool: Arc<KmipPool>,
        private_id: String,
        algorithm: Algorithm,
        flags: u16,
        public_key: Vec<u8>,
        key_tag: u16,
    ) -> Result<Self> {
        ensure!(!private_id.is_empty(), "KMIP PrivateId required");
        match algorithm {
            Algorithm::Rsasha256
            | Algorithm::Ecdsap256sha256
            | Algorithm::Ecdsap384sha384
            | Algorithm::Ed25519
            | Algorithm::Ed448 => {}
            other => bail!("KMIP does not support algorithm {}", other.mnemonic()),
        }
        Ok(Self {
            pool,
            private_id,
            algorithm,
            key_tag,
            flags,
            public_key,
        })
    }

    fn crypto_params(&self) -> Result<CryptographicParameters> {
        let mut p = CryptographicParameters::default();
        match self.algorithm {
            Algorithm::Rsasha256 => {
                p = p
                    .with_cryptographic_algorithm(CryptographicAlgorithm::RSA)
                    .with_hashing_algorithm(HashingAlgorithm::SHA256)
                    .with_padding_method(PaddingMethod::PKCS1_v1_5);
            }
            Algorithm::Ecdsap256sha256 => {
                p = p
                    .with_cryptographic_algorithm(CryptographicAlgorithm::ECDSA)
                    .with_hashing_algorithm(HashingAlgorithm::SHA256);
            }
            Algorithm::Ecdsap384sha384 => {
                p = p
                    .with_cryptographic_algorithm(CryptographicAlgorithm::ECDSA)
                    .with_hashing_algorithm(HashingAlgorithm::SHA384);
            }
            Algorithm::Ed25519 => {
                p = p.with_cryptographic_algorithm(CryptographicAlgorithm::Ed25519);
            }
            Algorithm::Ed448 => {
                p = p.with_cryptographic_algorithm(CryptographicAlgorithm::Ed448);
            }
            other => bail!("unsupported KMIP algorithm {}", other.mnemonic()),
        }
        Ok(p)
    }
}

impl Signer for KmipSigner {
    fn algorithm(&self) -> u8 {
        self.algorithm.number()
    }
    fn key_tag(&self) -> u16 {
        self.key_tag
    }
    fn flags(&self) -> u16 {
        self.flags
    }
    fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let request = RequestPayload::Sign(
            Some(UniqueIdentifier(self.private_id.clone())),
            Some(self.crypto_params()?),
            Data(message.to_vec()),
        );
        let mut client = self
            .pool
            .pool
            .get()
            .map_err(|e| anyhow::anyhow!("KMIP connect: {e}"))?;
        let res = client
            .do_request_payload(request)
            .map_err(|e| anyhow::anyhow!("KMIP Sign: {e}"))?;
        let ResponsePayload::Sign(payload) = res
            .try_into()
            .map_err(|e| anyhow::anyhow!("KMIP Sign response: {e}"))?
        else {
            bail!("KMIP response was not Sign");
        };
        match self.algorithm {
            Algorithm::Ecdsap256sha256 => super::ecdsa_der_to_raw(&payload.signature_data, 32),
            Algorithm::Ecdsap384sha384 => super::ecdsa_der_to_raw(&payload.signature_data, 48),
            _ => Ok(payload.signature_data),
        }
    }
}
