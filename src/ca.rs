use std::collections::HashMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rcgen::{
    date_time_ymd, BasicConstraints, Certificate, CertificateParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::error::{Result, TaintLockError};
use crate::timeutil::utc_date_offset_days;

/// Environment variable names injected into confined child processes so CLI/SDK
/// clients trust the ephemeral session CA without touching host trust stores.
pub const CHILD_CA_ENV_VARS: &[&str] = &[
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "CARGO_HTTP_CAINFO",
];

/// Ephemeral in-memory ECDSA P-256 Certificate Authority for one TaintLock session.
/// Generates and caches short-lived per-host leaf certificates signed by this CA.
pub struct SessionCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_pem: String,
    ca_der: CertificateDer<'static>,
    leaf_cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl fmt::Debug for SessionCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCa")
            .field("ca_pem_len", &self.ca_pem.len())
            .finish()
    }
}

/// Shared ring CryptoProvider constructor. We deliberately use `ring` over `aws-lc-rs`
/// so builds require zero external CMake/C++ toolchain dependencies.
#[allow(deprecated)]
pub(crate) fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl SessionCa {
    /// Generate a fresh ephemeral in-memory root CA (ECDSA P-256, 8-day window).
    pub fn generate() -> Result<Self> {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|err| TaintLockError::Ca(format!("failed to generate CA keypair: {}", err)))?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
            .distinguished_name
            .push(DnType::CommonName, "TaintLock Ephemeral Session CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "TaintLock Local Supervisor");

        let (y0, m0, d0) = utc_date_offset_days(-1);
        let (y1, m1, d1) = utc_date_offset_days(7);
        params.not_before = date_time_ymd(y0, m0, d0);
        params.not_after = date_time_ymd(y1, m1, d1);

        let ca_cert = params.self_signed(&ca_key).map_err(|err| {
            TaintLockError::Ca(format!("failed to self-sign session CA: {}", err))
        })?;
        let ca_pem = ca_cert.pem();
        let ca_der = ca_cert.der().clone();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_pem,
            ca_der,
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_cert_der(&self) -> CertificateDer<'static> {
        self.ca_der.clone()
    }

    /// Write the ephemeral CA public certificate PEM to `path` with mode 0600 on Unix.
    pub fn write_ca_pem_file(&self, path: &Path) -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(path)
            .map_err(|err| TaintLockError::io(path, err))?;
        file.write_all(self.ca_pem.as_bytes())
            .map_err(|err| TaintLockError::io(path, err))?;
        file.flush().map_err(|err| TaintLockError::io(path, err))?;
        Ok(())
    }

    /// Return the standard 6 child CA environment variables pointing to `ca_pem_path`.
    pub fn child_env_vars(ca_pem_path: &Path) -> Vec<(&'static str, String)> {
        let value = ca_pem_path.to_string_lossy().into_owned();
        CHILD_CA_ENV_VARS
            .iter()
            .map(|&name| (name, value.clone()))
            .collect()
    }

    /// Mint or retrieve a cached leaf `CertifiedKey` for `host` (DNS name or IP address).
    pub fn leaf_cert_for_host(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        if let Ok(cache) = self.leaf_cache.lock() {
            if let Some(existing) = cache.get(host) {
                return Ok(Arc::clone(existing));
            }
        }

        let certified = Arc::new(self.mint_leaf_cert(host)?);
        if let Ok(mut cache) = self.leaf_cache.lock() {
            cache.insert(host.to_string(), Arc::clone(&certified));
        }
        Ok(certified)
    }

    /// Build a `rustls::ServerConfig` for one intercepted host negotiating HTTP/1.1 ALPN.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        let cert_key = self.leaf_cert_for_host(host)?;
        let provider = tls_crypto_provider();
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| {
                TaintLockError::Ca(format!("TLS protocol version setup failed: {}", err))
            })?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertResolver(cert_key)));
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(server_cfg))
    }

    fn mint_leaf_cert(&self, host: &str) -> Result<CertifiedKey> {
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
            TaintLockError::Ca(format!("failed to generate leaf keypair: {}", err))
        })?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.distinguished_name.push(DnType::CommonName, host);

        let san = if let Ok(ip) = host.parse::<IpAddr>() {
            SanType::IpAddress(ip)
        } else {
            let dns_name = host.try_into().map_err(|err| {
                TaintLockError::Ca(format!("invalid DNS SAN '{}': {}", host, err))
            })?;
            SanType::DnsName(dns_name)
        };
        params.subject_alt_names = vec![san];

        // 8-day validity stays strictly below Apple's 398-day TLS leaf limit.
        let (y0, m0, d0) = utc_date_offset_days(-1);
        let (y1, m1, d1) = utc_date_offset_days(7);
        params.not_before = date_time_ymd(y0, m0, d0);
        params.not_after = date_time_ymd(y1, m1, d1);

        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|err| {
                TaintLockError::Ca(format!("failed to sign leaf cert for '{}': {}", host, err))
            })?;

        let pkcs8 = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        let key_der = PrivateKeyDer::Pkcs8(pkcs8);
        let signing_key =
            rustls::crypto::ring::sign::any_supported_type(&key_der).map_err(|err| {
                TaintLockError::Ca(format!("failed to load leaf signing key: {}", err))
            })?;

        Ok(CertifiedKey::new(
            vec![leaf_cert.der().clone(), self.ca_der.clone()],
            signing_key,
        ))
    }
}

#[derive(Debug)]
struct SingleCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}
