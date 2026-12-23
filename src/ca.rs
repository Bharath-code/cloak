use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyIdMethod, KeyPair, KeyUsagePurpose,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

pub struct EphemeralCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    pub ca_der: CertificateDer<'static>,
    pub ca_only_path: PathBuf,
    pub ca_bundle_path: PathBuf,
    _temp_dir: TempDir,
    leaf_cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
    crypto_provider: Arc<CryptoProvider>,
}

impl EphemeralCa {
    pub fn generate(crypto_provider: Arc<CryptoProvider>) -> Result<Self> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.use_authority_key_identifier_extension = true;
        params
            .distinguished_name
            .push(DnType::CommonName, "Cloak Ephemeral Local CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Cloak Local Security Proxy");

        let ca_key = KeyPair::generate().context("Failed to generate ephemeral CA keypair")?;
        let ca_cert = params
            .self_signed(&ca_key)
            .context("Failed to self-sign ephemeral CA certificate")?;

        let ca_pem = ca_cert.pem();
        let ca_der = ca_cert.der().clone();

        let temp_dir = tempfile::Builder::new()
            .prefix("cloak-ca-")
            .tempdir()
            .context("Failed to create temp dir for ephemeral CA")?;

        let ca_only_path = temp_dir.path().join("cloak-ca.pem");
        fs::write(&ca_only_path, &ca_pem)?;
        fs::set_permissions(&ca_only_path, fs::Permissions::from_mode(0o600))?;

        // Build combined CA bundle (system roots + Cloak ephemeral CA) so runtimes whose
        // SSL_CERT_FILE / CURL_CA_BUNDLE / REQUESTS_CA_BUNDLE replace the default root store
        // continue to trust both standard internet CAs and Cloak's local proxy.
        let ca_bundle_path = temp_dir.path().join("cloak-bundle.pem");
        let mut bundle = String::new();
        for sys_bundle in ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"] {
            if Path::new(sys_bundle).exists() {
                if let Ok(sys_pem) = fs::read_to_string(sys_bundle) {
                    bundle.push_str(&sys_pem);
                    if !bundle.ends_with('\n') {
                        bundle.push('\n');
                    }
                    break;
                }
            }
        }
        bundle.push_str(&ca_pem);
        fs::write(&ca_bundle_path, &bundle)?;
        fs::set_permissions(&ca_bundle_path, fs::Permissions::from_mode(0o600))?;

        Ok(Self {
            ca_cert,
            ca_key,
            ca_der,
            ca_only_path,
            ca_bundle_path,
            _temp_dir: temp_dir,
            leaf_cache: Mutex::new(HashMap::new()),
            crypto_provider,
        })
    }

    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let clean_host = host.trim_matches(&['[', ']'][..]).to_ascii_lowercase();
        {
            let cache = self.leaf_cache.lock().unwrap();
            if let Some(cfg) = cache.get(&clean_host) {
                return Ok(cfg.clone());
            }
        }

        let mut leaf_params = CertificateParams::new(vec![clean_host.clone()])
            .with_context(|| format!("Failed to build cert params for {clean_host}"))?;
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.key_identifier_method = KeyIdMethod::Sha256;
        leaf_params.use_authority_key_identifier_extension = true;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, clean_host.clone());

        let leaf_key = KeyPair::generate().context("Failed to generate leaf key")?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .with_context(|| format!("Failed to sign leaf cert for {clean_host}"))?;

        let cert_chain = vec![leaf_cert.der().clone(), self.ca_der.clone()];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut cfg = ServerConfig::builder_with_provider(self.crypto_provider.clone())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .context("Failed to build rustls ServerConfig")?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc = Arc::new(cfg);
        let mut cache = self.leaf_cache.lock().unwrap();
        cache.insert(clean_host, arc.clone());
        Ok(arc)
    }
}
