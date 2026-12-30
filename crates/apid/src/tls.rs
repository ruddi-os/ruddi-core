//! The device's own certificate and the TLS settings.

use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use rcgen::{CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair};
use ruddi_common::fsutil;
use rustls::ServerConfig;
use rustls::server::ServerSessionMemoryCache;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

const CERT_FILE: &str = "tls-cert.pem";
const KEY_FILE: &str = "tls-key.pem";
const MAX_PEM: u64 = 64 * 1024;
/// Handshakes to remember, so a page's connections resume cheaply.
const SESSIONS: usize = 128;

/// Loads the device certificate, or makes one. It stays the same from then
/// on, because browsers remember that the owner accepted exactly this one.
pub fn load_or_create(dir: &Path, names: &[String], addrs: &[IpAddr]) -> Result<Arc<ServerConfig>> {
    let (cert_path, key_path) = (dir.join(CERT_FILE), dir.join(KEY_FILE));
    match load(&cert_path, &key_path) {
        Ok(config) => return Ok(config),
        Err(e) if is_missing(&e) => tracing::info!("making the device certificate"),
        Err(e) => tracing::error!("the device certificate is unusable, making a new one: {e:#}"),
    }
    let key = KeyPair::generate().context("making a key")?;
    let mut names = names.to_vec();
    names.extend(addrs.iter().map(IpAddr::to_string));
    let mut params = CertificateParams::new(names.clone())
        .or_else(|_| CertificateParams::new(vec!["ruddi".to_owned()]))?;
    // Fixed dates: the clock may be wrong at the first start.
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2050, 1, 1);
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(
        DnType::CommonName,
        names.first().map_or("ruddi", String::as_str),
    );
    params
        .distinguished_name
        .push(DnType::OrganizationName, "RuDDI OS device");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params
        .self_signed(&key)
        .context("signing the certificate")?;
    // The key first: a certificate without its key would be useless.
    fsutil::write_atomic(&key_path, key.serialize_pem().as_bytes(), 0o600)
        .with_context(|| format!("writing {}", key_path.display()))?;
    fsutil::write_atomic(&cert_path, cert.pem().as_bytes(), 0o644)
        .with_context(|| format!("writing {}", cert_path.display()))?;
    load(&cert_path, &key_path)
}

fn is_missing(e: &anyhow::Error) -> bool {
    e.downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
}

fn load(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>> {
    let certs = fsutil::read_limited(cert, MAX_PEM)?;
    let key = fsutil::read_limited(key, MAX_PEM)?;
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&certs).collect::<Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(&key)?;
    server_config(certs, key)
}

fn server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // Fails if the key does not belong to the certificate.
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.session_storage = ServerSessionMemoryCache::new(SESSIONS);
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_certificate_stays_the_same_until_it_breaks() {
        let d = tempfile::tempdir().unwrap();
        let read = || std::fs::read_to_string(d.path().join(CERT_FILE)).unwrap();
        let names = ["ruddi".to_owned(), "ruddi.home.arpa".to_owned()];
        load_or_create(d.path(), &names, &["192.168.1.2".parse().unwrap()]).unwrap();
        let first = read();
        load_or_create(d.path(), &["other".to_owned()], &[]).unwrap();
        assert_eq!(read(), first);
        // Another key: the pair no longer fits.
        let key = KeyPair::generate().unwrap().serialize_pem();
        std::fs::write(d.path().join(KEY_FILE), key).unwrap();
        load_or_create(d.path(), &names, &[]).unwrap();
        assert_ne!(read(), first);
        // A name that cannot be in a certificate is no reason to fail.
        std::fs::remove_file(d.path().join(CERT_FILE)).unwrap();
        load_or_create(d.path(), &["bad name ä".to_owned()], &[]).unwrap();
    }
}
