//! TLS client settings for encrypted upstreams.
//!
//! - rustls with the aws-lc-rs provider: TLS 1.3 and 1.2 only, the
//!   post-quantum X25519MLKEM768 key exchange offered first.
//! - Trust anchors from the system CA bundle (`--ca-file`), read once, on
//!   first use, and only when an encrypted upstream is configured.
//! - Server certificates must be valid for the name given in the upstream
//!   (`tls://9.9.9.9#dns.quad9.net`), as in the strict profile of RFC 8310.
//!
//! The clock on a Pi has no battery: after a power cut it starts at the
//! time saved at the last shutdown and is behind until NTP has run. NTP
//! needs DNS for the server names, and DNS needs a certificate that is
//! valid "now". A certificate issued after the saved time would be refused,
//! so the device could never resolve anything again. While the kernel says
//! the clock is not synchronised, a certificate that is only *not yet
//! valid* is therefore checked at its own start time instead, and accepted
//! if everything else about the chain is right (signatures, name, usage,
//! not expired). Expired certificates are always refused, and once the
//! clock is synchronised no exception is made at all.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};

/// Where the OS keeps the CA bundle (ruddi-os and most distributions).
pub const DEFAULT_CA_FILE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Tells whether the system clock is synchronised. Injectable for tests.
pub type ClockSynced = Arc<dyn Fn() -> bool + Send + Sync>;

/// The real check: the kernel's NTP state (`adjtimex`). If the state
/// cannot be read, the clock counts as not synchronised (DNS keeps
/// working), and that is logged once.
pub fn system_clock_synced() -> ClockSynced {
    static WARNED: std::sync::Once = std::sync::Once::new();
    Arc::new(|| match ruddi_sys::clock_status() {
        Ok(s) => s.synced,
        Err(e) => {
            WARNED.call_once(|| {
                tracing::warn!(
                    error = %e,
                    "cannot read the clock state; treating the clock as not synchronised"
                );
            });
            false
        }
    })
}

/// Loads the client configuration on first use and keeps it (or the
/// reason it could not be built).
pub struct TlsLoader {
    ca_file: PathBuf,
    clock: ClockSynced,
    loaded: OnceLock<Result<Arc<ClientConfig>, String>>,
}

impl fmt::Debug for TlsLoader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsLoader")
            .field("ca_file", &self.ca_file)
            .finish_non_exhaustive()
    }
}

impl TlsLoader {
    pub fn new(ca_file: impl Into<PathBuf>, clock: ClockSynced) -> Self {
        Self {
            ca_file: ca_file.into(),
            clock,
            loaded: OnceLock::new(),
        }
    }

    /// The system CA bundle and the kernel's clock state.
    pub fn system() -> Self {
        Self::new(DEFAULT_CA_FILE, system_clock_synced())
    }

    /// A loader that hands out a ready configuration (tests).
    pub fn with_config(config: Arc<ClientConfig>) -> Self {
        let l = Self::new(PathBuf::new(), Arc::new(|| true));
        let _ = l.loaded.set(Ok(config));
        l
    }

    pub fn get(&self) -> Result<Arc<ClientConfig>, String> {
        self.loaded
            .get_or_init(|| {
                let r = client_config(&self.ca_file, Arc::clone(&self.clock));
                if let Err(e) = &r {
                    tracing::error!(error = %e, "encrypted upstreams cannot be used");
                }
                r
            })
            .clone()
    }
}

/// Builds the client configuration from a PEM CA bundle.
pub fn client_config(ca_file: &Path, clock: ClockSynced) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    let certs = CertificateDer::pem_file_iter(ca_file)
        .map_err(|e| format!("{}: {e}", ca_file.display()))?;
    let mut bad = 0usize;
    for c in certs {
        match c {
            Ok(c) => {
                if roots.add(c).is_err() {
                    bad += 1;
                }
            }
            Err(_) => bad += 1,
        }
    }
    if roots.is_empty() {
        return Err(format!("{}: no usable CA certificates", ca_file.display()));
    }
    if bad > 0 {
        tracing::warn!(file = %ca_file.display(), skipped = bad, "some CA certificates could not be used");
    }
    config_with_roots(roots, clock)
}

pub fn config_with_roots(
    roots: RootCertStore,
    clock: ClockSynced,
) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| format!("certificate verifier: {e}"))?;
    let verifier = Arc::new(ClockTolerantVerifier { inner, clock });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("TLS versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // DNS over TLS has no ALPN (RFC 7858); 0-RTT stays off (replayable).
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// The server name a certificate must match: a DNS name or an IP address.
pub fn server_name(name: &str) -> Result<ServerName<'static>, String> {
    ServerName::try_from(name.to_string()).map_err(|e| format!("{name:?}: {e}"))
}

/// The standard WebPKI verifier, plus the clock-behind rule above.
struct ClockTolerantVerifier {
    inner: Arc<WebPkiServerVerifier>,
    clock: ClockSynced,
}

impl fmt::Debug for ClockTolerantVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClockTolerantVerifier")
            .finish_non_exhaustive()
    }
}

/// How many certificates in a chain may each push the check time forward.
const MAX_TIME_SHIFTS: usize = 4;

fn not_yet_valid(e: &rustls::Error) -> Option<Option<UnixTime>> {
    match e {
        rustls::Error::InvalidCertificate(CertificateError::NotValidYetContext {
            not_before,
            ..
        }) => Some(Some(*not_before)),
        rustls::Error::InvalidCertificate(CertificateError::NotValidYet) => Some(None),
        _ => None,
    }
}

impl ServerCertVerifier for ClockTolerantVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let first = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        let Err(e) = &first else { return first };
        if not_yet_valid(e).is_none() || (self.clock)() {
            return first;
        }
        let mut at = now;
        for _ in 0..MAX_TIME_SHIFTS {
            let Err(e) = self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                at,
            ) else {
                tracing::warn!(
                    server = ?server_name,
                    behind_secs = at.as_secs().saturating_sub(now.as_secs()),
                    "certificate accepted although it starts after the current time: \
                     the clock is not synchronised yet"
                );
                return Ok(ServerCertVerified::assertion());
            };
            match not_yet_valid(&e) {
                Some(Some(nb)) if nb.as_secs() >= at.as_secs() => {
                    at = UnixTime::since_unix_epoch(Duration::from_secs(
                        nb.as_secs().saturating_add(1),
                    ));
                }
                _ => break,
            }
        }
        first
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod testpki {
    //! A throwaway CA and server certificates for tests.

    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::PrivateKeyDer;

    pub(crate) struct Pki {
        pub(crate) ca_pem: String,
        pub(crate) ca_der: CertificateDer<'static>,
        issuer: Issuer<'static, KeyPair>,
    }

    pub(crate) struct Leaf {
        pub(crate) chain: Vec<CertificateDer<'static>>,
        pub(crate) key: PrivateKeyDer<'static>,
    }

    impl Pki {
        pub(crate) fn new() -> Self {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name
                .push(DnType::CommonName, "RuDDI test CA");
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let cert = p.self_signed(&key).unwrap();
            Self {
                ca_pem: cert.pem(),
                ca_der: cert.der().clone(),
                issuer: Issuer::new(p, key),
            }
        }

        /// A server certificate for `name`, valid from `from_days` to
        /// `until_days` relative to now.
        pub(crate) fn leaf(&self, name: &str, from_days: i64, until_days: i64) -> Leaf {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
            p.is_ca = IsCa::ExplicitNoCa;
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let now = time::OffsetDateTime::now_utc();
            p.not_before = now + time::Duration::days(from_days);
            p.not_after = now + time::Duration::days(until_days);
            let cert = p.signed_by(&key, &self.issuer).unwrap();
            Leaf {
                chain: vec![cert.der().clone()],
                key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            }
        }

        pub(crate) fn roots(&self) -> RootCertStore {
            let mut r = RootCertStore::empty();
            r.add(self.ca_der.clone()).unwrap();
            r
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::testpki::Pki;
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn verifier(pki: &Pki, synced: bool) -> ClockTolerantVerifier {
        let provider = Arc::new(aws_lc_rs::default_provider());
        ClockTolerantVerifier {
            inner: WebPkiServerVerifier::builder_with_provider(Arc::new(pki.roots()), provider)
                .build()
                .unwrap(),
            clock: Arc::new(move || synced),
        }
    }

    fn check(
        v: &ClockTolerantVerifier,
        leaf: &testpki::Leaf,
        name: &str,
    ) -> Result<(), rustls::Error> {
        v.verify_server_cert(
            &leaf.chain[0],
            &leaf.chain[1..],
            &server_name(name).unwrap(),
            &[],
            UnixTime::now(),
        )
        .map(|_| ())
    }

    #[test]
    fn a_valid_certificate_is_accepted() {
        let pki = Pki::new();
        let leaf = pki.leaf("dns.test", -1, 90);
        check(&verifier(&pki, true), &leaf, "dns.test").unwrap();
        check(&verifier(&pki, false), &leaf, "dns.test").unwrap();
    }

    #[test]
    fn a_future_certificate_is_accepted_only_while_the_clock_is_unsynced() {
        let pki = Pki::new();
        let leaf = pki.leaf("dns.test", 30, 120);
        let e = check(&verifier(&pki, true), &leaf, "dns.test").unwrap_err();
        assert!(not_yet_valid(&e).is_some(), "{e}");
        check(&verifier(&pki, false), &leaf, "dns.test").unwrap();
    }

    #[test]
    fn expired_wrong_name_and_unknown_ca_are_always_refused() {
        let pki = Pki::new();
        for synced in [true, false] {
            let v = verifier(&pki, synced);
            assert!(check(&v, &pki.leaf("dns.test", -100, -10), "dns.test").is_err());
            assert!(check(&v, &pki.leaf("dns.test", -1, 90), "other.test").is_err());
            assert!(check(&v, &pki.leaf("dns.test", 30, 120), "other.test").is_err());
            let stranger = Pki::new();
            assert!(check(&v, &stranger.leaf("dns.test", -1, 90), "dns.test").is_err());
            assert!(check(&v, &stranger.leaf("dns.test", 30, 120), "dns.test").is_err());
        }
    }

    #[test]
    fn the_clock_is_asked_only_when_it_matters() {
        let pki = Pki::new();
        let asked = Arc::new(AtomicBool::new(false));
        let a = Arc::clone(&asked);
        let mut v = verifier(&pki, false);
        v.clock = Arc::new(move || {
            a.store(true, Ordering::SeqCst);
            false
        });
        check(&v, &pki.leaf("dns.test", -1, 90), "dns.test").unwrap();
        assert!(!asked.load(Ordering::SeqCst));
    }

    #[test]
    fn ca_bundle_files() {
        let pki = Pki::new();
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("ca.pem");
        std::fs::write(&good, format!("junk before\n{}", pki.ca_pem)).unwrap();
        client_config(&good, Arc::new(|| true)).unwrap();

        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        assert!(
            client_config(&empty, Arc::new(|| true))
                .unwrap_err()
                .contains("no usable")
        );
        assert!(client_config(&dir.path().join("missing.pem"), Arc::new(|| true)).is_err());

        let l = TlsLoader::new(dir.path().join("missing.pem"), Arc::new(|| true));
        assert!(l.get().is_err());
        assert!(l.get().is_err(), "the failure is kept");
    }
}
