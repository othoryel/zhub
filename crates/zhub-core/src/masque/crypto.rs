//! Pure-Rust P-256 key generation, self-signed client certificate, peer SPKI
//! pinning verifier, and Windows DPAPI sealing compatible with legacy profiles.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use p256::{PublicKey, SecretKey};
use rand::rngs::OsRng;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::verify_tls12_signature;
use rustls::crypto::verify_tls13_signature;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::{ZhubError, ZhubResult};

#[derive(
    Clone, Debug, Default, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
pub(crate) struct MasqueCredentials {
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub endpoint_v4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint_v6: String,
    #[serde(default)]
    pub endpoint_pub_key: String,
    #[serde(default)]
    pub ipv4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub access_token: String,
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8], encrypt: bool) -> ZhubResult<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if data.is_empty() {
        return Err(ZhubError::Crypto("Empty DPAPI input".into()));
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len())
            .map_err(|_| ZhubError::Crypto("DPAPI payload too large".into()))?,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        if encrypt {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(ZhubError::Crypto(if encrypt {
            "DPAPI seal failed".into()
        } else {
            "DPAPI unseal failed".into()
        }));
    }
    let bytes = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let copy = slice.to_vec();
        LocalFree(output.pbData.cast());
        copy
    };
    Ok(bytes)
}

pub(crate) fn seal(cfg: &MasqueCredentials) -> ZhubResult<MasqueCredentials> {
    #[cfg(windows)]
    {
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(cfg)?);
        let protected = dpapi_protect(&plain, true)?;
        let mut sealed = MasqueCredentials::default();
        sealed.private_key = format!("dpapi:{}", BASE64.encode(protected));
        sealed.endpoint_v4 = cfg.endpoint_v4.clone();
        Ok(sealed)
    }
    #[cfg(not(windows))]
    {
        Ok(cfg.clone())
    }
}

pub(crate) fn unseal(cfg: &MasqueCredentials) -> ZhubResult<MasqueCredentials> {
    #[cfg(windows)]
    {
        if let Some(b64) = cfg.private_key.strip_prefix("dpapi:") {
            let raw = BASE64
                .decode(b64.trim())
                .map_err(|_| ZhubError::Crypto("Invalid DPAPI base64".into()))?;
            let plain = zeroize::Zeroizing::new(dpapi_protect(&raw, false)?);
            let device: MasqueCredentials = serde_json::from_slice(&plain)
                .map_err(|_| ZhubError::Crypto("Corrupted MASQUE credentials".into()))?;
            if device.endpoint_v4 != cfg.endpoint_v4 {
                return Err(ZhubError::Crypto("MASQUE endpoint mismatch".into()));
            }
            return Ok(device);
        }
    }
    Ok(cfg.clone())
}

/// Generate a new P-256 keypair returning `(sec1_der_base64, spki_der_bytes)`.
pub(crate) fn generate_p256_keypair() -> ZhubResult<(String, Vec<u8>)> {
    let secret = SecretKey::random(&mut OsRng);
    let sec1 = secret
        .to_sec1_der()
        .map_err(|e| ZhubError::Crypto(format!("SEC1 encode failed: {e}")))?;
    let spki = secret
        .public_key()
        .to_public_key_der()
        .map_err(|e| ZhubError::Crypto(format!("SPKI encode failed: {e}")))?;
    Ok((BASE64.encode(&*sec1), spki.as_bytes().to_vec()))
}

fn load_p256_secret(priv_b64: &str) -> ZhubResult<SecretKey> {
    let raw = zeroize::Zeroizing::new(
        BASE64
            .decode(priv_b64.trim())
            .map_err(|_| ZhubError::Crypto("Invalid MASQUE private key base64".into()))?,
    );
    SecretKey::from_sec1_der(&raw)
        .or_else(|_| SecretKey::from_pkcs8_der(&raw))
        .map_err(|e| ZhubError::Crypto(format!("Invalid P-256 private key: {e}")))
}

pub(crate) fn verify_spki_is_p256(spki_der: &[u8]) -> ZhubResult<PublicKey> {
    if spki_der.len() < 80 {
        return Err(ZhubError::Crypto(
            "Endpoint public key is not a P-256 MASQUE key".into(),
        ));
    }
    PublicKey::from_public_key_der(spki_der)
        .map_err(|_| ZhubError::Crypto("Endpoint public key is not a valid P-256 SPKI".into()))
}

pub(crate) fn parse_spki_der(endpoint_pub_key: &str) -> ZhubResult<Vec<u8>> {
    let trimmed = endpoint_pub_key.trim();
    if trimmed.contains("-----BEGIN") {
        let body: String = trimmed
            .lines()
            .filter(|l| !l.trim().starts_with("-----"))
            .map(str::trim)
            .collect();
        BASE64
            .decode(body)
            .map_err(|_| ZhubError::Crypto("Invalid PEM endpoint public key".into()))
    } else {
        BASE64
            .decode(trimmed)
            .map_err(|_| ZhubError::Crypto("Invalid base64 endpoint public key".into()))
    }
}

fn generate_client_cert(
    secret: &SecretKey,
) -> ZhubResult<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let pkcs8_der = secret
        .to_pkcs8_der()
        .map_err(|e| ZhubError::Crypto(format!("PKCS#8 encode failed: {e}")))?;
    let pkcs8_pem = secret
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| ZhubError::Crypto(format!("PKCS#8 PEM encode failed: {e}")))?;
    let key_pair = rcgen::KeyPair::from_pem(&pkcs8_pem)
        .map_err(|e| ZhubError::Crypto(format!("rcgen keypair failed: {e}")))?;
    let mut params = rcgen::CertificateParams::default();
    params.serial_number = Some(1u64.into());
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| ZhubError::Crypto(format!("self-signed cert failed: {e}")))?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.as_bytes().to_vec()));
    Ok((cert_der, key_der))
}

#[derive(Debug)]
struct PinnedSpkiVerifier {
    expected_spki: Vec<u8>,
    expected_key: PublicKey,
}

impl ServerCertVerifier for PinnedSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let (_, cert) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| TlsError::General("Invalid peer certificate".into()))?;
        let peer_spki = cert.public_key().raw;
        let raw_match = peer_spki.ct_eq(self.expected_spki.as_slice()).unwrap_u8() == 1;
        let key_match = PublicKey::from_public_key_der(peer_spki)
            .is_ok_and(|pk| pk == self.expected_key);
        if !raw_match && !key_match {
            return Err(TlsError::General(
                "remote endpoint has a different public key than trusted".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &crate::crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &crate::crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crate::crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) fn build_tls_config(
    creds: &MasqueCredentials,
    alpn: &[u8],
) -> ZhubResult<ClientConfig> {
    crate::init_crypto_provider();
    let secret = load_p256_secret(&creds.private_key)?;
    let expected_spki = parse_spki_der(&creds.endpoint_pub_key)?;
    let expected_key = verify_spki_is_p256(&expected_spki)?;
    let (cert_der, key_der) = generate_client_cert(&secret)?;
    let mut cfg = ClientConfig::builder_with_provider(crate::crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| ZhubError::Crypto(format!("TLS protocol versions failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedSpkiVerifier {
            expected_spki,
            expected_key,
        }))
        .with_client_auth_cert(vec![cert_der], key_der)
        .map_err(|e| ZhubError::Crypto(format!("Client cert TLS config failed: {e}")))?;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.enable_early_data = false;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p256_keypair_cert_and_tls_config_build_cleanly() {
        let (priv_b64, spki) = generate_p256_keypair().unwrap();
        let mut creds = MasqueCredentials::default();
        creds.private_key = priv_b64;
        creds.endpoint_v4 = "162.159.198.2".into();
        creds.endpoint_pub_key = BASE64.encode(&spki);
        creds.ipv4 = "172.16.0.2".into();
        let tls = build_tls_config(&creds, b"h3").unwrap();
        assert_eq!(tls.alpn_protocols, vec![b"h3".to_vec()]);
        let sealed = seal(&creds).unwrap();
        let unsealed = unseal(&sealed).unwrap();
        assert_eq!(unsealed.endpoint_v4, creds.endpoint_v4);
        assert_eq!(unsealed.ipv4, creds.ipv4);
    }

    #[test]
    fn masque_credentials_zeroize_clears_secrets() {
        use zeroize::Zeroize;
        let mut creds = MasqueCredentials::default();
        creds.private_key = "secret-private-key".into();
        creds.access_token = "secret-access-token".into();
        creds.license = "secret-license".into();
        creds.id = "secret-id".into();

        creds.zeroize();
        assert!(creds.private_key.is_empty());
        assert!(creds.access_token.is_empty());
        assert!(creds.license.is_empty());
        assert!(creds.id.is_empty());
    }
}
