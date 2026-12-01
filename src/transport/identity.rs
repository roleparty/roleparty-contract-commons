use std::fmt;
use std::str::FromStr;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};

use super::TransportError;
use super::connection::provider;

pub(crate) const SERVER_NAME: &str = "roleparty";

pub struct Identity {
    pub(crate) certificate: CertificateDer<'static>,
    pub(crate) key: PrivatePkcs8KeyDer<'static>,
}

impl Identity {
    pub fn generate() -> Result<Self, TransportError> {
        let generated = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()])?;
        Ok(Self { certificate: generated.cert.der().clone(), key: PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()) })
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.certificate)
    }

    pub fn from_der(certificate: Vec<u8>, key: Vec<u8>) -> Result<Self, TransportError> {
        let certificate = CertificateDer::from(certificate);
        let key = PrivatePkcs8KeyDer::from(key);
        CertifiedKey::from_der(vec![certificate.clone()], PrivateKeyDer::Pkcs8(key.clone_key()), &provider())?;
        Ok(Self { certificate, key })
    }

    pub fn certificate_der(&self) -> &[u8] {
        self.certificate.as_ref()
    }

    pub fn key_der(&self) -> &[u8] {
        self.key.secret_pkcs8_der()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub(crate) fn of(certificate: &[u8]) -> Self {
        Self(Sha256::digest(certificate).into())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}

impl FromStr for Fingerprint {
    type Err = TransportError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != 64 || !value.is_ascii() {
            return Err(TransportError::InvalidFingerprint);
        }
        let mut bytes = [0; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| TransportError::InvalidFingerprint)?;
        }
        Ok(Self(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_display_and_parse_round_trip() {
        let fingerprint = Identity::generate().unwrap().fingerprint();
        assert_eq!(fingerprint.to_string().parse::<Fingerprint>().unwrap(), fingerprint);
    }

    #[test]
    fn fingerprint_parse_rejects_invalid_input() {
        assert!("abc".parse::<Fingerprint>().is_err());
        assert!("z".repeat(64).parse::<Fingerprint>().is_err());
    }

    #[test]
    fn each_identity_has_its_own_fingerprint() {
        assert_ne!(Identity::generate().unwrap().fingerprint(), Identity::generate().unwrap().fingerprint());
    }

    #[test]
    fn identity_round_trips_through_der() {
        let identity = Identity::generate().unwrap();

        let restored = Identity::from_der(identity.certificate_der().to_vec(), identity.key_der().to_vec()).unwrap();

        assert_eq!(restored.certificate_der(), identity.certificate_der());
        assert_eq!(restored.key_der(), identity.key_der());
    }

    #[test]
    fn from_der_rejects_invalid_bytes() {
        assert!(Identity::from_der(vec![1, 2, 3], vec![4, 5, 6]).is_err());
    }

    #[test]
    fn from_der_rejects_a_key_from_another_identity() {
        let first_identity = Identity::generate().unwrap();
        let second_identity = Identity::generate().unwrap();

        assert!(Identity::from_der(first_identity.certificate_der().to_vec(), second_identity.key_der().to_vec()).is_err());
    }
}
