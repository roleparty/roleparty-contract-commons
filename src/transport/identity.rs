use std::fmt;
use std::str::FromStr;

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};

use super::TransportError;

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

    pub fn from_der(certificate: Vec<u8>, key: Vec<u8>) -> Self {
        Self { certificate: CertificateDer::from(certificate), key: PrivatePkcs8KeyDer::from(key) }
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

        let restored = Identity::from_der(identity.certificate_der().to_vec(), identity.key_der().to_vec());

        assert_eq!(restored.certificate_der(), identity.certificate_der());
        assert_eq!(restored.key_der(), identity.key_der());
    }
}
