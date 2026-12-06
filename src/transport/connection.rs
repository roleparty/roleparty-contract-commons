use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::PrivateKeyDer;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::identity::SERVER_NAME;
use super::verifier::PinnedVerifier;
use super::{Fingerprint, Identity, TransportError};

pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024 * 32;

pub(super) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub struct Server {
    endpoint: quinn::Endpoint,
}

impl Server {
    pub fn bind(address: SocketAddr, identity: &Identity, protocol: &[u8]) -> Result<Self, TransportError> {
        let mut tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![identity.certificate.clone()], PrivateKeyDer::Pkcs8(identity.key.clone_key()))?;
        tls.alpn_protocols = vec![protocol.to_vec()];
        let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        Ok(Self { endpoint: quinn::Endpoint::server(config, address)? })
    }

    pub fn local_address(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub async fn accept(&self) -> Result<Connection, TransportError> {
        let incoming = self.endpoint.accept().await.ok_or(TransportError::Closed)?;
        Ok(Connection::new(incoming.await?))
    }
}

pub async fn connect(address: SocketAddr, protocol: &[u8], fingerprint: Fingerprint) -> Result<Connection, TransportError> {
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier::new(fingerprint, provider())))
        .with_no_client_auth();
    tls.alpn_protocols = vec![protocol.to_vec()];
    let local = match address {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let mut endpoint = quinn::Endpoint::client(local)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?)));
    Ok(Connection::new(endpoint.connect(address, SERVER_NAME)?.await?))
}

pub struct Connection {
    inner: quinn::Connection,
    sent: AtomicU64,
    received: Mutex<LatestFilter>,
}

impl Connection {
    fn new(inner: quinn::Connection) -> Self {
        Self { inner, sent: AtomicU64::new(0), received: Mutex::new(LatestFilter::default()) }
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.inner.remote_address()
    }

    pub async fn open_stream(&self) -> Result<Stream, TransportError> {
        let (send, recv) = self.inner.open_bi().await?;
        Ok(Stream { send, recv })
    }

    pub async fn accept_stream(&self) -> Result<Stream, TransportError> {
        let (send, recv) = self.inner.accept_bi().await?;
        Ok(Stream { send, recv })
    }

    pub fn send_latest<T: Serialize>(&self, message: &T) -> Result<(), TransportError> {
        let sequence = self.sent.fetch_add(1, Ordering::Relaxed);
        let mut bytes = sequence.to_le_bytes().to_vec();
        bytes.extend(postcard::to_stdvec(message)?);
        Ok(self.inner.send_datagram(bytes.into())?)
    }

    pub async fn recv_latest<T: DeserializeOwned>(&self) -> Result<T, TransportError> {
        loop {
            let datagram = self.inner.read_datagram().await?;
            let Some((sequence, payload)) = datagram.split_first_chunk::<8>() else { continue };
            if self.received.lock().unwrap().accept(u64::from_le_bytes(*sequence)) {
                return Ok(postcard::from_bytes(payload)?);
            }
        }
    }
}

#[derive(Default)]
struct LatestFilter {
    last: Option<u64>,
}

impl LatestFilter {
    fn accept(&mut self, sequence: u64) -> bool {
        if self.last.is_some_and(|last| sequence <= last) {
            return false;
        }
        self.last = Some(sequence);
        true
    }
}

pub struct Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl Stream {
    pub async fn send<T: Serialize>(&mut self, message: &T) -> Result<(), TransportError> {
        let bytes = postcard::to_stdvec(message)?;
        if bytes.len() > MAX_MESSAGE_SIZE {
            return Err(TransportError::MessageTooLarge(bytes.len()));
        }
        self.send.write_all(&(bytes.len() as u32).to_le_bytes()).await?;
        self.send.write_all(&bytes).await?;
        Ok(())
    }

    pub async fn recv<T: DeserializeOwned>(&mut self) -> Result<T, TransportError> {
        let mut length = [0; 4];
        self.recv.read_exact(&mut length).await?;
        let length = u32::from_le_bytes(length) as usize;
        if length > MAX_MESSAGE_SIZE {
            return Err(TransportError::MessageTooLarge(length));
        }
        let mut bytes = vec![0; length];
        self.recv.read_exact(&mut bytes).await?;
        Ok(postcard::from_bytes(&bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_filter_drops_older_and_repeated_sequences() {
        let mut filter = LatestFilter::default();
        assert!(filter.accept(3));
        assert!(!filter.accept(2));
        assert!(!filter.accept(3));
        assert!(filter.accept(7));
    }
}
