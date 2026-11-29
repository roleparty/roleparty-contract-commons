#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("the endpoint is closed")]
    Closed,
    #[error("message of {0} bytes is too large")]
    MessageTooLarge(usize),
    #[error("invalid fingerprint")]
    InvalidFingerprint,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    #[error(transparent)]
    Certificate(#[from] rcgen::Error),
    #[error(transparent)]
    CipherSuite(#[from] quinn::crypto::rustls::NoInitialCipherSuite),
    #[error(transparent)]
    Connect(#[from] quinn::ConnectError),
    #[error(transparent)]
    Connection(#[from] quinn::ConnectionError),
    #[error(transparent)]
    Write(#[from] quinn::WriteError),
    #[error(transparent)]
    Read(#[from] quinn::ReadExactError),
    #[error(transparent)]
    SendDatagram(#[from] quinn::SendDatagramError),
    #[error(transparent)]
    Codec(#[from] postcard::Error),
}
