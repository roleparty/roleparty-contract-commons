use roleparty_contract_commons::transport::MAX_MESSAGE_SIZE;
use roleparty_contract_commons::transport::TransportError;
use roleparty_contract_commons::transport::{Identity, Server, connect};
use serde::{Deserialize, Serialize};

const PROTOCOL: &[u8] = b"roleparty-test/1";

#[derive(Debug, PartialEq, Serialize, Deserialize)]
enum Message {
    Ping(u32),
    Pong(u32),
}

fn start_server() -> (Server, Identity) {
    let identity = Identity::generate().unwrap();
    let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity, PROTOCOL).unwrap();
    (server, identity)
}

#[tokio::test]
async fn exchanges_messages_with_a_pinned_server() {
    let (server, identity) = start_server();
    let address = server.local_address().unwrap();

    let table = tokio::spawn(async move {
        let connection = server.accept().await.unwrap();
        let mut stream = connection.accept_stream().await.unwrap();
        let Message::Ping(value) = stream.recv().await.unwrap() else { panic!("expected a ping") };
        stream.send(&Message::Pong(value + 1)).await.unwrap();
        stream.recv::<Message>().await.ok();
    });

    let connection = connect(address, PROTOCOL, identity.fingerprint()).await.unwrap();
    let mut stream = connection.open_stream().await.unwrap();
    stream.send(&Message::Ping(41)).await.unwrap();
    assert_eq!(stream.recv::<Message>().await.unwrap(), Message::Pong(42));
    drop(stream);
    drop(connection);
    table.await.unwrap();
}

#[tokio::test]
async fn rejects_a_server_with_another_fingerprint() {
    let (server, _identity) = start_server();
    let address = server.local_address().unwrap();
    tokio::spawn(async move { server.accept().await.ok() });

    let other = Identity::generate().unwrap().fingerprint();
    assert!(connect(address, PROTOCOL, other).await.is_err());
}

#[tokio::test]
async fn receives_latest_values_in_order() {
    let (server, identity) = start_server();
    let address = server.local_address().unwrap();

    let table = tokio::spawn(async move {
        let connection = server.accept().await.unwrap();
        let mut previous = 0;
        while previous < 10 {
            let Message::Ping(value) = connection.recv_latest().await.unwrap() else { panic!("expected a ping") };
            assert!(value > previous);
            previous = value;
        }
    });

    let connection = connect(address, PROTOCOL, identity.fingerprint()).await.unwrap();
    for value in 1..=10 {
        connection.send_latest(&Message::Ping(value)).unwrap();
    }
    table.await.unwrap();
}

#[tokio::test]
async fn rejects_an_oversized_message() {
    let (server, identity) = start_server();
    let address = server.local_address().unwrap();

    tokio::spawn(async move {
        let connection = server.accept().await.unwrap();
        connection.accept_stream().await.ok();
    });

    let connection = connect(address, PROTOCOL, identity.fingerprint()).await.unwrap();
    let mut stream = connection.open_stream().await.unwrap();

    let message = vec![0u8; MAX_MESSAGE_SIZE + 1];

    let result = stream.send(&message).await;
    assert!(matches!(result, Err(TransportError::MessageTooLarge(_))));
}
