//! Covers the key exchange that the client offers when it opens a TLS connection.

mod common;

use spamhaus_submission::{ApiToken, Client};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

/// The number of the hybrid group X25519MLKEM768 in the IANA registry of TLS groups.
const X25519_MLKEM768: u16 = 0x11EC;

/// The number of the `supported_groups` extension.
const SUPPORTED_GROUPS: u16 = 10;

/// Accepts one connection and returns the body of its ClientHello message.
///
/// The connection closes after that, so the request of the client fails.
async fn client_hello(listener: TcpListener) -> Vec<u8> {
    let (mut stream, _) = listener.accept().await.unwrap();

    // The record header: one byte for the type, two for the version, two for the length.
    let mut header = [0; 5];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], 22, "the client must start with a handshake");

    let mut record = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
    stream.read_exact(&mut record).await.unwrap();

    // The handshake header: one byte for the type, three for the length.
    record.split_off(4)
}

/// Splits a field off the front of `rest`. The first `width` bytes hold its length.
fn take_field<'a>(rest: &mut &'a [u8], width: usize) -> &'a [u8] {
    let (length, tail) = rest.split_at(width);
    let length = length
        .iter()
        .fold(0, |sum, byte| sum * 256 + usize::from(*byte));
    let (field, tail) = tail.split_at(length);
    *rest = tail;

    field
}

/// Returns the key exchange groups in a ClientHello.
fn groups(hello: &[u8]) -> Vec<u16> {
    // The version and the random value have a fixed length.
    let mut rest = &hello[2 + 32..];
    take_field(&mut rest, 1); // session ID
    take_field(&mut rest, 2); // cipher suites
    take_field(&mut rest, 1); // compression methods

    let mut extensions = take_field(&mut rest, 2);
    while let Some((kind, tail)) = extensions.split_first_chunk::<2>() {
        extensions = tail;
        let mut body = take_field(&mut extensions, 2);
        if u16::from_be_bytes(*kind) == SUPPORTED_GROUPS {
            return take_field(&mut body, 2)
                .as_chunks::<2>()
                .0
                .iter()
                .map(|group| u16::from_be_bytes(*group))
                .collect();
        }
    }

    panic!("the ClientHello has no supported_groups extension");
}

#[tokio::test]
async fn offers_a_post_quantum_key_exchange() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let client = Client::builder(ApiToken::new(common::TOKEN).unwrap())
        .base_url(format!("https://{address}"))
        .build()
        .unwrap();

    let (hello, answer) = tokio::join!(client_hello(listener), client.counts());

    assert!(answer.is_err(), "the server closed the connection");
    let groups = groups(&hello);
    assert!(
        groups.contains(&X25519_MLKEM768),
        "the client offers only these groups: {groups:?}"
    );
}
