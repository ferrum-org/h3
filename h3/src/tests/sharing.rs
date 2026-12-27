use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use bytes::{Buf, Bytes};
use http::Request;

use super::{get_stream_blocking, h3_quinn, Pair};
use crate::{client, server};

struct Owned(Arc<AtomicBool>);

impl AsRef<[u8]> for Owned {
    fn as_ref(&self) -> &[u8] {
        &[7; 1000]
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn data_is_kept_and_not_copied_until_it_is_acknowledged_if_so_asked() {
    for shares in [true, false] {
        let mut pair = Pair::default();
        let server = pair.server_inner();
        let accept = tokio::spawn(async move { server.accept().await.unwrap().await.unwrap() });
        let mut connection = h3_quinn::Connection::new(pair.client_inner().await);
        if shares {
            connection = connection.sharing_data();
        }
        let server = accept.await.unwrap();
        let (_driver, mut send) = client::builder().build(connection).await.unwrap();
        let request = Request::post("https://localhost/").body(()).unwrap();
        let mut stream = send.send_request(request).await.unwrap();
        let is_dropped = Arc::new(AtomicBool::new(false));
        let data = Bytes::from_owner(Owned(is_dropped.clone()));
        stream.send_data(data).await.unwrap();
        assert_eq!(is_dropped.load(Ordering::SeqCst), !shares);
        stream.finish().await.unwrap();

        let mut server = server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(server))
            .await
            .unwrap();
        let (_, mut stream) = get_stream_blocking(&mut server).await.unwrap();
        let mut got = Vec::new();
        while let Some(mut data) = stream.recv_data().await.unwrap() {
            got.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        assert_eq!(got, [7; 1000]);
    }
}
