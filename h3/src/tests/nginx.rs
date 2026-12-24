use std::time::Duration;

use bytes::{BufMut, BytesMut};
use http::{Response, StatusCode};

use super::{h3_quinn, Pair};
use crate::{
    proto::{stream::StreamType, varint::BufMutExt},
    qpack,
    server::{self, Nginx},
};

const REFUSED: u64 = 0x105;

#[derive(Debug, PartialEq)]
enum End {
    Status(u16),
    Reset(u64),
    Closed(u64, &'static str),
    Open,
}

use End::{Closed, Open, Reset, Status};

fn broken(code: u64) -> End {
    Closed(code, "stream error")
}

const FLOOD: End = Closed(0x100, "HTTP/3 flood detected");

fn frame(kind: u64, declared: u64, payload: &[u8]) -> Vec<u8> {
    let mut buf = BytesMut::new();
    buf.write_var(kind);
    buf.write_var(declared);
    buf.put_slice(payload);
    buf.to_vec()
}

fn whole(kind: u64, payload: &[u8]) -> Vec<u8> {
    frame(kind, payload.len() as u64, payload)
}

fn head(kind: u64) -> Vec<u8> {
    frame(kind, 1 << 30, &[])
}

fn get(fields: usize, value: usize) -> Vec<u8> {
    let value = "v".repeat(value);
    let request = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "localhost"),
        (":path", "/"),
    ];
    let request = request
        .iter()
        .map(|(name, value)| (*name, value.to_string()));
    let more = (0..fields).map(|_| ("x-field", value.clone()));
    let mut block = BytesMut::new();
    let fields = request
        .chain(more)
        .map(|(name, value)| qpack::HeaderField::new(name, value));
    qpack::encode_stateless(&mut block, fields).unwrap();
    whole(0x1, &block)
}

fn uni(kind: StreamType, frames: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = BytesMut::new();
    crate::proto::coding::Encode::encode(&kind, &mut buf);
    buf.put_slice(&frames.concat());
    buf.to_vec()
}

async fn settle(conn: &quinn::Connection) -> End {
    match tokio::time::timeout(Duration::from_millis(300), conn.closed()).await {
        Ok(quinn::ConnectionError::ApplicationClosed(close)) => {
            let reasons = ["stream error", "HTTP/3 flood detected"];
            let reason = reasons.into_iter().find(|reason| close.reason == *reason);
            Closed(close.error_code.into_inner(), reason.unwrap_or("another"))
        }
        Ok(e) => panic!("{e}"),
        Err(_) => Open,
    }
}

async fn write(send: &mut quinn::SendStream, bytes: &[u8], fin: bool) {
    for piece in bytes.chunks(1000) {
        if send.write_all(piece).await.is_err() {
            return;
        }
    }
    if fin {
        let _ = send.finish();
    }
}

async fn serve(mut server: h3_quinn::Endpoint) {
    let mut unread = Vec::new();
    let conn = server.accept().await.unwrap().await.unwrap();
    let mut incoming = server::builder()
        .qpack_dynamic_table(4096, 128)
        .as_nginx(Nginx {
            max_field: 8 << 10,
            max_headers: 32 << 10,
        })
        .build::<_, bytes::Bytes>(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    while let Ok(Some(resolver)) = incoming.accept().await {
        let answer = tokio::spawn(async move {
            let (request, mut stream) = resolver.resolve_request().await.ok()?;
            let large = request
                .extensions()
                .get::<crate::ext::HeadersTooLarge>()
                .is_some();
            let status = match large {
                true => StatusCode::BAD_REQUEST,
                false => StatusCode::NOT_FOUND,
            };
            let response = Response::builder().status(status).body(()).unwrap();
            stream.send_response(response).await.ok()?;
            stream.finish().await.ok()?;
            Some(stream)
        });
        unread.push(answer);
    }
}

async fn asked(bytes: Vec<u8>, fin: bool) -> End {
    let mut pair = Pair::default();
    let server = tokio::spawn(serve(pair.server_inner()));
    let conn = pair.client_inner().await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let writing = tokio::spawn(async move {
        write(&mut send, &bytes, fin).await;
        std::future::pending::<()>().await;
    });
    let answer = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(1 << 16)).await;
    writing.abort();
    let end = match answer {
        Err(_) => Open,
        Ok(Ok(answer)) => {
            let block = &answer[2..][..answer[1].into()];
            let decoded = qpack::decode_stateless(&mut &block[..], 1 << 16).unwrap();
            let status = std::str::from_utf8(&decoded.fields[0].value).unwrap();
            Status(status.parse().unwrap())
        }
        Ok(Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code)))) => {
            assert_eq!(settle(&conn).await, Open);
            Reset(code.into_inner())
        }
        Ok(Err(_)) => settle(&conn).await,
    };
    server.abort();
    end
}

async fn told(streams: Vec<Vec<u8>>, fin: bool) -> End {
    let mut pair = Pair::default();
    let server = tokio::spawn(serve(pair.server_inner()));
    let conn = pair.client_inner().await;
    let mut sends = Vec::new();
    for bytes in streams {
        let mut send = conn.open_uni().await.unwrap();
        write(&mut send, &bytes, fin).await;
        sends.push(send);
    }
    let end = settle(&conn).await;
    server.abort();
    end
}

fn padded(kind: u64, length: usize, request: Vec<u8>) -> Vec<u8> {
    [whole(kind, &vec![0; length]), request].concat()
}

#[tokio::test]
async fn a_request_is_read_as_nginx_reads_it() {
    let zeros = frame(0x1, 1 << 30, &[0; 20_000]);
    let cases = [
        (get(0, 0), Status(404)),
        (padded(0x21, 1 << 20, get(0, 0)), Status(404)),
        (
            [whole(0x21, &[0; 5]).repeat(500), get(0, 0)].concat(),
            Status(404),
        ),
        (padded(0x21, 12 << 20, get(0, 0)), FLOOD),
        (get(1, 5 << 10), Status(404)),
        (get(1, 13 << 10), Reset(0x107)),
        (get(7, 4 << 10), Status(404)),
        (get(12, 4 << 10), Status(400)),
        (get(100, 4 << 10), Status(400)),
        (zeros, Reset(0x200)),
        (whole(0x1, &[]), Reset(0x106)),
        (whole(0x1, &[0, 0, 0xff]), Reset(0x106)),
        (
            [get(0, 0), whole(0x0, &[]), head(0x4)].concat(),
            Status(404),
        ),
    ];
    for (n, (bytes, end)) in cases.into_iter().enumerate() {
        assert_eq!(asked(bytes, false).await, end, "case {n}");
    }
    for kind in [0x0, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xd] {
        assert_eq!(asked(head(kind), false).await, Reset(REFUSED), "{kind:#x}");
    }
    let request = get(0, 0);
    let cut = [
        head(0x21),
        request[..request.len() - 1].to_vec(),
        request[..1].to_vec(),
        Vec::new(),
    ];
    for (n, bytes) in cut.into_iter().enumerate() {
        assert_eq!(asked(bytes, true).await, Reset(0x102), "cut {n}");
    }
}

#[tokio::test]
async fn a_unidirectional_stream_is_read_as_nginx_reads_it() {
    let settings = || whole(0x4, &[0x1, 0x0, 0x21, 0x7]);
    let control = |frames: &[Vec<u8>]| uni(StreamType::CONTROL, &[&[settings()], frames].concat());
    let cases = [
        (vec![control(&[])], Open),
        (vec![control(&[]), control(&[])], broken(0x103)),
        (vec![uni(StreamType::PUSH, &[])], broken(0x103)),
        (vec![uni(StreamType::CONTROL, &[head(0x4)])], Open),
        (
            vec![uni(StreamType::CONTROL, &[whole(0x4, &[0x1])])],
            broken(0x109),
        ),
        (vec![control(&[head(0x3)])], broken(0x108)),
        (vec![control(&[head(0x7)])], Open),
        (vec![control(&[head(0xd)])], Open),
        (vec![control(&[whole(0x21, &vec![0; 1 << 20])])], Open),
        (vec![control(&[whole(0x7, &vec![0; 12 << 20])])], FLOOD),
        (
            vec![uni(StreamType::ENCODER, &[vec![0x20; 12 << 20]])],
            FLOOD,
        ),
        (
            vec![uni(StreamType::ENCODER, &[vec![0x5f, 0xff, 0xff, 0x7f]])],
            broken(0x107),
        ),
        (vec![uni(StreamType::DECODER, &[vec![0x40, 0x41]])], Open),
        (vec![uni(StreamType::DECODER, &[vec![0x80]])], broken(0x202)),
        (vec![uni(StreamType::DECODER, &[vec![0x01]])], broken(0x202)),
    ];
    for (n, (streams, end)) in cases.into_iter().enumerate() {
        assert_eq!(told(streams, false).await, end, "case {n}");
    }
    for kind in [0x0, 0x1, 0x2, 0x4, 0x5, 0x6, 0x8, 0x9] {
        let told = told(vec![control(&[head(kind)])], false).await;
        assert_eq!(told, broken(REFUSED), "{kind:#x}");
    }
    for kind in [0x0, 0x1, 0x3, 0x5, 0x7, 0xd, 0x21] {
        let first = uni(StreamType::CONTROL, &[head(kind)]);
        assert_eq!(told(vec![first], false).await, broken(0x10a), "{kind:#x}");
    }
    for kind in [
        StreamType::CONTROL,
        StreamType::ENCODER,
        StreamType::DECODER,
    ] {
        let closed = told(vec![uni(kind, &[])], true).await;
        assert_eq!(closed, broken(0x104));
    }
    for bytes in [Vec::new(), uni(StreamType::CONTROL, &[settings()])] {
        let mut pair = Pair::default();
        let server = tokio::spawn(serve(pair.server_inner()));
        let conn = pair.client_inner().await;
        let mut send = conn.open_uni().await.unwrap();
        write(&mut send, &bytes, false).await;
        send.reset(0u32.into()).unwrap();
        assert_eq!(settle(&conn).await, broken(0x102));
        server.abort();
    }
}
