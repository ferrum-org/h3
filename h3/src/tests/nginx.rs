use std::{sync::Arc, time::Duration};

use bytes::{BufMut, BytesMut};
use http::{Response, StatusCode};

use super::{h3_quinn, Pair};
use crate::{
    nginx::Block,
    proto::{stream::StreamType, varint::BufMutExt},
    qpack,
    server::{self, Large, Nginx},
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
            let reasons = [
                "stream error",
                "HTTP/3 flood detected",
                "too many blocked streams",
            ];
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

async fn serve(server: h3_quinn::Endpoint) {
    serve_up_to(32 << 10, server).await;
}

async fn serve_up_to(max_headers: u64, mut server: h3_quinn::Endpoint) {
    let mut unread = Vec::new();
    let conn = server.accept().await.unwrap().await.unwrap();
    let mut incoming = server::builder()
        .qpack_dynamic_table(4096, 64)
        .as_nginx(Nginx {
            max_field: 8 << 10,
            max_headers,
        })
        .large_requests(Large(Arc::new(|path| path == "/large")))
        .build::<_, bytes::Bytes>(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    while let Ok(Some(resolver)) = incoming.accept().await {
        let answer = tokio::spawn(async move {
            let (request, mut stream) = resolver.resolve_request().await.ok()?;
            let large = request
                .extensions()
                .get::<crate::ext::HeadersTooLarge>()
                .is_some()
                && !["/large", "/held"].contains(&request.uri().path());
            let held = (request.uri().path() == "/held").then_some(request);
            let status = match large {
                true => StatusCode::BAD_REQUEST,
                false => StatusCode::NOT_FOUND,
            };
            let response = Response::builder().status(status).body(()).unwrap();
            stream.send_response(response).await.ok()?;
            stream.finish().await.ok()?;
            Some((stream, held))
        });
        unread.push(answer);
    }
}

fn status(answer: &[u8]) -> u16 {
    let block = &answer[2..][..answer[1].into()];
    let decoded = qpack::decode_stateless(&mut &block[..], 1 << 16).unwrap();
    let status = std::str::from_utf8(&decoded.fields[0].value).unwrap();
    status.parse().unwrap()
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
        Ok(Ok(answer)) => Status(status(&answer)),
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
    let nameless = [&get(0, 0)[2..], &[0x20, 1, b'v']].concat();
    let cases = [
        (get(0, 0), Status(404)),
        (whole(0x1, &nameless), Reset(0x102)),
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
    let critical = || {
        vec![
            control(&[]),
            uni(StreamType::ENCODER, &[]),
            uni(StreamType::DECODER, &[]),
        ]
    };
    for unknown in [0x1, 0x21] {
        for (missing, end) in [
            (Some(0), broken(0x103)),
            (Some(1), broken(0x103)),
            (Some(2), broken(0x103)),
            (None, Open),
        ] {
            let mut streams = critical();
            if let Some(missing) = missing {
                streams.remove(missing);
            }
            streams.push([&[unknown][..], &[0; 100_000]].concat());
            assert_eq!(told(streams, false).await, end, "{unknown:#x}, {missing:?}");
        }
    }
    let flood = [critical(), vec![[&[0x21][..], &[0; 12 << 20]].concat()]].concat();
    assert_eq!(told(flood, false).await, FLOOD);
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

#[tokio::test]
async fn unknown_streams_end_without_a_trace_and_a_reset_one_closes_the_connection() {
    for (reset, end) in [(false, Open), (true, broken(0x102))] {
        let mut pair = Pair::default();
        let server = tokio::spawn(serve(pair.server_inner()));
        let conn = pair.client_inner().await;
        let mut kept = Vec::new();
        for (kind, rest) in [(0x0, &[0x4, 0x0][..]), (0x2, &[]), (0x3, &[])] {
            let mut send = conn.open_uni().await.unwrap();
            write(&mut send, &[&[kind][..], rest].concat(), false).await;
            kept.push(send);
        }
        let mut send = conn.open_uni().await.unwrap();
        write(&mut send, &[0x21, 1, 2, 3], !reset).await;
        assert_eq!(settle(&conn).await, Open);
        if reset {
            send.reset(0u32.into()).unwrap();
        }
        assert_eq!(settle(&conn).await, end);
        server.abort();
    }
}

#[tokio::test]
async fn a_blocked_stream_too_many_closes_the_connection() {
    for (blocked, end) in [(64, Open), (65, Closed(0x200, "too many blocked streams"))] {
        let mut pair = Pair::default();
        let server = tokio::spawn(serve(pair.server_inner()));
        let conn = pair.client_inner().await;
        let mut streams = Vec::new();
        for _ in 0..blocked {
            let (mut send, recv) = conn.open_bi().await.unwrap();
            write(&mut send, &whole(0x1, &[0x2, 0x0, 0x80]), false).await;
            streams.push((send, recv));
        }
        assert_eq!(settle(&conn).await, end, "{blocked}");
        server.abort();
    }
}

#[tokio::test]
async fn a_request_past_its_time_is_refused_and_the_connection_goes_on() {
    let mut pair = Pair::default();
    let mut server = pair.server_inner();
    let server = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut incoming = server::builder()
            .qpack_dynamic_table(4096, 64)
            .as_nginx(Nginx {
                max_field: 8 << 10,
                max_headers: 32 << 10,
            })
            .build::<_, bytes::Bytes>(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        while let Ok(Some(resolver)) = incoming.accept().await {
            let late = tokio::time::sleep(Duration::from_millis(50));
            tokio::spawn(async move { resolver.resolve_request_before(late).await.map(drop) });
        }
    });
    let conn = pair.client_inner().await;
    let unfinished = get(0, 0)[..5].to_vec();
    let blocked = whole(0x1, &[0x2, 0x0, 0x80]);
    for request in [unfinished, blocked] {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        write(&mut send, &request, false).await;
        assert_eq!(send.stopped().await, Ok(Some(0x100u32.into())));
        let reset = quinn::ReadError::Reset(0x101u32.into());
        assert_eq!(
            recv.read_to_end(9).await,
            Err(quinn::ReadToEndError::Read(reset))
        );
    }
    assert_eq!(settle(&conn).await, Open);
    server.abort();
}

fn large(indexed: usize, values: usize) -> Vec<u8> {
    const AGE_0: u8 = 0xc2;
    let mut block = b"\0\0\xd1\xd7\x50\x09localhost\x51\x06/large".to_vec();
    block.resize(block.len() + indexed, AGE_0);
    for _ in 0..values {
        block.extend_from_slice(b"\x21a\x7f\xc9\x3e");
        block.resize(block.len() + 8136, b'v');
    }
    whole(0x1, &block)
}

#[tokio::test]
async fn a_large_request_has_as_many_fields_as_a_map_holds() {
    for (name, request, end) in [
        ("1 MiB", large(0, 120), Status(404)),
        ("many fields", large(24_000, 40), Status(404)),
        ("too many fields", large(25_000, 40), Status(400)),
    ] {
        assert_eq!(asked(request, true).await, end, "{name}");
    }
}

#[tokio::test]
async fn the_headers_of_a_connection_are_bounded_together() {
    const FIT: usize = 69;
    let mut pair = Pair::default();
    let server = tokio::spawn(serve(pair.server_inner()));
    let conn = pair.client_inner().await;
    let request = large(24_000, 0);
    let (last, unfinished) = request.split_last().unwrap();
    let mut answers = tokio::task::JoinSet::new();
    let mut unanswered = std::collections::HashMap::new();
    let open = || async {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let _ = send.write_all(unfinished).await;
        let id = send.id();
        let answer = async move { (id, recv.read_to_end(1 << 16).await.unwrap()) };
        (id, send, answer)
    };
    for _ in 0..=FIT {
        let (id, send, answer) = open().await;
        unanswered.insert(id, send);
        answers.spawn(answer);
    }
    let (refused, answer) = answers.join_next().await.unwrap().unwrap();
    assert!(!answer.is_empty());
    unanswered.remove(&refused);
    assert_eq!(settle(&conn).await, Open);
    assert!(answers.try_join_next().is_none(), "a neighbour is refused");

    let finished = *unanswered.keys().next().unwrap();
    let mut send = unanswered.remove(&finished).unwrap();
    send.write_all(&[*last]).await.unwrap();
    send.finish().unwrap();
    let (answered, _) = answers.join_next().await.unwrap().unwrap();
    assert_eq!(answered, finished);

    let (_, _send, answer) = open().await;
    answers.spawn(answer);
    assert_eq!(settle(&conn).await, Open);
    assert!(answers.try_join_next().is_none(), "its place is not free");
    server.abort();
}

#[tokio::test]
async fn a_field_of_the_table_counts_by_its_whole_value() {
    const VALUE: usize = 4000;
    const FIT: usize = 32;
    let mut pair = Pair::default();
    let server = tokio::spawn(serve_up_to(1 << 20, pair.server_inner()));
    let conn = pair.client_inner().await;
    let mut encoder = conn.open_uni().await.unwrap();
    let table_of_4096_and_x = b"\x02\x3f\xe1\x1f\x41x\x7f\xa1\x1e";
    let insert = [&table_of_4096_and_x[..], &[b'v'; VALUE]].concat();
    encoder.write_all(&insert).await.unwrap();
    let path = b"\x02\0\xd1\xd7\x50\x09localhost\x51\x05/held";
    let held = whole(0x1, &[&path[..], &[0x80; 1000]].concat());
    let mut answers = tokio::task::JoinSet::new();
    for _ in 0..=FIT {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        write(&mut send, &held, true).await;
        answers.spawn(async move { recv.read_to_end(1 << 16).await.unwrap() });
    }
    let answers = answers.join_all().await;
    let mut statuses: Vec<_> = answers.iter().map(|answer| status(answer)).collect();
    statuses.sort();
    assert_eq!(statuses, [vec![400], vec![404; FIT]].concat());
    server.abort();
}

#[test]
fn a_header_block_is_the_same_however_it_comes() {
    let long = "a value longer than a prefix ".repeat(9);
    let fields = [
        (":method", "GET"),
        (":path", "/a?b=c"),
        ("x-first", "~~~~"),
        ("referer", &long),
        ("x-an-empty-one", ""),
    ];
    let fields = fields.map(|(name, value)| qpack::HeaderField::new(name, value));
    let mut coded = Vec::new();
    qpack::encode_stateless(&mut coded, &fields).unwrap();
    let uncoded = b"\x23abc\x03def\x51\x04/abc";
    coded.extend_from_slice(uncoded);
    let mut expected = fields.to_vec();
    expected.push(qpack::HeaderField::new("abc", "def"));
    expected.push(qpack::HeaderField::new(":path", "/abc"));
    for size in 1..=coded.len() {
        let mut block = Block::default();
        for piece in coded.chunks(size) {
            let _ = block.read(piece, 8 << 10);
        }
        let plain = block.whole().expect("a whole block");
        let decoded = qpack::decode_stateless(&mut &plain[..], 1 << 16).unwrap();
        assert_eq!(decoded.fields, expected, "by {size}");
        assert!(plain.ends_with(uncoded));
    }
}
