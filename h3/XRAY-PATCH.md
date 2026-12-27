# h3 0.0.8 local patch

Upstream: https://github.com/hyperium/h3, crates.io h3 0.0.8, MIT license
retained. Branch `ferrum/h3-0.0.8` starts at upstream commit 22c1aa3, the
one crates.io h3 0.0.8 was published from. ferrum applies it through its
root `[patch.crates-io]`; XHTTP/3 (client and
server, through h3-quinn) is its only user. Hysteria and MASQUE frame HTTP/3
themselves (`crates/transport/quic/src/h3.rs`).
Diff against upstream: `git diff 22c1aa3 -- . ':!h3/XRAY-PATCH.md'`.

ferrum's CI does not run this crate's tests; run them here with
`cargo test -p h3 --all-features`. The root `[patch.crates-io]` gives them
the patched qpack (https://github.com/ferrum-org/qpack-rs), as ferrum does.

## 1. No read-ahead of unread DATA

`src/frame.rs` (`FrameStream::poll_next`, `FrameStream::poll_data`): upstream
pulled one more chunk from the QUIC stream on every call, even with the next
frame header or enough payload already buffered. Each DATA frame boundary
left one extra chunk in the buffer, and every chunk pulled returned its
flow-control credit to the peer, so a slow reader buffered without bound:
an XHTTP/3 download to an app reading at 16 Mbit/s sat in the client's heap
(16 MB within 1 s, Go +9 MiB). quic-go's http3 reads the stream only on
`Read`. `poll_next` now decodes what is buffered before reading, and
`poll_data` reads only while the buffer cannot fill the current frame, so
unread data stays within the stream window. Test: `xray-xhttp`
`h3::tests::unread_response_data_stays_within_the_window`.

## 2. quic-go's control stream and SETTINGS

`src/connection.rs` (`ConnectionInner::new`, `send_control_stream_headers`):
upstream opened the QPACK encoder and decoder streams next to the control
stream; h3's QPACK is static-table only and never writes to them. quic-go's
http3 opens only the control stream, so the patch opens only that one.
`src/config.rs` (`TryFrom<Config> for frame::Settings`): upstream sent every
known setting, zero values included. The patch sends quic-go's
`settingsFrame`: MAX_FIELD_SECTION_SIZE, then H3_DATAGRAM and
ENABLE_CONNECT_PROTOCOL (and the WebTransport settings) only when enabled.
XHTTP/3 also turns GREASE off (`send_grease(false)`: no GREASE setting,
stream or frame) and sets quic-go's MAX_FIELD_SECTION_SIZE. Tests: `xray-xhttp`
`h3::tests::the_client_opens_only_quic_go_control_stream` and the
`xray-server` e2e `h3_setup_go_parity`.

## 3. A server decoding against the client's dynamic table, as nginx

`src/dynamic_qpack.rs`, `src/server/builder.rs`
(`qpack_dynamic_table`, `max_field_section_size_unadvertised`),
`src/config.rs`, `src/connection.rs`, `src/server/request.rs`: the XHTTP/3
server greets as nginx: SETTINGS QPACK_MAX_TABLE_CAPACITY 4096 and
QPACK_BLOCKED_STREAMS 128 alone (MAX_FIELD_SECTION_SIZE is enforced, not
sent) and a QPACK decoder stream after the control stream. Advertising a
table means decoding one: Chrome encodes its first request through it. The
connection reads the client's encoder stream into the patched qpack's
`Decoder` (the crate the Hysteria masquerade uses, patched there to the
capacity it advertised) whenever `accept` is polled, and writes Insert Count
Increments and Section Acknowledgments to its decoder stream. A request whose
field section references inserts not yet received waits for them in
`ResolvedRequest::resolve` (at most the blocked streams advertised; one
more is QPACK_DECOMPRESSION_FAILED). The encoder stream ending is
H3_CLOSED_CRITICAL_STREAM, a bad instruction QPACK_ENCODER_STREAM_ERROR,
more than 16 KiB of instructions the client does not read
H3_EXCESSIVE_LOAD. A client given a shape (section 4) decodes responses the same way; trailers
stay static-table only.
`WriteBuf::raw` carries the decoder stream's instructions (64 bytes per
write). Tests: `xray-xhttp` `h3::tests::the_server_greets_as_nginx_and_decodes_a_dynamic_table_request`,
`a_request_waits_for_the_insert_it_references`,
`a_closed_encoder_stream_closes_the_connection`, and the `xray-server` e2e
`h3_setup_go_parity::xhttp3_server_streams_are_nginxs_and_its_answer_gos`.

## 4. A client that opens as a browser, a server that answers a bad authority

`src/config.rs` (`ClientShape`), `src/client/builder.rs` (`shape`),
`src/client/connection.rs`, `src/client/stream.rs`, `src/connection.rs`,
`src/proto/headers.rs`: SETTINGS exactly as given and in that order, the bytes
after them on the control stream (Chromium's GREASE frame), a QPACK encoder
stream before the decoder's (Firefox), and `:authority` before `:scheme`
(Chromium). A browser advertises a dynamic table, so responses are decoded
against it with section 3's decoder.
`src/server/request.rs` (`ResolvedRequest::resolve`): a request whose
authority is missing or does not parse reaches the server without one, marked
`ext::Malformed`, where upstream reset the stream: nginx answers it with its
400 page. Tests: `xray-transport-factory` `browser_h2` and `nginx_answers`,
`xray-xhttp` `h3::tests`.

## 5. A stream is stopped while a read waits

`h3-quinn/src/lib.rs` (`RecvStream`): upstream moves the QUIC stream into a
boxed future for each read, so `stop_sending` panics once a read has waited,
and a server that answers a request before its body ends could only drop the
stream, which sends STOP_SENDING with code 0 where nginx sends H3_NO_ERROR.
The stream is now read in place. h3-quinn is taken from this repository for
it, unchanged otherwise from crates.io's 0.0.10. Test:
`xray-transport-factory` `nginx_answers`.

## 6. A server that reads as nginx

`src/nginx.rs`, `server::Builder::as_nginx`: the server's side reads requests
and the client's unidirectional streams by nginx 1.30's rules
(`ngx_http_v3_parse.c`, `_uni.c`, `_request.c`) and refuses with its codes:

- a frame is judged by its type, before its length and payload;
- a fault in a request resets that stream alone, with a QPACK Stream
  Cancellation and STOP_SENDING H3_NO_ERROR while the client still sends; a
  fault on a unidirectional stream closes the connection, reason
  `stream error`;
- a unidirectional stream of another type is skipped once the control, encoder
  and decoder streams are open, and closes the connection before that; so does
  one QPACK-blocked stream over the limit, reason `too many blocked streams`;
- a header block is parsed as it comes and kept with its Huffman strings
  decoded, so `qpack` does not decode them again;
- unknown frames, and GOAWAY and MAX_PUSH_ID on the control stream, are
  skipped as they come, SETTINGS are read one by one;
- a name or value over `max_field` is H3_EXCESSIVE_LOAD; names and values over
  `max_headers` together come to the caller as a request marked
  `ext::HeadersTooLarge`, to answer with 400 or, knowing its path, to serve;
  a block over 1.5 times `max_headers` is not read to its end, and its request
  is `ext::Malformed` too, without fields;
- past these limits a request whose path `server::Builder::large_requests`
  takes may have 1 MiB; a path in the client's dynamic table is not looked up;
- a request may have 24576 fields, what an `http::HeaderMap` holds: upstream
  panics on more, and `Header::try_from` now gives `HeaderError::TooMany`, for
  a client and for trailers too;
- the headers of a connection's requests take 256 MiB of memory together,
  counted as they are parsed: twice their text and 160 bytes a field, for a
  request over 64 KiB by that count, until its `http::Request` is dropped; a
  field from the client's table counts by its whole name and value once it is
  decoded, before the request is made of it; a
  request past that, or with too many fields, is answered as one over
  `max_headers`, and the others go on;
- traffic more than 8 times the payload and 1 MiB closes the connection with
  H3_NO_ERROR, `HTTP/3 flood detected`.

A client, and a server without `as_nginx`, skip unknown frames as they come
too (`src/proto/frame.rs`) and refuse another frame over 1 MiB (quic-go's
limit for a server's HEADERS) with H3_EXCESSIVE_LOAD.

Tests: `tests/nginx.rs`, its codes taken from nginx 1.30.9 with
`return 404`; `an_unknown_frame_is_dropped_as_it_comes`,
`a_frame_over_the_limit_is_refused`,
`more_fields_than_a_map_holds_are_an_error`.

## 7. A request that does not come in time

`src/server/request.rs` (`RequestResolver::resolve_request_before`): a caller
that dropped `resolve_request` at its deadline ended the stream with a FIN and
STOP_SENDING 0. nginx (`client_header_timeout`) resets it with
H3_GENERAL_PROTOCOL_ERROR, stops it with H3_NO_ERROR, cancels it on the decoder
stream, and goes on with the connection; so does this, also while the headers
wait for the dynamic table. Test:
`tests::nginx::a_request_past_its_time_is_refused_and_the_connection_goes_on`.

## 8. A client says which requests a GOAWAY refused

`src/client/connection.rs` (`Connection::first_refused`): the identifier of the
server's last GOAWAY, which upstream reads and keeps to itself. nginx refuses
the requests past `keepalive_requests` by that frame alone: it acknowledges
their streams and neither answers nor resets them, so without the identifier
they wait for ever. A caller sends them again on another connection. Test:
`tests::connection::graceful_shutdown_grace_interval`.
