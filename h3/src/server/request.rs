use std::{future::Future, pin::Pin, sync::Arc, task::Poll};

use bytes::Buf;
use http::{Request, StatusCode};

use tokio::sync::mpsc::UnboundedSender;
#[cfg(feature = "tracing")]
use tracing::instrument;

use crate::{
    config::Nginx,
    connection::{self},
    dynamic_qpack::{self, DecodeError},
    error::{
        connection_error_creators::{CloseStream, HandleFrameStreamErrorOnRequestStream},
        internal_error::InternalConnectionError,
        Code, StreamError,
    },
    frame::{FrameProtocolError, FrameStream, FrameStreamError},
    nginx::{self, Held},
    proto::{
        frame::{Frame, PayloadLen},
        headers::Header,
    },
    qpack,
    quic::{self, SendStream, StreamErrorIncoming, StreamId},
    shared_state::{ConnectionState, SharedState},
};

use super::{connection::RequestEnd, stream::RequestStream};

/// Helper struct to await the request headers and return a `Request` object
pub struct RequestResolver<C, B>
where
    C: quic::Connection<B>,
    C::BidiStream: quic::SendStream<B>,
    B: Buf,
{
    #[doc(hidden)]
    // TODO: make this private
    pub frame_stream: FrameStream<C::BidiStream, B>,
    pub(super) request_end_send: UnboundedSender<StreamId>,
    pub(super) send_grease_frame: bool,
    pub(super) max_field_section_size: u64,
    pub(super) shared: Arc<SharedState>,
    pub(super) nginx: Option<Nginx>,
    pub(super) dynamic_qpack: Option<Arc<dynamic_qpack::Decoder>>,
}

impl<C, B> ConnectionState for RequestResolver<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    fn shared_state(&self) -> &SharedState {
        &self.shared
    }
}

impl<C, B> CloseStream for RequestResolver<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
}

impl<C, B> RequestResolver<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    /// Returns a future to await the request headers and return a `Request` object
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub async fn resolve_request(
        self,
    ) -> Result<(Request<()>, RequestStream<C::BidiStream, B>), StreamError> {
        self.resolve_request_before(std::future::pending()).await
    }

    /// Resolves the request headers unless `late` completes first: the stream is then refused with
    /// `H3_GENERAL_PROTOCOL_ERROR`, as nginx refuses one past its `client_header_timeout`
    pub async fn resolve_request_before(
        mut self,
        late: impl Future<Output = ()>,
    ) -> Result<(Request<()>, RequestStream<C::BidiStream, B>), StreamError> {
        let mut late = std::pin::pin!(late);
        let frame = std::future::poll_fn(|cx| self.frame_stream.poll_next(cx));
        let Some(frame) = before(frame, late.as_mut()).await else {
            return Err(self.refuse(Code::H3_GENERAL_PROTOCOL_ERROR));
        };
        if let Err(FrameStreamError::Proto(FrameProtocolError::Refused(nginx::Refusal::Flood))) =
            frame
        {
            let flood = self.handle_frame_stream_error_on_request_stream(frame.unwrap_err());
            self.outlive_connection().await;
            return Err(flood);
        }
        let req = self.accept_with_frame(frame)?;
        req.resolve_before(late).await
    }

    /// Accepts a http request where the first frame has already been read and decoded.
    ///
    /// This is needed as a bidirectional stream may be read as part of incoming webtransport
    /// bi-streams. If it turns out that the stream is *not* a `WEBTRANSPORT_STREAM` the request
    /// may still want to be handled and passed to the user.
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub fn accept_with_frame(
        mut self,
        frame: Result<Option<Frame<PayloadLen>>, FrameStreamError>,
    ) -> Result<ResolvedRequest<C, B>, StreamError> {
        let mut encoded = match frame {
            Ok(Some(Frame::Headers(h))) => h,

            Err(FrameStreamError::Proto(FrameProtocolError::Refused(
                nginx::Refusal::HeadersTooLarge,
            ))) => return Ok(self.resolved(Fields::Decoded(Err(0)))),

            Err(FrameStreamError::Proto(FrameProtocolError::Refused(nginx::Refusal::Code(
                code,
            )))) => return Err(self.refuse(code)),

            Ok(None)
            | Err(FrameStreamError::UnexpectedEnd)
            | Err(FrameStreamError::Quic(StreamErrorIncoming::StreamTerminated { .. }))
                if self.nginx.is_some() =>
            {
                return Err(self.refuse(Code::H3_INTERNAL_ERROR));
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
            //# If a client-initiated
            //# stream terminates without enough of the HTTP message to provide a
            //# complete response, the server SHOULD abort its response stream with
            //# the error code H3_REQUEST_INCOMPLETE.
            Ok(None) => {
                self.frame_stream.reset(Code::H3_REQUEST_INCOMPLETE.value());
                return Err(StreamError::StreamError {
                    code: Code::H3_REQUEST_INCOMPLETE,
                    reason: "stream terminated without headers".to_string(),
                });
            }

            //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
            //# Receipt of an invalid sequence of frames MUST be treated as a
            //# connection error of type H3_FRAME_UNEXPECTED.

            //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.5
            //# A server MUST treat the
            //# receipt of a PUSH_PROMISE frame as a connection error of type
            //# H3_FRAME_UNEXPECTED.
            Ok(Some(_)) => {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1
                //# Receipt of an invalid sequence of frames MUST be treated as a
                //# connection error of type H3_FRAME_UNEXPECTED.
                // Close if the first frame is not a header frame
                return Err(
                    self.handle_connection_error_on_stream(InternalConnectionError::new(
                        Code::H3_FRAME_UNEXPECTED,
                        "first request frame is not headers".to_string(),
                    )),
                );
            }
            Err(e) => {
                return Err(self.handle_frame_stream_error_on_request_stream(e));
            }
        };

        let fields = match self.dynamic_qpack.take() {
            Some(decoder) => Fields::Dynamic(decoder, encoded),
            None => match qpack::decode_stateless(&mut encoded, self.max_field_section_size) {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-4.2.2
                //# An HTTP/3 implementation MAY impose a limit on the maximum size of
                //# the message header it will accept on an individual HTTP message.
                Err(qpack::DecoderError::HeaderTooLong(cancel_size)) => {
                    Fields::Decoded(Err(cancel_size))
                }
                Ok(decoded) => Fields::Decoded(Ok(decoded)),
                Err(_e) => {
                    return Err(
                        self.handle_connection_error_on_stream(InternalConnectionError {
                            code: Code::QPACK_DECOMPRESSION_FAILED,
                            message: "Failed to decode headers".to_string(),
                        }),
                    );
                }
            },
        };

        Ok(self.resolved(fields))
    }

    async fn outlive_connection(&mut self) {
        loop {
            let next = std::future::poll_fn(|cx| self.frame_stream.poll_next(cx)).await;
            if let Ok(None)
            | Err(FrameStreamError::Quic(StreamErrorIncoming::ConnectionErrorIncoming {
                ..
            })) = next
            {
                return;
            }
        }
    }

    fn refuse(&mut self, code: Code) -> StreamError {
        refuse(&mut self.frame_stream, self.dynamic_qpack.as_deref(), code)
    }

    fn resolved(mut self, fields: Fields) -> ResolvedRequest<C, B> {
        let reader = self.frame_stream.nginx.as_mut();
        let held = reader.and_then(nginx::Reader::take_held);
        let request_stream = RequestStream {
            request_end: Arc::new(RequestEnd {
                request_end: self.request_end_send.clone(),
                stream_id: self.frame_stream.send_id(),
            }),
            inner: connection::RequestStream::new(
                self.frame_stream,
                self.max_field_section_size,
                self.shared.clone(),
                self.send_grease_frame,
            ),
        };

        ResolvedRequest {
            request_stream,
            fields,
            max_field_section_size: self.max_field_section_size,
            nginx: self.nginx,
            held,
        }
    }
}

pub struct ResolvedRequest<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    request_stream: RequestStream<C::BidiStream, B>,
    fields: Fields,
    max_field_section_size: u64,
    nginx: Option<Nginx>,
    held: Option<Held>,
}

async fn before<F: Future + Unpin>(
    mut future: F,
    mut late: Pin<&mut impl Future<Output = ()>>,
) -> Option<F::Output> {
    std::future::poll_fn(|cx| match Pin::new(&mut future).poll(cx) {
        Poll::Ready(output) => Poll::Ready(Some(output)),
        Poll::Pending => late.as_mut().poll(cx).map(|()| None),
    })
    .await
}

fn refuse<S: SendStream<B> + quic::RecvStream, B: Buf>(
    stream: &mut FrameStream<S, B>,
    decoder: Option<&dynamic_qpack::Decoder>,
    code: Code,
) -> StreamError {
    if !stream.is_eos() {
        stream.stop_sending(Code::H3_NO_ERROR);
        if let Some(decoder) = decoder {
            let _ = decoder.cancel(stream.send_id().into_inner());
        }
    }
    stream.reset(code.value());
    StreamError::StreamError {
        code,
        reason: "stream refused".to_string(),
    }
}

fn sent(decoded: &qpack::Decoded) -> u64 {
    let fields = decoded.fields.iter();
    fields
        .map(|field| (field.name.len() + field.value.len()) as u64)
        .sum()
}

fn unread_request() -> Request<()> {
    let mut request = Request::new(());
    *request.version_mut() = http::Version::HTTP_3;
    request.extensions_mut().insert(crate::ext::Malformed);
    request.extensions_mut().insert(crate::ext::HeadersTooLarge);
    request
}

enum Fields {
    Decoded(Result<qpack::Decoded, u64>),
    Dynamic(Arc<dynamic_qpack::Decoder>, bytes::Bytes),
}

impl<B, C> ResolvedRequest<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    pub fn new(
        request_stream: RequestStream<C::BidiStream, B>,
        decoded: Result<qpack::Decoded, u64>,
        max_field_section_size: u64,
    ) -> Self {
        Self {
            request_stream,
            fields: Fields::Decoded(decoded),
            max_field_section_size,
            nginx: None,
            held: None,
        }
    }

    /// Finishes the resolution of the request
    #[cfg_attr(feature = "tracing", instrument(skip_all, level = "trace"))]
    pub async fn resolve(
        self,
    ) -> Result<(Request<()>, RequestStream<C::BidiStream, B>), StreamError> {
        self.resolve_before(std::pin::pin!(std::future::pending()))
            .await
    }

    async fn resolve_before(
        mut self,
        late: Pin<&mut impl Future<Output = ()>>,
    ) -> Result<(Request<()>, RequestStream<C::BidiStream, B>), StreamError> {
        let mut too_large = false;
        let decoded = match self.fields {
            Fields::Decoded(decoded) => decoded,
            Fields::Dynamic(decoder, block) => {
                let stream_id = self.request_stream.id().into_inner();
                let max_size = match self.nginx {
                    Some(limits) => limits.max_headers.max(block.len() as u64) * 4,
                    None => self.max_field_section_size,
                };
                let decoding = std::pin::pin!(decoder.decode(stream_id, &block, max_size));
                let Some(decoded) = before(decoding, late).await else {
                    let stream = &mut self.request_stream.inner.stream;
                    let code = Code::H3_GENERAL_PROTOCOL_ERROR;
                    return Err(refuse(stream, Some(&decoder), code));
                };
                match decoded {
                    Ok(decoded) => {
                        let (text, count) = (sent(&decoded), decoded.fields.len());
                        let limit = self.nginx.map(|limits| limits.max_headers);
                        too_large = limit.is_some_and(|limit| text > limit);
                        let shared = &self.request_stream.inner.conn_state;
                        let room = limit.is_none()
                            || Held::has_room(&mut self.held, shared, text as usize, count);
                        room.then_some(decoded).ok_or(text)
                    }
                    Err(DecodeError::HeaderTooLong(size)) => Err(size),
                    Err(DecodeError::Block(e)) if self.nginx.is_some() => {
                        let stream = &mut self.request_stream.inner.stream;
                        return Err(refuse(stream, Some(&decoder), e.code));
                    }
                    Err(DecodeError::Block(e) | DecodeError::Connection(e)) => {
                        return Err(self.request_stream.handle_connection_error_on_stream(e));
                    }
                }
            }
        };
        let fields = match decoded {
            Ok(v) => v.fields,
            Err(_) if self.nginx.is_some() => return Ok((unread_request(), self.request_stream)),
            Err(cancel_size) => {
                // Send and await the error response
                self.request_stream
                    .send_response(
                        http::Response::builder()
                            .status(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
                            .body(())
                            .expect("header too big response"),
                    )
                    .await?;

                return Err(StreamError::HeaderTooBig {
                    actual_size: cancel_size,
                    max_size: self.max_field_section_size,
                });
            }
        };

        // Parse the request headers
        let ((method, uri, protocol, headers), malformed) = match Header::received_request(fields) {
            Ok(request) => request,
            Err(_) if too_large => return Ok((unread_request(), self.request_stream)),
            Err(err) => {
                //= https://www.rfc-editor.org/rfc/rfc9114#section-4.1.2
                //# Malformed requests or responses that are
                //# detected MUST be treated as a stream error of type H3_MESSAGE_ERROR.
                let error_code = Code::H3_MESSAGE_ERROR;
                self.request_stream.stop_stream(error_code);
                self.request_stream.stop_sending(error_code);

                return Err(StreamError::StreamError {
                    code: error_code,
                    reason: format!("Malformed request with error: {}", err),
                });
            }
        };

        //  request_stream.stop_stream(Code::H3_MESSAGE_ERROR).await;

        let mut req = http::Request::new(());
        *req.method_mut() = method;
        *req.uri_mut() = uri;
        *req.headers_mut() = headers;
        // NOTE: insert `Protocol` and not `Option<Protocol>`
        if let Some(protocol) = protocol {
            req.extensions_mut().insert(protocol);
        }
        if malformed {
            req.extensions_mut().insert(crate::ext::Malformed);
        }
        if too_large {
            req.extensions_mut().insert(crate::ext::HeadersTooLarge);
        }
        if let Some(held) = self.held {
            req.extensions_mut().insert(Arc::new(held));
        }
        *req.version_mut() = http::Version::HTTP_3;
        #[cfg(feature = "tracing")]
        tracing::trace!("replying with: {:?}", req);

        Ok((req, self.request_stream))
    }
}
