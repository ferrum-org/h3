use std::{
    io::Cursor,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    task::{Context, Poll},
};

use bytes::Buf;
use futures_util::task::AtomicWaker;
use tokio::sync::watch;

use crate::{
    error::{internal_error::InternalConnectionError, Code},
    nginx,
    qpack::{Decoded, HeaderField},
    quic::{self, SendStream},
    stream::{BufRecvStream, WriteBuf},
};

const MAX_PENDING_INSTRUCTION: usize = 16 * 1024;
const MAX_QUEUED_INSTRUCTION_BYTES: usize = 16 * 1024;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct Decoder {
    table: Mutex<dynamic_qpack::Decoder>,
    inserted: watch::Receiver<usize>,
    instructions: Mutex<Vec<u8>>,
    flush: AtomicWaker,
    blocked: AtomicUsize,
    max_blocked: usize,
}

pub(crate) enum DecodeError {
    Block(InternalConnectionError),
    HeaderTooLong(u64),
    Connection(InternalConnectionError),
}

struct Blocked<'a>(&'a AtomicUsize);

impl<'a> Blocked<'a> {
    fn enter(blocked: &'a AtomicUsize, max_blocked: usize) -> Option<Self> {
        if blocked.fetch_add(1, Ordering::Relaxed) >= max_blocked {
            blocked.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Self(blocked))
    }
}

impl Drop for Blocked<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn decompression_failed(message: String) -> DecodeError {
    DecodeError::Block(InternalConnectionError::new(
        Code::QPACK_DECOMPRESSION_FAILED,
        message,
    ))
}

impl Decoder {
    fn queue(&self, bytes: &[u8]) -> Result<(), InternalConnectionError> {
        let mut queued = lock(&self.instructions);
        if queued.len() + bytes.len() > MAX_QUEUED_INSTRUCTION_BYTES {
            return Err(InternalConnectionError::new(
                Code::H3_EXCESSIVE_LOAD,
                "QPACK decoder stream instructions not read".to_string(),
            ));
        }
        queued.extend_from_slice(bytes);
        drop(queued);
        self.flush.wake();
        Ok(())
    }

    pub(crate) fn cancel(&self, stream_id: u64) -> Result<(), InternalConnectionError> {
        let mut cancel = Vec::new();
        dynamic_qpack::stream_canceled(stream_id, &mut cancel);
        self.queue(&cancel)
    }

    pub(crate) async fn decode(
        &self,
        stream_id: u64,
        block: &[u8],
        max_size: u64,
    ) -> Result<Decoded, DecodeError> {
        let mut inserted = self.inserted.clone();
        let decoded = loop {
            let result = lock(&self.table).decode_header_max(&mut Cursor::new(block), max_size);
            match result {
                Ok(decoded) => break decoded,
                Err(dynamic_qpack::DecoderError::MissingRefs(required)) => {
                    let Some(_blocked) = Blocked::enter(&self.blocked, self.max_blocked) else {
                        return Err(DecodeError::Connection(InternalConnectionError::new(
                            Code::QPACK_DECOMPRESSION_FAILED,
                            "too many blocked streams".to_string(),
                        )));
                    };
                    if inserted.wait_for(|count| *count >= required).await.is_err() {
                        return Err(DecodeError::Connection(InternalConnectionError::new(
                            Code::H3_CLOSED_CRITICAL_STREAM,
                            "QPACK encoder stream ended".to_string(),
                        )));
                    }
                }
                Err(dynamic_qpack::DecoderError::HeaderTooLong(size)) => {
                    return Err(DecodeError::HeaderTooLong(size))
                }
                Err(e) => return Err(decompression_failed(e.to_string())),
            }
        };
        if decoded.dyn_ref {
            let mut ack = Vec::new();
            dynamic_qpack::ack_header(stream_id, &mut ack);
            self.queue(&ack).map_err(DecodeError::Connection)?;
        }
        Ok(Decoded {
            fields: decoded
                .fields
                .into_iter()
                .map(|field| HeaderField {
                    name: field.name,
                    value: field.value,
                })
                .collect(),
            dyn_ref: decoded.dyn_ref,
            mem_size: decoded.mem_size,
        })
    }
}

pub(crate) struct Driver<S> {
    decoder: Arc<Decoder>,
    inserted: watch::Sender<usize>,
    send: S,
    encoder_bytes: Vec<u8>,
    unsent: Vec<u8>,
    sent: usize,
}

impl<S> Driver<S> {
    pub(crate) fn new(
        send: S,
        max_capacity: usize,
        max_blocked: usize,
    ) -> Result<Self, InternalConnectionError> {
        let table = dynamic_qpack::Decoder::new(max_capacity, max_blocked)
            .map_err(|e| InternalConnectionError::new(Code::H3_INTERNAL_ERROR, e.to_string()))?;
        let (inserted, receiver) = watch::channel(0);
        Ok(Self {
            decoder: Arc::new(Decoder {
                table: Mutex::new(table),
                inserted: receiver,
                instructions: Mutex::new(Vec::new()),
                flush: AtomicWaker::new(),
                blocked: AtomicUsize::new(0),
                max_blocked,
            }),
            inserted,
            send,
            encoder_bytes: Vec::new(),
            unsent: Vec::new(),
            sent: 0,
        })
    }

    pub(crate) fn decoder(&self) -> Arc<Decoder> {
        self.decoder.clone()
    }

    fn on_encoder_bytes_as_nginx(&mut self) -> Result<(), InternalConnectionError> {
        const NOT_AN_INSERT: u8 = 0x20;
        let bytes = std::mem::take(&mut self.encoder_bytes);
        let mut rest = &bytes[..];
        let mut inserts = 0;
        let mut whole = Vec::new();
        let refused = loop {
            let (mut next, read) = (rest, whole.len());
            if let Err(fault) = nginx::encoder_instruction(&mut next, &mut whole) {
                whole.truncate(read);
                break match fault {
                    nginx::Fault::Short => None,
                    nginx::Fault::Broken => Some(Code::H3_GENERAL_PROTOCOL_ERROR),
                    nginx::Fault::Code(code) => Some(code),
                };
            }
            inserts += usize::from(rest[0] & 0xe0 != NOT_AN_INSERT);
            rest = next;
        };
        let expected = *self.inserted.borrow() + inserts;
        self.encoder_bytes = whole;
        self.on_encoder_bytes()
            .map_err(|e| nginx::stream_error(e.code))?;
        if let Some(code) = refused {
            return Err(nginx::stream_error(code));
        }
        if *self.inserted.borrow() != expected {
            return Err(nginx::stream_error(Code::QPACK_ENCODER_STREAM_ERROR));
        }
        self.encoder_bytes = rest.to_vec();
        Ok(())
    }

    fn on_encoder_bytes(&mut self) -> Result<(), InternalConnectionError> {
        let mut read = Cursor::new(&self.encoder_bytes[..]);
        let mut increments = Vec::new();
        let inserted = {
            let mut table = lock(&self.decoder.table);
            let inserted = table
                .on_encoder_recv(&mut read, &mut increments)
                .map_err(|e| {
                    InternalConnectionError::new(Code::QPACK_ENCODER_STREAM_ERROR, e.to_string())
                })?;
            if !increments.is_empty() {
                self.decoder.queue(&increments)?;
            }
            inserted
        };
        let used = read.position() as usize;
        self.encoder_bytes.drain(..used);
        if self.encoder_bytes.len() > MAX_PENDING_INSTRUCTION {
            return Err(InternalConnectionError::new(
                Code::QPACK_ENCODER_STREAM_ERROR,
                "QPACK instruction too large".to_string(),
            ));
        }
        self.inserted.send_replace(inserted);
        Ok(())
    }

    pub(crate) fn poll<R, B>(
        &mut self,
        cx: &mut Context<'_>,
        encoder: Option<&mut BufRecvStream<R, B>>,
        nginx: Option<&nginx::Traffic>,
    ) -> Result<(), InternalConnectionError>
    where
        R: quic::RecvStream,
        S: SendStream<B>,
        B: Buf,
    {
        if let Some(encoder) = encoder {
            loop {
                let mut read = false;
                while let Some(chunk) = encoder.take_chunk(usize::MAX) {
                    if let Some(traffic) = nginx {
                        let flood = traffic.overhead(chunk.len() as u64);
                        flood.map_err(nginx::Refusal::closes)?;
                    }
                    self.encoder_bytes.extend_from_slice(&chunk);
                    read = true;
                }
                if read {
                    match nginx {
                        Some(_) => self.on_encoder_bytes_as_nginx()?,
                        None => self.on_encoder_bytes()?,
                    }
                }
                if encoder.is_eos() {
                    return Err(match nginx {
                        Some(_) => nginx::stream_error(Code::H3_CLOSED_CRITICAL_STREAM),
                        None => closed_critical("QPACK encoder stream closed"),
                    });
                }
                match encoder.poll_read(cx) {
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(_)) if nginx.is_some() => {
                        return Err(nginx::stream_error(Code::H3_INTERNAL_ERROR))
                    }
                    Poll::Ready(Err(_)) => {
                        return Err(closed_critical("QPACK encoder stream failed"))
                    }
                    Poll::Pending => break,
                }
            }
        }
        self.flush(cx)
    }

    fn flush<B>(&mut self, cx: &mut Context<'_>) -> Result<(), InternalConnectionError>
    where
        S: SendStream<B>,
        B: Buf,
    {
        self.decoder.flush.register(cx.waker());
        loop {
            match self.send.poll_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(_)) => return Err(closed_critical("QPACK decoder stream failed")),
                Poll::Pending => return Ok(()),
            }
            if self.sent == self.unsent.len() {
                self.unsent.clear();
                self.sent = 0;
                std::mem::swap(&mut self.unsent, &mut lock(&self.decoder.instructions));
                if self.unsent.is_empty() {
                    return Ok(());
                }
            }
            let end = self
                .unsent
                .len()
                .min(self.sent + WriteBuf::<B>::RAW_CAPACITY);
            self.send
                .send_data(WriteBuf::<B>::raw(&self.unsent[self.sent..end]))
                .map_err(|_| closed_critical("QPACK decoder stream failed"))?;
            self.sent = end;
        }
    }
}

fn closed_critical(message: &str) -> InternalConnectionError {
    InternalConnectionError::new(Code::H3_CLOSED_CRITICAL_STREAM, message.to_string())
}
