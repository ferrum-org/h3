//! How nginx 1.30 reads an HTTP/3 client: XRAY-PATCH §6.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
};

use bytes::{Buf, Bytes};

use crate::{
    buf::BufList,
    config::Nginx,
    error::{internal_error::InternalConnectionError, Code},
    frame::{FrameProtocolError, FrameStreamError},
    proto::{
        frame::{Frame, FrameType, PayloadLen, SettingId, Settings},
        stream::StreamType,
        varint::BufExt,
    },
    qpack::is_huffman,
    quic::{RecvStream, StreamErrorIncoming},
    shared_state::SharedState,
    stream::BufRecvStream,
};

const PIECE: usize = 4 << 10;
const STATIC_TABLE: u64 = 99;
const LARGEST_INSERT: u64 = 8 << 10;
const FLOOD: u64 = 1 << 20;

#[derive(Debug, PartialEq)]
pub enum Refusal {
    Code(Code),
    HeadersTooLarge,
    Flood,
}

impl Refusal {
    pub(crate) fn closes(self) -> InternalConnectionError {
        match self {
            Refusal::Code(code) => stream_error(code),
            Refusal::HeadersTooLarge => stream_error(Code::H3_EXCESSIVE_LOAD),
            Refusal::Flood => {
                InternalConnectionError::new(Code::H3_NO_ERROR, "HTTP/3 flood detected".to_string())
            }
        }
    }
}

pub(crate) fn stream_error(code: Code) -> InternalConnectionError {
    InternalConnectionError::new(code, "stream error".to_string())
}

#[derive(Debug, Default)]
pub(crate) struct Traffic {
    total: AtomicU64,
    payload: AtomicU64,
}

impl Traffic {
    pub(crate) fn payload(&self, bytes: u64) {
        self.total.fetch_add(bytes, Ordering::Relaxed);
        self.payload.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn overhead(&self, bytes: u64) -> Result<(), Refusal> {
        let total = self.total.fetch_add(bytes, Ordering::Relaxed) + bytes;
        match total / 8 > self.payload.load(Ordering::Relaxed).saturating_add(FLOOD) {
            true => Err(Refusal::Flood),
            false => Ok(()),
        }
    }
}

pub(crate) struct Streams<S, B> {
    seen: u8,
    pub(crate) decoder: Option<BufRecvStream<S, B>>,
    instruction: Vec<u8>,
}

impl<S, B> Default for Streams<S, B> {
    fn default() -> Self {
        Self {
            seen: 0,
            decoder: None,
            instruction: Vec::new(),
        }
    }
}

impl<S, B> Streams<S, B> {
    pub(crate) fn take(&mut self, kind: Option<&StreamType>) -> bool {
        let one = match kind {
            Some(&StreamType::CONTROL) => 1,
            Some(&StreamType::ENCODER) => 2,
            Some(&StreamType::DECODER) => 4,
            _ => return false,
        };
        let new = self.seen & one == 0;
        self.seen |= one;
        new
    }
}

impl<S: RecvStream, B> Streams<S, B> {
    pub(crate) fn poll(&mut self, cx: &mut Context<'_>, traffic: &Traffic) -> Result<(), Refusal> {
        let Some(decoder) = &mut self.decoder else {
            return Ok(());
        };
        loop {
            while let Some(chunk) = decoder.take_chunk(usize::MAX) {
                traffic.overhead(chunk.len() as u64)?;
                self.instruction.extend_from_slice(&chunk);
            }
            let mut rest = &self.instruction[..];
            loop {
                let mut next = rest;
                match decoder_instruction(&mut next) {
                    Ok(()) => rest = next,
                    Err(Fault::Short) => break,
                    Err(Fault::Broken) => {
                        return Err(Refusal::Code(Code::H3_GENERAL_PROTOCOL_ERROR))
                    }
                    Err(Fault::Code(code)) => return Err(Refusal::Code(code)),
                }
            }
            self.instruction = rest.to_vec();
            if decoder.is_eos() {
                return Err(Refusal::Code(Code::H3_CLOSED_CRITICAL_STREAM));
            }
            match decoder.poll_read(cx) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(_)) => return Err(Refusal::Code(Code::H3_INTERNAL_ERROR)),
                Poll::Pending => return Ok(()),
            }
        }
    }
}

type Read = Result<Option<Frame<PayloadLen>>, FrameStreamError>;

pub(crate) fn critical(read: Read) -> Read {
    let code = match read {
        Ok(None) | Err(FrameStreamError::UnexpectedEnd) => Code::H3_CLOSED_CRITICAL_STREAM,
        Err(FrameStreamError::Quic(
            StreamErrorIncoming::StreamTerminated { .. } | StreamErrorIncoming::Unknown(_),
        )) => Code::H3_INTERNAL_ERROR,
        _ => return read,
    };
    Err(FrameStreamError::Proto(FrameProtocolError::Refused(
        Refusal::Code(code),
    )))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Place {
    Request,
    Body,
    Greeting,
    Control,
}

enum State {
    Head,
    Skipped(u64),
    Settings(u64, Settings),
    Headers(u64, Block),
    Done,
}

pub(crate) struct Reader {
    place: Place,
    state: State,
    limits: Nginx,
    shared: Arc<SharedState>,
}

impl Reader {
    pub(crate) fn request(shared: Arc<SharedState>, limits: Nginx) -> Self {
        Self {
            place: Place::Request,
            state: State::Head,
            limits,
            shared,
        }
    }

    pub(crate) fn control(shared: Arc<SharedState>, limits: Nginx) -> Self {
        Self {
            place: Place::Greeting,
            state: State::Head,
            limits,
            shared,
        }
    }

    pub(crate) fn body(&self, bytes: usize) {
        self.shared.traffic.payload(bytes as u64);
    }

    pub(crate) fn in_a_frame(&self) -> bool {
        !matches!(self.state, State::Head | State::Done)
    }

    pub(crate) fn decode(
        &mut self,
        src: &mut BufList<Bytes>,
    ) -> Result<Option<Frame<PayloadLen>>, FrameStreamError> {
        self.next(src).map_err(|refusal| {
            if refusal == Refusal::Flood {
                self.state = State::Done;
            }
            FrameStreamError::Proto(FrameProtocolError::Refused(refusal))
        })
    }

    fn next(&mut self, src: &mut BufList<Bytes>) -> Result<Option<Frame<PayloadLen>>, Refusal> {
        loop {
            match &mut self.state {
                State::Done => {
                    let left = src.remaining();
                    if left == 0 {
                        return Ok(None);
                    }
                    src.advance(left);
                    self.shared.traffic.overhead(left as u64)?;
                    return Ok(None);
                }
                State::Head => match self.head(src)? {
                    None => return Ok(None),
                    Some(frame @ Some(_)) => return Ok(frame),
                    Some(None) => {}
                },
                State::Skipped(left) => {
                    let here = (*left).min(src.remaining() as u64);
                    src.advance(here as usize);
                    *left -= here;
                    let done = *left == 0;
                    self.shared.traffic.overhead(here)?;
                    if !done {
                        return Ok(None);
                    }
                    self.state = State::Head;
                }
                State::Settings(left, settings) => {
                    if *left == 0 {
                        let settings = std::mem::take(settings);
                        self.state = State::Head;
                        return Ok(Some(Frame::Settings(settings)));
                    }
                    let mut read = src.cursor().take(*left as usize);
                    let had = read.remaining();
                    let (Ok(id), Ok(value)) = (read.get_var(), read.get_var()) else {
                        return match had as u64 == *left {
                            true => Err(Refusal::Code(Code::H3_SETTINGS_ERROR)),
                            false => Ok(None),
                        };
                    };
                    let size = (had - read.remaining()) as u64;
                    if SettingId(id).is_supported() {
                        let _ = settings.insert(SettingId(id), value);
                    }
                    *left -= size;
                    src.advance(size as usize);
                    self.shared.traffic.overhead(size)?;
                }
                State::Headers(left, block) => {
                    let Some(chunk) = src.take_chunk(*left as usize) else {
                        return Ok(None);
                    };
                    *left -= chunk.len() as u64;
                    let whole = *left == 0;
                    self.shared.traffic.payload(chunk.len() as u64);
                    match block.read(&chunk, self.limits.max_field) {
                        Ok(()) if whole => {
                            let block = block.pieces.concat();
                            self.state = State::Head;
                            self.place = Place::Body;
                            return Ok(Some(Frame::Headers(block.into())));
                        }
                        Err(Fault::Short) if whole => {
                            return Err(Refusal::Code(Code::H3_FRAME_ERROR))
                        }
                        Err(Fault::Broken) => return Err(Refusal::Code(Code::H3_INTERNAL_ERROR)),
                        Err(Fault::Code(code)) => return Err(Refusal::Code(code)),
                        Ok(()) | Err(Fault::Short) => {}
                    }
                    if block.length as u64 > self.limits.max_headers / 2 * 3 {
                        self.state = State::Done;
                        return Err(Refusal::HeadersTooLarge);
                    }
                }
            }
        }
    }

    fn head(
        &mut self,
        src: &mut BufList<Bytes>,
    ) -> Result<Option<Option<Frame<PayloadLen>>>, Refusal> {
        let mut read = src.cursor();
        let Ok(kind) = read.get_var() else {
            return Ok(None);
        };
        let kind = FrameType(kind);
        if let Some(code) = self.place.refuses(kind) {
            return Err(Refusal::Code(code));
        }
        if self.place == Place::Body && kind == FrameType::HEADERS {
            self.state = State::Done;
            return Ok(Some(Some(Frame::Headers(Bytes::new()))));
        }
        let Ok(length) = read.get_var() else {
            return Ok(None);
        };
        let head = read.position();
        src.advance(head);
        self.shared.traffic.overhead(head as u64)?;
        match kind {
            FrameType::DATA if length != 0 => {
                return Ok(Some(Some(Frame::Data(PayloadLen(length as usize)))));
            }
            FrameType::HEADERS if length == 0 => {
                return Err(Refusal::Code(Code::H3_FRAME_ERROR));
            }
            FrameType::HEADERS => {
                self.state = State::Headers(length, Block::default());
            }
            FrameType::SETTINGS => {
                self.place = Place::Control;
                self.state = State::Settings(length, Settings::default());
            }
            _ => self.state = State::Skipped(length),
        }
        Ok(Some(None))
    }
}

impl Place {
    fn refuses(self, kind: FrameType) -> Option<Code> {
        let http2 = matches!(kind.0, 0x2 | 0x6 | 0x8 | 0x9);
        let known = http2 || matches!(kind.0, 0x0..=0x7 | 0xd);
        let taken = match self {
            Place::Greeting if kind == FrameType::SETTINGS => true,
            Place::Greeting => return Some(Code::H3_MISSING_SETTINGS),
            Place::Control if kind == FrameType::CANCEL_PUSH => return Some(Code::H3_ID_ERROR),
            Place::Control => matches!(kind, FrameType::GOAWAY | FrameType::MAX_PUSH_ID),
            Place::Request => kind == FrameType::HEADERS,
            Place::Body => matches!(kind, FrameType::HEADERS | FrameType::DATA),
        };
        (known && !taken).then_some(Code::H3_FRAME_UNEXPECTED)
    }
}

pub(crate) enum Fault {
    Short,
    Broken,
    Code(Code),
}

pub(crate) fn encoder_instruction(bytes: &mut &[u8]) -> Result<(), Fault> {
    match first(bytes)? {
        0x80.. => {
            integer(bytes, 6)?;
            literal(bytes, 7, LARGEST_INSERT)?;
        }
        0x40.. => {
            name(bytes, 5, LARGEST_INSERT)?;
            literal(bytes, 7, LARGEST_INSERT)?;
        }
        _ => {
            integer(bytes, 5)?;
        }
    }
    Ok(())
}

pub(crate) fn decoder_instruction(bytes: &mut &[u8]) -> Result<(), Fault> {
    let kind = first(bytes)?;
    integer(bytes, if kind & 0x80 != 0 { 7 } else { 6 })?;
    match kind & 0xc0 {
        0x40 => Ok(()),
        _ => Err(Fault::Code(Code::QPACK_DECODER_STREAM_ERROR)),
    }
}

#[derive(Default)]
struct Block {
    table: Option<bool>,
    length: usize,
    pieces: Vec<Vec<u8>>,
    unread: Vec<u8>,
}

impl Block {
    fn read(&mut self, chunk: &[u8], largest: u64) -> Result<(), Fault> {
        self.length += chunk.len();
        self.unread.extend_from_slice(chunk);
        let mut rest = &self.unread[..];
        let end = parse(&mut self.table, &mut rest, largest);
        let read = self.unread.len() - rest.len();
        let mut read = &self.unread[..read];
        while !read.is_empty() {
            let mut last = match self.pieces.pop() {
                Some(last) if last.len() < PIECE => last,
                full => {
                    self.pieces.extend(full);
                    Vec::with_capacity(PIECE)
                }
            };
            let (here, more) = read.split_at(read.len().min(PIECE - last.len()));
            last.extend_from_slice(here);
            read = more;
            self.pieces.push(last);
        }
        if rest.len() < self.unread.len() {
            self.unread = rest.to_vec();
        }
        end
    }
}

fn parse(table: &mut Option<bool>, unread: &mut &[u8], largest: u64) -> Result<(), Fault> {
    let mut next = *unread;
    let inserted = match *table {
        Some(inserted) => inserted,
        None => *table.insert(prefix(&mut next)?),
    };
    loop {
        *unread = next;
        field(&mut next, largest, inserted)?;
        if next.is_empty() {
            *unread = next;
            return Ok(());
        }
    }
}

fn prefix(bytes: &mut &[u8]) -> Result<bool, Fault> {
    let required_inserts = integer(bytes, 8)?;
    let below_them = first(bytes)? & 0x80 != 0;
    integer(bytes, 7)?;
    match below_them && required_inserts == 0 {
        true => Err(Fault::Code(Code::QPACK_DECOMPRESSION_FAILED)),
        false => Ok(required_inserts != 0),
    }
}

fn index(bytes: &mut &[u8], prefix: u32, of_static: bool, inserted: bool) -> Result<(), Fault> {
    let index = integer(bytes, prefix)?;
    match of_static && index < STATIC_TABLE || !of_static && inserted {
        true => Ok(()),
        false => Err(Fault::Code(Code::QPACK_DECOMPRESSION_FAILED)),
    }
}

fn field(bytes: &mut &[u8], largest: u64, inserted: bool) -> Result<(), Fault> {
    match first(bytes)? {
        kind @ 0x80.. => {
            index(bytes, 6, kind & 0x40 != 0, inserted)?;
        }
        kind @ 0x40.. => {
            index(bytes, 4, kind & 0x10 != 0, inserted)?;
            literal(bytes, 7, largest)?;
        }
        0x20.. => {
            name(bytes, 3, largest)?;
            literal(bytes, 7, largest)?;
        }
        0x10.. => {
            index(bytes, 4, false, inserted)?;
        }
        _ => {
            index(bytes, 3, false, inserted)?;
            literal(bytes, 7, largest)?;
        }
    }
    Ok(())
}

fn first(bytes: &[u8]) -> Result<u8, Fault> {
    bytes.first().copied().ok_or(Fault::Short)
}

fn integer(bytes: &mut &[u8], prefix: u32) -> Result<u64, Fault> {
    let mut next = || {
        let (&byte, rest) = bytes.split_first().ok_or(Fault::Short)?;
        *bytes = rest;
        Ok(u64::from(byte))
    };
    let mask = (1 << prefix) - 1;
    let mut value = next()? & mask;
    if value < mask {
        return Ok(value);
    }
    for shift in (0..=56).step_by(7) {
        let byte = next()?;
        value += (byte & 0x7f) << shift;
        if byte & 0x80 == 0 && value >> 62 == 0 {
            return Ok(value);
        }
    }
    Err(Fault::Code(Code::H3_EXCESSIVE_LOAD))
}

fn name(bytes: &mut &[u8], prefix: u32, largest: u64) -> Result<(), Fault> {
    match literal(bytes, prefix, largest)? {
        0 => Err(Fault::Broken),
        _ => Ok(()),
    }
}

fn literal(bytes: &mut &[u8], prefix: u32, largest: u64) -> Result<u64, Fault> {
    let huffman = first(bytes)? >> prefix & 1 == 1;
    let length = integer(bytes, prefix)?;
    if length > largest {
        return Err(Fault::Code(Code::H3_EXCESSIVE_LOAD));
    }
    let (text, rest) = (bytes.split_at_checked(length as usize)).ok_or(Fault::Short)?;
    *bytes = rest;
    match huffman && !is_huffman(text) {
        true => Err(Fault::Broken),
        false => Ok(length),
    }
}
