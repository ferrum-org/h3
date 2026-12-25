//! How nginx 1.30 reads an HTTP/3 client: XRAY-PATCH §6.

use std::{
    borrow::Cow,
    fmt,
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
    qpack::{self, huffman, prefix_int},
    quic::{RecvStream, StreamErrorIncoming},
    shared_state::SharedState,
    stream::BufRecvStream,
};

const STATIC_TABLE: u64 = 99;
const LARGEST_INSERT: u64 = 8 << 10;
const FLOOD: u64 = 1 << 20;
const LARGE: u64 = 1 << 20;
const NO_FIELDS: &[u8] = &[0, 0];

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

/// Tells by a request's path that its headers may be large.
#[derive(Clone)]
pub struct Large(pub Arc<dyn Fn(&str) -> bool + Send + Sync>);

impl fmt::Debug for Large {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Large")
    }
}

impl SharedState {
    fn is_large(&self, block: &Block) -> bool {
        match (&self.large, block.path()) {
            (Some(Large(large)), Some(path)) => large(&path),
            _ => false,
        }
    }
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

const MOST_FIELDS: usize = 24 << 10;
const HEADERS_UNCOUNTED: usize = 64 << 10;
const HEADERS_OF_A_CONNECTION: usize = 256 << 20;
const COPIES: usize = 2;
const A_FIELD: usize = 160;

pub(crate) struct Held {
    shared: Arc<SharedState>,
    bytes: usize,
}

impl Held {
    pub(crate) fn has_room(
        held: &mut Option<Self>,
        shared: &Arc<SharedState>,
        text: usize,
        fields: usize,
    ) -> bool {
        let bytes = text * COPIES + fields * A_FIELD;
        if fields > MOST_FIELDS {
            return false;
        }
        if bytes <= HEADERS_UNCOUNTED {
            return true;
        }
        let held = held.get_or_insert_with(|| Held {
            shared: shared.clone(),
            bytes: 0,
        });
        held.grow_to(bytes)
    }

    fn grow_to(&mut self, bytes: usize) -> bool {
        let more = bytes.saturating_sub(self.bytes);
        let within = |held: usize| Some(held + more).filter(|&all| all <= HEADERS_OF_A_CONNECTION);
        let headers = &self.shared.headers;
        let grown = headers.fetch_update(Ordering::Relaxed, Ordering::Relaxed, within);
        if grown.is_ok() {
            self.bytes += more;
        }
        grown.is_ok()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.shared.headers.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

const ALL_CRITICAL: u8 = 7;

pub(crate) fn is_critical(kind: Option<&StreamType>) -> bool {
    matches!(
        kind,
        Some(&StreamType::CONTROL | &StreamType::ENCODER | &StreamType::DECODER)
    )
}

pub(crate) struct Streams<S, B> {
    seen: u8,
    pub(crate) decoder: Option<BufRecvStream<S, B>>,
    pub(crate) unknown: Vec<BufRecvStream<S, B>>,
    instruction: Vec<u8>,
}

impl<S, B> Default for Streams<S, B> {
    fn default() -> Self {
        Self {
            seen: 0,
            decoder: None,
            unknown: Vec::new(),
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
            _ => return self.seen == ALL_CRITICAL,
        };
        let new = self.seen & one == 0;
        self.seen |= one;
        new
    }
}

impl<S: RecvStream, B> Streams<S, B> {
    pub(crate) fn poll(&mut self, cx: &mut Context<'_>, traffic: &Traffic) -> Result<(), Refusal> {
        for at in (0..self.unknown.len()).rev() {
            if skip(cx, &mut self.unknown[at], traffic)?.is_ready() {
                self.unknown.swap_remove(at);
            }
        }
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

fn skip<S: RecvStream, B>(
    cx: &mut Context<'_>,
    stream: &mut BufRecvStream<S, B>,
    traffic: &Traffic,
) -> Result<Poll<()>, Refusal> {
    loop {
        while let Some(chunk) = stream.take_chunk(usize::MAX) {
            traffic.overhead(chunk.len() as u64)?;
        }
        if stream.is_eos() {
            return Ok(Poll::Ready(()));
        }
        match stream.poll_read(cx) {
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(_)) => return Err(Refusal::Code(Code::H3_INTERNAL_ERROR)),
            Poll::Pending => return Ok(Poll::Pending),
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
    held: Option<Held>,
}

impl Reader {
    pub(crate) fn request(shared: Arc<SharedState>, limits: Nginx) -> Self {
        Self {
            place: Place::Request,
            state: State::Head,
            limits,
            shared,
            held: None,
        }
    }

    pub(crate) fn control(shared: Arc<SharedState>, limits: Nginx) -> Self {
        Self {
            place: Place::Greeting,
            state: State::Head,
            limits,
            shared,
            held: None,
        }
    }

    pub(crate) fn body(&self, bytes: usize) {
        self.shared.traffic.payload(bytes as u64);
    }

    pub(crate) fn take_held(&mut self) -> Option<Held> {
        self.held.take()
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
                    let mut read = block.read(&chunk, self.limits.max_field);
                    let refused = matches!(read, Err(Fault::Code(Code::H3_EXCESSIVE_LOAD)));
                    let over = refused || block.length as u64 > self.limits.max_headers / 2 * 3;
                    if over && self.limits.max_headers < LARGE && self.shared.is_large(block) {
                        self.limits.max_field = LARGE;
                        self.limits.max_headers = LARGE;
                        if refused {
                            read = block.read(&[], LARGE);
                        }
                    }
                    match read {
                        Err(Fault::Broken) => return Err(Refusal::Code(Code::H3_INTERNAL_ERROR)),
                        Err(Fault::Code(code)) => return Err(Refusal::Code(code)),
                        Ok(()) | Err(Fault::Short) => {}
                    }
                    if !block.has_room(&self.shared) {
                        self.state = State::Done;
                        return Err(Refusal::HeadersTooLarge);
                    }
                    if whole {
                        self.held = block.held.take();
                        let block = block.whole().ok_or(Refusal::Code(Code::H3_FRAME_ERROR))?;
                        self.state = State::Head;
                        self.place = Place::Body;
                        return Ok(Some(Frame::Headers(block.into())));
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
            return Ok(Some(Some(Frame::Headers(Bytes::from_static(NO_FIELDS)))));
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

pub(crate) fn encoder_instruction(bytes: &mut &[u8], plain: &mut Vec<u8>) -> Result<(), Fault> {
    let start = *bytes;
    let kind = first(start)?;
    if kind & 0xc0 == 0x40 {
        name(bytes, 5, LARGEST_INSERT, plain)?;
    } else {
        integer(bytes, if kind & 0x80 != 0 { 6 } else { 5 })?;
        plain.extend_from_slice(&start[..start.len() - bytes.len()]);
    }
    if kind & 0xc0 != 0 {
        literal(bytes, 7, LARGEST_INSERT, plain)?;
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

#[derive(Clone, Copy, Default, PartialEq)]
enum Next {
    #[default]
    Prefix,
    Field,
    Value,
}

#[derive(Default)]
pub(crate) struct Block {
    next: Next,
    inserted: bool,
    length: usize,
    fields: usize,
    plain: Vec<u8>,
    unread: Vec<u8>,
    held: Option<Held>,
}

impl Block {
    pub(crate) fn whole(&mut self) -> Option<Vec<u8>> {
        let whole = self.unread.is_empty() && self.next == Next::Field;
        whole.then(|| std::mem::take(&mut self.plain))
    }

    fn path(&self) -> Option<String> {
        let mut plain = &self.plain[..];
        let mut fields = qpack::stateless_fields(&mut plain)
            .ok()?
            .map_while(Result::ok);
        let path = fields.find(|field| *field.name == *b":path")?;
        String::from_utf8(path.value.into_owned()).ok()
    }

    fn has_room(&mut self, shared: &Arc<SharedState>) -> bool {
        let text = self.plain.len() + self.unread.len();
        Held::has_room(&mut self.held, shared, text, self.fields)
    }

    pub(crate) fn read(&mut self, chunk: &[u8], largest: u64) -> Result<(), Fault> {
        self.length += chunk.len();
        let mut unread = std::mem::take(&mut self.unread);
        unread.extend_from_slice(chunk);
        let mut rest = &unread[..];
        let end = loop {
            let mut next = rest;
            if let Err(fault) = self.step(&mut next, largest) {
                break Err(fault);
            }
            rest = next;
            if rest.is_empty() {
                break Ok(());
            }
        };
        let read = unread.len() - rest.len();
        unread.drain(..read);
        self.unread = unread;
        end
    }

    fn step(&mut self, bytes: &mut &[u8], largest: u64) -> Result<(), Fault> {
        let start = *bytes;
        let kind = first(start)?;
        self.next = match self.next {
            Next::Prefix => {
                self.inserted = prefix(bytes)?;
                Next::Field
            }
            Next::Value => {
                literal(bytes, 7, largest, &mut self.plain)?;
                self.next = Next::Field;
                self.fields += 1;
                return Ok(());
            }
            Next::Field => match kind {
                0x80.. => {
                    index(bytes, 6, kind & 0x40 != 0, self.inserted)?;
                    self.fields += 1;
                    Next::Field
                }
                0x40.. => {
                    index(bytes, 4, kind & 0x10 != 0, self.inserted)?;
                    Next::Value
                }
                0x20.. => {
                    name(bytes, 3, largest, &mut self.plain)?;
                    self.next = Next::Value;
                    return Ok(());
                }
                0x10.. => {
                    index(bytes, 4, false, self.inserted)?;
                    self.fields += 1;
                    Next::Field
                }
                _ => {
                    index(bytes, 3, false, self.inserted)?;
                    Next::Value
                }
            },
        };
        self.plain
            .extend_from_slice(&start[..start.len() - bytes.len()]);
        Ok(())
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

fn name(bytes: &mut &[u8], prefix: u32, largest: u64, plain: &mut Vec<u8>) -> Result<(), Fault> {
    match literal(bytes, prefix, largest, plain)? {
        0 => Err(Fault::Broken),
        _ => Ok(()),
    }
}

fn literal(
    bytes: &mut &[u8],
    prefix: u32,
    largest: u64,
    plain: &mut Vec<u8>,
) -> Result<u64, Fault> {
    let kind = first(bytes)?;
    let length = integer(bytes, prefix)?;
    if length > largest {
        return Err(Fault::Code(Code::H3_EXCESSIVE_LOAD));
    }
    let (text, rest) = (bytes.split_at_checked(length as usize)).ok_or(Fault::Short)?;
    *bytes = rest;
    let decoded = match kind >> prefix & 1 {
        0 => Cow::Borrowed(text),
        _ => Cow::Owned(huffman(text).ok_or(Fault::Broken)?),
    };
    let uncoded = kind >> prefix & !1;
    prefix_int::encode(prefix as u8, uncoded, decoded.len() as u64, plain);
    plain.extend_from_slice(&decoded);
    Ok(length)
}
