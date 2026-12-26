//! Yamux v0 for the phone connection. Only the client opens streams. The
//! driver owns the socket, and each stream has independent bounded windows.
use super::{invalid, MAX_WORK, SETUP};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const DATA: u8 = 0;
const WINDOW: u8 = 1;
const PING: u8 = 2;
const GO_AWAY: u8 = 3;
const SYN: u16 = 1;
const ACK: u16 = 2;
const FIN: u16 = 4;
const RST: u16 = 8;
const INITIAL: usize = 256 * 1024;
const CHUNK: usize = 16 * 1024;
const DRAIN: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Default)]
struct State {
    incoming: VecDeque<u8>,
    consumed: usize,
    outgoing: Vec<u8>,
    credit: usize,
    peer_fin: bool,
    reset: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

type Shared = Arc<Mutex<State>>;

// Only notifications go through the channel. A stream issues one Data event
// per empty -> nonempty transition and one Credit per half window consumed.
enum Event {
    Open(u32, Shared),
    Data(u32),
    Credit(u32),
    Fin(u32),
    Drop(u32, bool),
}

pub(super) struct Client {
    next: AtomicU32,
    events: mpsc::UnboundedSender<Event>,
    pub(super) draining: CancellationToken,
}

pub(super) struct Stream {
    id: u32,
    state: Shared,
    events: mpsc::UnboundedSender<Event>,
    fin: bool,
}

impl Client {
    pub fn open(&self) -> io::Result<Stream> {
        if self.draining.is_cancelled() {
            return Err(closed());
        }
        let id = self
            .next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(2))
            .map_err(|_| invalid())?;
        let state = Arc::new(Mutex::new(State {
            credit: INITIAL,
            ..State::default()
        }));
        self.events.send(Event::Open(id, state.clone())).map_err(|_| closed())?;
        Ok(Stream {
            id,
            state,
            events: self.events.clone(),
            fin: false,
        })
    }
}

fn closed() -> io::Error {
    io::ErrorKind::ConnectionReset.into()
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.events.send(Event::Drop(self.id, self.fin));
    }
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut state = self.state.lock().unwrap();
        if state.reset {
            return Poll::Ready(Err(closed()));
        }
        if state.incoming.is_empty() && !state.peer_fin && buf.remaining() != 0 {
            state.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = io::Read::read(&mut state.incoming, buf.initialize_unfilled())?;
        buf.advance(n);
        if state.consumed < INITIAL / 2 && state.consumed + n >= INITIAL / 2 {
            self.events.send(Event::Credit(self.id)).map_err(|_| closed())?;
        }
        state.consumed += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        if state.reset || self.fin {
            return Poll::Ready(Err(closed()));
        }
        let n = data.len().min(state.credit).min(CHUNK - state.outgoing.len());
        if n == 0 && !data.is_empty() {
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if state.outgoing.is_empty() && n != 0 {
            self.events.send(Event::Data(self.id)).map_err(|_| closed())?;
        }
        state.outgoing.extend_from_slice(&data[..n]);
        state.credit -= n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.state.lock().unwrap();
        if state.reset {
            return Poll::Ready(Err(closed()));
        }
        if state.outgoing.is_empty() {
            return Poll::Ready(Ok(()));
        }
        state.writer = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        if !self.fin {
            self.events.send(Event::Fin(self.id)).map_err(|_| closed())?;
            self.fin = true;
        }
        Poll::Ready(Ok(()))
    }
}

struct Packet {
    kind: u8,
    flags: u16,
    id: u32,
    len: u32,
    data: Vec<u8>,
}

impl Packet {
    fn window(id: u32, flags: u16, len: u32) -> Self {
        Self {
            kind: WINDOW,
            flags,
            id,
            len,
            data: vec![],
        }
    }

    async fn read(input: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        if input.read_u8().await? != 0 {
            return Err(invalid());
        }
        let kind = input.read_u8().await?;
        let flags = input.read_u16().await?;
        let id = input.read_u32().await?;
        let len = input.read_u32().await?;
        if kind > GO_AWAY || flags & !(SYN | ACK | FIN | RST) != 0 || (kind == DATA && len > INITIAL as u32) {
            return Err(invalid());
        }
        let mut data = vec![0; if kind == DATA { len as usize } else { 0 }];
        input.read_exact(&mut data).await?;
        Ok(Self {
            kind,
            flags,
            id,
            len,
            data,
        })
    }

    async fn write(self, out: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(12 + self.data.len());
        bytes.extend_from_slice(&[0, self.kind]);
        bytes.extend_from_slice(&self.flags.to_be_bytes());
        bytes.extend_from_slice(&self.id.to_be_bytes());
        bytes.extend_from_slice(&self.len.to_be_bytes());
        bytes.extend_from_slice(&self.data);
        out.write_all(&bytes).await?;
        out.flush().await
    }
}

fn wake(waker: &mut Option<Waker>) {
    if let Some(w) = waker.take() {
        w.wake();
    }
}

#[derive(Default)]
struct Streams {
    active: HashMap<u32, Shared>,
    draining: CancellationToken,
}

impl Streams {
    fn incoming(&self, packet: Packet) -> io::Result<Option<Packet>> {
        match packet.kind {
            PING if packet.id == 0 && packet.flags == SYN => {
                return Ok(Some(Packet { flags: ACK, ..packet }));
            }
            PING if packet.id == 0 && packet.flags == ACK => return Ok(None),
            GO_AWAY if packet.id == 0 && packet.flags == 0 && packet.len == 0 => {
                self.draining.cancel();
                return Ok(None);
            }
            GO_AWAY => return Err(closed()),
            DATA | WINDOW if packet.id % 2 == 1 && packet.flags & SYN == 0 => {}
            _ => return Err(invalid()),
        }
        let Some(stream) = self.active.get(&packet.id) else {
            // A final packet can cross a locally closed stream's reset.
            return Ok(None);
        };
        let mut state = stream.lock().unwrap();
        if packet.flags & RST != 0 {
            state.reset = true;
            wake(&mut state.reader);
            wake(&mut state.writer);
            return Ok(None);
        }
        if packet.kind == WINDOW {
            state.credit = state
                .credit
                .checked_add(packet.len as usize)
                .filter(|&n| n <= 64 * 1024 * 1024)
                .ok_or_else(invalid)?;
            wake(&mut state.writer);
        } else {
            if state.peer_fin || packet.data.len() + state.incoming.len() + state.consumed > INITIAL {
                return Err(invalid());
            }
            state.incoming.extend(packet.data);
        }
        state.peer_fin |= packet.flags & FIN != 0;
        if state.peer_fin || !state.incoming.is_empty() {
            wake(&mut state.reader);
        }
        Ok(None)
    }

    fn outgoing(&mut self, event: Event) -> io::Result<Option<Packet>> {
        let packet = match event {
            Event::Open(id, state) => {
                if self.active.len() > MAX_WORK {
                    return Err(invalid());
                }
                self.active.insert(id, state.clone());
                if self.draining.is_cancelled() {
                    // The SYN was queued before GO_AWAY, but hasn't reached the wire.
                    let mut state = state.lock().unwrap();
                    state.reset = true;
                    wake(&mut state.reader);
                    wake(&mut state.writer);
                    return Ok(None);
                }
                Packet::window(id, SYN, 0)
            }
            Event::Drop(id, sent_fin) => {
                let stream = self.active.remove(&id).ok_or_else(invalid)?;
                let state = stream.lock().unwrap();
                if state.reset || (sent_fin && state.peer_fin) {
                    return Ok(None);
                }
                Packet::window(id, RST, 0)
            }
            Event::Fin(id) if self.active.get(&id).is_some_and(|s| s.lock().unwrap().reset) => return Ok(None),
            Event::Fin(id) => Packet::window(id, FIN, 0),
            Event::Credit(id) | Event::Data(id) => {
                let mut state = self.active.get(&id).ok_or_else(invalid)?.lock().unwrap();
                if state.reset {
                    return Ok(None);
                }
                if matches!(event, Event::Credit(_)) {
                    Packet::window(id, 0, std::mem::take(&mut state.consumed) as u32)
                } else {
                    let data = std::mem::take(&mut state.outgoing);
                    wake(&mut state.writer);
                    Packet {
                        kind: DATA,
                        flags: 0,
                        id,
                        len: data.len() as u32,
                        data,
                    }
                }
            }
        };
        Ok(Some(packet))
    }
}

pub(super) fn client(
    socket: impl AsyncRead + AsyncWrite + Unpin,
) -> (Client, impl Future<Output = io::Result<()>>) {
    let (events, mut rx) = mpsc::unbounded_channel();
    let mut streams = Streams::default();
    let draining = streams.draining.clone();
    let pump = async move {
        let (mut reader, mut writer) = tokio::io::split(socket);
        loop {
            let packet = Packet::read(&mut reader);
            tokio::pin!(packet);
            let response = loop {
                tokio::select! {
                    packet = &mut packet => break streams.incoming(packet?)?,
                    event = rx.recv() => {
                        if let Some(out) = streams.outgoing(event.ok_or_else(closed)?)? {
                            tokio::time::timeout(SETUP, out.write(&mut writer)).await??;
                        }
                        if streams.draining.is_cancelled() && streams.active.is_empty() {
                            return Ok(());
                        }
                    }
                }
            };
            if let Some(out) = response {
                tokio::time::timeout(SETUP, out.write(&mut writer)).await??;
            }
        }
    };
    // One deadline for all streams and the final writes. Repeated GO_AWAY or
    // traffic on a live WebSocket must never extend the grace period.
    let stopping = draining.clone();
    let driver = async move {
        tokio::pin!(pump);
        tokio::select! {
            result = &mut pump => result,
            _ = stopping.cancelled() => tokio::time::timeout(DRAIN, pump).await?,
        }
    };
    (
        Client {
            next: AtomicU32::new(1),
            events,
            draining,
        },
        driver,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn go_away_has_one_deadline_even_if_a_stream_never_closes() {
        let (socket, mut peer) = tokio::io::duplex(128);
        let (mux, driver) = client(socket);
        let _hung = mux.open().unwrap();
        let task = tokio::spawn(driver);
        assert_eq!(Packet::read(&mut peer).await.unwrap().flags, SYN);
        let go_away = || Packet { kind: GO_AWAY, id: 0, flags: 0, len: 0, data: vec![] };
        go_away().write(&mut peer).await.unwrap();
        mux.draining.cancelled().await;
        assert!(mux.open().is_err());
        tokio::time::advance(DRAIN / 2).await;
        assert!(!task.is_finished());
        go_away().write(&mut peer).await.unwrap();
        let result = tokio::time::timeout(DRAIN / 2 + std::time::Duration::from_millis(5), task).await.unwrap();
        assert_eq!(result.unwrap().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
