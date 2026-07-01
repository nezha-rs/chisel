use bytes::{Bytes, BytesMut};
use futures_util::{Sink, Stream};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tungstenite::{Error as WsError, Message, protocol::WebSocketConfig};

pub struct WebSocketIo<S> {
    inner: S,
    read_buf: Bytes,
    pending_write: Option<Bytes>,
    need_flush: bool,
    closing: bool,
}

impl<S> WebSocketIo<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: Bytes::new(),
            pending_write: None,
            need_flush: false,
            closing: false,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn queue_read_bytes(&mut self, bytes: Bytes) {
        if bytes.is_empty() {
            return;
        }
        if self.read_buf.is_empty() {
            self.read_buf = bytes;
            return;
        }
        let mut merged = BytesMut::with_capacity(self.read_buf.len() + bytes.len());
        merged.extend_from_slice(&self.read_buf);
        merged.extend_from_slice(&bytes);
        self.read_buf = merged.freeze();
    }
}

impl<S> AsyncRead for WebSocketIo<S>
where
    S: Stream<Item = Result<Message, WsError>> + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let initial_filled = dst.filled().len();
        while dst.remaining() > 0 {
            if !self.read_buf.is_empty() {
                let to_copy = dst.remaining().min(self.read_buf.len());
                let chunk = self.read_buf.split_to(to_copy);
                dst.put_slice(&chunk);
                continue;
            }

            if dst.filled().len() > initial_filled {
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(bytes)))) => {
                    self.queue_read_bytes(bytes);
                }
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    self.queue_read_bytes(Bytes::copy_from_slice(text.as_bytes()));
                }
                Poll::Ready(Some(Ok(Message::Ping(_))))
                | Poll::Ready(Some(Ok(Message::Pong(_)))) => {
                    continue;
                }
                Poll::Ready(Some(Ok(Message::Frame(_)))) => continue,
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(to_io(err))),
                Poll::Pending => return Poll::Pending,
            }
        }

        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncWrite for WebSocketIo<S>
where
    S: Sink<Message, Error = WsError> + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if let Some(bytes) = self.pending_write.take() {
            match Pin::new(&mut self.inner).poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    if let Err(err) = Pin::new(&mut self.inner).start_send(Message::Binary(bytes)) {
                        return Poll::Ready(Err(to_io(err)));
                    }
                    self.need_flush = true;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(to_io(err))),
                Poll::Pending => {
                    self.pending_write = Some(bytes);
                    return Poll::Pending;
                }
            }
        }

        match Pin::new(&mut self.inner).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(to_io(err))),
            Poll::Pending => {
                self.pending_write = Some(Bytes::copy_from_slice(buf));
                return Poll::Pending;
            }
        }

        if let Err(err) =
            Pin::new(&mut self.inner).start_send(Message::Binary(Bytes::copy_from_slice(buf)))
        {
            return Poll::Ready(Err(to_io(err)));
        }
        self.need_flush = true;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        if let Some(bytes) = self.pending_write.take() {
            match Pin::new(&mut self.inner).poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    if let Err(err) = Pin::new(&mut self.inner).start_send(Message::Binary(bytes)) {
                        return Poll::Ready(Err(to_io(err)));
                    }
                    self.need_flush = true;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(to_io(err))),
                Poll::Pending => {
                    self.pending_write = Some(bytes);
                    return Poll::Pending;
                }
            }
        }

        if !self.need_flush {
            return Poll::Ready(Ok(()));
        }

        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.need_flush = false;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(to_io(err))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }

        if !self.closing {
            match Pin::new(&mut self.inner).poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    self.closing = true;
                    if let Err(err) = Pin::new(&mut self.inner).start_send(Message::Close(None)) {
                        return Poll::Ready(Err(to_io(err)));
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(to_io(err))),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_close(cx).map_err(to_io)
    }
}

fn to_io(err: WsError) -> io::Error {
    io::Error::other(err)
}

pub fn websocket_config_from_env() -> WebSocketConfig {
    let size = crate::env::chisel_env_int("WS_BUFF_SIZE", 0);
    if size == 0 {
        return WebSocketConfig::default();
    }
    WebSocketConfig::default()
        .read_buffer_size(size)
        .write_buffer_size(size)
}
