use crate::grpc::default_reject;
use crate::{AuthError, Clock};
use bytes::Bytes;
use http::HeaderMap;
use http_body::{Body as HttpBody, Frame};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::{sleep, Sleep};
use tonic::body::Body;
use tonic::Status;

/// Whether the layer ended this server stream because the caller's session
/// expired. In the request extensions of every server-streaming call: a handler
/// keeps a clone and reads it when its stream is dropped. It is set before the
/// closing trailers are handed out, or when the response is dropped after the
/// deadline; a caller that left earlier reads `false`.
#[derive(Clone, Debug, Default)]
pub struct SessionEnded(Arc<AtomicBool>);

impl SessionEnded {
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn set(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// A server-streaming response that ends, with an `UNAUTHENTICATED` status in
/// its trailers, once the caller's session certificate has expired.
///
/// The check runs whenever the stream is polled, and a timer fires it for a
/// stream that is idle at the deadline, so a quiet stream cannot outlive the
/// session. The clock is the layer's own, so a test moves it by hand.
pub(super) struct ExpiringBody {
    inner: Body,
    clock: Arc<dyn Clock>,
    not_after: i64,
    timer: Pin<Box<Sleep>>,
    done: bool,
    ended: SessionEnded,
}

impl ExpiringBody {
    pub(super) fn new(
        inner: Body,
        clock: Arc<dyn Clock>,
        not_after: i64,
        ended: SessionEnded,
    ) -> Self {
        let timer = Box::pin(sleep(until(&*clock, not_after)));
        Self {
            inner,
            clock,
            not_after,
            timer,
            done: false,
            ended,
        }
    }

    fn end(&mut self) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        self.done = true;
        self.ended.set();
        let mut trailers = HeaderMap::new();
        default_reject(AuthError::SessionExpired)
            .add_header(&mut trailers)
            .ok();
        Poll::Ready(Some(Ok(Frame::trailers(trailers))))
    }
}

/// The wait until `not_after`, at least a second, so a timer that fires a
/// little early re-arms instead of spinning.
fn until(clock: &dyn Clock, not_after: i64) -> Duration {
    Duration::from_secs((not_after - clock.now().seconds).max(1) as u64)
}

/// A body dropped after the deadline ended with the session, even if nothing polled
/// it there (a caller that stopped reading is not polled). This runs before the
/// inner body is dropped, so the handler's stream sees the marker.
impl Drop for ExpiringBody {
    fn drop(&mut self) {
        if !self.done && self.clock.now().seconds >= self.not_after {
            self.ended.set();
        }
    }
}

impl HttpBody for ExpiringBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        let this = &mut *self;
        if this.done {
            return Poll::Ready(None);
        }
        if this.clock.now().seconds >= this.not_after {
            return this.end();
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(None) => {
                this.done = true;
                return Poll::Ready(None);
            }
            Poll::Ready(frame) => {
                // Trailers are the end: nothing is added after them.
                this.done = matches!(&frame, Some(Ok(f)) if f.is_trailers());
                return Poll::Ready(frame);
            }
            Poll::Pending => {}
        }
        // The stream is idle: wait for the deadline.
        while this.timer.as_mut().poll(cx).is_ready() {
            if this.clock.now().seconds >= this.not_after {
                return this.end();
            }
            let next = until(&*this.clock, this.not_after);
            this.timer
                .as_mut()
                .reset(tokio::time::Instant::now() + next);
        }
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.inner.is_end_stream()
    }
}
