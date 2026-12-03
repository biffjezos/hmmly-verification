//! Test helpers shared by the unit tests.

use std::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};

/// The futures in this crate's tests never wait (in-memory stores), so one poll finishes them: no async runtime.
pub fn block_on<T>(fut: impl Future<Output = T>) -> T {
    match pin!(fut).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a test future must not wait"),
    }
}
