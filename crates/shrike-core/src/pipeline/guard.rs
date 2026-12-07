//! Panic isolation for engine calls.

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::task::{Context, Poll};

/// The marker returned when an engine call panicked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Panicked;

/// Runs `f`, turning a panic into [`Panicked`].
pub(crate) fn call<T>(f: impl FnOnce() -> T) -> Result<T, Panicked> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|_| Panicked)
}

/// A future that turns a panic while polling or dropping `F` into
/// [`Panicked`] (a panic while dropping is swallowed).
///
/// The engine's future is dropped after a panic and never polled again; the
/// pipeline also drops the engine's scratch state, which may be
/// half-written. An engine instance is immutable (spec 4.1 rule 1), so
/// nothing that outlives the transaction is left broken by asserting
/// unwind safety here.
///
/// Dropping is guarded too: when the deadline passes, the timer drops this
/// future, and with it the engine's future, whose locals may panic in
/// `Drop`.
pub(crate) struct CatchUnwind<F>(Option<F>);

impl<F> CatchUnwind<F> {
    pub(crate) fn new(fut: F) -> Self {
        CatchUnwind(Some(fut))
    }

    /// Drops the inner future, swallowing a panic from its `Drop`.
    fn drop_inner(&mut self) {
        if let Some(fut) = self.0.take() {
            let _ = call(move || drop(fut));
        }
    }
}

impl<F: Future + Unpin> Future for CatchUnwind<F> {
    type Output = Result<F::Output, Panicked>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(inner) = self.0.as_mut() else {
            return Poll::Ready(Err(Panicked));
        };
        match call(|| Pin::new(inner).poll(cx)) {
            Ok(Poll::Ready(v)) => {
                self.drop_inner();
                Poll::Ready(Ok(v))
            }
            Ok(Poll::Pending) => Poll::Pending,
            Err(p) => {
                self.drop_inner();
                Poll::Ready(Err(p))
            }
        }
    }
}

impl<F> Drop for CatchUnwind<F> {
    fn drop(&mut self) {
        self.drop_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PanicOnDrop;

    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            panic!("panics in drop");
        }
    }

    #[test]
    fn drop_panics_are_swallowed() {
        let fut = Box::pin(async {
            let _guard = PanicOnDrop;
            std::future::pending::<()>().await;
        });
        let mut c = CatchUnwind::new(fut);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut c).poll(&mut cx).is_pending());
        drop(c);
    }

    #[test]
    fn polled_after_a_panic_is_an_error() {
        let fut = Box::pin(async { panic!("boom") });
        let mut c = CatchUnwind::new(fut);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert_eq!(
            Pin::new(&mut c).poll(&mut cx).map(|r| r.is_err()),
            Poll::Ready(true)
        );
        assert!(matches!(
            Pin::new(&mut c).poll(&mut cx),
            Poll::Ready(Err(Panicked))
        ));
    }
}
