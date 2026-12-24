//! A call that blocks on another thread must return before anything frees the object it runs
//! on, also when the test fails.

use std::thread;

struct UnblockOnPanic<R, F: FnMut() -> R>(F);

impl<R, F: FnMut() -> R> Drop for UnblockOnPanic<R, F> {
    fn drop(&mut self) {
        if thread::panicking() {
            (self.0)();
        }
    }
}

/// Runs `blocked` on its own thread while `body` runs on this one, and returns both results. The
/// thread is joined before this returns or unwinds. When the test panics, `unblock` runs first
/// (closing the endpoint ends a waiting accept), so the join does not wait out the call.
pub fn while_blocked<R, A: Send, B>(
    unblock: impl FnMut() -> R,
    blocked: impl FnOnce() -> A + Send,
    body: impl FnOnce() -> B,
) -> (A, B) {
    thread::scope(|scope| {
        let thread = scope.spawn(blocked);
        let _unblock = UnblockOnPanic(unblock);
        let done = body();
        (thread.join().expect("blocked call"), done)
    })
}
