//! Network resource policy scoped to one thread or future, never to the process.
//!
//! A scope follows the future across executor threads. Spawned threads/tasks must be
//! scoped explicitly; unrelated concurrent callers retain their own defaults.
use std::{
    cell::{Cell, RefCell, UnsafeCell},
    cmp::Reverse,
    collections::{BinaryHeap, VecDeque},
    fmt,
    future::{Future, IntoFuture},
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use parking_lot::{Condvar, Mutex};

use super::http_client;

#[derive(Debug)]
struct AsyncWaiter {
    id: u64,
    waker: Waker,
    notified: bool,
}

#[derive(Debug)]
struct SemaphoreState {
    available: usize,
    next_waiter_id: u64,
    async_waiters: VecDeque<AsyncWaiter>,
}

/// Lightweight synchronous counting semaphore with cancel-safe async acquisition.
#[doc(hidden)]
#[derive(Debug)]
pub struct SyncSemaphore {
    state: Mutex<SemaphoreState>,
    condvar: Condvar,
}

#[doc(hidden)]
pub struct SyncSemaphorePermit<'a> {
    sem: &'a SyncSemaphore,
}

impl Drop for SyncSemaphorePermit<'_> {
    fn drop(&mut self) {
        self.sem.release();
    }
}

#[doc(hidden)]
#[derive(Debug)]
pub struct OwnedSyncSemaphorePermit {
    sem: Arc<SyncSemaphore>,
}

impl Drop for OwnedSyncSemaphorePermit {
    fn drop(&mut self) {
        self.sem.release();
    }
}

#[doc(hidden)]
pub struct AsyncAcquireFuture<'a> {
    sem: &'a SyncSemaphore,
    waiter_id: Option<u64>,
}

impl<'a> Future for AsyncAcquireFuture<'a> {
    type Output = SyncSemaphorePermit<'a>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.sem.poll_acquire(&mut self.waiter_id, cx) {
            Poll::Ready(SyncSemaphorePermit { sem: self.sem })
        } else {
            Poll::Pending
        }
    }
}

impl Drop for AsyncAcquireFuture<'_> {
    fn drop(&mut self) {
        self.sem.cancel_waiter(&mut self.waiter_id);
    }
}

#[doc(hidden)]
pub struct OwnedAsyncAcquireFuture {
    sem: Arc<SyncSemaphore>,
    waiter_id: Option<u64>,
}

impl Future for OwnedAsyncAcquireFuture {
    type Output = OwnedSyncSemaphorePermit;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.sem.poll_acquire(&mut this.waiter_id, cx) {
            Poll::Ready(OwnedSyncSemaphorePermit { sem: Arc::clone(&this.sem) })
        } else {
            Poll::Pending
        }
    }
}

impl Drop for OwnedAsyncAcquireFuture {
    fn drop(&mut self) {
        self.sem.cancel_waiter(&mut self.waiter_id);
    }
}

impl SyncSemaphore {
    pub const MAX_PERMITS: usize = usize::MAX >> 3;

    pub const fn new(permits: usize) -> Self {
        Self {
            state: Mutex::new(SemaphoreState {
                available: permits,
                next_waiter_id: 0,
                async_waiters: VecDeque::new(),
            }),
            condvar: Condvar::new(),
        }
    }

    pub fn available_permits(&self) -> usize {
        self.state.lock().available
    }

    #[inline(never)]
    fn poll_acquire(&self, waiter_id: &mut Option<u64>, cx: &mut Context<'_>) -> bool {
        let mut state = self.state.lock();
        if state.available > 0 {
            state.available -= 1;
            if let Some(id) = waiter_id.take() {
                state.async_waiters.retain(|w| w.id != id);
            }
            return true;
        }
        if let Some(id) = *waiter_id {
            if let Some(existing) = state.async_waiters.iter_mut().find(|w| w.id == id) {
                existing.waker.clone_from(cx.waker());
                existing.notified = false;
                return false;
            }
            state.async_waiters.push_back(AsyncWaiter {
                id,
                waker: cx.waker().clone(),
                notified: false,
            });
        } else {
            state.next_waiter_id = state.next_waiter_id.wrapping_add(1);
            let id = state.next_waiter_id;
            *waiter_id = Some(id);
            state.async_waiters.push_back(AsyncWaiter {
                id,
                waker: cx.waker().clone(),
                notified: false,
            });
        }
        false
    }

    #[inline(never)]
    fn cancel_waiter(&self, waiter_id: &mut Option<u64>) {
        let Some(id) = waiter_id.take() else {
            return;
        };
        let next_waker = {
            let mut state = self.state.lock();
            let mut was_notified = false;
            if let Some(pos) = state.async_waiters.iter().position(|w| w.id == id) {
                was_notified = state.async_waiters.remove(pos).is_some_and(|w| w.notified);
            }
            if was_notified && state.available > 0 {
                self.condvar.notify_one();
                state.async_waiters.iter_mut().find(|w| !w.notified).map(|w| {
                    w.notified = true;
                    w.waker.clone()
                })
            } else {
                None
            }
        };
        if let Some(waker) = next_waker {
            waker.wake();
        }
    }

    fn release(&self) {
        let waker = {
            let mut state = self.state.lock();
            state.available += 1;
            self.condvar.notify_one();
            state.async_waiters.iter_mut().find(|w| !w.notified).map(|w| {
                w.notified = true;
                w.waker.clone()
            })
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    #[inline(never)]
    fn acquire_raw(&self, deadline: Option<Instant>) -> bool {
        let mut state = self.state.lock();
        while state.available == 0 {
            match deadline {
                Some(dl) => {
                    if self.condvar.wait_until(&mut state, dl).timed_out() {
                        return false;
                    }
                }
                None => self.condvar.wait(&mut state),
            }
        }
        state.available -= 1;
        true
    }

    fn try_acquire_raw(&self) -> bool {
        let mut state = self.state.lock();
        if state.available == 0 {
            return false;
        }
        state.available -= 1;
        true
    }

    pub fn try_acquire(&self) -> Option<SyncSemaphorePermit<'_>> {
        self.try_acquire_raw().then(|| SyncSemaphorePermit { sem: self })
    }

    pub fn try_acquire_owned(self: &Arc<Self>) -> Option<OwnedSyncSemaphorePermit> {
        self.try_acquire_raw().then(|| OwnedSyncSemaphorePermit { sem: Arc::clone(self) })
    }

    pub fn acquire(&self) -> SyncSemaphorePermit<'_> {
        self.acquire_raw(None);
        SyncSemaphorePermit { sem: self }
    }

    pub fn acquire_owned(self: &Arc<Self>) -> OwnedSyncSemaphorePermit {
        self.acquire_raw(None);
        OwnedSyncSemaphorePermit { sem: Arc::clone(self) }
    }

    pub fn acquire_until(&self, deadline: Instant) -> Option<SyncSemaphorePermit<'_>> {
        self.acquire_raw(Some(deadline)).then(|| SyncSemaphorePermit { sem: self })
    }

    pub fn acquire_static_until(
        &'static self,
        deadline: Instant,
    ) -> Option<SyncSemaphorePermit<'static>> {
        self.acquire_until(deadline)
    }

    pub fn try_acquire_owned_until(
        self: &Arc<Self>,
        deadline: Instant,
    ) -> Option<OwnedSyncSemaphorePermit> {
        self.acquire_raw(Some(deadline)).then(|| OwnedSyncSemaphorePermit { sem: Arc::clone(self) })
    }

    pub fn acquire_async(&self) -> AsyncAcquireFuture<'_> {
        AsyncAcquireFuture { sem: self, waiter_id: None }
    }

    pub fn acquire_owned_async(self: &Arc<Self>) -> OwnedAsyncAcquireFuture {
        OwnedAsyncAcquireFuture { sem: Arc::clone(self), waiter_id: None }
    }

    pub fn acquire_static_async(&'static self) -> AsyncAcquireFuture<'static> {
        self.acquire_async()
    }

    #[cfg(test)]
    pub(crate) async fn acquire_static_until_async(
        &'static self,
        deadline: Instant,
    ) -> Option<SyncSemaphorePermit<'static>> {
        if let Some(permit) = self.try_acquire() {
            return Some(permit);
        }
        let remaining = deadline.checked_duration_since(Instant::now())?;
        TimeoutFuture { future: self.acquire_async(), duration: remaining, timer: None }.await.ok()
    }
}

/// Cancel-safe async mutex built on [`SyncSemaphore`] with zero async-runtime dependency.
#[doc(hidden)]
pub struct AsyncMutex<T> {
    sem: SyncSemaphore,
    value: UnsafeCell<T>,
}

// SAFETY: Exclusive access to `T` is enforced by the 1-permit semaphore.
unsafe impl<T: Send> Send for AsyncMutex<T> {}
unsafe impl<T: Send> Sync for AsyncMutex<T> {}

impl<T: Default> Default for AsyncMutex<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

#[doc(hidden)]
pub struct AsyncMutexGuard<'a, T> {
    mutex: &'a AsyncMutex<T>,
    _permit: SyncSemaphorePermit<'a>,
}

// SAFETY: Guard holds the exclusive semaphore permit for `mutex`.
unsafe impl<T: Send> Send for AsyncMutexGuard<'_, T> {}
unsafe impl<T: Sync> Sync for AsyncMutexGuard<'_, T> {}

impl<T> Deref for AsyncMutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        // SAFETY: Holding `_permit` guarantees exclusive access to `value`.
        unsafe { &*self.mutex.value.get() }
    }
}

impl<T> DerefMut for AsyncMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Holding `_permit` guarantees exclusive access to `value`.
        unsafe { &mut *self.mutex.value.get() }
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for AsyncMutex<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.try_lock() {
            Some(guard) => f.debug_struct("AsyncMutex").field("data", &*guard).finish(),
            None => f.debug_struct("AsyncMutex").field("data", &"<locked>").finish(),
        }
    }
}

impl<T> AsyncMutex<T> {
    pub const fn new(value: T) -> Self {
        Self { sem: SyncSemaphore::new(1), value: UnsafeCell::new(value) }
    }

    pub fn try_lock(&self) -> Option<AsyncMutexGuard<'_, T>> {
        self.sem.try_acquire().map(|permit| AsyncMutexGuard { mutex: self, _permit: permit })
    }

    pub async fn lock(&self) -> AsyncMutexGuard<'_, T> {
        let permit = self.sem.acquire_async().await;
        AsyncMutexGuard { mutex: self, _permit: permit }
    }
}

/// Async sleep helper backed by the shared single-thread timer driver.
#[doc(hidden)]
pub async fn sleep(duration: Duration) {
    if duration.is_zero() {
        return;
    }
    SleepFuture { duration, timer: None }.await;
}

/// Run a `Future` to completion on the current thread using `std::thread::park`.
#[doc(hidden)]
pub fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWaker(std::thread::Thread);
    impl std::task::Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => std::thread::park(),
        }
    }
}

/// Drive an iterator of futures with at most `limit` concurrently in flight,
/// invoking `on_complete` as each future resolves (unordered).
#[doc(hidden)]
pub async fn run_bounded_unordered<'a, I, F, Fut, T>(
    mut iter: I,
    limit: usize,
    mut make_future: F,
    mut on_complete: impl FnMut(T),
) where
    I: Iterator,
    F: FnMut(I::Item) -> Fut,
    Fut: Future<Output = T> + 'a,
{
    let limit = limit.max(1);
    let mut in_flight: Vec<Pin<Box<Fut>>> = Vec::with_capacity(limit.min(64));
    loop {
        while in_flight.len() < limit {
            match iter.next() {
                Some(item) => in_flight.push(Box::pin(make_future(item))),
                None => break,
            }
        }
        if in_flight.is_empty() {
            break;
        }
        let completed = std::future::poll_fn(|cx| {
            let mut done = Vec::new();
            let mut i = 0;
            while i < in_flight.len() {
                match in_flight[i].as_mut().poll(cx) {
                    Poll::Ready(val) => {
                        in_flight.swap_remove(i);
                        done.push(val);
                    }
                    Poll::Pending => i += 1,
                }
            }
            if done.is_empty() { Poll::Pending } else { Poll::Ready(done) }
        })
        .await;
        for val in completed {
            on_complete(val);
        }
    }
}

/// Drive an iterator of futures with at most `limit` concurrently in flight,
/// invoking `on_complete` in input order as the head future resolves.
/// Returning `Err(e)` from `on_complete` stops immediately and returns `Err(e)`.
#[doc(hidden)]
pub async fn try_run_bounded_ordered<'a, I, F, Fut, T, E>(
    mut iter: I,
    limit: usize,
    mut make_future: F,
    mut on_complete: impl FnMut(T) -> Result<(), E>,
) -> Result<(), E>
where
    I: Iterator,
    F: FnMut(I::Item) -> Fut,
    Fut: Future<Output = T> + 'a,
{
    let limit = limit.max(1);
    type Slot<Fut, T> = (Option<Pin<Box<Fut>>>, Option<T>);
    let mut in_flight: std::collections::VecDeque<Slot<Fut, T>> =
        std::collections::VecDeque::with_capacity(limit.min(64));
    loop {
        while in_flight.len() < limit {
            match iter.next() {
                Some(item) => in_flight.push_back((Some(Box::pin(make_future(item))), None)),
                None => break,
            }
        }
        if in_flight.is_empty() {
            return Ok(());
        }
        let front_val = std::future::poll_fn(|cx| {
            for (fut_slot, out_slot) in &mut in_flight {
                if let Some(fut) = fut_slot.as_mut()
                    && let Poll::Ready(val) = fut.as_mut().poll(cx)
                {
                    *fut_slot = None;
                    *out_slot = Some(val);
                }
            }
            if in_flight.front().is_some_and(|(_, out)| out.is_some()) {
                Poll::Ready(in_flight.pop_front().and_then(|(_, out)| out).unwrap())
            } else {
                Poll::Pending
            }
        })
        .await;
        on_complete(front_val)?;
    }
}

/// Drive all futures concurrently and return their results in input order.
#[doc(hidden)]
pub async fn join_all<I, Fut>(futures: I) -> Vec<Fut::Output>
where
    I: IntoIterator<Item = Fut>,
    Fut: Future,
{
    type Slot<Fut> = (Option<Pin<Box<Fut>>>, Option<<Fut as Future>::Output>);
    let mut slots: Vec<Slot<Fut>> =
        futures.into_iter().map(|f| (Some(Box::pin(f)), None)).collect();
    if slots.is_empty() {
        return Vec::new();
    }
    let mut remaining = slots.len();
    std::future::poll_fn(|cx| {
        for (fut_slot, out_slot) in &mut slots {
            if let Some(fut) = fut_slot.as_mut()
                && let Poll::Ready(val) = fut.as_mut().poll(cx)
            {
                *fut_slot = None;
                *out_slot = Some(val);
                remaining -= 1;
            }
        }
        if remaining == 0 { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
    slots.into_iter().map(|(_, out)| out.expect("all futures completed")).collect()
}

/// Poll two futures concurrently until both complete.
#[doc(hidden)]
pub async fn join2<F1: Future, F2: Future>(f1: F1, f2: F2) -> (F1::Output, F2::Output) {
    let mut f1 = std::pin::pin!(f1);
    let mut f2 = std::pin::pin!(f2);
    let mut o1 = None;
    let mut o2 = None;
    std::future::poll_fn(|cx| {
        if o1.is_none()
            && let Poll::Ready(v) = f1.as_mut().poll(cx)
        {
            o1 = Some(v);
        }
        if o2.is_none()
            && let Poll::Ready(v) = f2.as_mut().poll(cx)
        {
            o2 = Some(v);
        }
        if o1.is_some() && o2.is_some() {
            Poll::Ready((o1.take().unwrap(), o2.take().unwrap()))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Poll three futures concurrently until all three complete.
#[doc(hidden)]
pub async fn join3<F1: Future, F2: Future, F3: Future>(
    f1: F1,
    f2: F2,
    f3: F3,
) -> (F1::Output, F2::Output, F3::Output) {
    let mut f1 = std::pin::pin!(f1);
    let mut f2 = std::pin::pin!(f2);
    let mut f3 = std::pin::pin!(f3);
    let mut o1 = None;
    let mut o2 = None;
    let mut o3 = None;
    std::future::poll_fn(|cx| {
        if o1.is_none()
            && let Poll::Ready(v) = f1.as_mut().poll(cx)
        {
            o1 = Some(v);
        }
        if o2.is_none()
            && let Poll::Ready(v) = f2.as_mut().poll(cx)
        {
            o2 = Some(v);
        }
        if o3.is_none()
            && let Poll::Ready(v) = f3.as_mut().poll(cx)
        {
            o3 = Some(v);
        }
        if o1.is_some() && o2.is_some() && o3.is_some() {
            Poll::Ready((o1.take().unwrap(), o2.take().unwrap(), o3.take().unwrap()))
        } else {
            Poll::Pending
        }
    })
    .await
}

thread_local! {
    static POLICY: Cell<NetworkLimits> = const {
        Cell::new(NetworkLimits {
            no_timeouts: false,
            unlimited_response: false,
            unlimited_results: false,
        })
    };
    // A synchronous worker can outlive its caller's wait. Retain the caller's
    // absolute deadline so subsequent requests cannot start with a fresh budget.
    static WORKER_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

pub(super) fn bounded_deadline(deadline: Option<Instant>) -> Option<Instant> {
    match (WORKER_DEADLINE.get(), deadline) {
        (Some(outer), Some(inner)) => Some(outer.min(inner)),
        (outer, inner) => outer.or(inner),
    }
}

/// Install the inherited operation budget on a fresh, single-use thread.
pub(super) fn set_worker_deadline(deadline: Option<Instant>) {
    WORKER_DEADLINE.set(deadline);
}

/// Error returned when [`timeout`] expires before the inner future completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elapsed(());

impl fmt::Display for Elapsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("deadline has elapsed")
    }
}

impl std::error::Error for Elapsed {}

#[derive(Clone, Copy, Debug, Default)]
pub struct NetworkLimits {
    pub no_timeouts: bool,
    pub unlimited_response: bool,
    pub unlimited_results: bool,
}

struct PolicyGuard {
    previous: NetworkLimits,
}

impl Drop for PolicyGuard {
    fn drop(&mut self) {
        POLICY.with(|cell| cell.set(self.previous));
    }
}

#[inline(never)]
fn with_policy_erased(policy: NetworkLimits, work: &mut dyn FnMut()) {
    let previous = POLICY.with(|cell| cell.replace(policy));
    let _guard = PolicyGuard { previous };
    work();
}

impl NetworkLimits {
    pub fn current() -> Self {
        POLICY.with(Cell::get)
    }

    pub async fn scope<F: Future>(self, future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| {
            let mut out = Poll::Pending;
            with_policy_erased(self, &mut || {
                out = future.as_mut().poll(cx);
            });
            out
        })
        .await
    }

    pub fn sync_scope<T>(self, work: impl FnOnce() -> T) -> T {
        let mut work = Some(work);
        let mut out = None;
        with_policy_erased(self, &mut || {
            if let Some(f) = work.take() {
                out = Some(f());
            }
        });
        out.expect("sync_scope closure always runs")
    }
}

/// Return `Some(duration)` when a finite timeout should be enforced under the
/// current [`NetworkLimits`], or `None` when timeouts are disabled.
pub fn effective_timeout(duration: Duration) -> Option<Duration> {
    if duration.is_zero() || NetworkLimits::current().no_timeouts { None } else { Some(duration) }
}

struct TimerState {
    expired: AtomicBool,
    cancelled: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

struct TimerEntry {
    deadline: Instant,
    seq: u64,
    state: Arc<TimerState>,
}

impl PartialEq for TimerEntry {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline && self.seq == other.seq
    }
}
impl Eq for TimerEntry {}
impl PartialOrd for TimerEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for TimerEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deadline.cmp(&other.deadline).then_with(|| self.seq.cmp(&other.seq))
    }
}

struct TimerDriver {
    queue: Mutex<BinaryHeap<Reverse<TimerEntry>>>,
    condvar: Condvar,
    next_seq: AtomicU64,
}

impl TimerDriver {
    fn global() -> &'static Self {
        static DRIVER: LazyLock<TimerDriver> = LazyLock::new(|| {
            let driver = TimerDriver {
                queue: Mutex::new(BinaryHeap::new()),
                condvar: Condvar::new(),
                next_seq: AtomicU64::new(0),
            };
            let _ = std::thread::Builder::new().name("kf-timer".into()).spawn(|| {
                let driver = TimerDriver::global();
                let mut queue = driver.queue.lock();
                loop {
                    while let Some(Reverse(head)) = queue.peek() {
                        if head.state.cancelled.load(Ordering::Acquire) {
                            queue.pop();
                            continue;
                        }
                        let now = Instant::now();
                        if head.deadline <= now {
                            let Reverse(entry) = queue.pop().unwrap();
                            entry.state.expired.store(true, Ordering::Release);
                            let waker = entry.state.waker.lock().take();
                            drop(queue);
                            if let Some(waker) = waker {
                                waker.wake();
                            }
                            queue = driver.queue.lock();
                        } else {
                            let deadline = head.deadline;
                            driver.condvar.wait_until(&mut queue, deadline);
                            break;
                        }
                    }
                    if queue.is_empty() {
                        driver.condvar.wait(&mut queue);
                    }
                }
            });
            driver
        });
        &DRIVER
    }

    fn schedule(&self, duration: Duration, waker: Waker) -> Arc<TimerState> {
        let state = Arc::new(TimerState {
            expired: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            waker: Mutex::new(Some(waker)),
        });
        let deadline = Instant::now() + duration;
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let mut queue = self.queue.lock();
        let notify = queue.peek().is_none_or(|Reverse(head)| deadline < head.deadline);
        queue.push(Reverse(TimerEntry { deadline, seq, state: Arc::clone(&state) }));
        if notify {
            self.condvar.notify_one();
        }
        state
    }
}

#[inline(never)]
fn poll_timer(
    timer: &mut Option<Arc<TimerState>>,
    duration: Duration,
    cx: &mut Context<'_>,
) -> bool {
    if let Some(state) = timer {
        if state.expired.load(Ordering::Acquire) {
            return true;
        }
        *state.waker.lock() = Some(cx.waker().clone());
        state.expired.load(Ordering::Acquire)
    } else {
        *timer = Some(TimerDriver::global().schedule(duration, cx.waker().clone()));
        false
    }
}

#[inline(never)]
fn cancel_timer(timer: &mut Option<Arc<TimerState>>) {
    if let Some(state) = timer.take() {
        state.cancelled.store(true, Ordering::Release);
        state.waker.lock().take();
    }
}

struct SleepFuture {
    duration: Duration,
    timer: Option<Arc<TimerState>>,
}

impl Future for SleepFuture {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let duration = self.duration;
        if poll_timer(&mut self.timer, duration, cx) { Poll::Ready(()) } else { Poll::Pending }
    }
}

impl Drop for SleepFuture {
    fn drop(&mut self) {
        cancel_timer(&mut self.timer);
    }
}

struct TimeoutFuture<F> {
    future: F,
    duration: Duration,
    timer: Option<Arc<TimerState>>,
}

impl<F: Future> Future for TimeoutFuture<F> {
    type Output = Result<F::Output, Elapsed>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `future` is structurally pinned; `duration` and `timer` are `Unpin`.
        let this = unsafe { self.get_unchecked_mut() };
        let inner = unsafe { Pin::new_unchecked(&mut this.future) };
        if let Poll::Ready(val) = inner.poll(cx) {
            return Poll::Ready(Ok(val));
        }
        if poll_timer(&mut this.timer, this.duration, cx) {
            Poll::Ready(Err(Elapsed(())))
        } else {
            Poll::Pending
        }
    }
}

impl<F> Drop for TimeoutFuture<F> {
    fn drop(&mut self) {
        cancel_timer(&mut self.timer);
    }
}

pub async fn timeout<F: IntoFuture>(duration: Duration, work: F) -> Result<F::Output, Elapsed> {
    if duration.is_zero() || NetworkLimits::current().no_timeouts {
        Ok(work.await)
    } else {
        TimeoutFuture { future: work.into_future(), duration, timer: None }.await
    }
}

/// Run synchronous work with a deadline, honoring `NetworkLimits::current().no_timeouts`.
#[doc(hidden)]
pub fn timeout_sync<T: Send + 'static>(
    duration: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Elapsed> {
    if duration.is_zero() || NetworkLimits::current().no_timeouts {
        return Ok(work());
    }
    let deadline = Instant::now() + duration;
    run_with_timeout_and_cancel(Some(deadline), None, work).map_err(|_| Elapsed(()))
}

#[inline(never)]
fn join2_sync_erased(f1: &mut dyn FnMut(), f2: &mut (dyn FnMut() + Send)) {
    let policy = NetworkLimits::current();
    let deadline = WORKER_DEADLINE.get();
    std::thread::scope(|s| {
        let h2 = s.spawn(move || {
            set_worker_deadline(deadline);
            policy.sync_scope(f2);
        });
        f1();
        if let Err(p) = h2.join() {
            std::panic::resume_unwind(p);
        }
    });
}

#[inline(never)]
fn join3_sync_erased(
    f1: &mut dyn FnMut(),
    f2: &mut (dyn FnMut() + Send),
    f3: &mut (dyn FnMut() + Send),
) {
    let policy = NetworkLimits::current();
    let deadline = WORKER_DEADLINE.get();
    std::thread::scope(|s| {
        let h2 = s.spawn(move || {
            set_worker_deadline(deadline);
            policy.sync_scope(f2);
        });
        let h3 = s.spawn(move || {
            set_worker_deadline(deadline);
            policy.sync_scope(f3);
        });
        f1();
        if let Err(p) = h2.join() {
            std::panic::resume_unwind(p);
        }
        if let Err(p) = h3.join() {
            std::panic::resume_unwind(p);
        }
    });
}

/// Run two synchronous closures concurrently, propagating `NetworkLimits::current()`.
#[doc(hidden)]
pub fn join2_sync<T1: Send, T2: Send>(
    f1: impl FnOnce() -> T1 + Send,
    f2: impl FnOnce() -> T2 + Send,
) -> (T1, T2) {
    let mut f1 = Some(f1);
    let mut f2 = Some(f2);
    let mut o1 = None;
    let mut o2 = None;
    join2_sync_erased(
        &mut || {
            if let Some(f) = f1.take() {
                o1 = Some(f());
            }
        },
        &mut || {
            if let Some(f) = f2.take() {
                o2 = Some(f());
            }
        },
    );
    (o1.expect("join2_sync f1 ran"), o2.expect("join2_sync f2 ran"))
}

/// Run three synchronous closures concurrently, propagating `NetworkLimits::current()`.
#[doc(hidden)]
pub fn join3_sync<T1: Send, T2: Send, T3: Send>(
    f1: impl FnOnce() -> T1 + Send,
    f2: impl FnOnce() -> T2 + Send,
    f3: impl FnOnce() -> T3 + Send,
) -> (T1, T2, T3) {
    let mut f1 = Some(f1);
    let mut f2 = Some(f2);
    let mut f3 = Some(f3);
    let mut o1 = None;
    let mut o2 = None;
    let mut o3 = None;
    join3_sync_erased(
        &mut || {
            if let Some(f) = f1.take() {
                o1 = Some(f());
            }
        },
        &mut || {
            if let Some(f) = f2.take() {
                o2 = Some(f());
            }
        },
        &mut || {
            if let Some(f) = f3.take() {
                o3 = Some(f());
            }
        },
    );
    (o1.expect("join3_sync f1 ran"), o2.expect("join3_sync f2 ran"), o3.expect("join3_sync f3 ran"))
}

#[inline(never)]
fn run_bounded_sync_erased(
    workers: usize,
    ordered: bool,
    step: &(dyn Fn(usize) -> Option<usize> + Sync),
    deliver: &mut dyn FnMut(usize) -> bool,
) {
    struct PoolState {
        free: Vec<usize>,
        ready_unordered: VecDeque<usize>,
        ready_ordered: std::collections::BTreeMap<usize, usize>,
        next_expected: usize,
        active_workers: usize,
        cancelled: bool,
    }

    struct WorkerDropGuard<'a> {
        state: &'a Mutex<PoolState>,
        cv_producer: &'a Condvar,
        cv_consumer: &'a Condvar,
        held_slot: Option<usize>,
    }

    impl Drop for WorkerDropGuard<'_> {
        fn drop(&mut self) {
            let mut state = self.state.lock();
            if let Some(slot) = self.held_slot.take() {
                state.free.push(slot);
            }
            state.active_workers = state.active_workers.saturating_sub(1);
            if std::thread::panicking() {
                state.cancelled = true;
                self.cv_producer.notify_all();
            }
            self.cv_consumer.notify_one();
        }
    }

    struct ConsumerDropGuard<'a> {
        state: &'a Mutex<PoolState>,
        cv_producer: &'a Condvar,
    }

    impl Drop for ConsumerDropGuard<'_> {
        fn drop(&mut self) {
            let mut state = self.state.lock();
            if !state.cancelled {
                state.cancelled = true;
                self.cv_producer.notify_all();
            }
        }
    }

    let cap = workers.saturating_mul(2).max(workers);
    let policy = NetworkLimits::current();
    let deadline = WORKER_DEADLINE.get();
    let state = Mutex::new(PoolState {
        free: (0..cap).collect(),
        ready_unordered: VecDeque::new(),
        ready_ordered: std::collections::BTreeMap::new(),
        next_expected: 0,
        active_workers: workers,
        cancelled: false,
    });
    let cv_producer = Condvar::new();
    let cv_consumer = Condvar::new();

    std::thread::scope(|s| {
        let _consumer_guard = ConsumerDropGuard { state: &state, cv_producer: &cv_producer };
        for _ in 0..workers {
            let state_ref = &state;
            let cv_prod = &cv_producer;
            let cv_cons = &cv_consumer;
            s.spawn(move || {
                set_worker_deadline(deadline);
                let mut guard = WorkerDropGuard {
                    state: state_ref,
                    cv_producer: cv_prod,
                    cv_consumer: cv_cons,
                    held_slot: None,
                };
                policy.sync_scope(|| {
                    loop {
                        let slot = {
                            let mut st = state_ref.lock();
                            while st.free.is_empty() && !st.cancelled {
                                cv_prod.wait(&mut st);
                            }
                            if st.cancelled {
                                break;
                            }
                            st.free.pop().unwrap()
                        };
                        guard.held_slot = Some(slot);
                        let Some(seq) = step(slot) else {
                            let mut st = state_ref.lock();
                            if let Some(slot) = guard.held_slot.take() {
                                st.free.push(slot);
                            }
                            cv_prod.notify_one();
                            break;
                        };
                        let mut st = state_ref.lock();
                        guard.held_slot = None;
                        if st.cancelled {
                            st.free.push(slot);
                            cv_prod.notify_all();
                            break;
                        }
                        if ordered {
                            st.ready_ordered.insert(seq, slot);
                        } else {
                            st.ready_unordered.push_back(slot);
                        }
                        cv_cons.notify_one();
                    }
                });
            });
        }

        loop {
            let slot = {
                let mut st = state.lock();
                loop {
                    let next = if ordered {
                        let expected = st.next_expected;
                        st.ready_ordered.remove(&expected).inspect(|_| {
                            st.next_expected += 1;
                        })
                    } else {
                        st.ready_unordered.pop_front()
                    };
                    if let Some(slot) = next {
                        break Some(slot);
                    }
                    if st.active_workers == 0 {
                        break None;
                    }
                    cv_consumer.wait(&mut st);
                }
            };
            let Some(slot) = slot else { break };
            let keep_going = deliver(slot);
            let mut st = state.lock();
            st.free.push(slot);
            if !keep_going {
                st.cancelled = true;
                cv_producer.notify_all();
                break;
            }
            cv_producer.notify_one();
        }
    });
}

/// Execute synchronous work over `iter` with at most `limit` concurrent worker threads,
/// invoking `on_complete` as each item finishes (unordered).
#[doc(hidden)]
pub fn run_bounded_unordered_sync<I, F, T>(
    iter: I,
    limit: usize,
    work: F,
    mut on_complete: impl FnMut(T),
) where
    I: Iterator + Send,
    I::Item: Send,
    F: Fn(I::Item) -> T + Sync,
    T: Send,
{
    let limit = limit.max(1);
    let workers = iter.size_hint().1.map_or(limit, |upper| upper.min(limit));
    if workers <= 1 {
        for item in iter {
            on_complete(work(item));
        }
        return;
    }
    let cap = workers.saturating_mul(2).max(workers);
    let slots: Vec<Mutex<Option<T>>> = (0..cap).map(|_| Mutex::new(None)).collect();
    let iter = Mutex::new(iter);
    run_bounded_sync_erased(
        workers,
        false,
        &|slot| {
            let item = { iter.lock().next() }?;
            *slots[slot].lock() = Some(work(item));
            Some(0)
        },
        &mut |slot| {
            if let Some(val) = slots[slot].lock().take() {
                on_complete(val);
            }
            true
        },
    );
}

/// Execute synchronous work over `iter` with at most `limit` concurrent worker threads,
/// invoking `on_complete` in input order. Returning `Err(e)` stops further work and returns `Err(e)`.
#[doc(hidden)]
pub fn try_run_bounded_ordered_sync<I, F, T, E>(
    iter: I,
    limit: usize,
    work: F,
    mut on_complete: impl FnMut(T) -> Result<(), E>,
) -> Result<(), E>
where
    I: Iterator + Send,
    I::Item: Send,
    F: Fn(I::Item) -> T + Sync,
    T: Send,
{
    let limit = limit.max(1);
    let workers = iter.size_hint().1.map_or(limit, |upper| upper.min(limit));
    if workers <= 1 {
        for item in iter {
            on_complete(work(item))?;
        }
        return Ok(());
    }
    let cap = workers.saturating_mul(2).max(workers);
    let slots: Vec<Mutex<Option<T>>> = (0..cap).map(|_| Mutex::new(None)).collect();
    let iter = Mutex::new(iter.enumerate());
    let mut first_err: Option<E> = None;
    run_bounded_sync_erased(
        workers,
        true,
        &|slot| {
            let (idx, item) = { iter.lock().next() }?;
            *slots[slot].lock() = Some(work(item));
            Some(idx)
        },
        &mut |slot| {
            if let Some(val) = slots[slot].lock().take()
                && let Err(err) = on_complete(val)
            {
                first_err = Some(err);
                return false;
            }
            true
        },
    );
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Map `items` in parallel with at most `limit` concurrent worker threads, preserving input order.
#[doc(hidden)]
pub fn map_bounded_sync<T: Send, R: Send>(
    items: Vec<T>,
    limit: usize,
    work: impl Fn(T) -> R + Sync,
) -> Vec<R> {
    if items.len() <= 1 || limit <= 1 {
        return items.into_iter().map(work).collect();
    }
    let workers = limit.min(items.len());
    let mut results = Vec::with_capacity(items.len());
    let _ = try_run_bounded_ordered_sync(items.into_iter(), workers, work, |r| -> Result<(), ()> {
        results.push(r);
        Ok(())
    });
    results
}

/// Cancellation/timeout abort cause for cancellable synchronous operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitAbort {
    TimedOut,
    Cancelled,
}

#[derive(Default)]
struct CancelState {
    cancelled: bool,
    next_id: u64,
    waiters: Vec<(u64, Box<dyn FnOnce() + Send>)>,
}

/// Cooperative cancellation signal shared between an async wrapper or
/// coordinator and its blocking synchronous worker thread(s).
#[doc(hidden)]
#[derive(Default)]
pub struct CancelSignal {
    ephemeral: bool,
    state: Mutex<CancelState>,
}

#[doc(hidden)]
pub struct CancelWaiterGuard<'a> {
    signal: &'a CancelSignal,
    id: u64,
}

impl Drop for CancelWaiterGuard<'_> {
    fn drop(&mut self) {
        self.signal.state.lock().waiters.retain(|(id, _)| *id != self.id);
    }
}

impl CancelSignal {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn new_ephemeral() -> Arc<Self> {
        Arc::new(Self { ephemeral: true, state: Mutex::default() })
    }

    /// Create a short-lived child signal that cancels when `parent` cancels
    /// without propagating local timeouts back to `parent`.
    pub(crate) fn child_of(parent: &Arc<Self>) -> (Arc<Self>, Option<CancelWaiterGuard<'_>>) {
        let child = Self::new_ephemeral();
        let child_for_parent = Arc::clone(&child);
        match parent.register_wakeup(move || child_for_parent.cancel()) {
            Some(guard) => (child, Some(guard)),
            None => {
                child.cancel();
                (child, None)
            }
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.state.lock().cancelled
    }

    /// Register a wakeup closure that acquires the waiter's own condition-variable
    /// mutex before calling `notify_all()`, eliminating lost-wakeup races.
    pub fn register_wakeup(
        &self,
        wake: impl FnOnce() + Send + 'static,
    ) -> Option<CancelWaiterGuard<'_>> {
        let mut state = self.state.lock();
        if state.cancelled {
            return None;
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        state.waiters.push((id, Box::new(wake)));
        Some(CancelWaiterGuard { signal: self, id })
    }

    /// Register a wakeup that stays active for the lifetime of an ephemeral
    /// per-attempt signal (returns `false` if already cancelled).
    pub(crate) fn register_attempt_wakeup(&self, wake: impl FnOnce() + Send + 'static) -> bool {
        let mut state = self.state.lock();
        if state.cancelled {
            return false;
        }
        if self.ephemeral {
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            state.waiters.push((id, Box::new(wake)));
        }
        true
    }

    pub fn cancel(&self) {
        let waiters = {
            let mut state = self.state.lock();
            state.cancelled = true;
            std::mem::take(&mut state.waiters)
        };
        for (_, wake) in waiters {
            wake();
        }
    }
}

thread_local! {
    static WORKER_CANCEL: RefCell<Option<Arc<CancelSignal>>> = const { RefCell::new(None) };
}

pub(crate) fn current_cancel_signal() -> Option<Arc<CancelSignal>> {
    WORKER_CANCEL.with(|cell| cell.borrow().clone())
}

#[doc(hidden)]
pub fn is_current_cancelled() -> bool {
    WORKER_CANCEL.with(|cell| cell.borrow().as_ref().is_some_and(|c| c.is_cancelled()))
}

#[doc(hidden)]
pub fn with_cancel_scope<R>(cancel: Option<Arc<CancelSignal>>, work: impl FnOnce() -> R) -> R {
    struct CancelScopeGuard(Option<Arc<CancelSignal>>);
    impl Drop for CancelScopeGuard {
        fn drop(&mut self) {
            WORKER_CANCEL.with(|cell| *cell.borrow_mut() = self.0.take());
        }
    }
    let previous = WORKER_CANCEL.with(|cell| cell.replace(cancel));
    let _guard = CancelScopeGuard(previous);
    work()
}

/// Sleep until `target` unless the active thread-local [`CancelSignal`] fires first.
/// Returns `true` if `target` was reached, or `false` if cancelled.
#[doc(hidden)]
pub fn sleep_until_cancellable(target: Instant) -> bool {
    let Some(signal) = current_cancel_signal() else {
        if let Some(rem) = target.checked_duration_since(Instant::now()) {
            std::thread::sleep(rem);
        }
        return true;
    };
    sleep_until_with_cancel(target, &signal)
}

pub(crate) fn sleep_until_with_cancel(target: Instant, signal: &Arc<CancelSignal>) -> bool {
    if signal.is_cancelled() {
        return false;
    }
    if Instant::now() >= target {
        return true;
    }
    let woken = Arc::new(Mutex::new(false));
    let cv = Arc::new(Condvar::new());
    let wake_flag = Arc::clone(&woken);
    let wake_cv = Arc::clone(&cv);
    let Some(_guard) = signal.register_wakeup(move || {
        let mut g = wake_flag.lock();
        *g = true;
        wake_cv.notify_all();
    }) else {
        return false;
    };
    let mut guard = woken.lock();
    while !*guard {
        if signal.is_cancelled() {
            return false;
        }
        if cv.wait_until(&mut guard, target).timed_out() {
            return !signal.is_cancelled();
        }
    }
    false
}

pub(crate) struct CancelOnDrop(pub(crate) Arc<CancelSignal>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[inline(never)]
fn run_with_timeout_and_cancel_erased(
    deadline: Option<Instant>,
    cancel: Option<&Arc<CancelSignal>>,
    join_on_cancel: bool,
    work: Box<dyn FnOnce() + Send>,
) -> Result<(), WaitAbort> {
    if cancel.is_some_and(|c| c.is_cancelled()) {
        return Err(WaitAbort::Cancelled);
    }
    let deadline = bounded_deadline(deadline);
    if deadline.is_some_and(|end| end <= Instant::now()) {
        return Err(WaitAbort::TimedOut);
    }
    let policy = NetworkLimits::current();
    let slot = Arc::new(Mutex::new(None::<std::thread::Result<()>>));
    let cv = Arc::new(Condvar::new());
    let _waiter = match cancel {
        Some(signal) => {
            let wake_slot = Arc::clone(&slot);
            let wake_cv = Arc::clone(&cv);
            match signal.register_wakeup(move || {
                let _guard = wake_slot.lock();
                wake_cv.notify_all();
            }) {
                Some(guard) => Some(guard),
                None => return Err(WaitAbort::Cancelled),
            }
        }
        None => None,
    };
    let worker_slot = Arc::clone(&slot);
    let worker_cv = Arc::clone(&cv);
    let worker_cancel = cancel.cloned();
    let handle = std::thread::spawn(move || {
        set_worker_deadline(deadline);
        let outcome = with_cancel_scope(worker_cancel, || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || policy.sync_scope(work)))
        });
        *worker_slot.lock() = Some(outcome);
        worker_cv.notify_all();
    });
    let mut guard = slot.lock();
    loop {
        if let Some(outcome) = guard.take() {
            drop(guard);
            drop(_waiter);
            let _ = handle.join();
            return match outcome {
                Ok(()) => Ok(()),
                Err(payload) => std::panic::resume_unwind(payload),
            };
        }
        if cancel.is_some_and(|c| c.is_cancelled()) {
            drop(guard);
            drop(_waiter);
            if join_on_cancel {
                let _ = handle.join();
            }
            return Err(WaitAbort::Cancelled);
        }
        match deadline {
            Some(deadline) => {
                if cv.wait_until(&mut guard, deadline).timed_out() {
                    if let Some(outcome) = guard.take() {
                        drop(guard);
                        drop(_waiter);
                        let _ = handle.join();
                        return match outcome {
                            Ok(()) => Ok(()),
                            Err(payload) => std::panic::resume_unwind(payload),
                        };
                    }
                    if cancel.is_some_and(|c| c.is_cancelled()) {
                        drop(guard);
                        drop(_waiter);
                        if join_on_cancel {
                            let _ = handle.join();
                        }
                        return Err(WaitAbort::Cancelled);
                    }
                    return Err(WaitAbort::TimedOut);
                }
            }
            None => cv.wait(&mut guard),
        }
    }
}

/// Run synchronous `work` bounded by an optional deadline and optional cancellation signal.
/// Propagates [`NetworkLimits::current()`] and panics to the caller.
pub(crate) fn run_with_timeout_and_cancel<T: Send + 'static>(
    deadline: Option<Instant>,
    cancel: Option<&Arc<CancelSignal>>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, WaitAbort> {
    run_with_timeout_and_cancel_ext(deadline, cancel, false, work)
}

pub(crate) fn run_with_timeout_and_cancel_ext<T: Send + 'static>(
    deadline: Option<Instant>,
    cancel: Option<&Arc<CancelSignal>>,
    join_on_cancel: bool,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, WaitAbort> {
    if deadline.is_none() && cancel.is_none() {
        return Ok(work());
    }
    let result_slot = Arc::new(Mutex::new(None::<T>));
    let worker_slot = Arc::clone(&result_slot);
    run_with_timeout_and_cancel_erased(
        deadline,
        cancel,
        join_on_cancel,
        Box::new(move || {
            let value = work();
            *worker_slot.lock() = Some(value);
        }),
    )?;
    let value = result_slot.lock().take().expect("timeout/cancel worker populated result");
    Ok(value)
}

/// Apply a timeout only when the enclosing operation has a finite budget.
pub trait ResourceTimeout: Sized {
    fn resource_timeout(self, duration: Duration) -> Self;
}
impl ResourceTimeout for http_client::ClientBuilder {
    fn resource_timeout(self, duration: Duration) -> Self {
        if duration.is_zero() || NetworkLimits::current().no_timeouts {
            self
        } else {
            self.timeout(duration)
        }
    }
}
impl ResourceTimeout for http_client::RequestBuilder {
    fn resource_timeout(self, duration: Duration) -> Self {
        if duration.is_zero() || NetworkLimits::current().no_timeouts {
            self
        } else {
            self.timeout(duration)
        }
    }
}

/// Apply a connection timeout only when the enclosing operation has a finite budget.
pub trait ResourceConnectTimeout: Sized {
    fn resource_connect_timeout(self, duration: Duration) -> Self;
}
impl ResourceConnectTimeout for http_client::ClientBuilder {
    fn resource_connect_timeout(self, duration: Duration) -> Self {
        if duration.is_zero() || NetworkLimits::current().no_timeouts {
            self
        } else {
            self.connect_timeout(duration)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_workers_share_the_tightest_deadline_without_affecting_the_caller() {
        let deadline = Instant::now() + Duration::from_secs(10);
        run_with_timeout_and_cancel(Some(deadline), None, move || {
            let budget = || bounded_deadline(None);
            let expected = Some(deadline);
            assert_eq!(join2_sync(budget, budget), (expected, expected));
            assert_eq!(join3_sync(budget, budget, budget), (expected, expected, expected));
            assert_eq!(map_bounded_sync(vec![0, 1], 2, |_| budget()), [expected; 2]);
            assert_eq!(block_on(http_client::spawn_blocking_future(budget)), expected);
            assert_eq!(timeout_sync(Duration::from_secs(30), budget).unwrap(), expected);
        })
        .unwrap();
        assert!(bounded_deadline(None).is_none());
    }

    #[test]
    fn sync_semaphore_failed_acquires_do_not_inflate_permits() {
        let sem = SyncSemaphore::new(1);
        let permit = sem.try_acquire().expect("initial permit");
        assert_eq!(sem.available_permits(), 0);
        assert!(sem.try_acquire().is_none());
        assert_eq!(sem.available_permits(), 0);
        assert!(sem.acquire_until(Instant::now() + Duration::from_millis(5)).is_none());
        assert_eq!(sem.available_permits(), 0);
        drop(permit);
        assert_eq!(sem.available_permits(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unlimited_client_waits_for_response_without_affecting_bounded_clients() {
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(|| async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                "complete"
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let work = |url: String| async move {
            http_client::spawn_blocking_future(move || {
                http_client::Client::builder()
                    .no_proxy()
                    .resource_connect_timeout(Duration::from_secs(1))
                    .resource_timeout(Duration::from_millis(5))
                    .build()
                    .unwrap()
                    .get(&url)
                    .send()
            })
            .await
        };
        let (unlimited, bounded) = tokio::join!(
            NetworkLimits { no_timeouts: true, ..Default::default() }.scope(work(url.clone())),
            work(url),
        );
        assert_eq!(unlimited.unwrap().text().unwrap(), "complete");
        assert!(bounded.unwrap_err().is_timeout());
        assert!(!NetworkLimits::current().no_timeouts);
        server.abort();
    }

    #[tokio::test]
    async fn unlimited_timeout_is_scoped_and_preserves_other_tasks() {
        let (release, receiver) = tokio::sync::oneshot::channel();
        let unlimited = NetworkLimits { no_timeouts: true, ..Default::default() }
            .scope(timeout(Duration::from_millis(1), async { receiver.await.unwrap() }));
        tokio::pin!(unlimited);
        // Start the scoped future while its work remains under our control.
        std::future::poll_fn(|context| {
            assert!(unlimited.as_mut().poll(context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        // Pending work cannot win a delayed timer poll, unlike two short sleeps
        // that may both be ready under coarse Windows timers or executor load.
        let bounded = tokio::time::timeout(
            Duration::from_secs(10),
            timeout(Duration::from_millis(1), std::future::pending::<()>()),
        )
        .await
        .expect("the unrelated future must retain its finite timeout");
        assert!(bounded.is_err());
        // Its nominal deadline has now passed, but the unlimited scope still
        // waits for the value instead of inheriting the other caller's budget.
        std::future::poll_fn(|context| {
            assert!(unlimited.as_mut().poll(context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        release.send(42).unwrap();
        assert_eq!(unlimited.await.unwrap(), 42);
        assert!(!NetworkLimits::current().no_timeouts);
    }

    #[test]
    fn run_bounded_sync_unwinds_cleanly_when_consumer_panics() {
        let res = std::panic::catch_unwind(|| {
            run_bounded_unordered_sync(
                0..64usize,
                4,
                |n| n,
                |_| {
                    panic!("consumer panic");
                },
            );
        });
        assert!(res.is_err());
    }

    #[test]
    fn cancel_signal_wakes_waiting_worker_without_lost_wakeup() {
        let signal = CancelSignal::new();
        let bg = Arc::clone(&signal);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            bg.cancel();
        });
        let result = run_with_timeout_and_cancel(
            Some(Instant::now() + Duration::from_secs(5)),
            Some(&signal),
            || {
                std::thread::sleep(Duration::from_secs(2));
                7usize
            },
        );
        handle.join().unwrap();
        assert_eq!(result, Err(WaitAbort::Cancelled));
    }
}
