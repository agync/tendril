//! The queue of what a group pool hands to the application.
//!
//! Data that waits is checked again when it is handed out: the sender can have lost the right to
//! send since it was accepted. Control events are never checked and never dropped by a check.
//!
//! A check costs a lock of the pool state and a look at its files, so it is made only when the
//! [`Key`] of the last one has moved. A pool that is closed or gone cannot check, so it hands out no
//! data.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, watch};

use crate::error::RuntimeError;

const CAPACITY: usize = 1024;
/// Room that data leaves for control events.
const CONTROL_RESERVE: usize = 64;

/// How long a poll waits before it asks again for state that could not be read.
pub(crate) const RETRY: Duration = Duration::from_secs(1);

/// The change count of the state directory and that of the state a pool has in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Key {
    store: u64,
    view: u64,
}

/// Where the [`Key`] of a pool comes from.
#[derive(Debug, Clone)]
pub(crate) struct Changes {
    store: Arc<AtomicU64>,
    view: Arc<AtomicU64>,
    /// The last refresh failed.
    unreadable: Arc<AtomicBool>,
}

impl Changes {
    pub(crate) fn new(store: Arc<AtomicU64>) -> Self {
        Self {
            store,
            view: Arc::new(AtomicU64::new(0)),
            unreadable: Arc::new(AtomicBool::new(false)),
        }
    }

    /// To be read before the state directory, so that a write in between moves the next key.
    pub(crate) fn store(&self) -> u64 {
        self.store.load(Ordering::Acquire)
    }

    pub(crate) fn view(&self) -> u64 {
        self.view.load(Ordering::Acquire)
    }

    /// The pool has other state in memory now.
    pub(crate) fn note_view(&self) {
        self.view.fetch_add(1, Ordering::AcqRel);
    }

    /// Takes the result of a refresh. One that failed counts as a change, as the stored state is
    /// not the one in memory: what waits stays back until a refresh succeeds. The first of several
    /// failures is logged. A closed pool does not refresh, so [`RuntimeError::Closed`] is neither.
    pub(crate) fn note_refresh<T>(&self, group_id: &str, refreshed: &Result<T, RuntimeError>) {
        match refreshed {
            Ok(_) => self.unreadable.store(false, Ordering::Release),
            Err(RuntimeError::Closed) => {}
            Err(err) => {
                self.note_view();
                if !self.unreadable.swap(true, Ordering::AcqRel) {
                    tracing::warn!(
                        group_id,
                        error = %err,
                        "stored state cannot be read; group data waits until it can"
                    );
                }
            }
        }
    }

    pub(crate) fn key(&self) -> Key {
        self.key_since(self.store())
    }

    /// The key of a look at state that was read after `store` was.
    pub(crate) fn key_since(&self, store: u64) -> Key {
        Key {
            store,
            view: self.view(),
        }
    }
}

/// Why the data of a closed pool is dropped.
pub(crate) const POOL_CLOSED: &str = "the pool is closed";

/// Why data is dropped for want of room.
const QUEUE_FULL: &str = "event queue full";

/// Why data is dropped that a link had received and that was not opened.
pub(crate) const NOT_OPENED: &str = "the link ended before they were opened";

/// Why data is dropped that followed a frame that can change a right when a link ended.
pub(crate) const NOT_CHECKED: &str = "the link ended before they were checked";

/// Why a message is dropped that the first frame of a link brought before the link was given up.
pub(crate) const LINK_REFUSED: &str = "the link was not kept";

/// What a session that is over still held.
#[derive(Debug, Default)]
pub(crate) struct Leftovers {
    pub(crate) messages: Vec<Vec<u8>>,
    /// Messages that followed a frame that can change a right and were not handed out.
    pub(crate) dropped: usize,
    /// It held more that was not opened, and nobody knows how many messages that was.
    pub(crate) more: bool,
}

impl Leftovers {
    pub(crate) const fn lost(&self) -> Lost {
        Lost {
            count: self.messages.len() + self.dropped,
            more: self.more,
        }
    }
}

/// How many messages are dropped. With `more` there were others that could not be counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Lost {
    pub(crate) count: usize,
    pub(crate) more: bool,
}

impl Lost {
    pub(crate) const fn is_none(self) -> bool {
        self.count == 0 && !self.more
    }
}

impl From<usize> for Lost {
    fn from(count: usize) -> Self {
        Self { count, more: false }
    }
}

impl std::iter::Sum for Lost {
    fn sum<I: Iterator<Item = Self>>(parts: I) -> Self {
        parts.fold(Self::default(), |sum, part| Self {
            count: sum.count + part.count,
            more: sum.more || part.more,
        })
    }
}

impl fmt::Display for Lost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.count, self.more) {
            (0, true) => f.write_str("an unknown number of"),
            (count, true) => write!(f, "at least {count}"),
            (count, false) => write!(f, "{count}"),
        }
    }
}

/// The links whose reader has not given what its session holds yet, by link id.
pub(crate) struct Readers<L>(BTreeMap<u64, Running<L>>);

struct Running<L> {
    peer_id: String,
    link: Arc<L>,
    /// Goes away with the entry, which every [`Turn`] behind it waits for.
    over: watch::Sender<()>,
}

/// The earlier links of a peer that a reader waits for, so that no message overtakes one of them.
pub(crate) struct Turn(Vec<watch::Receiver<()>>);

impl Turn {
    pub(crate) async fn come(&mut self) {
        while let Some(earlier) = self.0.last_mut() {
            while earlier.changed().await.is_ok() {}
            self.0.pop();
        }
    }
}

impl<L> Readers<L> {
    pub(crate) const fn new() -> Self {
        Self(BTreeMap::new())
    }

    pub(crate) fn add(&mut self, id: u64, peer_id: &str, link: Arc<L>) -> Turn {
        let earlier = self.0.values().filter(|running| running.peer_id == peer_id);
        let turn = Turn(earlier.map(|running| running.over.subscribe()).collect());
        let running = Running {
            peer_id: peer_id.to_owned(),
            link,
            over: watch::Sender::new(()),
        };
        self.0.insert(id, running);
        turn
    }

    pub(crate) fn remove(&mut self, id: u64) {
        self.0.remove(&id);
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(crate) fn links(&self) -> impl Iterator<Item = &Arc<L>> {
        self.0.values().map(|running| &running.link)
    }
}

/// Why data is dropped. What one subject lost gives one notice.
#[derive(Debug, Clone)]
pub(crate) struct Refusal {
    pub(crate) subject: String,
    pub(crate) reason: String,
}

/// The text of the audit event about `lost` dropped `what`.
pub(crate) fn dropped_text(lost: Lost, what: &str, reason: &str) -> String {
    format!("{lost} waiting {what} dropped: {reason}")
}

pub(crate) enum Next<E> {
    Event(E),
    Empty,
    Closed,
    /// Data is next, and [`HandOut::settle`] has not run for this key.
    Unsettled,
}

struct Queue<E, S> {
    /// Data comes with its source, a control event with none.
    events: VecDeque<(E, Option<Arc<S>>)>,
    settled: Option<Key>,
    /// No data goes in any more, and none is left.
    closed: bool,
}

pub(crate) struct HandOut<E, S> {
    queue: Mutex<Queue<E, S>>,
    arrived: Notify,
}

impl<E, S> HandOut<E, S> {
    pub(crate) fn new() -> Self {
        Self {
            queue: Mutex::new(Queue {
                events: VecDeque::new(),
                settled: None,
                closed: false,
            }),
            arrived: Notify::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Queue<E, S>> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes every poll that waits, as the one that was woken may be dropped.
    pub(crate) fn arrived(&self) -> &Notify {
        &self.arrived
    }

    /// Returns whether there was room.
    pub(crate) fn push_control(&self, event: E) -> bool {
        self.push(event, None, CAPACITY)
    }

    /// Returns whether there was room, which a closed queue never has. The caller holds the state
    /// lock under which it checked `source`, so that no [`Self::settle`] runs in between.
    pub(crate) fn push_data(&self, event: E, source: Arc<S>) -> bool {
        self.push(event, Some(source), CAPACITY - CONTROL_RESERVE)
    }

    fn push(&self, event: E, source: Option<Arc<S>>, limit: usize) -> bool {
        let mut queue = self.lock();
        if queue.events.len() >= limit || (queue.closed && source.is_some()) {
            return false;
        }
        queue.events.push_back((event, source));
        drop(queue);
        self.arrived.notify_waiters();
        true
    }

    /// [`Self::push_data`] for messages of one source, in order. Returns how many found no room and
    /// why.
    pub(crate) fn push_all(
        &self,
        events: Vec<E>,
        source: &Arc<S>,
    ) -> Option<(usize, &'static str)> {
        let mut lost = 0;
        for event in events {
            if !self.push_data(event, Arc::clone(source)) {
                lost += 1;
            }
        }
        (lost > 0).then_some((lost, QUEUE_FULL))
    }

    pub(crate) fn has_room_for_data(&self) -> bool {
        self.lock().events.len() < CAPACITY - CONTROL_RESERVE
    }

    pub(crate) fn data_is_next(&self) -> bool {
        matches!(self.lock().events.front(), Some((_, Some(_))))
    }

    pub(crate) fn is_settled(&self, key: Key) -> bool {
        self.lock().settled == Some(key)
    }

    /// Takes the next event. Data needs a [`Self::settle`] for the key as it is now.
    pub(crate) fn next(&self, key: impl FnOnce() -> Key) -> Next<E> {
        let mut queue = self.lock();
        match queue.events.front() {
            None if queue.closed => return Next::Closed,
            None => return Next::Empty,
            Some((_, Some(_))) if queue.settled != Some(key()) => return Next::Unsettled,
            Some(_) => {}
        }
        queue
            .events
            .pop_front()
            .map_or(Next::Empty, |(event, _)| Next::Event(event))
    }

    /// Takes the next control event while a pool is closing or closed; never returns data.
    pub(crate) fn next_control(&self) -> Next<E> {
        let mut queue = self.lock();
        match queue.events.front() {
            None if queue.closed => Next::Closed,
            None | Some((_, Some(_))) => Next::Empty,
            Some((_, None)) => queue
                .events
                .pop_front()
                .map_or(Next::Empty, |(event, _)| Next::Event(event)),
        }
    }

    /// Drops the data that waits, for good. The `notice` with the number, which `elsewhere` adds to,
    /// takes the place of the first message, and all else keeps its order.
    pub(crate) fn close(&self, elsewhere: Lost, notice: impl FnOnce(Lost) -> E) {
        let mut queue = self.lock();
        if queue.closed {
            drop(queue);
            self.arrived.notify_waiters();
            return;
        }
        queue.closed = true;
        let waiting = queue.events.len();
        let first = queue.events.iter().position(|(_, source)| source.is_some());
        queue.events.retain(|(_, source)| source.is_none());
        let here = Lost::from(waiting - queue.events.len());
        let lost: Lost = [here, elsewhere].into_iter().sum();
        if !lost.is_none() {
            let at = first.unwrap_or(queue.events.len());
            queue.events.insert(at, (notice(lost), None));
        }
        drop(queue);
        self.arrived.notify_waiters();
    }

    /// Asks `look` once for each source of waiting data and drops the data of those it refuses.
    /// The `notice` with the number takes the place of the first message that a subject lost, and
    /// all else keeps its order.
    ///
    /// The caller holds the state lock and has read `key` for the state that `look` looks at.
    /// `look` runs without the queue lock.
    pub(crate) fn settle(
        &self,
        key: Key,
        mut look: impl FnMut(&S) -> Option<Refusal>,
        notice: impl Fn(&Refusal, usize) -> E,
    ) {
        let mut sources: HashMap<*const S, Arc<S>> = HashMap::new();
        for source in self.lock().events.iter().filter_map(|(_, s)| s.as_ref()) {
            sources
                .entry(Arc::as_ptr(source))
                .or_insert_with(|| Arc::clone(source));
        }
        let refused: HashMap<*const S, Refusal> = sources
            .iter()
            .filter_map(|(ptr, source)| Some((*ptr, look(source)?)))
            .collect();

        let mut queue = self.lock();
        queue.settled = Some(key);
        if refused.is_empty() {
            return;
        }
        let refusal = |source: &Option<Arc<S>>| refused.get(&Arc::as_ptr(source.as_ref()?));
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for lost in queue.events.iter().filter_map(|(_, s)| refusal(s)) {
            *counts.entry(&lost.subject).or_default() += 1;
        }
        let waiting = std::mem::take(&mut queue.events);
        for (event, source) in waiting {
            match refusal(&source) {
                None => queue.events.push_back((event, source)),
                Some(lost) => {
                    if let Some(count) = counts.remove(lost.subject.as_str()) {
                        queue.events.push_back((notice(lost, count), None));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Q = HandOut<String, &'static str>;

    fn key(store: u64) -> Key {
        Key { store, view: 0 }
    }

    fn settle(queue: &Q, at: Key, refused: &[&str]) -> usize {
        let mut looks = 0;
        queue.settle(
            at,
            |source| {
                looks += 1;
                refused.contains(source).then(|| Refusal {
                    subject: (*source).to_owned(),
                    reason: "gone".to_owned(),
                })
            },
            |lost, count| format!("{}: {count}", lost.subject),
        );
        looks
    }

    fn drain(queue: &Q, at: Key) -> Vec<String> {
        let mut out = Vec::new();
        while let Next::Event(event) = queue.next(|| at) {
            out.push(event);
        }
        out
    }

    #[test]
    fn a_notice_takes_the_place_of_the_first_dropped_message_and_the_rest_keeps_its_order() {
        let queue = Q::new();
        let (a, b) = (Arc::new("a"), Arc::new("b"));
        // The same sender again, on another link.
        let a2 = Arc::new("a");
        assert!(queue.push_control("joined".into()));
        for (text, source) in [("b1", &b), ("a1", &a), ("b2", &b), ("a2", &a2), ("b3", &b)] {
            assert!(queue.push_data(text.into(), Arc::clone(source)));
        }
        assert!(queue.push_control("closed".into()));
        assert_eq!(
            settle(&queue, key(1), &["a"]),
            3,
            "one look for each source"
        );
        assert_eq!(
            drain(&queue, key(1)),
            ["joined", "b1", "a: 2", "b2", "b3", "closed"]
        );
    }

    #[test]
    fn data_needs_a_look_for_the_key_and_a_control_event_none() {
        let queue = Q::new();
        queue.push_control("joined".into());
        queue.push_data("a1".into(), Arc::new("a"));
        queue.push_data("a2".into(), Arc::new("a"));
        assert!(matches!(queue.next(|| key(1)), Next::Event(e) if e == "joined"));
        assert!(matches!(queue.next(|| key(1)), Next::Unsettled));
        settle(&queue, key(1), &[]);
        assert!(matches!(queue.next(|| key(2)), Next::Unsettled));
        assert!(matches!(queue.next(|| key(1)), Next::Event(e) if e == "a1"));
        settle(&queue, key(2), &["a"]);
        assert_eq!(drain(&queue, key(2)), ["a: 1"]);
        assert!(matches!(queue.next(|| key(3)), Next::Empty));
    }

    #[test]
    fn a_closed_queue_keeps_the_control_events_and_takes_no_data() {
        let queue = Q::new();
        let a = Arc::new("a");
        queue.push_control("joined".into());
        queue.push_data("a1".into(), Arc::clone(&a));
        queue.push_control("left".into());
        queue.push_data("a2".into(), Arc::clone(&a));
        settle(&queue, key(1), &[]);
        for _ in 0..2 {
            queue.close(Lost::default(), |lost| format!("lost: {lost}"));
            assert!(!queue.push_data("a3".into(), Arc::clone(&a)));
        }
        assert!(queue.push_control("end".into()));
        assert_eq!(drain(&queue, key(1)), ["joined", "lost: 2", "left", "end"]);
    }

    #[test]
    fn a_failed_refresh_moves_the_key_and_the_first_of_several_is_logged() {
        let changes = Changes::new(Arc::default());
        let failed = || Err::<(), _>(RuntimeError::Storage("unreadable".to_owned()));
        let warnings = crate::test_log::Warnings::default();
        tracing::subscriber::with_default(warnings.clone(), || {
            for refreshed in [Ok(()), Err(RuntimeError::Closed)] {
                let before = changes.key();
                changes.note_refresh("g", &refreshed);
                assert_eq!(changes.key(), before);
            }
            for refreshed in [failed(), failed(), Err(RuntimeError::Closed), failed()] {
                let before = changes.key();
                changes.note_refresh("g", &refreshed);
                let closed = matches!(refreshed, Err(RuntimeError::Closed));
                assert_eq!(changes.key() == before, closed);
            }
            changes.note_refresh("g", &Ok(()));
            changes.note_refresh("g", &failed());
        });
        assert_eq!(warnings.lines().len(), 2);
    }

    #[test]
    fn dropped_messages_leave_room_for_others() {
        let queue = Q::new();
        let (a, b) = (Arc::new("a"), Arc::new("b"));
        for _ in 0..CAPACITY - CONTROL_RESERVE {
            assert!(queue.push_data("a".into(), Arc::clone(&a)));
        }
        assert!(!queue.push_data("b".into(), Arc::clone(&b)));
        assert!(queue.push_control("control".into()));
        settle(&queue, key(1), &["a"]);
        assert!(queue.push_data("b".into(), b));
        assert_eq!(drain(&queue, key(1)), ["a: 960", "control", "b"]);
    }

    #[test]
    fn next_control_never_returns_data_and_reports_closed_once_drained() {
        let queue = Q::new();
        queue.push_control("joined".into());
        queue.push_data("a1".into(), Arc::new("a"));
        assert!(matches!(queue.next_control(), Next::Event(e) if e == "joined"));
        assert!(matches!(queue.next_control(), Next::Empty));
        queue.close(Lost::default(), |lost| format!("lost: {lost}"));
        assert!(matches!(queue.next_control(), Next::Event(e) if e == "lost: 1"));
        assert!(matches!(queue.next_control(), Next::Closed));
        assert!(matches!(queue.next(|| key(1)), Next::Closed));
    }

    #[test]
    fn close_is_idempotent_with_nonzero_elsewhere() {
        let queue = Q::new();
        queue.push_data("a1".into(), Arc::new("a"));
        queue.close(Lost::from(3), |lost| format!("lost: {lost}"));
        queue.close(Lost::from(5), |lost| format!("lost: {lost}"));
        assert_eq!(drain(&queue, key(1)), ["lost: 4"]);
        assert!(matches!(queue.next(|| key(1)), Next::Closed));
    }
}
