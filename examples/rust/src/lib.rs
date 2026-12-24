//! What both halves of the quick start share.

use std::error::Error;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tendril_core::roster::Roster;
use tendril_runtime::{ConcurrentSession, SessionEvent};

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub const WAIT: Duration = Duration::from_secs(300);

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Asks a yes/no question on the terminal and fails unless the answer is `y`.
pub fn confirm(question: &str) -> Result<()> {
    println!("{question} [y/N]");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim() != "y" {
        return Err("not confirmed".into());
    }
    Ok(())
}

/// The next message of a session, or `None` once the session has ended.
pub async fn next_data(
    session: &ConcurrentSession,
    roster: &Mutex<Roster>,
) -> Result<Option<Vec<u8>>> {
    loop {
        let event = tokio::time::timeout(WAIT, session.next_event_locked_now(roster)).await??;
        match event {
            Some(SessionEvent::AppData(data)) => return Ok(Some(data)),
            Some(SessionEvent::Closed { .. }) | None => return Ok(None),
            Some(_) => {}
        }
    }
}
