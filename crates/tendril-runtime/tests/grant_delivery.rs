//! A host grants on an open session (`spec/grants-v1.md` Section 6).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tendril_runtime::{RosterAccess, SessionEvent};
use tokio::time::{sleep, timeout};

mod common;
use common::links::{Gate, Wire, Writes, connect_gated_host};

const WIRES: [Wire; 2] = [Wire::V1, Wire::V2];
const WAIT: Duration = Duration::from_secs(10);

/// A revocation that lands after the mint and before the install.
#[tokio::test]
async fn a_peer_revoked_while_the_grant_waits_for_the_writer_is_refused() {
    for wire in WIRES {
        let gate = Gate::default();
        let (host, client) = connect_gated_host(wire, &gate, None).await;
        let (identity, client_identity) = common::links::identities();
        let access = RosterAccess::memory(host.roster.lock().unwrap().clone());
        let admitted = Mutex::new(access.roster().lock().unwrap().clone());

        gate.set(Writes::Hold);
        let session = Arc::clone(&host.session);
        let blocked = tokio::spawn(async move { session.send(b"first").await });
        gate.held().await;
        let granted = host.session.grant(&access, &identity, &["late.cap"], 3600);
        tokio::pin!(granted);
        // The mint is done and saved while the writer is busy.
        let minted = async {
            while access
                .roster()
                .lock()
                .unwrap()
                .get(&client_identity.device_id())
                .is_none_or(|entry| entry.grants.is_empty())
            {
                sleep(Duration::from_millis(2)).await;
            }
        };
        tokio::select! {
            _ = &mut granted => panic!("the writer is busy"),
            () = minted => {}
        }
        access
            .update(|r| Ok(r.revoke_peer(&client_identity.device_id())?))
            .unwrap();
        gate.set(Writes::Pass);
        let refused = timeout(WAIT, granted).await.unwrap().unwrap_err();
        assert_eq!(refused.code(), "peer_revoked", "{wire:?}");
        assert!(!host.session.authorizes("late.cap", &admitted), "{wire:?}");

        blocked.await.unwrap().unwrap();
        host.session.send(b"second").await.unwrap();
        for expected in [&b"first"[..], b"second"] {
            assert_eq!(
                client.session.next(&client.roster).await.unwrap(),
                Some(SessionEvent::AppData(expected.to_vec()))
            );
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Loss {
    Fail,
    FailHalf,
    /// The caller drops the call while its frame is half written.
    Dropped,
}

#[tokio::test]
async fn a_grant_that_was_not_sent_leaves_the_earlier_one() {
    for wire in WIRES {
        for earlier in [false, true] {
            for loss in [Loss::Fail, Loss::FailHalf, Loss::Dropped] {
                let case = format!("{wire:?} earlier {earlier} {loss:?}");
                let gate = Gate::default();
                let (host, _client) = connect_gated_host(wire, &gate, None).await;
                let (identity, client_identity) = common::links::identities();
                let access = RosterAccess::memory(host.roster.lock().unwrap().clone());
                if earlier {
                    host.session
                        .grant(&access, &identity, &["first.cap"], 3600)
                        .await
                        .unwrap();
                }
                gate.set(match loss {
                    Loss::Fail => Writes::Fail,
                    Loss::FailHalf => Writes::FailHalf,
                    Loss::Dropped => Writes::HangHalf,
                });
                let second = host
                    .session
                    .grant(&access, &identity, &["second.cap"], 3600);
                match timeout(Duration::from_millis(500), second).await {
                    Ok(sent) => {
                        sent.unwrap_err();
                    }
                    Err(_) => assert!(matches!(loss, Loss::Dropped), "{case}: it hangs"),
                }
                let roster = access.roster();
                assert_eq!(
                    host.session.authorizes("first.cap", roster),
                    earlier,
                    "{case}"
                );
                assert!(!host.session.authorizes("second.cap", roster), "{case}");
                // Minted and saved, but not known to be delivered.
                let grants = roster
                    .lock()
                    .unwrap()
                    .get(&client_identity.device_id())
                    .unwrap()
                    .grants
                    .len();
                assert_eq!(grants, usize::from(earlier) + 1, "{case}");
                // The nonce sequence is broken, so nothing more is sent.
                let after = host.session.grant(&access, &identity, &["third.cap"], 3600);
                assert_eq!(after.await.unwrap_err().code(), "closed", "{case}");
            }
        }
    }
}
