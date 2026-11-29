//! The sans-IO `MeetingBook` host state machine and the `sas_required` roster rule
//! (`spec/pairing-v1.md` Sections 5 and 8; ADR 0006).

use ed25519_dalek::SigningKey;
use tendril_core::crypto::{SigningKeypair, StaticKeypair, b64url_encode};
use tendril_core::error::CoreError;
use tendril_core::identity::EndpointIdentity;
use tendril_core::meeting::{
    MAX_LIVE_MEETING_CODES, MEETING_DECOY_CAP, MeetingAction, MeetingAdmission, MeetingBook,
    MeetingCode, MeetingFailure, MeetingHostConfig, MeetingId, MeetingRelayHost, MeetingResponder,
    MeetingStreamOutcome, meeting_close_at, meeting_mailbox_pub_for_host, meeting_ticket_window,
};
use tendril_core::pairing::{PairingCodeKind, PairingConfig, PairingManager, PairingPathKind};
use tendril_core::relay_auth::RelayAuthRole;
use tendril_core::roster::{PeerState, Roster};
use tendril_core::v2::{
    MeetingPairAction, MeetingPairOutcome, PakeArgon2Params, V2PairAction, V2PairOutcome,
    V2PakePairInitiator, V2PakePairResponder,
};

const K: u64 = 2_000_000;
const BASE: u64 = 900 * K;
/// Mid-epoch, so a 900 s code spans epochs `K` and `K + 1`.
const MID: u64 = BASE + 450;
const HOST: &str = "relay.example.com";

fn host() -> MeetingRelayHost {
    MeetingRelayHost::new(HOST).unwrap()
}

fn issuer() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn book() -> MeetingBook {
    MeetingBook::new(MeetingHostConfig::default())
}

fn open_at(book: &mut MeetingBook, now: u64) -> (MeetingId, Vec<MeetingAction>) {
    book.open(host(), &issuer(), now).expect("open")
}

fn registers(actions: &[MeetingAction]) -> Vec<u64> {
    actions
        .iter()
        .filter_map(|a| match a {
            MeetingAction::Register { epoch, .. } => Some(*epoch),
            _ => None,
        })
        .collect()
}

fn attempts(actions: &[MeetingAction]) -> Vec<(u64, u32)> {
    actions
        .iter()
        .filter_map(|a| match a {
            MeetingAction::Register { epoch, attempt, .. } => Some((*epoch, *attempt)),
            _ => None,
        })
        .collect()
}

fn closes(actions: &[MeetingAction]) -> Vec<u64> {
    actions
        .iter()
        .filter_map(|a| match a {
            MeetingAction::CloseRegistration { epoch, .. } => Some(*epoch),
            _ => None,
        })
        .collect()
}

fn failed(actions: &[MeetingAction]) -> Option<MeetingFailure> {
    actions.iter().find_map(|a| match a {
        MeetingAction::Failed { reason, .. } => Some(*reason),
        _ => None,
    })
}

fn has_reveal(actions: &[MeetingAction]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, MeetingAction::Reveal { .. }))
}

fn has_paired(actions: &[MeetingAction]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, MeetingAction::Paired { .. }))
}

fn has_expired(actions: &[MeetingAction]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, MeetingAction::Expired { .. }))
}

/// Opens a meeting at `now` and registers every epoch with `admission`.
fn live_meeting_at(
    book: &mut MeetingBook,
    now: u64,
    admission: MeetingAdmission,
) -> (MeetingId, Vec<u64>) {
    let (id, actions) = open_at(book, now);
    let epochs = registers(&actions);
    let mut last = Vec::new();
    for epoch in &epochs {
        last = book.on_registered(&id, *epoch, 1, admission, now);
    }
    assert!(has_reveal(&last), "the last registration reveals the code");
    (id, epochs)
}

fn live_meeting(book: &mut MeetingBook) -> (MeetingId, Vec<u64>) {
    live_meeting_at(book, MID, MeetingAdmission::Ticket)
}

/// Pairs the meeting through the book's stream outcome only (no wire), leaving it Held.
fn hold(book: &mut MeetingBook, id: &MeetingId, epoch: u64, now: u64) {
    let actions = book.on_stream_end(id, epoch, 1, MeetingStreamOutcome::Paired, now);
    assert!(has_paired(&actions));
    for (e, attempt) in attempts(&actions) {
        book.on_registered(id, e, attempt, MeetingAdmission::Ticket, now);
    }
}

// ---------------------------------------------------------------------------
// H1: open, span size, tickets, reveal gate
// ---------------------------------------------------------------------------

#[test]
fn open_registers_every_span_epoch_and_reveals_only_after_all_are_registered() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    assert_eq!(registers(&actions), vec![K, K + 1]);
    assert_eq!(actions.len(), 2, "open emits only registrations");
    assert!(!has_reveal(&actions));
    assert_eq!(
        book.reveal_code(&id).unwrap_err(),
        CoreError::NotReady("meeting code not revealed")
    );
    assert_eq!(book.admission(&id), None);

    let first = book.on_registered(&id, K, 1, MeetingAdmission::Ticket, MID);
    assert!(first.is_empty(), "one of two epochs does not reveal");
    assert!(book.reveal_code(&id).is_err());

    let second = book.on_registered(&id, K + 1, 1, MeetingAdmission::Ticket, MID);
    assert!(matches!(
        second.as_slice(),
        [MeetingAction::Reveal { id: got }] if *got == id
    ));
    let code = book.reveal_code(&id).unwrap().to_owned();
    MeetingCode::parse_typed(&code).expect("a typed Remote3Group code");
    assert_eq!(book.admission(&id), Some(MeetingAdmission::Ticket));
}

#[test]
fn open_emits_register_tickets_for_each_mailbox() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    for action in &actions {
        let MeetingAction::Register {
            id: got,
            epoch,
            attempt,
            mailbox,
            ticket,
        } = action
        else {
            panic!("unexpected action {action:?}");
        };
        assert_eq!(*got, id);
        assert_eq!(*attempt, 1);
        assert_eq!(mailbox.epoch, *epoch);
        let (not_before, not_after) = meeting_ticket_window(MID, MID + 900, *epoch);
        assert_eq!(ticket.role, RelayAuthRole::Register);
        assert_eq!(ticket.not_before, not_before);
        assert_eq!(ticket.not_after, not_after);
        assert_eq!(ticket.relay_host, HOST);
        assert_eq!(ticket.target_pub, b64url_encode(&mailbox.mailbox_pub));
        assert_eq!(
            ticket.issuer_pub,
            b64url_encode(&issuer().verifying_key().to_bytes())
        );
    }
}

#[test]
fn registered_mailboxes_match_the_revealed_code() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let mut pubs = Vec::new();
    for action in &actions {
        if let MeetingAction::Register { epoch, mailbox, .. } = action {
            pubs.push((*epoch, mailbox.mailbox_pub));
        }
    }
    for (epoch, _) in &pubs {
        book.on_registered(&id, *epoch, 1, MeetingAdmission::Ticket, MID);
    }
    let code = book.reveal_code(&id).unwrap().to_owned();
    for (epoch, mailbox_pub) in pubs {
        assert_eq!(
            meeting_mailbox_pub_for_host(&code, HOST, epoch).unwrap(),
            mailbox_pub
        );
    }
}

#[test]
fn span_size_follows_the_issue_time() {
    for now in [
        BASE,
        BASE + 119,
        BASE + 120,
        BASE + 449,
        BASE + 779,
        BASE + 780,
    ] {
        let mut book = book();
        let (_, actions) = open_at(&mut book, now);
        let want = if now % 900 < 120 || now % 900 >= 780 {
            3
        } else {
            2
        };
        assert_eq!(registers(&actions).len(), want, "I = {now}");
    }
    let mut short = MeetingBook::new(MeetingHostConfig {
        code_ttl_secs: 300,
        ..MeetingHostConfig::default()
    });
    let (_, actions) = open_at(&mut short, BASE + 200);
    assert_eq!(registers(&actions), vec![K]);
}

#[test]
fn open_refuses_a_code_ttl_outside_one_to_900_without_side_effects() {
    for ttl in [0u64, 901, 86_400] {
        let mut book = MeetingBook::new(MeetingHostConfig {
            code_ttl_secs: ttl,
            ..MeetingHostConfig::default()
        });
        assert!(
            matches!(
                book.open(host(), &issuer(), MID),
                Err(CoreError::ProtocolViolation(_))
            ),
            "ttl {ttl}"
        );
    }
    let mut over = MeetingBook::new(MeetingHostConfig {
        code_ttl_secs: 901,
        ..MeetingHostConfig::default()
    });
    assert_eq!(
        over.open(host(), &issuer(), MID).unwrap_err(),
        CoreError::ProtocolViolation("meeting code ttl above 900 s")
    );
}

#[test]
fn each_meeting_gets_its_own_id_code_and_manager() {
    let mut book = book();
    let (a, _) = live_meeting(&mut book);
    let (b, _) = live_meeting(&mut book);
    assert_ne!(a, b);
    let code_a = book.reveal_code(&a).unwrap().to_owned();
    let code_b = book.reveal_code(&b).unwrap().to_owned();
    assert_ne!(code_a, code_b);
    assert!(book.code_is_live(&a, MID) && book.code_is_live(&b, MID));
}

#[test]
fn a_meeting_responder_matches_only_its_own_meetings_code() {
    let mut book = book();
    let (a, _) = live_meeting(&mut book);
    let (b, _) = live_meeting(&mut book);
    let code_a = book.reveal_code(&a).unwrap().to_owned();
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let params = PakeArgon2Params::for_testing_only();
    let msg1 = {
        let code = MeetingCode::parse_typed(&code_a).unwrap();
        let mut init = V2PakePairInitiator::for_meeting(&cli, "Cli", "cli", code, params).unwrap();
        meeting_wire(&init.start().unwrap())
    };
    for (id, matches) in [(&a, true), (&b, false)] {
        let mut resp = book.responder(id, &host, params).unwrap();
        let work = resp.parse_pake_msg1_header(&msg1).unwrap().unwrap();
        let inputs = resp.msg1_inputs(&mut book, &work, MID).unwrap();
        let matched = MeetingResponder::evaluate_pake_msg1(&work, &inputs).unwrap();
        assert_eq!(matched.is_some(), matches);
    }
}

// ---------------------------------------------------------------------------
// H2: refusals
// ---------------------------------------------------------------------------

#[test]
fn any_register_refusal_fails_the_meeting_closes_everything_and_never_reveals() {
    for (relay_code, want) in [
        ("unauthorized", MeetingFailure::RelayUnsupported),
        ("rate_limited", MeetingFailure::QuotaExhausted),
        ("capacity_exceeded", MeetingFailure::RelayFull),
        ("timeout", MeetingFailure::RelayError),
        ("transport", MeetingFailure::RelayError),
        ("", MeetingFailure::RelayError),
        ("admission_required", MeetingFailure::RelayError),
    ] {
        let mut book = book();
        let (id, actions) = open_at(&mut book, MID);
        let epochs = registers(&actions);
        book.on_registered(&id, epochs[0], 1, MeetingAdmission::Ticket, MID);
        let out = book.on_register_refused(&id, epochs[1], 1, relay_code, MID);
        assert_eq!(failed(&out), Some(want), "{relay_code:?}");
        assert_eq!(closes(&out), epochs, "every registration is released");
        assert!(!has_reveal(&out));
        assert_eq!(
            book.reveal_code(&id).unwrap_err(),
            CoreError::MeetingNotFound
        );
        assert!(!book.holds(&id));
    }
}

#[test]
fn a_refusal_on_the_first_epoch_fails_even_before_the_others_answer() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let epochs = registers(&actions);
    let out = book.on_register_refused(&id, epochs[0], 1, "unauthorized", MID);
    assert_eq!(failed(&out), Some(MeetingFailure::RelayUnsupported));
    assert_eq!(closes(&out), epochs);
}

#[test]
fn a_registration_that_lands_after_the_meeting_ended_is_closed() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let epochs = registers(&actions);
    book.on_register_refused(&id, epochs[0], 1, "unauthorized", MID);
    let late = book.on_registered(&id, epochs[1], 1, MeetingAdmission::Ticket, MID);
    assert_eq!(closes(&late), vec![epochs[1]]);
    assert!(!has_reveal(&late));
    let room = book.window_room(MID);
    let unknown = book.on_registered(&MeetingId([9; 16]), K, 1, MeetingAdmission::Open, MID);
    assert_eq!(closes(&unknown), vec![K]);
    assert_eq!(
        book.window_room(MID),
        room - 1,
        "the relay admitted it, so an unknown meeting still charges"
    );
    let wrong_epoch = book.on_registered(&id, K + 40, 1, MeetingAdmission::Open, MID);
    assert_eq!(closes(&wrong_epoch), vec![K + 40]);
    assert_eq!(book.window_room(MID), room - 2);
}

#[test]
fn admission_required_fails_a_registering_meeting_with_its_own_reason() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let epochs = registers(&actions);
    let out = book.on_admission_required(&id, epochs[0], 1, MID);
    assert_eq!(failed(&out), Some(MeetingFailure::AdmissionRequired));
    assert_eq!(closes(&out), epochs);
    assert!(!book.holds(&id));
}

#[test]
fn admission_required_on_a_stale_attempt_or_a_settled_epoch_does_nothing() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    assert!(
        book.on_admission_required(&id, epochs[0], 1, MID + 1)
            .is_empty(),
        "a registered epoch needs no admission"
    );
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, MID + 2);
    assert_eq!(attempts(&out), vec![(epochs[0], 2)]);
    assert!(
        book.on_admission_required(&id, epochs[0], 1, MID + 3)
            .is_empty(),
        "attempt 1 is superseded"
    );
    assert!(book.holds(&id));
}

#[test]
fn admission_required_on_a_held_meeting_releases_the_epoch_quietly() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Paired, MID + 1);
    assert!(has_paired(&out));
    let released = book.on_admission_required(&id, epochs[0], 2, MID + 2);
    assert_eq!(closes(&released), vec![epochs[0]]);
    assert_eq!(failed(&released), None);
    assert!(book.holds(&id), "the meeting is still held");
}

#[test]
fn a_refused_re_register_fails_a_live_meeting() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, MID + 1);
    assert_eq!(registers(&out), vec![epochs[0]]);
    let refused = book.on_register_refused(&id, epochs[0], 2, "rate_limited", MID + 2);
    assert_eq!(failed(&refused), Some(MeetingFailure::QuotaExhausted));
    assert_eq!(
        closes(&refused),
        epochs,
        "the in-flight attempt and the live registration are both released"
    );
}

#[test]
fn a_refused_re_register_releases_one_epoch_of_a_held_meeting_quietly() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Paired, MID + 1);
    assert!(has_paired(&out));
    assert_eq!(registers(&out), vec![epochs[0]]);
    let refused = book.on_register_refused(&id, epochs[0], 2, "rate_limited", MID + 2);
    assert_eq!(failed(&refused), None);
    assert!(!has_paired(&refused));
    assert!(book.holds(&id), "the other epoch is held");
    let last = book.on_replaced(&id, epochs[1], 1, MID + 3);
    assert_eq!(closes(&last), vec![epochs[1]]);
    assert!(
        book.holds(&id),
        "a held meeting keeps its slot until it expires"
    );
    assert!(book.tick(MID + 899).is_empty());
    let expired = book.tick(MID + 900);
    assert!(has_expired(&expired));
    assert!(
        closes(&expired).is_empty(),
        "every registration was released"
    );
    assert_eq!(
        book.reveal_code(&id).unwrap_err(),
        CoreError::MeetingExpired
    );
}

// ---------------------------------------------------------------------------
// H3: re-register after a stream
// ---------------------------------------------------------------------------

#[test]
fn a_stream_end_closes_then_re_registers_the_same_epoch_before_close_at() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let t = MID + 50;
    assert!(t < meeting_close_at(MID + 900, epochs[0]));
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, t);
    let [
        MeetingAction::CloseRegistration {
            epoch: closed,
            id: close_id,
            attempt: closed_attempt,
        },
        MeetingAction::Register {
            epoch: again,
            id: reg_id,
            attempt,
            mailbox,
            ticket,
        },
    ] = out.as_slice()
    else {
        panic!("expected close then register, got {out:?}");
    };
    assert_eq!((*closed, *again), (epochs[0], epochs[0]));
    assert_eq!((*close_id, *reg_id), (id, id));
    assert_eq!(*closed_attempt, 1, "the closed socket is the old attempt");
    assert_eq!(*attempt, 2, "each registration is a new attempt");
    assert_eq!(
        mailbox.mailbox_pub,
        meeting_mailbox_pub_for_host(book.reveal_code(&id).unwrap(), HOST, epochs[0]).unwrap()
    );
    assert_eq!(ticket.target_pub, b64url_encode(&mailbox.mailbox_pub));
}

#[test]
fn a_stream_end_at_or_after_close_at_only_closes() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let close_at = meeting_close_at(MID + 900, epochs[0]);
    assert!(close_at < MID + 900);
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, close_at);
    assert_eq!(closes(&out), vec![epochs[0]]);
    assert!(registers(&out).is_empty());
}

#[test]
fn the_re_registration_reuses_the_epoch_ticket_bytes() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let originals: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            MeetingAction::Register { epoch, ticket, .. } => Some((*epoch, ticket.clone())),
            _ => None,
        })
        .collect();
    for (epoch, _) in &originals {
        book.on_registered(&id, *epoch, 1, MeetingAdmission::Ticket, MID);
    }
    let out = book.on_stream_end(&id, K + 1, 1, MeetingStreamOutcome::ClosedEarly, MID + 5);
    let again = out.iter().find_map(|a| match a {
        MeetingAction::Register { ticket, .. } => Some(ticket.clone()),
        _ => None,
    });
    let first = originals.iter().find(|(e, _)| *e == K + 1).unwrap();
    assert_eq!(again, Some(first.1.clone()));
}

#[test]
fn a_held_meeting_keeps_re_registering_after_streams() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    hold(&mut book, &id, epochs[0], MID + 1);
    let out = book.on_stream_end(&id, epochs[1], 1, MeetingStreamOutcome::Decoy, MID + 2);
    assert_eq!(closes(&out), vec![epochs[1]]);
    assert_eq!(registers(&out), vec![epochs[1]]);
    assert!(!has_paired(&out), "only one Paired per meeting");
}

#[test]
fn paired_burns_the_code_and_reports_once() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    assert!(book.code_is_live(&id, MID), "live before pairing");
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Paired, MID + 1);
    assert!(matches!(
        out.last(),
        Some(MeetingAction::Paired { id: got }) if *got == id
    ));
    assert!(
        !book.code_is_live(&id, MID + 1),
        "a held meeting matches no code"
    );
    let again = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Paired, MID + 2);
    assert!(!has_paired(&again));
}

// ---------------------------------------------------------------------------
// H4: decoys, replaced
// ---------------------------------------------------------------------------

#[test]
fn eight_decoys_fail_the_meeting_with_decoy_cap() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let epoch = epochs[1];
    for n in 1..MEETING_DECOY_CAP {
        let out = book.on_stream_end(
            &id,
            epoch,
            n,
            MeetingStreamOutcome::Decoy,
            MID + u64::from(n),
        );
        assert_eq!(registers(&out), vec![epoch], "decoy {n} keeps the meeting");
        assert_eq!(failed(&out), None);
        book.on_registered(
            &id,
            epoch,
            n + 1,
            MeetingAdmission::Ticket,
            MID + u64::from(n),
        );
    }
    let out = book.on_stream_end(
        &id,
        epoch,
        MEETING_DECOY_CAP,
        MeetingStreamOutcome::BadPreamble,
        MID + 8,
    );
    assert_eq!(failed(&out), Some(MeetingFailure::DecoyCap));
    assert!(registers(&out).is_empty());
    assert_eq!(closes(&out), vec![epoch, epochs[0]]);
    assert!(!book.holds(&id));
}

#[test]
fn every_outcome_but_paired_costs_one_decoy() {
    for outcome in [
        MeetingStreamOutcome::BadPreamble,
        MeetingStreamOutcome::Decoy,
        MeetingStreamOutcome::ClosedEarly,
        MeetingStreamOutcome::FailedAfterMatch,
    ] {
        let mut book = MeetingBook::new(MeetingHostConfig {
            decoy_cap: 3,
            ..MeetingHostConfig::default()
        });
        let (id, epochs) = live_meeting(&mut book);
        let epoch = epochs[1];
        for n in 1..3u32 {
            let out = book.on_stream_end(&id, epoch, n, outcome, MID + u64::from(n));
            assert_eq!(failed(&out), None, "{outcome:?} {n}");
            book.on_registered(
                &id,
                epoch,
                n + 1,
                MeetingAdmission::Ticket,
                MID + u64::from(n),
            );
        }
        let out = book.on_stream_end(&id, epoch, 3, outcome, MID + 3);
        assert_eq!(failed(&out), Some(MeetingFailure::DecoyCap), "{outcome:?}");
    }
}

#[test]
fn a_zero_decoy_cap_is_refused() {
    let config = MeetingHostConfig {
        decoy_cap: 0,
        ..MeetingHostConfig::default()
    };
    assert_eq!(
        config.validate().unwrap_err(),
        CoreError::ProtocolViolation("meeting decoy cap must be at least 1")
    );
    assert!(MeetingHostConfig::default().validate().is_ok());
    let mut book = MeetingBook::new(config);
    assert!(matches!(
        book.open(host(), &issuer(), MID),
        Err(CoreError::ProtocolViolation(_))
    ));
}

#[test]
fn a_configured_decoy_cap_applies() {
    let mut book = MeetingBook::new(MeetingHostConfig {
        decoy_cap: 2,
        ..MeetingHostConfig::default()
    });
    let (id, epochs) = live_meeting(&mut book);
    let one = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, MID + 1);
    assert_eq!(failed(&one), None);
    book.on_registered(&id, epochs[0], 2, MeetingAdmission::Ticket, MID + 1);
    let two = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, MID + 2);
    assert_eq!(failed(&two), Some(MeetingFailure::DecoyCap));
}

#[test]
fn decoys_on_a_held_meeting_release_its_registrations_and_keep_the_record_until_x() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    hold(&mut book, &id, epochs[0], MID + 1);
    let mut last = Vec::new();
    for n in 0..MEETING_DECOY_CAP {
        let t = MID + 10 + u64::from(n);
        last = book.on_stream_end(&id, epochs[1], n + 1, MeetingStreamOutcome::Decoy, t);
        for (e, attempt) in attempts(&last) {
            book.on_registered(&id, e, attempt, MeetingAdmission::Ticket, t);
        }
    }
    assert_eq!(failed(&last), None, "no report after the pairing");
    assert!(registers(&last).is_empty());
    assert!(
        closes(&last).contains(&epochs[0]),
        "every registration is released"
    );
    assert!(book.holds(&id), "the record stays until X");
    assert!(
        book.on_stream_end(&id, epochs[1], 9, MeetingStreamOutcome::Decoy, MID + 30)
            .is_empty(),
        "nothing is registered to close or register again"
    );
    assert!(book.tick(MID + 899).is_empty());
    let expired = book.tick(MID + 900);
    assert!(has_expired(&expired));
    assert_eq!(
        book.reveal_code(&id).unwrap_err(),
        CoreError::MeetingExpired
    );
}

#[test]
fn a_permit_timeout_costs_no_decoy_but_re_registers() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let epoch = epochs[1];
    for n in 1..=(MEETING_DECOY_CAP * 3) {
        let t = MID + u64::from(n);
        let out = book.on_stream_end(&id, epoch, n, MeetingStreamOutcome::PermitTimedOut, t);
        assert_eq!(failed(&out), None, "timeout {n}");
        assert_eq!(closes(&out), vec![epoch]);
        assert_eq!(attempts(&out), vec![(epoch, n + 1)]);
        book.on_registered(&id, epoch, n + 1, MeetingAdmission::Ticket, t);
    }
    assert!(book.holds(&id));
    let decoy = book.on_stream_end(
        &id,
        epoch,
        MEETING_DECOY_CAP * 3 + 1,
        MeetingStreamOutcome::Decoy,
        MID + 100,
    );
    assert_eq!(failed(&decoy), None, "the timeouts left the budget whole");
}

#[test]
fn a_stream_from_a_superseded_attempt_changes_no_registration() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let epoch = epochs[0];
    let dropped = book.on_transport_drop(&id, epoch, 1, MID + 1);
    assert_eq!(attempts(&dropped), vec![(epoch, 2)]);
    book.on_registered(&id, epoch, 2, MeetingAdmission::Ticket, MID + 2);
    let stale = book.on_stream_end(&id, epoch, 1, MeetingStreamOutcome::Decoy, MID + 3);
    assert!(stale.is_empty(), "attempt 2 is neither closed nor repeated");
    let current = book.on_replaced(&id, epoch, 2, MID + 4);
    assert_eq!(failed(&current), Some(MeetingFailure::Displaced));
}

#[test]
fn a_stale_stream_still_counts_once_and_still_reports_a_pairing() {
    let mut book = MeetingBook::new(MeetingHostConfig {
        decoy_cap: 2,
        ..MeetingHostConfig::default()
    });
    let (id, epochs) = live_meeting(&mut book);
    let epoch = epochs[0];
    book.on_transport_drop(&id, epoch, 1, MID + 1);
    book.on_registered(&id, epoch, 2, MeetingAdmission::Ticket, MID + 2);
    let first = book.on_stream_end(&id, epoch, 1, MeetingStreamOutcome::Decoy, MID + 3);
    assert!(first.is_empty());
    let second = book.on_stream_end(&id, epoch, 1, MeetingStreamOutcome::Decoy, MID + 4);
    assert_eq!(
        failed(&second),
        Some(MeetingFailure::DecoyCap),
        "one cost per stream"
    );

    let mut book = MeetingBook::new(MeetingHostConfig::default());
    let (id, epochs) = live_meeting(&mut book);
    book.on_transport_drop(&id, epochs[0], 1, MID + 1);
    book.on_registered(&id, epochs[0], 2, MeetingAdmission::Ticket, MID + 2);
    let paired = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Paired, MID + 3);
    assert!(has_paired(&paired));
    assert!(closes(&paired).is_empty(), "the current attempt stays open");
    assert!(registers(&paired).is_empty());
    assert!(!book.code_is_live(&id, MID + 3));
}

#[test]
fn replaced_fails_a_live_meeting_with_displaced() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let out = book.on_replaced(&id, epochs[0], 1, MID + 3);
    assert_eq!(failed(&out), Some(MeetingFailure::Displaced));
    assert_eq!(closes(&out), epochs);
    assert!(!book.holds(&id));
}

#[test]
fn replaced_on_a_held_meeting_releases_only_that_epoch() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    hold(&mut book, &id, epochs[1], MID + 1);
    let out = book.on_replaced(&id, epochs[0], 1, MID + 4);
    assert_eq!(closes(&out), vec![epochs[0]]);
    assert_eq!(failed(&out), None);
    assert!(book.holds(&id));
    let stream = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, MID + 5);
    assert!(
        registers(&stream).is_empty(),
        "a released epoch is not registered again"
    );
}

#[test]
fn replaced_for_the_current_attempt_fails_a_live_meeting_before_it_is_admitted() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, MID + 1);
    assert_eq!(attempts(&out), vec![(epochs[0], 2)]);
    let ignored = book.on_replaced(&id, epochs[0], 1, MID + 2);
    assert!(ignored.is_empty(), "attempt 1 is superseded");
    assert!(book.holds(&id));
    let real = book.on_replaced(&id, epochs[0], 2, MID + 3);
    assert_eq!(failed(&real), Some(MeetingFailure::Displaced));
    assert_eq!(closes(&real), epochs);
}

#[test]
fn replaced_for_a_superseded_attempt_is_ignored_after_the_new_one_registered() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, MID + 1);
    book.on_registered(&id, epochs[0], 2, MeetingAdmission::Ticket, MID + 2);
    assert!(book.on_replaced(&id, epochs[0], 1, MID + 3).is_empty());
    let real = book.on_replaced(&id, epochs[0], 2, MID + 4);
    assert_eq!(failed(&real), Some(MeetingFailure::Displaced));
}

#[test]
fn replaced_during_the_first_registration_fails_the_meeting() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let epochs = registers(&actions);
    let out = book.on_replaced(&id, epochs[0], 1, MID + 1);
    assert_eq!(failed(&out), Some(MeetingFailure::Displaced));
    assert_eq!(closes(&out), epochs);
}

#[test]
fn stale_registration_reports_are_ignored_and_only_an_admission_charges() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let room = book.window_room(MID + 1);
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, MID + 1);
    assert_eq!(attempts(&out), vec![(epochs[0], 2)]);
    assert!(
        book.on_register_refused(&id, epochs[0], 1, "unauthorized", MID + 2)
            .is_empty()
    );
    assert!(
        book.on_transport_drop(&id, epochs[0], 1, MID + 2)
            .is_empty()
    );
    assert_eq!(book.window_room(MID + 2), room, "no admission, no charge");
    assert!(
        book.on_registered(&id, epochs[0], 1, MeetingAdmission::Ticket, MID + 2)
            .is_empty(),
        "a stale admission changes no registration"
    );
    assert_eq!(
        book.window_room(MID + 2),
        room - 1,
        "but the relay did admit it"
    );
    assert!(book.holds(&id));
}

#[test]
fn replaced_for_an_unknown_meeting_or_epoch_is_ignored() {
    let mut book = book();
    let (id, _) = live_meeting(&mut book);
    assert!(book.on_replaced(&MeetingId([1; 16]), K, 1, MID).is_empty());
    assert!(book.on_replaced(&id, K + 40, 1, MID).is_empty());
    assert!(book.holds(&id));
}

// ---------------------------------------------------------------------------
// Transport drops
// ---------------------------------------------------------------------------

#[test]
fn a_transport_drop_before_close_at_reconnects_the_same_epoch() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let out = book.on_transport_drop(&id, epochs[1], 1, MID + 7);
    assert_eq!(attempts(&out), vec![(epochs[1], 2)]);
    assert_eq!(closes(&out), vec![epochs[1]]);
    assert_eq!(failed(&out), None);
    assert!(!has_reveal(&out));
    let after = book.on_registered(&id, epochs[1], 2, MeetingAdmission::Ticket, MID + 8);
    assert!(!has_reveal(&after), "a re-registration never reveals twice");
}

#[test]
fn a_drop_after_a_stream_asks_again_under_a_new_attempt() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let out = book.on_stream_end(&id, epochs[1], 1, MeetingStreamOutcome::Decoy, MID + 1);
    assert_eq!(attempts(&out), vec![(epochs[1], 2)]);
    let again = book.on_transport_drop(&id, epochs[1], 2, MID + 2);
    assert_eq!(attempts(&again), vec![(epochs[1], 3)], "rule 11 reconnects");
    assert_eq!(failed(&again), None);
    assert!(
        book.on_transport_drop(&id, epochs[1], 2, MID + 3)
            .is_empty(),
        "attempt 2 is superseded"
    );
    book.on_registered(&id, epochs[1], 3, MeetingAdmission::Ticket, MID + 4);
    assert!(book.holds(&id));
}

#[test]
fn a_drop_during_the_first_registration_fails_the_meeting() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let epochs = registers(&actions);
    let out = book.on_transport_drop(&id, epochs[1], 1, MID + 1);
    assert_eq!(failed(&out), Some(MeetingFailure::RelayError));
    assert_eq!(closes(&out), epochs);
    assert!(registers(&out).is_empty());
    assert!(!book.holds(&id));
}

#[test]
fn a_drop_of_an_admitted_epoch_while_the_others_register_reconnects_it() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let epochs = registers(&actions);
    book.on_registered(&id, epochs[0], 1, MeetingAdmission::Ticket, MID);
    let out = book.on_transport_drop(&id, epochs[0], 1, MID + 1);
    assert_eq!(attempts(&out), vec![(epochs[0], 2)]);
    assert_eq!(failed(&out), None);
}

#[test]
fn a_first_registration_that_drops_on_a_held_meeting_releases_the_epoch_quietly() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let epochs = registers(&actions);
    let paired = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Paired, MID + 1);
    assert!(has_paired(&paired));
    let out = book.on_transport_drop(&id, epochs[1], 1, MID + 2);
    assert_eq!(closes(&out), vec![epochs[1]]);
    assert_eq!(failed(&out), None);
    assert!(book.holds(&id));
}

#[test]
fn a_transport_drop_at_close_at_does_not_reconnect() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let close_at = meeting_close_at(MID + 900, epochs[0]);
    let out = book.on_transport_drop(&id, epochs[0], 1, close_at);
    assert!(registers(&out).is_empty());
    assert!(book.holds(&id));
}

// ---------------------------------------------------------------------------
// Time: close_at, expiry
// ---------------------------------------------------------------------------

#[test]
fn tick_closes_each_epoch_at_its_close_time_and_expires_at_x() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    assert!(book.tick(MID + 100).is_empty());
    let close_first = meeting_close_at(MID + 900, epochs[0]);
    assert_eq!(close_first, BASE + 1020);
    let out = book.tick(close_first);
    assert_eq!(closes(&out), vec![epochs[0]]);
    assert!(!has_expired(&out));
    assert!(book.tick(close_first + 1).is_empty(), "closed once");
    let out = book.tick(MID + 900);
    assert!(has_expired(&out));
    assert_eq!(closes(&out), vec![epochs[1]]);
    assert!(!book.holds(&id));
    assert_eq!(
        book.reveal_code(&id).unwrap_err(),
        CoreError::MeetingExpired
    );
}

#[test]
fn a_held_meeting_expires_too() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    hold(&mut book, &id, epochs[0], MID + 1);
    let out = book.tick(MID + 900);
    assert!(has_expired(&out));
    assert!(!book.holds(&id));
}

#[test]
fn a_registering_meeting_expires_at_x() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let out = book.tick(MID + 900);
    assert!(has_expired(&out));
    assert_eq!(closes(&out), registers(&actions));
    assert_eq!(
        book.reveal_code(&id).unwrap_err(),
        CoreError::MeetingExpired
    );
}

#[test]
fn every_call_enforces_expiry_with_the_injected_clock() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let late = book.on_replaced(&id, epochs[0], 1, MID + 900);
    assert!(has_expired(&late));
    assert_eq!(failed(&late), None);
}

#[test]
fn a_pairing_that_finishes_after_x_is_still_reported() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let out = book.on_stream_end(&id, epochs[1], 1, MeetingStreamOutcome::Paired, MID + 902);
    assert!(has_paired(&out));
    assert!(has_expired(&out));
    assert!(registers(&out).is_empty());
}

#[test]
fn a_decoy_after_x_registers_nothing_and_the_same_call_expires_the_meeting() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let out = book.on_stream_end(&id, epochs[1], 1, MeetingStreamOutcome::Decoy, MID + 902);
    assert!(registers(&out).is_empty());
    assert_eq!(failed(&out), None);
    assert!(has_expired(&out));
    assert!(closes(&out).contains(&epochs[1]));
    assert_eq!(
        book.reveal_code(&id).unwrap_err(),
        CoreError::MeetingExpired
    );
}

#[test]
fn an_epoch_that_closes_before_the_others_register_does_not_fail_the_meeting() {
    let mut book = book();
    let at = BASE + 119;
    let (id, actions) = open_at(&mut book, at);
    let epochs = registers(&actions);
    assert_eq!(epochs, vec![K - 1, K, K + 1]);
    let close_at = meeting_close_at(at + 900, epochs[0]);
    assert_eq!(close_at, at + 1);
    let out = book.tick(close_at);
    assert_eq!(closes(&out), vec![K - 1]);
    assert_eq!(failed(&out), None);
    assert!(book.holds(&id));
    assert!(!has_reveal(&out));
    let first = book.on_registered(&id, K, 1, MeetingAdmission::Ticket, close_at);
    assert!(!has_reveal(&first));
    let second = book.on_registered(&id, K + 1, 1, MeetingAdmission::Ticket, close_at);
    assert!(
        has_reveal(&second),
        "the open registrations are all admitted"
    );
    assert_eq!(book.admission(&id), Some(MeetingAdmission::Ticket));
    let late = book.on_registered(&id, K - 1, 1, MeetingAdmission::Ticket, close_at);
    assert_eq!(
        closes(&late),
        vec![K - 1],
        "a late admission of the closed epoch is closed"
    );
}

#[test]
fn an_epoch_that_closes_after_the_others_registered_reveals_at_that_moment() {
    let mut book = book();
    let at = BASE + 119;
    let (id, actions) = open_at(&mut book, at);
    let epochs = registers(&actions);
    assert!(
        book.on_registered(&id, K, 1, MeetingAdmission::Open, at)
            .is_empty()
    );
    assert!(
        book.on_registered(&id, K + 1, 1, MeetingAdmission::Open, at)
            .is_empty()
    );
    let out = book.tick(meeting_close_at(at + 900, epochs[0]));
    assert_eq!(closes(&out), vec![K - 1]);
    assert!(
        has_reveal(&out),
        "the sweep reveals once nothing open is pending"
    );
    assert_eq!(book.admission(&id), Some(MeetingAdmission::Open));
    assert!(book.code_is_live(&id, at + 2));
}

#[test]
fn close_releases_at_once_without_a_report() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let out = book.close(&id, MID + 5);
    assert_eq!(closes(&out), epochs);
    assert_eq!(failed(&out), None);
    assert!(!has_expired(&out));
    assert!(!book.holds(&id));
    assert!(book.close(&id, MID + 6).is_empty());
}

#[test]
fn close_on_a_registering_meeting_cancels_every_registration() {
    let mut book = book();
    let (id, actions) = open_at(&mut book, MID);
    let out = book.close(&id, MID + 1);
    assert_eq!(closes(&out), registers(&actions));
    assert_eq!(
        book.reveal_code(&id).unwrap_err(),
        CoreError::MeetingNotFound
    );
}

// ---------------------------------------------------------------------------
// H5: quotas, eviction, no partial span
// ---------------------------------------------------------------------------

#[test]
fn a_fifth_meeting_is_refused_when_none_is_held() {
    let mut book = book();
    let mut ids = Vec::new();
    for _ in 0..MAX_LIVE_MEETING_CODES {
        ids.push(live_meeting(&mut book).0);
    }
    assert_eq!(
        book.open(host(), &issuer(), MID).unwrap_err(),
        CoreError::Meeting(MeetingFailure::QuotaExhausted)
    );
    for id in &ids {
        assert!(book.holds(id), "no meeting was disturbed");
    }
}

#[test]
fn a_fifth_meeting_evicts_the_oldest_held_meeting_first() {
    let mut book = book();
    let mut metas = Vec::new();
    for _ in 0..MAX_LIVE_MEETING_CODES {
        metas.push(live_meeting(&mut book));
    }
    hold(&mut book, &metas[2].0, metas[2].1[0], MID + 1);
    hold(&mut book, &metas[1].0, metas[1].1[0], MID + 2);
    let (new_id, actions) = open_at(&mut book, MID + 3);
    let released: Vec<_> = actions
        .iter()
        .take_while(|a| !matches!(a, MeetingAction::Register { .. }))
        .collect();
    assert_eq!(released.len(), 2, "the evicted meeting's registrations");
    for action in &released {
        assert!(matches!(
            action,
            MeetingAction::CloseRegistration { id, .. } if *id == metas[1].0
        ));
    }
    assert_eq!(registers(&actions), vec![K, K + 1]);
    assert!(!book.holds(&metas[1].0), "oldest held went");
    assert!(book.holds(&metas[2].0));
    assert!(book.holds(&metas[0].0));
    assert!(book.holds(&new_id));
    assert_eq!(
        book.reveal_code(&metas[1].0).unwrap_err(),
        CoreError::MeetingNotFound
    );
}

#[test]
fn open_never_registers_part_of_a_span_when_the_live_quota_is_short() {
    let mut book = MeetingBook::new(MeetingHostConfig {
        live_quota: 3,
        ..MeetingHostConfig::default()
    });
    let (first, _) = live_meeting(&mut book);
    assert_eq!(
        book.open(host(), &issuer(), MID).unwrap_err(),
        CoreError::Meeting(MeetingFailure::QuotaExhausted)
    );
    assert!(book.holds(&first));
}

#[test]
fn eviction_that_cannot_make_room_evicts_nothing() {
    let mut book = MeetingBook::new(MeetingHostConfig {
        window_admits: 4,
        ..MeetingHostConfig::default()
    });
    let (held, held_epochs) = live_meeting(&mut book);
    let (live, _) = live_meeting(&mut book);
    let paired = book.on_stream_end(
        &held,
        held_epochs[0],
        1,
        MeetingStreamOutcome::Paired,
        MID + 1,
    );
    assert!(has_paired(&paired));
    assert_eq!(
        book.open(host(), &issuer(), MID + 2).unwrap_err(),
        CoreError::Meeting(MeetingFailure::QuotaExhausted),
        "releasing a held meeting never refunds the window"
    );
    assert!(book.holds(&held), "the held meeting stays");
    assert!(book.holds(&live));
}

#[test]
fn the_window_mirror_is_charged_only_when_the_relay_admits() {
    let mut book = book();
    assert_eq!(book.window_room(MID), 16);
    let (id, actions) = open_at(&mut book, MID);
    assert_eq!(book.window_room(MID), 16, "open charges nothing");
    let epochs = registers(&actions);
    book.on_registered(&id, epochs[0], 1, MeetingAdmission::Ticket, MID);
    assert_eq!(book.window_room(MID), 15);
    book.on_register_refused(&id, epochs[1], 1, "rate_limited", MID);
    assert_eq!(book.window_room(MID), 15, "a refusal never charges");
    assert_eq!(book.window_room(MID + 899), 15);
    assert_eq!(book.window_room(MID + 900), 16, "admissions age out");
}

#[test]
fn a_re_registration_charges_the_window_when_admitted() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    assert_eq!(book.window_room(MID), 14);
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, MID + 1);
    assert_eq!(registers(&out), vec![epochs[0]]);
    assert_eq!(
        book.window_room(MID + 1),
        14,
        "an attempt is not an admission"
    );
    book.on_registered(&id, epochs[0], 2, MeetingAdmission::Ticket, MID + 1);
    assert_eq!(book.window_room(MID + 1), 13);
}

#[test]
fn the_window_mirror_refuses_a_span_that_would_overflow_it() {
    let mut book = MeetingBook::new(MeetingHostConfig {
        code_ttl_secs: 300,
        window_admits: 1,
        ..MeetingHostConfig::default()
    });
    let t0 = BASE + 200;
    let (_, actions) = open_at(&mut book, t0);
    assert_eq!(registers(&actions).len(), 1);
    assert_eq!(
        book.open(host(), &issuer(), t0 + 1).unwrap_err(),
        CoreError::Meeting(MeetingFailure::QuotaExhausted),
        "an unregistered span already reserves its admissions"
    );
}

#[test]
fn the_window_mirror_frees_up_after_900_seconds() {
    let mut book = MeetingBook::new(MeetingHostConfig {
        code_ttl_secs: 300,
        window_admits: 1,
        ..MeetingHostConfig::default()
    });
    let t0 = BASE + 200;
    let (id, actions) = open_at(&mut book, t0);
    book.on_registered(&id, registers(&actions)[0], 1, MeetingAdmission::Ticket, t0);
    assert_eq!(
        book.open(host(), &issuer(), t0 + 400).unwrap_err(),
        CoreError::Meeting(MeetingFailure::QuotaExhausted),
        "the meeting expired but its admission still counts"
    );
    assert!(book.open(host(), &issuer(), t0 + 900).is_ok());
}

#[test]
fn expiry_frees_meeting_slots_for_open_before_the_next_tick() {
    let mut book = book();
    for _ in 0..MAX_LIVE_MEETING_CODES {
        live_meeting(&mut book);
    }
    let later = MID + 901;
    let (_, actions) = book
        .open(host(), &issuer(), later)
        .expect("expired meetings no longer hold slots");
    assert!(!registers(&actions).is_empty());
    let expired = actions
        .iter()
        .filter(|a| matches!(a, MeetingAction::Expired { .. }))
        .count();
    assert_eq!(
        expired, MAX_LIVE_MEETING_CODES,
        "a successful open reaps them"
    );
}

// ---------------------------------------------------------------------------
// H9: admission
// ---------------------------------------------------------------------------

#[test]
fn mixed_admissions_report_open_and_all_tickets_report_ticket() {
    for (a, b, want) in [
        (
            MeetingAdmission::Ticket,
            MeetingAdmission::Ticket,
            MeetingAdmission::Ticket,
        ),
        (
            MeetingAdmission::Ticket,
            MeetingAdmission::Open,
            MeetingAdmission::Open,
        ),
        (
            MeetingAdmission::Open,
            MeetingAdmission::Ticket,
            MeetingAdmission::Open,
        ),
        (
            MeetingAdmission::Open,
            MeetingAdmission::Open,
            MeetingAdmission::Open,
        ),
    ] {
        let mut book = book();
        let (id, actions) = open_at(&mut book, MID);
        let epochs = registers(&actions);
        book.on_registered(&id, epochs[0], 1, a, MID);
        assert_eq!(book.admission(&id), None, "not decided before reveal");
        book.on_registered(&id, epochs[1], 1, b, MID);
        assert_eq!(book.admission(&id), Some(want), "{a:?} {b:?}");
    }
}

#[test]
fn a_later_re_registration_does_not_change_the_reported_admission() {
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Decoy, MID + 1);
    book.on_registered(&id, epochs[0], 2, MeetingAdmission::Open, MID + 2);
    assert_eq!(book.admission(&id), Some(MeetingAdmission::Ticket));
}

// ---------------------------------------------------------------------------
// H6: separate stores (Q1)
// ---------------------------------------------------------------------------

#[test]
fn a_failed_wire_v1_claim_on_the_endpoint_manager_never_charges_a_meeting_code() {
    let mut book = book();
    let (id, _) = live_meeting(&mut book);
    let mut endpoint = PairingManager::new(PairingConfig::default());
    endpoint
        .issue_code(PairingCodeKind::Remote3Group, MID)
        .unwrap();
    for _ in 0..10 {
        assert!(
            endpoint
                .verify_claim(&[1; 32], &[2; 32], PairingPathKind::Remote, MID)
                .is_err()
        );
    }
    assert_eq!(endpoint.live_code_count(MID), 0, "its own code was charged");
    assert!(
        book.code_is_live(&id, MID),
        "the meeting code was not charged"
    );
    let (other, _) = live_meeting(&mut book);
    assert!(book.code_is_live(&other, MID));
}

fn identity(tag: u8, host_id: Option<&str>) -> EndpointIdentity {
    let id = EndpointIdentity::from_keys(
        StaticKeypair::from_scalar([tag; 32]),
        SigningKeypair::from_seed([tag.wrapping_add(1); 32]),
    );
    match host_id {
        Some(h) => id.with_host_id(h),
        None => id,
    }
}

fn wire(actions: &[V2PairAction]) -> Vec<u8> {
    let mut out = Vec::new();
    for action in actions {
        if let V2PairAction::WriteBytes(bytes) = action {
            out.extend_from_slice(bytes);
        }
    }
    out
}

fn meeting_wire(actions: &[MeetingPairAction]) -> Vec<u8> {
    let mut out = Vec::new();
    for action in actions {
        if let MeetingPairAction::WriteBytes(bytes) = action {
            out.extend_from_slice(bytes);
        }
    }
    out
}

struct Pairing {
    sas: String,
    client: MeetingPairOutcome,
}

/// Runs a full Wire v2 PAKE exchange against the book's manager for `id`.
fn pair_over(
    book: &mut MeetingBook,
    id: &MeetingId,
    host: &EndpointIdentity,
    host_roster: &mut Roster,
    client: &EndpointIdentity,
    now: u64,
) -> Pairing {
    let params = PakeArgon2Params::for_testing_only();
    let code = MeetingCode::parse_typed(book.reveal_code(id).unwrap()).unwrap();
    let mut init =
        V2PakePairInitiator::for_meeting(client, "Cli", "cli", code, params).expect("initiator");
    let mut resp = book.responder(id, host, params).expect("responder");
    let mut to_resp = meeting_wire(&init.start().unwrap());
    let mut host_outcome = None;
    let mut client_outcome = None;
    for _ in 0..6 {
        let acts = resp.feed_bytes(book, &to_resp, now, host_roster).unwrap();
        for a in &acts {
            if let V2PairAction::Completed(o) = a {
                host_outcome = Some(o.clone());
            }
        }
        let back = wire(&acts);
        let from_init = init.feed_bytes(&back).unwrap();
        for a in &from_init {
            if let MeetingPairAction::Completed(o) = a {
                client_outcome = Some((**o).clone());
            }
        }
        if host_outcome.is_some() && client_outcome.is_some() {
            break;
        }
        to_resp = meeting_wire(&from_init);
    }
    let host = host_outcome.expect("host outcome");
    let client = client_outcome.expect("client outcome");
    let V2PairOutcome::ResponderPending { pairing_sas, .. } = &host else {
        panic!("responder outcome: {host:?}");
    };
    Pairing {
        sas: pairing_sas.clone(),
        client,
    }
}

#[test]
fn a_meeting_code_never_matches_on_an_identity_mailbox_responder() {
    let mut book = book();
    let (id, _) = live_meeting(&mut book);
    let code = MeetingCode::parse_typed(book.reveal_code(&id).unwrap()).unwrap();
    let params = PakeArgon2Params::for_testing_only();
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let mut init = V2PakePairInitiator::for_meeting(&cli, "Cli", "cli", code, params).unwrap();
    let mut resp = V2PakePairResponder::new(&host, PairingPathKind::Remote, params).unwrap();
    let mut endpoint = PairingManager::new(PairingConfig::default());
    endpoint
        .issue_code(PairingCodeKind::Remote3Group, MID)
        .unwrap();
    let mut roster = Roster::new();
    let acts = resp
        .feed_bytes(
            &meeting_wire(&init.start().unwrap()),
            MID,
            &mut endpoint,
            &mut roster,
        )
        .unwrap();
    assert_eq!(
        init.feed_bytes(&wire(&acts)).unwrap_err(),
        CoreError::PairingAuthFailed,
        "the identity responder answers a meeting code with a decoy"
    );
    assert_eq!(endpoint.live_code_count(MID), 1, "no code was charged");
    assert!(roster.pending_hosts_json().as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// H7: sas_required
// ---------------------------------------------------------------------------

fn meeting_pairing(
    host_roster: &mut Roster,
    client_roster: &mut Roster,
    host: &EndpointIdentity,
    client: &EndpointIdentity,
) -> Pairing {
    let mut book = book();
    let (id, _) = live_meeting(&mut book);
    let pairing = pair_over(&mut book, &id, host, host_roster, client, MID + 10);
    client_roster
        .apply_meeting_pair_outcome(&pairing.client, "Studio", Vec::new())
        .expect("client claim");
    pairing
}

#[test]
fn a_meeting_pairing_flags_the_host_side_client_entry_and_blocks_sasless_confirm() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let (mut host_roster, mut cli_roster) = (Roster::new(), Roster::new());
    let pairing = meeting_pairing(&mut host_roster, &mut cli_roster, &host, &cli);
    let id = cli.device_id();
    let entry = host_roster.get(&id).expect("entry");
    assert_eq!(entry.state, PeerState::Pending);
    assert!(entry.sas_required);
    assert_eq!(
        entry.last_pairing_sas.as_deref(),
        Some(pairing.sas.as_str())
    );

    assert!(host_roster.confirm_peer_without_sas(&id).is_err());
    assert_eq!(
        host_roster.confirm_peer(&id, None).unwrap_err(),
        CoreError::ProtocolViolation("pairing SAS required")
    );
    assert!(host_roster.confirm_peer(&id, Some("wrong")).is_err());
    assert_eq!(host_roster.get(&id).unwrap().state, PeerState::Pending);

    let confirmed = host_roster.confirm_peer(&id, Some(&pairing.sas)).unwrap();
    assert_eq!(confirmed.state, PeerState::Active);
    assert!(!confirmed.sas_required, "the flag clears on active");
    let json = serde_json::to_value(&host_roster).unwrap();
    assert!(json["entries"][&id].get("sas_required").is_none());
}

#[test]
fn a_meeting_pairing_flags_the_client_claim_and_blocks_sasless_confirm() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let (mut host_roster, mut cli_roster) = (Roster::new(), Roster::new());
    let pairing = meeting_pairing(&mut host_roster, &mut cli_roster, &host, &cli);
    let claims = cli_roster.pending_hosts_json();
    let claims = claims.as_array().unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0]["sas_required"], serde_json::json!(true));
    assert_eq!(claims[0]["pairing_sas"], serde_json::json!(pairing.sas));

    let host_label = host.host_id();
    assert!(cli_roster.confirm_peer_without_sas(host_label).is_err());
    assert_eq!(
        cli_roster.confirm_peer(host_label, None).unwrap_err(),
        CoreError::ProtocolViolation("pairing SAS required")
    );
    assert_eq!(cli_roster.pending_hosts_json().as_array().unwrap().len(), 1);

    let confirmed = cli_roster
        .confirm_peer(host_label, Some(&pairing.sas))
        .unwrap();
    assert_eq!(confirmed.state, PeerState::Active);
    assert!(!confirmed.sas_required);
    assert!(
        cli_roster
            .pending_hosts_json()
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_flagged_entry_with_no_recorded_sas_still_cannot_confirm() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let (mut host_roster, mut cli_roster) = (Roster::new(), Roster::new());
    meeting_pairing(&mut host_roster, &mut cli_roster, &host, &cli);
    let id = cli.device_id();

    let mut host_json = serde_json::to_value(&host_roster).unwrap();
    host_json["entries"][&id]
        .as_object_mut()
        .unwrap()
        .remove("last_pairing_sas");
    let mut stripped_host: Roster = serde_json::from_value(host_json).unwrap();
    assert!(stripped_host.get(&id).unwrap().sas_required);
    assert!(stripped_host.get(&id).unwrap().last_pairing_sas.is_none());
    assert!(stripped_host.confirm_peer(&id, None).is_err());
    assert!(stripped_host.confirm_peer(&id, Some("anything")).is_err());
    assert!(stripped_host.confirm_peer_without_sas(&id).is_err());

    let mut cli_json = serde_json::to_value(&cli_roster).unwrap();
    cli_json["pending_hosts"][0]
        .as_object_mut()
        .unwrap()
        .remove("last_pairing_sas");
    let mut stripped_cli: Roster = serde_json::from_value(cli_json).unwrap();
    let label = host.host_id();
    assert!(stripped_cli.confirm_peer(label, None).is_err());
    assert!(stripped_cli.confirm_peer_without_sas(label).is_err());
    assert_eq!(
        stripped_cli.pending_hosts_json().as_array().unwrap().len(),
        1
    );
}

#[test]
fn an_unflagged_entry_without_a_recorded_sas_confirms_as_before() {
    let cli = identity(0x51, None);
    let mut roster = Roster::new();
    roster
        .record_pending_pair(
            *cli.static_key().public_bytes(),
            None,
            "Cli".into(),
            "cli".into(),
            "abcd".into(),
        )
        .unwrap();
    let id = cli.device_id();
    assert!(!roster.get(&id).unwrap().sas_required);
    roster.confirm_peer_without_sas(&id).unwrap();
    assert_eq!(roster.get(&id).unwrap().state, PeerState::Active);
}

#[test]
fn sas_required_round_trips_through_serde_and_is_omitted_when_false() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let (mut host_roster, mut cli_roster) = (Roster::new(), Roster::new());
    meeting_pairing(&mut host_roster, &mut cli_roster, &host, &cli);
    let id = cli.device_id();
    let json = serde_json::to_value(&host_roster).unwrap();
    assert_eq!(
        json["entries"][&id]["sas_required"],
        serde_json::json!(true)
    );
    let again: Roster = serde_json::from_value(json.clone()).unwrap();
    assert!(again.get(&id).unwrap().sas_required);
    assert_eq!(serde_json::to_value(&again).unwrap(), json);

    let cli_json = serde_json::to_value(&cli_roster).unwrap();
    assert_eq!(
        cli_json["pending_hosts"][0]["sas_required"],
        serde_json::json!(true)
    );
    let cli_again: Roster = serde_json::from_value(cli_json).unwrap();
    assert!(
        cli_again.pending_hosts_json()[0]["sas_required"]
            .as_bool()
            .unwrap()
    );

    let mut plain = Roster::new();
    plain
        .record_pending_pair(
            *cli.static_key().public_bytes(),
            None,
            "Cli".into(),
            "cli".into(),
            "abcd".into(),
        )
        .unwrap();
    let plain_json = serde_json::to_value(&plain).unwrap();
    assert!(plain_json["entries"][&id].get("sas_required").is_none());
}

#[test]
fn a_flag_survives_a_non_meeting_re_record_of_the_same_pending_entry() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let (mut host_roster, mut cli_roster) = (Roster::new(), Roster::new());
    meeting_pairing(&mut host_roster, &mut cli_roster, &host, &cli);
    let id = cli.device_id();
    host_roster
        .record_pending_pair(
            *cli.static_key().public_bytes(),
            Some(cli.signing_key().public_key().clone()),
            "Cli".into(),
            "cli".into(),
            "later".into(),
        )
        .unwrap();
    assert!(
        host_roster.get(&id).unwrap().sas_required,
        "a plain record never clears the flag"
    );
    assert!(host_roster.confirm_peer(&id, None).is_err());
}

// ---------------------------------------------------------------------------
// H8: re-pairing an active peer
// ---------------------------------------------------------------------------

#[test]
fn re_pairing_an_active_peer_with_identical_keys_keeps_it_active_without_the_flag() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let mut host_roster = Roster::new();
    host_roster
        .record_pending_pair(
            *cli.static_key().public_bytes(),
            Some(cli.signing_key().public_key().clone()),
            "Cli".into(),
            "cli".into(),
            "s1".into(),
        )
        .unwrap();
    let id = cli.device_id();
    host_roster.confirm_peer(&id, Some("s1")).unwrap();

    let mut cli_roster = Roster::new();
    cli_roster
        .insert_pinned_host(
            host.host_id().to_owned(),
            "Studio".into(),
            *host.static_key().public_bytes(),
            Some(host.signing_key().public_key().clone()),
            host.rotation_seq(),
            Vec::new(),
        )
        .unwrap();

    let mut book = book();
    let (meeting, _) = live_meeting(&mut book);
    let pairing = pair_over(&mut book, &meeting, &host, &mut host_roster, &cli, MID + 10);
    cli_roster
        .apply_meeting_pair_outcome(&pairing.client, "Studio", Vec::new())
        .unwrap();

    let host_entry = host_roster.get(&id).unwrap();
    assert_eq!(host_entry.state, PeerState::Active);
    assert!(!host_entry.sas_required);
    let client_entry = cli_roster.get(host.host_id()).unwrap();
    assert_eq!(client_entry.state, PeerState::Active);
    assert!(!client_entry.sas_required);
    assert!(
        cli_roster
            .pending_hosts_json()
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_meeting_pairing_that_brings_a_new_signing_key_demotes_an_active_peer_with_the_flag() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let mut host_roster = Roster::new();
    host_roster
        .record_pending_pair(
            *cli.static_key().public_bytes(),
            None,
            "Cli".into(),
            "cli".into(),
            "s1".into(),
        )
        .unwrap();
    let id = cli.device_id();
    host_roster.confirm_peer(&id, Some("s1")).unwrap();
    assert_eq!(host_roster.get(&id).unwrap().state, PeerState::Active);

    let mut book = book();
    let (meeting, _) = live_meeting(&mut book);
    let pairing = pair_over(&mut book, &meeting, &host, &mut host_roster, &cli, MID + 10);

    let entry = host_roster.get(&id).unwrap();
    assert_eq!(entry.state, PeerState::Pending);
    assert!(entry.sas_required);
    assert!(host_roster.confirm_peer(&id, None).is_err());
    assert!(host_roster.confirm_peer_without_sas(&id).is_err());
    host_roster.confirm_peer(&id, Some(&pairing.sas)).unwrap();
    assert!(!host_roster.get(&id).unwrap().sas_required);
}

#[test]
fn a_non_meeting_pairing_never_sets_the_flag() {
    let host = identity(0x41, Some("host-plain"));
    let cli = identity(0x51, None);
    let params = PakeArgon2Params::for_testing_only();
    let mut manager = PairingManager::new(PairingConfig::default());
    let code = manager
        .issue_code(PairingCodeKind::Remote3Group, MID)
        .unwrap();
    let mut init = V2PakePairInitiator::new(&cli, "Cli", "cli", &code, None, params).unwrap();
    let mut resp = V2PakePairResponder::new(&host, PairingPathKind::Remote, params).unwrap();
    let mut roster = Roster::new();
    let mut to_resp = wire(&init.start().unwrap());
    let mut client = None;
    for _ in 0..6 {
        let acts = resp
            .feed_bytes(&to_resp, MID, &mut manager, &mut roster)
            .unwrap();
        let from_init = init.feed_bytes(&wire(&acts)).unwrap();
        for a in &from_init {
            if let V2PairAction::Completed(o) = a {
                client = Some(o.clone());
            }
        }
        if client.is_some() {
            break;
        }
        to_resp = wire(&from_init);
    }
    assert!(
        roster
            .get(&cli.device_id())
            .is_some_and(|e| !e.sas_required)
    );
    let mut cli_roster = Roster::new();
    cli_roster
        .apply_v2_pair_initiator_outcome(&client.unwrap(), "Plain", Vec::new())
        .unwrap();
    assert_eq!(
        cli_roster.pending_hosts_json()[0]["sas_required"],
        serde_json::json!(false)
    );
}

// ---------------------------------------------------------------------------
// Errors and ids
// ---------------------------------------------------------------------------

#[test]
fn meeting_failures_have_stable_codes_reasons_and_display() {
    let table = [
        (
            MeetingFailure::RelayUnsupported,
            "meeting_relay_unsupported",
            "relay_unsupported",
        ),
        (
            MeetingFailure::QuotaExhausted,
            "meeting_quota_exhausted",
            "quota_exhausted",
        ),
        (
            MeetingFailure::RelayFull,
            "meeting_relay_full",
            "relay_full",
        ),
        (
            MeetingFailure::RelayError,
            "meeting_relay_error",
            "relay_error",
        ),
        (
            MeetingFailure::AdmissionRequired,
            "meeting_admission_required",
            "admission_required",
        ),
        (MeetingFailure::Displaced, "meeting_displaced", "displaced"),
        (MeetingFailure::DecoyCap, "meeting_decoy_cap", "decoy_cap"),
        (
            MeetingFailure::CodeSpent,
            "meeting_code_spent",
            "code_spent",
        ),
    ];
    let mut shown = std::collections::BTreeSet::new();
    for (failure, code, reason) in table {
        assert_eq!(CoreError::Meeting(failure).code(), code);
        assert_eq!(failure.code(), code);
        assert_eq!(failure.reason(), reason);
        let text = failure.to_string();
        assert!(!text.is_empty());
        assert!(!text.contains('\u{2014}') && !text.contains('\u{2013}'));
        assert!(shown.insert(text), "Display strings are distinct");
        assert_eq!(
            CoreError::Meeting(failure).to_string(),
            format!("meeting failed: {failure}")
        );
    }
    assert_eq!(CoreError::MeetingNotFound.code(), "meeting_not_found");
    assert_eq!(CoreError::MeetingExpired.code(), "meeting_expired");
}

#[test]
fn meeting_ids_render_as_32_lowercase_hex_characters() {
    let id = MeetingId([0xAB; 16]);
    assert_eq!(id.to_string(), "ab".repeat(16));
    let mut book = book();
    let (real, _) = open_at(&mut book, MID);
    assert_eq!(real.to_string().len(), 32);
}

#[test]
fn the_book_debug_output_never_prints_a_code() {
    let mut book = book();
    let (id, _) = live_meeting(&mut book);
    let code = book.reveal_code(&id).unwrap().to_owned();
    assert!(!format!("{book:?}").contains(&code));
}

#[test]
fn the_book_builds_a_flagged_responder_only_for_a_meeting_it_holds() {
    let mut book = book();
    let (id, _) = live_meeting(&mut book);
    let params = PakeArgon2Params::for_testing_only();
    let host = identity(0x41, Some("host-meeting"));
    assert!(book.responder(&id, &host, params).is_ok());
    assert_eq!(
        book.responder(&MeetingId([3; 16]), &host, params)
            .unwrap_err(),
        CoreError::MeetingNotFound
    );
    book.tick(MID + 900);
    assert_eq!(
        book.responder(&id, &host, params).unwrap_err(),
        CoreError::MeetingExpired
    );
}

#[test]
fn a_meeting_outcome_reaches_only_the_flagging_apply_methods() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let (mut host_roster, mut cli_roster) = (Roster::new(), Roster::new());
    let pairing = meeting_pairing(&mut host_roster, &mut cli_roster, &host, &cli);
    assert_eq!(pairing.client.host_id(), host.host_id());
    assert_eq!(pairing.client.pairing_sas(), pairing.sas);
    assert_eq!(pairing.client.device_id(), cli.device_id());
    assert_eq!(
        pairing.client.host_static_pub(),
        host.static_key().public_bytes()
    );

    let mut plan_roster = Roster::new();
    let plan = tendril_core::pairing::PersistPlan::default();
    plan_roster
        .apply_meeting_pair_outcome_with_plan(&pairing.client, "Studio", &plan)
        .unwrap();
    assert!(
        plan_roster.pending_hosts_json()[0]["sas_required"]
            .as_bool()
            .unwrap()
    );
    assert!(plan_roster.confirm_peer(host.host_id(), None).is_err());
}

/// Runs the exchange against a host roster that revokes the client, so the responder burns the
/// code and records no peer.
fn spend_code_without_a_peer(
    book: &mut MeetingBook,
    id: &MeetingId,
    host: &EndpointIdentity,
    client: &EndpointIdentity,
    now: u64,
) {
    let params = PakeArgon2Params::for_testing_only();
    let code = MeetingCode::parse_typed(book.reveal_code(id).unwrap()).unwrap();
    let mut init = V2PakePairInitiator::for_meeting(client, "Cli", "cli", code, params).unwrap();
    let mut resp = book.responder(id, host, params).unwrap();
    let mut roster = Roster::new();
    roster
        .record_pending_pair(
            *client.static_key().public_bytes(),
            None,
            "Cli".into(),
            "cli".into(),
            "s".into(),
        )
        .unwrap();
    roster.revoke_peer(&client.device_id()).unwrap();
    let mut to_resp = meeting_wire(&init.start().unwrap());
    for _ in 0..4 {
        let acts = resp.feed_bytes(book, &to_resp, now, &mut roster).unwrap();
        if acts
            .iter()
            .any(|a| matches!(a, V2PairAction::Completed(V2PairOutcome::Rejected { .. })))
        {
            return;
        }
        to_resp = meeting_wire(&init.feed_bytes(&wire(&acts)).unwrap());
    }
    panic!("the responder never rejected the revoked client");
}

#[test]
fn a_burned_code_with_no_recorded_peer_ends_the_meeting_as_code_spent() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    spend_code_without_a_peer(&mut book, &id, &host, &cli, MID + 10);
    assert!(!book.code_is_live(&id, MID + 11), "the responder burned it");
    assert!(book.holds(&id), "nothing reported yet");
    let out = book.on_stream_end(
        &id,
        epochs[0],
        1,
        MeetingStreamOutcome::FailedAfterMatch,
        MID + 12,
    );
    assert_eq!(failed(&out), Some(MeetingFailure::CodeSpent));
    assert!(!has_paired(&out));
    assert!(registers(&out).is_empty());
    assert!(!book.holds(&id));
}

#[test]
fn another_stream_ending_between_the_record_and_the_paired_report_cannot_lose_the_pairing() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let mut host_roster = Roster::new();
    pair_over(&mut book, &id, &host, &mut host_roster, &cli, MID + 10);
    assert!(!book.code_is_live(&id, MID + 11), "A burned the code");

    let b = book.on_stream_end(
        &id,
        epochs[1],
        1,
        MeetingStreamOutcome::BadPreamble,
        MID + 12,
    );
    assert_eq!(failed(&b), None, "B must not end the meeting");
    assert!(has_paired(&b), "the recorded peer is reported by B's call");
    assert!(book.holds(&id));

    let a = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Paired, MID + 13);
    assert!(!has_paired(&a), "reported once");
    assert_eq!(failed(&a), None);
    assert!(book.holds(&id));
}

#[test]
fn a_recorded_peer_is_reported_by_tick_when_no_stream_end_comes() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let mut book = book();
    let (id, _) = live_meeting(&mut book);
    let mut host_roster = Roster::new();
    pair_over(&mut book, &id, &host, &mut host_roster, &cli, MID + 10);
    let out = book.tick(MID + 11);
    assert!(has_paired(&out));
    assert!(!has_paired(&book.tick(MID + 12)));
    let expired = book.tick(MID + 900);
    assert!(has_expired(&expired));
}

#[test]
fn a_recorded_peer_is_reported_before_the_meeting_expires() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let mut book = book();
    let (id, _) = live_meeting(&mut book);
    let mut host_roster = Roster::new();
    pair_over(&mut book, &id, &host, &mut host_roster, &cli, MID + 10);
    let out = book.tick(MID + 900);
    let paired_at = out
        .iter()
        .position(|a| matches!(a, MeetingAction::Paired { .. }))
        .expect("paired");
    let expired_at = out
        .iter()
        .position(|a| matches!(a, MeetingAction::Expired { .. }))
        .expect("expired");
    assert!(paired_at < expired_at);
}

#[test]
fn a_recorded_peer_reported_as_paired_holds_the_meeting_even_with_a_burned_code() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let mut book = book();
    let (id, epochs) = live_meeting(&mut book);
    let mut host_roster = Roster::new();
    pair_over(&mut book, &id, &host, &mut host_roster, &cli, MID + 10);
    let out = book.on_stream_end(&id, epochs[0], 1, MeetingStreamOutcome::Paired, MID + 12);
    assert!(has_paired(&out));
    assert_eq!(failed(&out), None);
    assert!(book.holds(&id));
}

#[test]
fn the_split_msg1_path_pairs_through_the_book_and_flags_the_entry() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let params = PakeArgon2Params::for_testing_only();
    let mut book = book();
    let (id, _) = live_meeting(&mut book);
    let code = MeetingCode::parse_typed(book.reveal_code(&id).unwrap()).unwrap();
    let mut init = V2PakePairInitiator::for_meeting(&cli, "Cli", "cli", code, params).unwrap();
    let mut resp = book.responder(&id, &host, params).unwrap();
    assert_eq!(resp.id(), &id);
    assert!(resp.is_awaiting_pake_msg1());
    let msg1 = meeting_wire(&init.start().unwrap());
    let work = resp.parse_pake_msg1_header(&msg1).unwrap().unwrap();
    let inputs = resp.msg1_inputs(&mut book, &work, MID + 5).unwrap();
    let matched = MeetingResponder::evaluate_pake_msg1(&work, &inputs).unwrap();
    assert!(matched.is_some());
    let acts = resp
        .finish_pake_msg1(&mut book, work, matched, MID + 5)
        .unwrap();
    let msg3 = meeting_wire(&init.feed_bytes(&wire(&acts)).unwrap());
    let mut roster = Roster::new();
    let done = resp
        .feed_bytes(&mut book, &msg3, MID + 6, &mut roster)
        .unwrap();
    assert!(done.iter().any(|a| matches!(
        a,
        V2PairAction::Completed(V2PairOutcome::ResponderPending { .. })
    )));
    let entry = roster.get(&cli.device_id()).unwrap();
    assert!(entry.sas_required);
    assert!(!book.code_is_live(&id, MID + 7));
}

#[test]
fn a_responder_outlives_neither_its_meeting_nor_the_book() {
    let host = identity(0x41, Some("host-meeting"));
    let params = PakeArgon2Params::for_testing_only();
    let mut book = book();
    let (id, _) = live_meeting(&mut book);
    let mut resp = book.responder(&id, &host, params).unwrap();
    book.close(&id, MID + 1);
    let mut roster = Roster::new();
    assert_eq!(
        resp.feed_bytes(&mut book, &[0x54], MID + 2, &mut roster)
            .unwrap_err(),
        CoreError::MeetingNotFound
    );
}

#[test]
fn evicting_a_meeting_that_just_recorded_a_peer_still_reports_the_pairing() {
    let host = identity(0x41, Some("host-meeting"));
    let cli = identity(0x51, None);
    let mut book = book();
    let (first, _) = live_meeting(&mut book);
    for _ in 1..MAX_LIVE_MEETING_CODES {
        live_meeting(&mut book);
    }
    let mut host_roster = Roster::new();
    pair_over(&mut book, &first, &host, &mut host_roster, &cli, MID + 10);
    let (_, actions) = open_at(&mut book, MID + 11);
    let paired_at = actions
        .iter()
        .position(|a| matches!(a, MeetingAction::Paired { id } if *id == first))
        .expect("the eviction reports the pairing");
    let closed_at = actions
        .iter()
        .position(|a| matches!(a, MeetingAction::CloseRegistration { id, .. } if *id == first))
        .expect("the eviction releases the registrations");
    assert!(paired_at < closed_at);
    assert!(!book.holds(&first));
}
