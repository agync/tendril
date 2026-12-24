//! Host half: show a pairing URI, confirm the client, grant, then talk.
//!
//! The identity and roster live in memory here. `StateStore` persists both.

use std::sync::{Arc, Mutex};

use tendril_core::crypto::random_bytes;
use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{
    IssueOptions, PairOutcome, PairingCodeKind, PairingConfig, PairingManager,
};
use tendril_core::roster::Roster;
use tendril_quickstart::{Result, WAIT, confirm, next_data, now};
use tendril_runtime::{
    AddressSource, AdvertiseInputs, AdvertiseMode, ConcurrentSession, DEFAULT_PRE_AUTH_TIMEOUT,
    DirectListener, InboundRouter, PathListener, RosterAccess, RouteAnnouncer, ServedListener,
    SessionDriver, drive_pair_responder_with_options, pairing_path_kind_for_stream,
};

async fn accept(
    router: &InboundRouter,
    identity: &EndpointIdentity,
    roster: &Mutex<Roster>,
) -> Result<ConcurrentSession> {
    let (stream, guard) = router
        .recv_session(WAIT)
        .await
        .map_err(|()| "no session")?
        .ok_or("listener closed")?;
    let session = SessionDriver::accept_locked(
        stream,
        identity,
        roster,
        now(),
        Some(router.rate_limiter()),
        Some(guard),
        DEFAULT_PRE_AUTH_TIMEOUT,
    )
    .await?;
    Ok(session.into_concurrent())
}

#[tokio::main]
async fn main() -> Result<()> {
    let identity = EndpointIdentity::generate()?.try_with_host_id("laptop")?;
    let roster = Arc::new(Mutex::new(Roster::new()));
    let codes = Mutex::new(PairingManager::new(PairingConfig::default()));

    let listen = std::env::var("TENDRIL_LISTEN").unwrap_or_else(|_| "0.0.0.0:7000".into());
    let listener = DirectListener::bind(listen.parse()?, None).await?;
    let address = listener.local_endpoint();
    let served = ServedListener::from_listener(listener.tcp_listener())?;
    let router = InboundRouter::new();
    router.spawn_listener(&tokio::runtime::Handle::current(), Box::new(listener));

    let announcer = RouteAnnouncer::new(
        identity.clone(),
        RosterAccess::new(None, Arc::clone(&roster)).with_local_signer(
            identity.host_id(),
            identity.signing_key().public_key().clone(),
        ),
        AdvertiseInputs {
            mode: AdvertiseMode::Auto,
            served_endpoints: vec![address.clone()],
            listeners: vec![served],
            advertised_endpoints: Vec::new(),
        },
        AddressSource::Native,
    );
    let issued = announcer.issue_pairing_uri(
        &codes,
        identity.host_id(),
        IssueOptions::default(),
        now() * 1000,
    )?;
    // Show the URI as a QR code. The client scans or pastes it.
    println!("URI: {}", issued.uri);
    // Or the client types the code and this host's address.
    println!("ADDRESS: {address}");
    let code = codes
        .lock()
        .map_err(|_| "poisoned")?
        .issue_code(PairingCodeKind::Lan2Group, now())?;
    println!("CODE: {code}");

    let (mut stream, guard) = router
        .recv_pair(WAIT)
        .await
        .map_err(|()| "no client")?
        .ok_or("listener closed")?;
    let path = pairing_path_kind_for_stream(stream.as_ref());
    let paired = drive_pair_responder_with_options(
        stream.as_mut(),
        &identity,
        &codes,
        &roster,
        path,
        now(),
        Some(router.rate_limiter()),
        Some(guard),
        DEFAULT_PRE_AUTH_TIMEOUT,
    )
    .await?;
    let PairOutcome::ResponderPending {
        device_id,
        pairing_sas,
        ..
    } = paired.outcome
    else {
        return Err("pairing was rejected".into());
    };
    println!("SAS: {pairing_sas}");
    confirm("Does the client show the same check string?")?;
    roster
        .lock()
        .map_err(|_| "poisoned")?
        .confirm_peer(&device_id, Some(&pairing_sas))?;
    println!("CONFIRMED");

    // grant hand-over: begin
    // Minting a grant does not send it. Send it over a first session, which holds no
    // capability. The client keeps it and reconnects presenting it.
    let grant = roster.lock().map_err(|_| "poisoned")?.mint_grant(
        &identity,
        &device_id,
        vec!["notes.sync".into()],
        now(),
        now() + 3600,
        random_bytes::<16>()?,
    )?;
    let first = accept(&router, &identity, &roster).await?;
    if first.peer_device_id().as_deref() != Some(device_id.as_str()) {
        return Err("another device connected before the one just paired".into());
    }
    first.send_data(&serde_json::to_vec(&grant)?).await?;
    next_data(&first, &roster).await?; // returns when the client closes
    // grant hand-over: end

    let session = accept(&router, &identity, &roster).await?;
    session.authorize_locked("notes.sync", now(), &roster).0?;
    println!("authorize(notes.sync): true");
    let data = next_data(&session, &roster).await?.ok_or("no message")?;
    println!("received: {}", String::from_utf8_lossy(&data));
    session.send_data(b"hello from the host").await?;
    next_data(&session, &roster).await?;
    Ok(())
}
