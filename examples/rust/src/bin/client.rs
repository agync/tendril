//! Client half: `client URI`, or `client ADDRESS CODE` for a typed code.

use std::sync::{Arc, Mutex};

use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{PairOutcome, PairingUri};
use tendril_core::roster::Roster;
use tendril_quickstart::{Result, confirm, next_data};
use tendril_runtime::providers::hints::{HintDialerConfig, HintDialers};
use tendril_runtime::{
    ConnectOpts, PairPolicyOptions, RosterAccess, SessionDriver, drive_pair_initiator_with_policy,
};

#[tokio::main]
async fn main() -> Result<()> {
    let identity = Arc::new(EndpointIdentity::generate()?.try_with_host_id("phone")?);
    let roster = Arc::new(Mutex::new(Roster::new()));
    let access = RosterAccess::new(None, Arc::clone(&roster));
    let dialers = Arc::new(HintDialers::new(HintDialerConfig::default()));

    // A URI pins the host and stores its routes, so no address is needed. After a
    // typed code, the address comes from the host and both sides confirm.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (address, code, uri) = match args.as_slice() {
        [uri] => {
            let uri = PairingUri::parse(uri)?;
            (None, uri.code.clone(), Some(uri))
        }
        [address, code] => (Some(address.clone()), code.clone(), None),
        _ => return Err("usage: client URI | client ADDRESS CODE".into()),
    };
    let mut options = PairPolicyOptions::new("phone", "rust", code, Arc::clone(&dialers));
    options.uri = uri;
    options.operator_endpoint.clone_from(&address);
    let paired = drive_pair_initiator_with_policy(Arc::clone(&identity), &access, options).await?;
    let PairOutcome::InitiatorPending {
        host_id,
        pairing_sas,
        ..
    } = paired.drive.outcome
    else {
        return Err("pairing was rejected".into());
    };
    println!("SAS: {pairing_sas}");
    confirm("Host confirmed, and both check strings match?")?;
    if address.is_some() {
        // host_id, not device_id
        access.update(|roster| {
            roster.confirm_peer(&host_id, Some(&pairing_sas))?;
            Ok(())
        })?;
    }

    // grant hand-over: begin
    // Name no grant: the host grants on the session, and the client keeps the grant.
    let mut options = ConnectOpts::new(dialers);
    options.operator_endpoint = address;
    let connected =
        SessionDriver::connect_with_policy_and_store(identity, &host_id, &access, options).await?;
    let session = connected.session.into_concurrent();
    // grant hand-over: end
    session.send_data(b"hello from the client").await?;
    let data = next_data(&session, &roster).await?.ok_or("no reply")?;
    println!("received: {}", String::from_utf8_lossy(&data));
    session.send_close(1000, "normal").await?;
    Ok(())
}
