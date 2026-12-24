// Host half: show a pairing URI, confirm the client, grant, then talk.
import Foundation
import Quickstart
import Tendril

setvbuf(stdout, nil, _IOLBF, 0)  // flush each line, also when the output is a pipe
let environment = ProcessInfo.processInfo.environment

// In memory here. Pass stateDir to keep the identity, sealed with the Keychain.
let host = try TendrilEndpoint(hostId: "laptop")
let address = try host.serveDirect(listenAddr: environment["TENDRIL_LISTEN"] ?? "0.0.0.0:7000")
// Show the URI as a QR code. The client scans or pastes it.
print("URI:", try object(host.issuePairingUri())["uri"] as! String)
// Or the client types the code and this host's address.
print("ADDRESS:", address)
print("CODE:", try host.issueCode(kind: "lan"))

let request = try object(host.pairAccept(timeoutMs: waitMs))
let device = request["device_id"] as! String
let sas = request["sas"] as! String
print("SAS:", sas)
print("Does the client show the same check string? [y/N]")
guard readLine() == "y" else { exit(1) }
try host.confirmPeer(peerId: device, sas: sas)
print("CONFIRMED")

// grant hand-over: begin
// Minting a grant does not send it. Send it over a first session, which holds no
// capability. The client keeps it and reconnects presenting it.
let grant = try host.mintGrant(peerId: device, capsJson: #"["notes.sync"]"#, ttlSecs: 3600)
let first = try host.acceptSession(timeoutMs: waitMs)
guard try first.peerId() == device else { fatalError("another device connected first") }
try first.sendData(Data(grant.utf8))
_ = try nextData(first)  // returns nil when the client closes
// grant hand-over: end

let session = try host.acceptSession(timeoutMs: waitMs)
guard try session.authorize("notes.sync") else { fatalError("no valid grant presented") }
print("authorize(notes.sync): true")
let message = try nextData(session) ?? Data()
print("received:", String(decoding: message, as: UTF8.self))
try session.sendData(Data("hello from the host".utf8))
_ = try nextData(session)
