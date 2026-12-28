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
// Grant on the open session: the client keeps the grant and presents it on later connects.
// Your policy chooses the capabilities by the peer id. Here: the device just paired.
let policy = [device: #"["notes.sync"]"#]
let session = try host.acceptSession(timeoutMs: waitMs)
if let caps = policy[try session.peerId()], try !session.authorize("notes.sync") {
  _ = try session.grant(capsJson: caps, ttlSecs: 3600)
}
// grant hand-over: end

guard try session.authorize("notes.sync") else { fatalError("this device may not sync notes") }
print("authorize(notes.sync): true")
let message = try nextData(session) ?? Data()
print("received:", String(decoding: message, as: UTF8.self))
try session.sendData(Data("hello from the host".utf8))
_ = try nextData(session)
