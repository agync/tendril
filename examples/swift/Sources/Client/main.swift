// Client half: `Client URI`, or `Client ADDRESS CODE` for a typed code.
import Foundation
import Quickstart
import Tendril

setvbuf(stdout, nil, _IOLBF, 0)  // flush each line, also when the output is a pipe
let arguments = Array(CommandLine.arguments.dropFirst())
// In memory here. Pass stateDir to keep the identity, sealed with the Keychain.
let client = try TendrilEndpoint(hostId: "phone")

// A URI pins the host and stores its routes, so no address is needed. After a
// typed code, the address comes from the host and both sides confirm.
let address: String? = arguments.count == 1 ? nil : arguments[0]
let paired = try object(
  address == nil
    ? client.pairUri(arguments[0])
    : client.pairInitiate(endpoint: arguments[0], code: arguments[1], deviceName: "phone"))
let hostId = paired["host_id"] as! String
let sas = paired["sas"] as! String
print("SAS:", sas)
print("Host confirmed, and both check strings match? [y/N]")
guard readLine() == "y" else { exit(1) }
if address != nil {
  try client.confirmPeer(peerId: hostId, sas: sas)  // hostId, not the device id
}

// grant hand-over: begin
let first = try client.connect(endpoint: address, targetHostId: hostId)
let grant = String(decoding: try nextData(first) ?? Data(), as: UTF8.self)
try first.close()
// grant hand-over: end

let session = try client.connect(endpoint: address, targetHostId: hostId, grantJson: grant)
try session.sendData(Data("hello from the client".utf8))
let reply = try nextData(session) ?? Data()
print("received:", String(decoding: reply, as: UTF8.self))
try session.close()
