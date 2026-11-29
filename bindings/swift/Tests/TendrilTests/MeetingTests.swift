import Dispatch
import Foundation
import Testing
import CTendril
@testable import Tendril

#if os(macOS) || os(Linux)

private final class MeetingBox<T>: @unchecked Sendable {
  private let lock = NSLock()
  private var value: T

  init(_ value: T) { self.value = value }

  func set(_ newValue: T) {
    lock.lock()
    defer { lock.unlock() }
    value = newValue
  }

  func get() -> T {
    lock.lock()
    defer { lock.unlock() }
    return value
  }
}

private func repoRoot() -> URL {
  URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
}

private func loadVector(_ name: String) throws -> [String: Any] {
  let url = repoRoot().appendingPathComponent("spec/vectors").appendingPathComponent(name)
  let obj = try JSONSerialization.jsonObject(with: Data(contentsOf: url))
  return try #require(obj as? [String: Any])
}

private func hexData(_ hex: String) -> Data {
  var out = Data(capacity: hex.count / 2)
  var idx = hex.startIndex
  while idx < hex.endIndex {
    let next = hex.index(idx, offsetBy: 2)
    out.append(UInt8(hex[idx..<next], radix: 16)!)
    idx = next
  }
  return out
}

private func meetingCode(of error: Error) -> String? {
  if case TendrilError.meeting(let code) = error {
    return code
  }
  return nil
}

private func startMeetingRelay(args: [String]) throws -> (Process, String) {
  let proc = Process()
  proc.executableURL = repoRoot().appendingPathComponent("target/debug/tendril-relay")
  proc.arguments = ["--listen", "127.0.0.1:0", "--host", "127.0.0.1"] + args
  var env = ProcessInfo.processInfo.environment
  env["RUST_LOG"] = "info"
  proc.environment = env

  let pipe = Pipe()
  proc.standardOutput = pipe
  proc.standardError = pipe
  try proc.run()

  let handle = pipe.fileHandleForReading
  let urlBox = MeetingBox<String?>(nil)
  let sem = DispatchSemaphore(value: 0)
  Thread {
    var seen = ""
    while true {
      let data = handle.availableData
      if data.isEmpty { break }
      seen += String(decoding: data, as: UTF8.self)
      if urlBox.get() == nil {
        for line in seen.split(separator: "\n") {
          guard let r = line.range(of: "ws://127.0.0.1:") else { continue }
          let tok = String(String(line[r.lowerBound...]).prefix { !" \t\r\"".contains($0) })
          if tok.hasSuffix("/v1/relay") {
            urlBox.set(tok)
            sem.signal()
            break
          }
        }
      }
    }
  }.start()

  guard sem.wait(timeout: .now() + 10.0) == .success, let url = urlBox.get() else {
    proc.terminate()
    throw TendrilError.ffi(code: -7, message: "tendril-relay startup failed")
  }
  return (proc, url)
}

@Suite
struct MeetingTests {
  @Test
  func meetingMailboxPubReplaysVectors() throws {
    let vectors = try loadVector("meeting.json")

    for case let c as [String: Any] in try #require(vectors["derivations"] as? [Any]) {
      let name = try #require(c["name"] as? String)
      let code = try #require(c["code"] as? String)
      let input = try #require(c["relay_host_input"] as? String)
      let epoch = try #require((c["epoch"] as? NSNumber)?.uint64Value)
      let want = hexData(try #require(c["mailbox_pub_hex"] as? String))
      let got =
        (c["relay_host_input_kind"] as? String) == "url"
        ? try TendrilCrypto.meetingMailboxPub(code: code, relayUrl: input, epoch: epoch)
        : try TendrilCrypto.meetingMailboxPub(code: code, relayHost: input, epoch: epoch)
      #expect(got == want, "\(name)")
    }

    for case let c as [String: Any] in try #require(vectors["rejections"] as? [Any]) {
      let code = try #require(c["code"] as? String)
      let expected = try #require(c["expected_error"] as? String)
      do {
        _ = try TendrilCrypto.meetingMailboxPub(code: code, relayHost: "relay.example.com", epoch: 2_000_000)
        Issue.record("expected \(code) to be rejected")
      } catch {
        #expect(meetingCode(of: error) == expected)
      }
    }

    for case let c as [String: Any] in try #require(vectors["host_rejections"] as? [Any]) {
      let input = try #require(c["relay_host_input"] as? String)
      let expected = try #require(c["expected_error"] as? String)
      do {
        if (c["input_kind"] as? String) == "url" {
          _ = try TendrilCrypto.meetingMailboxPub(code: "TND-4F9K-22XQ-8N3P", relayUrl: input, epoch: 2_000_000)
        } else {
          _ = try TendrilCrypto.meetingMailboxPub(code: "TND-4F9K-22XQ-8N3P", relayHost: input, epoch: 2_000_000)
        }
        Issue.record("expected \(input) to be rejected")
      } catch {
        #expect(meetingCode(of: error) == expected)
      }
    }
  }

  @Test
  func meetingCallsThrowTypedErrors() throws {
    let ep = try TendrilEndpoint(hostId: "swift-meeting-errors")
    defer { ep.close() }

    do {
      _ = try ep.pairMeeting(relayUrl: "ws://127.0.0.1:9/v1/relay", code: "TND-4F9K-22XQ")
      Issue.record("a short code paired")
    } catch {
      #expect(meetingCode(of: error) == "pairing_code_invalid")
    }
    do {
      _ = try ep.openMeeting(relayUrl: "wss://relay.example.com/v2/relay")
      Issue.record("a /v2/relay url opened a meeting")
    } catch {
      #expect(meetingCode(of: error) == "invalid_pairing_uri")
    }
    do {
      _ = try ep.waitMeeting(id: "00000000000000000000000000000000", timeoutMs: 1)
      Issue.record("an unknown meeting reported an event")
    } catch {
      #expect(meetingCode(of: error) == "meeting_not_found")
    }
    try ep.closeMeeting(id: "00000000000000000000000000000000")
    #expect(throws: TendrilError.self) {
      _ = try ep.openMeeting(
        relayUrl: "wss://relay.example.com/v1/relay",
        options: TendrilMeetingOptions(issuerSeed: Data([1, 2, 3])))
    }
  }

  @Test
  func meetingOpenPairWaitAndConfirm() throws {
    let host = try TendrilEndpoint(hostId: "swift-meeting-host")
    defer { host.close() }
    let client = try TendrilEndpoint(hostId: "swift-meeting-client")
    defer { client.close() }
    let hostInfo = try #require(
      JSONSerialization.jsonObject(with: Data(host.infoJson().utf8)) as? [String: Any])
    let clientInfo = try #require(
      JSONSerialization.jsonObject(with: Data(client.infoJson().utf8)) as? [String: Any])
    let relayPub = try #require(hostInfo["relay_pub"] as? String)

    let (relay, url) = try startMeetingRelay(args: [
      "--allow-mailbox", relayPub, "--auth-scope", "register-only", "--delegated-meeting-tickets",
    ])
    defer {
      relay.terminate()
      relay.waitUntilExit()
    }

    let meeting = try host.openMeeting(relayUrl: url)
    #expect(meeting.admission == .ticket)
    #expect(meeting.meetingId.count == 32)
    #expect(meeting.code.hasPrefix("TND-"))
    #expect(meeting.expiresAt - meeting.issuedAt == 900)

    #expect(throws: TendrilError.wouldBlock) {
      _ = try host.waitMeeting(meeting, timeoutMs: 50)
    }

    let paired = try client.pairMeeting(
      relayUrl: url,
      code: meeting.code,
      options: TendrilMeetingPairOptions(name: "swift-phone", kind: "ios"))
    #expect(paired.state == .pending)
    #expect(paired.hostId == (hostInfo["host_id"] as? String))

    let event = try host.waitMeeting(meeting, timeoutMs: 20_000)
    guard case .paired(let peerId, let sas) = event else {
      Issue.record("expected a paired event, got \(event)")
      return
    }
    #expect(sas == paired.sas)
    #expect(peerId == (clientInfo["device_id"] as? String))

    #expect(throws: Error.self) { try host.confirmPeer(peerId: peerId, sas: nil) }
    try host.confirmPeer(peerId: peerId, sas: sas)

    try host.closeMeeting(meeting)
    do {
      _ = try host.waitMeeting(meeting, timeoutMs: 1)
      Issue.record("a closed meeting reported an event")
    } catch {
      #expect(meetingCode(of: error) == "meeting_not_found")
    }
  }
}

#endif
