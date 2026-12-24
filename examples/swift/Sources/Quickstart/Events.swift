import Foundation
import Tendril

public let waitMs: UInt64 = 300_000

/// Parses one of the JSON strings the SDK returns.
public func object(_ json: String) throws -> [String: Any] {
  try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] ?? [:]
}

/// The next message of a session, or nil once the session has ended.
public func nextData(_ session: TendrilSession) throws -> Data? {
  while true {
    let event: [String: Any]
    do {
      event = try object(session.pollEvent(timeoutMs: waitMs))
    } catch TendrilError.eof {
      return nil
    }
    switch event["event"] as? String {
    case "closed":
      return nil
    case "data":
      // The payload is unpadded base64url.
      var text = (event["data_b64"] as? String ?? "")
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
      text += String(repeating: "=", count: (4 - text.count % 4) % 4)
      return Data(base64Encoded: text)
    default:
      continue
    }
  }
}
