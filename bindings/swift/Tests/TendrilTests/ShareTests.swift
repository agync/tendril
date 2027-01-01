import Foundation
import XCTest

@testable import Tendril

final class ShareTests: XCTestCase {
  private func assertShareCode(
    _ expectedCode: String,
    _ body: () throws -> Void,
    file: StaticString = #filePath,
    line: UInt = #line
  ) {
    XCTAssertThrowsError(try body(), file: file, line: line) { error in
      guard case TendrilError.share(let code, _) = error else {
        XCTFail("expected TendrilError.share(\(expectedCode)), got \(error)", file: file, line: line)
        return
      }
      XCTAssertEqual(code, expectedCode, file: file, line: line)
    }
  }

  private func extractQueryParam(_ uri: String, _ name: String) -> String? {
    guard let q = uri.split(separator: "?", maxSplits: 1).dropFirst().first else {
      return nil
    }
    for pair in q.split(separator: "&") {
      let kv = pair.split(separator: "=", maxSplits: 1)
      if kv.count == 2 && kv[0] == name {
        return String(kv[1])
      }
    }
    return nil
  }

  func testParseShareUriOmitsSkAndRejectsInvalidInputs() throws {
    let ep = try TendrilEndpoint(hostId: "swift-share-parse")
    defer { ep.close() }

    let issued = try ep.issueShareUri(
      IssueShareOptions(caps: ["fs.read"], label: "parse-test", audience: "any")
    )
    let rawSk = try XCTUnwrap(extractQueryParam(issued.uri, "sk"))
    let infoJson = try ep.infoJson()
    let infoObj = try XCTUnwrap(
      JSONSerialization.jsonObject(with: Data(infoJson.utf8)) as? [String: Any]
    )
    let k = try XCTUnwrap(infoObj["static_pub"] as? String)
    let sh = try XCTUnwrap(infoObj["signing_pub_hash"] as? String)
    let rp = try XCTUnwrap(infoObj["relay_pub"] as? String)
    let dummyRs = String(repeating: "A", count: 86)

    for wrapped in [
      issued.uri,
      "#\(issued.uri)",
      "https://app.example/open#\(issued.uri)",
    ] {
      let parsed = try parseShareUri(wrapped)
      let encoded = try JSONEncoder().encode(parsed)
      let jsonStr = String(decoding: encoded, as: UTF8.self)
      XCTAssertFalse(jsonStr.contains("\"sk\""))
      XCTAssertFalse(jsonStr.contains(rawSk))
      XCTAssertEqual(parsed.v, 1)
      XCTAssertEqual(parsed.sid, issued.shareId)
      XCTAssertEqual(parsed.aud, "any")
      XCTAssertEqual(parsed.rs.count, 86)
    }

    let sid = "shr_0123456789abcdef"
    let base = "tendril://share?v=1&host=share-host&sid=\(sid)&sk=\(rawSk)&k=\(k)&sh=\(sh)"
    let unsigned = "\(base)&ep=wt%3A%2F%2F127.0.0.1%3A4433"
    let missingRs = "\(unsigned)&rq=1"
    let outOfOrder = "tendril://share?v=1&sid=\(sid)&host=share-host&sk=\(rawSk)&k=\(k)&sh=\(sh)&ep=wt%3A%2F%2F127.0.0.1%3A4433&rq=1&rs=\(dummyRs)"
    let longHint = "wss%3A%2F%2Frelay.example%2F" + String(repeating: "a", count: 220)
    let over1024 = "\(base)&rp=\(rp)&ep=\(longHint),\(longHint),\(longHint),\(longHint)&rq=1&rs=\(dummyRs)"
    let v2Relay = "\(base)&ep=wss%3A%2F%2Frelay.example%2Fv2%2Frelay&rq=1&rs=\(dummyRs)"
    let v2P2p = "\(base)&ep=iroh%3A%2F%2Fv2&rq=1&rs=\(dummyRs)"
    let localIpc = "\(base)&ep=local%3Atendril&rq=1&rs=\(dummyRs)"
    let unixIpc = "\(base)&ep=unix%3A%2F%2F%2Ftmp%2Ftendril.sock&rq=1&rs=\(dummyRs)"

    let badInputs = [
      "https://app.example/open?sk=\(rawSk)#\(issued.uri)",
      "https://app.example/open?%73%6b%3dabc#\(issued.uri)",
      "https://app.example/open?u=tendril://share#\(issued.uri)",
      "https://app.example/open?u=tendril%3A%2F%2Fshare#\(issued.uri)",
      "https://app.example/" + String(repeating: "a", count: 2050) + "#\(issued.uri)",
      over1024,
      unsigned,
      missingRs,
      outOfOrder,
      v2Relay,
      v2P2p,
      localIpc,
      unixIpc,
    ]
    for bad in badInputs {
      assertShareCode("invalid_share_uri") {
        _ = try parseShareUri(bad)
      }
    }

    let pastExp = UInt64(max(1, Int64(Date().timeIntervalSince1970) - 120))
    let expiredUri = "\(base)&ep=wt%3A%2F%2F127.0.0.1%3A4433&exp=\(pastExp)&rq=1&rs=\(dummyRs)"
    assertShareCode("share_expired") {
      _ = try ep.connectShare(expiredUri)
    }
  }

  func testIssueListWithdrawKickAndDisallowedCaps() throws {
    let ep = try TendrilEndpoint(hostId: "swift-share-life")
    defer { ep.close() }

    let issued = try ep.issueShareUri(
      IssueShareOptions(
        caps: ["fs.read"],
        label: "swift-share",
        ttlSecs: 600,
        audience: "claim",
        maxDevices: 2,
        maxConcurrent: 4
      )
    )
    XCTAssertTrue(issued.shareId.hasPrefix("shr_"))
    XCTAssertEqual(issued.audience, "claim")
    XCTAssertNotNil(issued.expiresAt)

    let shares = try ep.listShares()
    XCTAssertEqual(shares.count, 1)
    XCTAssertEqual(shares[0].shareId, issued.shareId)
    XCTAssertEqual(shares[0].maxDevices, 2)
    XCTAssertEqual(shares[0].maxConcurrent, 4)
    let encodedShares = String(decoding: try JSONEncoder().encode(shares), as: UTF8.self)
    XCTAssertFalse(encodedShares.contains("\"sk\""))
    XCTAssertFalse(encodedShares.contains("transport_seed"))

    assertShareCode("peer_not_found") {
      try ep.kickShareDevice(issued.shareId, "dev_0000000000000000")
    }

    try ep.withdrawShare(issued.shareId)
    assertShareCode("share_not_found") {
      try ep.withdrawShare(issued.shareId)
    }
    assertShareCode("share_not_found") {
      try ep.kickShareDevice(issued.shareId, "dev_0000000000000000")
    }
    XCTAssertTrue(try ep.listShares().isEmpty)

    for disallowed in [
      [],
      ["session.open"],
      ["pair.mint"],
      ["roster.write"],
      ["group.add"],
      ["share.redeem"],
    ] {
      assertShareCode("share_capability_disallowed") {
        _ = try ep.issueShareUri(IssueShareOptions(caps: disallowed))
      }
    }
  }
}
