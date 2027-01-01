package dev.tendril;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class TendrilJniConformanceTest {
  private static void check(boolean cond, String msg) {
    if (!cond) {
      throw new AssertionError(msg);
    }
  }

  private static byte[] hexDecode(String hex) {
    int n = hex.length();
    byte[] out = new byte[n / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  private static String hexEncode(byte[] bytes) {
    StringBuilder sb = new StringBuilder(bytes.length * 2);
    for (byte b : bytes) {
      sb.append(String.format("%02x", b & 0xff));
    }
    return sb.toString();
  }

  private static String b64Url(byte[] bytes) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static byte[] b64UrlDecode(String s) {
    return Base64.getUrlDecoder().decode(s);
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> asObj(Object v) {
    return (Map<String, Object>) v;
  }

  @SuppressWarnings("unchecked")
  private static List<Object> asArr(Object v) {
    return (List<Object>) v;
  }

  private static String asStr(Object v) {
    return (String) v;
  }

  private static final class Json {
    private final String src;
    private int pos;

    private Json(String src) {
      this.src = src;
    }

    static Object parse(String s) {
      Json j = new Json(s);
      Object v = j.readValue();
      j.skipWs();
      if (j.pos != j.src.length()) {
        throw new IllegalArgumentException("trailing json chars at " + j.pos);
      }
      return v;
    }

    static String stringify(Object v) {
      StringBuilder sb = new StringBuilder();
      writeJson(sb, v);
      return sb.toString();
    }

    private static void writeJson(StringBuilder sb, Object v) {
      if (v == null) {
        sb.append("null");
      } else if (v instanceof Boolean || v instanceof Number) {
        sb.append(v);
      } else if (v instanceof String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
          char c = s.charAt(i);
          if (c == '"' || c == '\\') {
            sb.append('\\').append(c);
          } else if (c == '\n') {
            sb.append("\\n");
          } else if (c == '\r') {
            sb.append("\\r");
          } else if (c == '\t') {
            sb.append("\\t");
          } else if (c < 0x20) {
            sb.append(String.format("\\u%04x", (int) c));
          } else {
            sb.append(c);
          }
        }
        sb.append('"');
      } else if (v instanceof List<?> list) {
        sb.append('[');
        for (int i = 0; i < list.size(); i++) {
          if (i > 0) sb.append(',');
          writeJson(sb, list.get(i));
        }
        sb.append(']');
      } else if (v instanceof Map<?, ?> map) {
        sb.append('{');
        boolean first = true;
        for (Map.Entry<?, ?> e : map.entrySet()) {
          if (!first) sb.append(',');
          first = false;
          writeJson(sb, String.valueOf(e.getKey()));
          sb.append(':');
          writeJson(sb, e.getValue());
        }
        sb.append('}');
      } else {
        throw new IllegalArgumentException("unsupported json type: " + v.getClass());
      }
    }

    private void skipWs() {
      while (pos < src.length()) {
        char c = src.charAt(pos);
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
          pos++;
        } else {
          break;
        }
      }
    }

    private Object readValue() {
      skipWs();
      char c = src.charAt(pos);
      if (c == '{') return readObject();
      if (c == '[') return readArray();
      if (c == '"') return readString();
      if (c == 't') {
        pos += 4;
        return Boolean.TRUE;
      }
      if (c == 'f') {
        pos += 5;
        return Boolean.FALSE;
      }
      if (c == 'n') {
        pos += 4;
        return null;
      }
      return readNumber();
    }

    private Map<String, Object> readObject() {
      pos++;
      Map<String, Object> map = new LinkedHashMap<>();
      skipWs();
      if (src.charAt(pos) == '}') {
        pos++;
        return map;
      }
      while (true) {
        skipWs();
        String key = readString();
        skipWs();
        if (src.charAt(pos++) != ':') {
          throw new IllegalArgumentException("expected ':' at " + pos);
        }
        Object val = readValue();
        map.put(key, val);
        skipWs();
        char next = src.charAt(pos++);
        if (next == '}') break;
        if (next != ',') {
          throw new IllegalArgumentException("expected ',' or '}' at " + (pos - 1));
        }
      }
      return map;
    }

    private List<Object> readArray() {
      pos++;
      List<Object> list = new ArrayList<>();
      skipWs();
      if (src.charAt(pos) == ']') {
        pos++;
        return list;
      }
      while (true) {
        list.add(readValue());
        skipWs();
        char next = src.charAt(pos++);
        if (next == ']') break;
        if (next != ',') {
          throw new IllegalArgumentException("expected ',' or ']' at " + (pos - 1));
        }
      }
      return list;
    }

    private String readString() {
      pos++;
      StringBuilder sb = new StringBuilder();
      while (pos < src.length()) {
        char c = src.charAt(pos++);
        if (c == '"') {
          return sb.toString();
        }
        if (c == '\\') {
          char esc = src.charAt(pos++);
          switch (esc) {
            case '"', '\\', '/' -> sb.append(esc);
            case 'b' -> sb.append('\b');
            case 'f' -> sb.append('\f');
            case 'n' -> sb.append('\n');
            case 'r' -> sb.append('\r');
            case 't' -> sb.append('\t');
            case 'u' -> {
              int cp = Integer.parseInt(src.substring(pos, pos + 4), 16);
              pos += 4;
              sb.append((char) cp);
            }
            default -> throw new IllegalArgumentException("bad escape: \\" + esc);
          }
        } else {
          sb.append(c);
        }
      }
      throw new IllegalArgumentException("unterminated string");
    }

    private Number readNumber() {
      int start = pos;
      boolean isFloat = false;
      while (pos < src.length()) {
        char c = src.charAt(pos);
        if ((c >= '0' && c <= '9') || c == '-' || c == '+') {
          pos++;
        } else if (c == '.' || c == 'e' || c == 'E') {
          isFloat = true;
          pos++;
        } else {
          break;
        }
      }
      String raw = src.substring(start, pos);
      if (isFloat) {
        return Double.parseDouble(raw);
      }
      try {
        return Long.parseLong(raw);
      } catch (NumberFormatException e) {
        return new java.math.BigInteger(raw);
      }
    }
  }

  private static final class PeerDriver implements AutoCloseable {
    private final Process proc;
    private final BufferedWriter stdin;
    private final BufferedReader stdout;

    PeerDriver(Path binary) throws IOException {
      ProcessBuilder pb = new ProcessBuilder(binary.toString());
      pb.redirectError(ProcessBuilder.Redirect.INHERIT);
      this.proc = pb.start();
      this.stdin = new BufferedWriter(new OutputStreamWriter(proc.getOutputStream(), StandardCharsets.UTF_8));
      this.stdout = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8));
    }

    void send(Map<String, Object> msg) throws IOException {
      stdin.write(Json.stringify(msg));
      stdin.write('\n');
      stdin.flush();
    }

    Map<String, Object> recv() throws IOException {
      String line = stdout.readLine();
      check(line != null, "conformance peer EOF");
      return asObj(Json.parse(line));
    }

    Map<String, Object> call(Map<String, Object> msg) throws IOException {
      send(msg);
      Map<String, Object> resp = recv();
      check(Boolean.TRUE.equals(resp.get("ok")), "peer cmd failed: " + msg.get("op") + " -> " + resp);
      return resp;
    }

    @Override
    public void close() {
      proc.destroyForcibly();
    }
  }

  private static Map<String, Object> loadVector(Path root, String name) throws IOException {
    String raw = Files.readString(root.resolve("spec").resolve("vectors").resolve(name));
    return asObj(Json.parse(raw));
  }

  private static void verifyVectors(Path root) throws IOException {
    Map<String, Object> fp = loadVector(root, "fingerprints.json");
    byte[] rawPub = hexDecode(asStr(fp.get("raw_pubkey_hex")));
    byte[] hh = hexDecode(asStr(fp.get("handshake_hash_hex")));
    check(asStr(fp.get("raw_device_id")).equals(TendrilNative.deviceId(rawPub)), "deviceId mismatch");
    check(
        asStr(fp.get("raw_host_fingerprint")).equals(TendrilNative.fingerprintHost(rawPub)),
        "fingerprintHost mismatch");
    check(
        asStr(fp.get("raw_device_fingerprint")).equals(TendrilNative.fingerprintDevice(rawPub)),
        "fingerprintDevice mismatch");
    check(asStr(fp.get("pairing_sas")).equals(TendrilNative.pairingSas(hh)), "pairingSas mismatch");

    Map<String, Object> pm = loadVector(root, "pairing_mac.json");
    byte[] pmHh = hexDecode(asStr(pm.get("handshake_hash_hex")));
    Map<String, Object> r3 = asObj(pm.get("remote_3group"));
    check(
        asStr(r3.get("code_mac_hex"))
            .equals(hexEncode(TendrilNative.computeCodeMac(asStr(r3.get("code")), pmHh))),
        "remote_3group mac mismatch");
    Map<String, Object> l2 = asObj(pm.get("lan_2group"));
    check(
        asStr(l2.get("code_mac_hex"))
            .equals(hexEncode(TendrilNative.computeCodeMac(asStr(l2.get("code")), pmHh))),
        "lan_2group mac mismatch");

    Map<String, Object> rot = loadVector(root, "rotation.json");
    String pSig = b64Url(hexDecode(asStr(rot.get("pinned_signing_pub_hex"))));
    String pStat = b64Url(hexDecode(asStr(rot.get("pinned_static_pub_hex"))));
    List<Object> chain = asArr(rot.get("chain"));
    List<Object> records = new ArrayList<>();
    for (Object item : chain) {
      records.add(asObj(item).get("record"));
    }
    Map<String, Object> lastRec = asObj(records.get(records.size() - 1));
    long finalSeq =
        TendrilNative.verifyRotationChainJson(
            pSig,
            pStat,
            0L,
            Json.stringify(records),
            asStr(lastRec.get("new_static_pub")),
            asStr(lastRec.get("new_signing_pub")));
    check(finalSeq == 2L, "expected rotation seq 2, got " + finalSeq);

    boolean forkRejected = false;
    List<Object> forkRecords = List.of(records.get(0), asObj(rot.get("fork_record")).get("record"));
    try {
      TendrilNative.verifyRotationChainJson(
          pSig,
          pStat,
          0L,
          Json.stringify(forkRecords),
          asStr(lastRec.get("new_static_pub")),
          asStr(lastRec.get("new_signing_pub")));
    } catch (IllegalStateException expected) {
      forkRejected = true;
    }
    check(forkRejected, "fork rotation chain was not rejected");

    Map<String, Object> gv = loadVector(root, "grants.json");
    Map<String, Object> keysMap = new LinkedHashMap<>();
    keysMap.put(asStr(gv.get("root_issuer_id")), b64Url(hexDecode(asStr(gv.get("root_signing_pub_hex")))));
    keysMap.put(asStr(gv.get("delegate_id")), b64Url(hexDecode(asStr(gv.get("delegate_signing_pub_hex")))));
    String keysJson = Json.stringify(keysMap);
    long now = 1795564800L;
    check(
        TendrilNative.verifyGrantJson(
            Json.stringify(gv.get("delegated_valid")),
            keysJson,
            asStr(gv.get("leaf_id")),
            asStr(gv.get("root_issuer_id")),
            "fs.read:/photos/2026/a.jpg",
            now,
            null),
        "delegated_valid was denied");
    check(
        !TendrilNative.verifyGrantJson(
            Json.stringify(gv.get("delegated_widened")),
            keysJson,
            asStr(gv.get("leaf_id")),
            asStr(gv.get("root_issuer_id")),
            "fs.read:/photos/2026/a.jpg",
            now,
            null),
        "delegated_widened was allowed");
  }

  private static void verifyLiveInterop(Path peerBin) throws IOException {
    // Direction 1: Rust conformance peer serves, JNI client connects and exchanges data + rekeys.
    try (PeerDriver peer = new PeerDriver(peerBin)) {
      long cliEp = TendrilNative.endpointNew(null, "jni-client");
      try {
        peer.call(Map.of("op", "init", "host_id", "rust-peer"));
        String epAddr = asStr(peer.call(Map.of("op", "serve_direct")).get("endpoint"));
        String code = asStr(peer.call(Map.of("op", "issue_code", "kind", "lan")).get("code"));

        peer.send(Map.of("op", "pair"));
        String emojiName = "jni-\uD83D\uDE80";
        Map<String, Object> cliPair =
            asObj(Json.parse(TendrilNative.endpointPairInitiate(cliEp, epAddr, null, code, emojiName, "android")));
        Map<String, Object> peerPair = peer.recv();
        check(Boolean.TRUE.equals(peerPair.get("ok")), "peer pair failed");
        check(emojiName.equals(asStr(peerPair.get("name"))), "non-BMP UTF-8 name mismatch: " + peerPair);
        check(asStr(peerPair.get("sas")).equals(asStr(cliPair.get("sas"))), "SAS mismatch dir1");
        String cliDevId = asStr(peerPair.get("device_id"));

        peer.call(Map.of("op", "confirm", "peer_id", cliDevId, "sas", asStr(peerPair.get("sas"))));
        TendrilNative.endpointConfirmPeer(cliEp, "rust-peer", asStr(cliPair.get("sas")));
        Object grantObj =
            peer.call(Map.of("op", "mint", "peer_id", cliDevId, "caps", List.of("fs.read"))).get("grant");

        peer.send(Map.of("op", "connect"));
        long sess = TendrilNative.sessionConnect(cliEp, epAddr, null, "rust-peer", Json.stringify(grantObj));
        try {
          check(Boolean.TRUE.equals(peer.recv().get("ok")), "peer connect failed");
          boolean freedRejected = false;
          try {
            TendrilNative.sessionPeerId(0L);
          } catch (IllegalStateException expected) {
            freedRejected = true;
          }
          check(freedRejected, "sessionPeerId(0L) must throw IllegalStateException");
          check("rust-peer".equals(TendrilNative.sessionPeerId(sess)), "expected rust-peer peerId on JNI client");

          TendrilNative.sessionSendData(sess, "hello-from-jni".getBytes(StandardCharsets.UTF_8));
          Map<String, Object> ev1 = peer.call(Map.of("op", "recv", "timeout_ms", 2000));
          check("hello-from-jni".equals(ev1.get("data_utf8")), "peer recv mismatch: " + ev1);

          check(Boolean.TRUE.equals(peer.call(Map.of("op", "authorize", "cap", "fs.read")).get("allowed")),
              "expected fs.read allowed on peer");
          check(Boolean.FALSE.equals(peer.call(Map.of("op", "authorize", "cap", "shell.exec")).get("allowed")),
              "expected shell.exec denied on peer");

          TendrilNative.sessionRekey(sess);
          Map<String, Object> evRk = peer.call(Map.of("op", "recv", "timeout_ms", 2000));
          check("rekeyed".equals(evRk.get("event")), "expected rekeyed event: " + evRk);
          Map<String, Object> selfRk = asObj(Json.parse(TendrilNative.sessionPollEvent(sess, 2000)));
          check("rekeyed".equals(selfRk.get("event")), "expected local rekeyed event: " + selfRk);

          peer.call(Map.of("op", "send", "data_utf8", "reply-from-rust"));
          Map<String, Object> jniEv = asObj(Json.parse(TendrilNative.sessionPollEvent(sess, 2000)));
          check("data".equals(jniEv.get("event")), "expected data event on JNI: " + jniEv);
          String reply = new String(b64UrlDecode(asStr(jniEv.get("data_b64"))), StandardCharsets.UTF_8);
          check("reply-from-rust".equals(reply), "reply mismatch: " + reply);

          TendrilNative.sessionClose(sess, 1000, "done");
          peer.call(Map.of("op", "revoke", "peer_id", cliDevId));
          peer.call(Map.of("op", "shutdown"));
        } finally {
          TendrilNative.sessionFree(sess);
        }
      } finally {
        TendrilNative.endpointFree(cliEp);
      }
    }

    // Direction 2: JNI endpoint serves, Rust conformance peer pairs/connects, and JNI revokes.
    try (PeerDriver peer2 = new PeerDriver(peerBin)) {
      long hostEp = TendrilNative.endpointNew(null, "jni-host");
      try {
        Map<String, Object> hostInfo = asObj(Json.parse(TendrilNative.endpointInfoJson(hostEp)));
        check("jni-host".equals(hostInfo.get("host_id")), "unexpected host info");
        Map<String, Object> wb = asObj(Json.parse(TendrilNative.endpointPairAccept(hostEp, 0)));
        check("would_block".equals(wb.get("status")), "expected would_block on PairAccept(0)");
        boolean negRejected = false;
        try {
          TendrilNative.endpointPairAccept(hostEp, -1L);
        } catch (IllegalArgumentException expected) {
          negRejected = true;
        }
        check(negRejected, "negative timeout_ms was not rejected");

        String hostAddr = TendrilNative.endpointServeDirect(hostEp, "127.0.0.1:0");
        String code2 = TendrilNative.endpointIssueCode(hostEp, "lan");

        peer2.call(Map.of("op", "init", "host_id", "rust-client"));
        peer2.send(Map.of("op", "pair", "endpoint", hostAddr, "code", code2));
        Map<String, Object> acc = asObj(Json.parse(TendrilNative.endpointPairAccept(hostEp, 5000)));
        Map<String, Object> p2Pair = peer2.recv();
        check(asStr(acc.get("sas")).equals(asStr(p2Pair.get("sas"))), "SAS mismatch dir2");
        String accId = asStr(acc.get("device_id"));

        TendrilNative.endpointConfirmPeer(hostEp, accId, asStr(acc.get("sas")));
        peer2.call(Map.of("op", "confirm", "peer_id", "jni-host", "sas", asStr(acc.get("sas"))));
        String grantJson = TendrilNative.endpointMintGrant(hostEp, accId, Json.stringify(List.of("fs.read")), 3600);

        peer2.send(
            Map.of(
                "op",
                "connect",
                "endpoint",
                hostAddr,
                "target_host_id",
                "jni-host",
                "grant",
                Json.parse(grantJson)));
        long hostSess = TendrilNative.sessionAccept(hostEp, 5000);
        try {
          check(Boolean.TRUE.equals(peer2.recv().get("ok")), "peer2 connect failed");
          check(accId.equals(TendrilNative.sessionPeerId(hostSess)), "expected accId peerId on JNI host");
          check(TendrilNative.sessionAuthorize(hostSess, "fs.read"), "expected fs.read allowed on JNI host");
          check(!TendrilNative.sessionAuthorize(hostSess, "shell.exec"), "expected shell.exec denied on JNI host");
          TendrilNative.endpointRevokePeer(hostEp, accId);
          check(accId.equals(TendrilNative.sessionPeerId(hostSess)), "expected accId peerId after revoke");
          check(!TendrilNative.sessionAuthorize(hostSess, "fs.read"), "expected fs.read denied after revoke");
          TendrilNative.sessionClose(hostSess, 1000, "revoked");
          peer2.call(Map.of("op", "shutdown"));
        } finally {
          TendrilNative.sessionFree(hostSess);
        }
      } finally {
        TendrilNative.endpointFree(hostEp);
      }
    }
  }

  private static void verifyServeP2pLoopback() throws Exception {
    long hostEp = TendrilNative.endpointNew(null, "jni-p2p-host");
    long cliEp = TendrilNative.endpointNew(null, "jni-p2p-cli");
    try {
      String p2pEp = TendrilNative.endpointServeP2p(hostEp, "disabled");
      check(p2pEp.startsWith("iroh://"), "expected iroh:// endpoint, got " + p2pEp);
      String code = TendrilNative.endpointIssueCode(hostEp, "remote");

      final Map<String, Object>[] accepted = new Map[1];
      final Throwable[] acceptErr = new Throwable[1];
      Thread pairThread =
          new Thread(
              () -> {
                try {
                  accepted[0] = asObj(Json.parse(TendrilNative.endpointPairAccept(hostEp, 8000)));
                } catch (Throwable t) {
                  acceptErr[0] = t;
                }
              });
      pairThread.start();

      Map<String, Object> cliPair =
          asObj(
              Json.parse(
                  TendrilNative.endpointPairInitiate(
                      cliEp, p2pEp, "disabled", code, "jni-p2p-dev", "android")));
      pairThread.join(10000);
      check(acceptErr[0] == null && accepted[0] != null, "p2p pair accept failed: " + acceptErr[0]);
      check(asStr(cliPair.get("sas")).equals(asStr(accepted[0].get("sas"))), "p2p SAS mismatch");

      String devId = asStr(accepted[0].get("device_id"));
      TendrilNative.endpointConfirmPeer(hostEp, devId, asStr(cliPair.get("sas")));
      TendrilNative.endpointConfirmPeer(cliEp, "jni-p2p-host", asStr(cliPair.get("sas")));
      String grant =
          TendrilNative.endpointMintGrant(hostEp, devId, Json.stringify(List.of("fs.read")), 3600);

      final long[] hostSessHolder = new long[1];
      final Throwable[] sessErr = new Throwable[1];
      Thread sessThread =
          new Thread(
              () -> {
                try {
                  hostSessHolder[0] = TendrilNative.sessionAccept(hostEp, 8000);
                } catch (Throwable t) {
                  sessErr[0] = t;
                }
              });
      sessThread.start();

      long cliSess =
          TendrilNative.sessionConnect(cliEp, p2pEp, "disabled", "jni-p2p-host", grant);
      try {
        sessThread.join(10000);
        check(
            sessErr[0] == null && hostSessHolder[0] != 0,
            "p2p session accept failed: " + sessErr[0]);
        long hostSess = hostSessHolder[0];
        try {
          TendrilNative.sessionSendData(
              cliSess, "hello-jni-p2p".getBytes(StandardCharsets.UTF_8));
          Map<String, Object> ev =
              asObj(Json.parse(TendrilNative.sessionPollEvent(hostSess, 2000)));
          check("data".equals(ev.get("event")), "expected p2p data event: " + ev);
          String got =
              new String(b64UrlDecode(asStr(ev.get("data_b64"))), StandardCharsets.UTF_8);
          check("hello-jni-p2p".equals(got), "p2p data mismatch: " + got);
          TendrilNative.sessionClose(cliSess, 1000, "done");
        } finally {
          TendrilNative.sessionFree(hostSess);
        }
      } finally {
        TendrilNative.sessionFree(cliSess);
      }
    } finally {
      TendrilNative.endpointFree(cliEp);
      TendrilNative.endpointFree(hostEp);
    }
  }

  private static void verifyJniSecurityHardening() throws Exception {
    // SEC-16: reject interior NUL bytes across JNI strings.
    boolean nulRejected = false;
    try {
      TendrilNative.computeCodeMac("4829-1704\u0000EXTRA", new byte[32]);
    } catch (IllegalArgumentException e) {
      nulRejected = true;
    }
    check(nulRejected, "computeCodeMac must reject interior NUL");

    // SEC-08: endpointNewFromState + export roundtrip creates zero files.
    long memEp = TendrilNative.endpointNewFromState(null, null, "jni-state-host");
    try {
      String idJson = TendrilNative.endpointExportIdentityJson(memEp);
      String rstJson = TendrilNative.endpointExportRosterJson(memEp);
      String infoOrig = TendrilNative.endpointInfoJson(memEp);
      long restored = TendrilNative.endpointNewFromState(idJson, rstJson, null);
      try {
        check(
            infoOrig.equals(TendrilNative.endpointInfoJson(restored)),
            "restored endpoint info mismatch");
      } finally {
        TendrilNative.endpointFree(restored);
      }

      // SEC-37: non-BMP emoji and long (> 512-byte) errors preserve UTF-8 verbatim under -Xcheck:jni.
      String emojiPeer = "peer_\uD83D\uDE00_" + "x".repeat(600);
      String caughtMsg = null;
      try {
        TendrilNative.endpointRevokePeer(memEp, emojiPeer);
      } catch (IllegalStateException e) {
        caughtMsg = e.getMessage();
      }
      check(caughtMsg != null && caughtMsg.contains(emojiPeer), "emoji/long error corrupted: " + caughtMsg);
    } finally {
      TendrilNative.endpointFree(memEp);
    }

    // SEC-17: endpointClose unblocks parked sessionAccept(5000) and sessionPollEvent(5000) does not stall ops.
    long hostEp = TendrilNative.endpointNewFromState(null, null, "jni-sec17-host");
    long cliEp = TendrilNative.endpointNewFromState(null, null, "jni-sec17-cli");
    try {
      String ep = TendrilNative.endpointServeDirect(hostEp, "127.0.0.1:0");
      String code = TendrilNative.endpointIssueCode(hostEp, "lan");
      final String[] acc = new String[1];
      Thread pt =
          new Thread(
              () -> {
                acc[0] = TendrilNative.endpointPairAccept(hostEp, 5000);
              });
      pt.start();
      Map<String, Object> cliPair =
          asObj(Json.parse(TendrilNative.endpointPairInitiate(cliEp, ep, null, code, "j", "android")));
      pt.join(5000);
      String devId = asStr(asObj(Json.parse(acc[0])).get("device_id"));
      TendrilNative.endpointConfirmPeer(hostEp, devId, asStr(cliPair.get("sas")));
      TendrilNative.endpointConfirmPeer(cliEp, "jni-sec17-host", asStr(cliPair.get("sas")));
      String grant =
          TendrilNative.endpointMintGrant(hostEp, devId, Json.stringify(List.of("fs.read")), 3600);

      final long[] hostSessHolder = new long[1];
      Thread st =
          new Thread(
              () -> {
                hostSessHolder[0] = TendrilNative.sessionAccept(hostEp, 5000);
              });
      st.start();
      long cliSess = TendrilNative.sessionConnect(cliEp, ep, null, "jni-sec17-host", grant);
      st.join(5000);
      long hostSess = hostSessHolder[0];
      check(hostSess != 0, "session accept failed");
      String sessRoster = TendrilNative.sessionExportRosterJson(hostSess);
      check(sessRoster.contains(devId), "sessionExportRosterJson missing peer");

      long t0 = System.nanoTime();
      final String[] pollOut = new String[1];
      Thread pollT =
          new Thread(
              () -> {
                pollOut[0] = TendrilNative.sessionPollEvent(hostSess, 5000);
              });
      pollT.start();
      Thread.sleep(60);
      check(TendrilNative.sessionAuthorize(hostSess, "fs.read"), "authorize failed while polling");
      check(devId.equals(TendrilNative.sessionPeerId(hostSess)), "hostSess.peerId while polling");
      check("jni-sec17-host".equals(TendrilNative.sessionPeerId(cliSess)), "cliSess.peerId while polling");
      TendrilNative.sessionSendData(hostSess, "jni-duplex".getBytes(StandardCharsets.UTF_8));
      Map<String, Object> cliEv = asObj(Json.parse(TendrilNative.sessionPollEvent(cliSess, 2000)));
      check("data".equals(cliEv.get("event")), "expected duplex data event: " + cliEv);
      TendrilNative.sessionShutdown(hostSess);
      pollT.join(2000);
      check(pollOut[0].contains("\"eof\""), "expected eof on sessionShutdown: " + pollOut[0]);
      long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
      check(elapsedMs < 1500, "full-duplex JNI ops stalled: " + elapsedMs + "ms");

      TendrilNative.sessionFree(cliSess);
      TendrilNative.sessionFree(hostSess);

      long closeT0 = System.nanoTime();
      Thread blockedAcc =
          new Thread(
              () -> {
                try {
                  TendrilNative.sessionAccept(hostEp, 5000);
                } catch (IllegalStateException ignored) {
                }
              });
      blockedAcc.start();
      Thread.sleep(60);
      TendrilNative.endpointClose(hostEp);
      blockedAcc.join(2000);
      long closeMs = (System.nanoTime() - closeT0) / 1_000_000L;
      check(closeMs < 1500, "endpointClose stalled: " + closeMs + "ms");
    } finally {
      TendrilNative.endpointFree(cliEp);
      TendrilNative.endpointFree(hostEp);
    }
  }

  private static void verifyM2mEnrollment() throws Exception {
    long hostEp = TendrilNative.endpointNewFromState(null, null, "jni-m2m-host");
    long anchorEp = TendrilNative.endpointNewFromState(null, null, "jni-m2m-anchor");
    long cliEp = TendrilNative.endpointNewFromState(null, null, "jni-m2m-cli");
    long cli2Ep = TendrilNative.endpointNewFromState(null, null, "jni-m2m-cli2");
    final Thread[] activeBg = new Thread[1];
    try {
      Map<String, Object> hostInfo = asObj(Json.parse(TendrilNative.endpointInfoJson(hostEp)));
      Map<String, Object> anchorInfo = asObj(Json.parse(TendrilNative.endpointInfoJson(anchorEp)));
      byte[] hostStatic = b64UrlDecode(asStr(hostInfo.get("static_pub")));
      byte[] hostSigning = b64UrlDecode(asStr(hostInfo.get("signing_pub")));
      byte[] hostSigningHash = b64UrlDecode(asStr(hostInfo.get("signing_pub_hash")));
      byte[] anchorSigning = b64UrlDecode(asStr(anchorInfo.get("signing_pub")));
      check(hostSigning.length == 1984, "expected 1984-byte hybrid signing key");
      check(hostSigningHash.length == 32, "expected 32-byte signing pub hash");
      check(anchorSigning.length == 1984, "expected 1984-byte anchor hybrid signing key");

      TendrilNative.endpointAddTrustAnchor(hostEp, "jni-m2m-anchor", anchorSigning);
      String ep = TendrilNative.endpointServeDirect(hostEp, "127.0.0.1:0");
      String tokJson =
          TendrilNative.endpointMintEnrollmentToken(anchorEp, "jni-m2m-host", null, 900);

      final String[] acc = new String[1];
      Thread pt =
          new Thread(
              () -> {
                acc[0] = TendrilNative.endpointPairAccept(hostEp, 5000);
              });
      activeBg[0] = pt;
      pt.start();
      Map<String, Object> initRes =
          asObj(
              Json.parse(
                  TendrilNative.endpointEnrollInitiate(
                      cliEp,
                      ep,
                      null,
                      "jni-m2m-host",
                      hostStatic,
                      hostSigning,
                      0,
                      tokJson,
                      "jni-worker",
                      "machine")));
      pt.join(5000);
      activeBg[0] = null;
      Map<String, Object> accRes = asObj(Json.parse(acc[0]));
      check("active".equals(initRes.get("status")), "expected active init status: " + initRes);
      check(
          "no_state_dir".equals(initRes.get("routes_reason")),
          "a memory-only enrolment stores no route: " + initRes);
      check("active".equals(accRes.get("status")), "expected active acc status: " + accRes);
      check(
          asStr(initRes.get("device_id")).equals(asStr(accRes.get("device_id"))),
          "device_id mismatch");

      String grant =
          TendrilNative.endpointMintGrant(
              hostEp, asStr(initRes.get("device_id")), Json.stringify(List.of("fs.read")), 3600);
      final long[] hostSessHolder = new long[1];
      Thread st =
          new Thread(
              () -> {
                hostSessHolder[0] = TendrilNative.sessionAccept(hostEp, 5000);
              });
      activeBg[0] = st;
      st.start();
      long cliSess = TendrilNative.sessionConnect(cliEp, ep, null, "jni-m2m-host", grant);
      st.join(5000);
      activeBg[0] = null;
      long hostSess = hostSessHolder[0];
      check(hostSess != 0, "post-M2M session accept failed");
      try {
        check(TendrilNative.sessionAuthorize(hostSess, "fs.read"), "post-M2M authorize fs.read");
        check(!TendrilNative.sessionAuthorize(hostSess, "shell.exec"), "post-M2M deny shell.exec");
        check("jni-m2m-host".equals(TendrilNative.sessionPeerId(cliSess)), "M2M cliSess.peerId mismatch");
        check(
            asStr(initRes.get("device_id")).equals(TendrilNative.sessionPeerId(hostSess)),
            "M2M hostSess.peerId mismatch");
      } finally {
        TendrilNative.sessionFree(cliSess);
        TendrilNative.sessionFree(hostSess);
      }

      // A rejected attempt does not end an accept call: one long call outlives every rejection
      // below and takes the last, good attempt.
      final String[] selfAcc = new String[1];
      Thread selfPt =
          new Thread(
              () -> {
                selfAcc[0] = TendrilNative.endpointPairAccept(hostEp, 30000);
              });
      activeBg[0] = selfPt;
      selfPt.start();
      check(
          "enrollment_token_replayed"
              .equals(
                  pairingCodeOf(
                      () ->
                          TendrilNative.endpointEnrollInitiate(
                              cliEp, ep, null, "jni-m2m-host", hostStatic, hostSigning, 0, tokJson,
                              "r", "machine"))),
          "replayed M2M token must fail closed");

      TendrilNative.endpointRevokeTrustAnchor(hostEp, "jni-m2m-anchor");
      String freshTok =
          TendrilNative.endpointMintEnrollmentToken(anchorEp, "jni-m2m-host", null, 900);
      Runnable enrollFresh =
          () ->
              TendrilNative.endpointEnrollInitiate(
                  cli2Ep, ep, null, "jni-m2m-host", hostStatic, hostSigning, 0, freshTok, "r2",
                  "machine");
      check(
          "pairing_auth_failed".equals(pairingCodeOf(enrollFresh)),
          "revoking sole anchor must disable M2M");

      String selfTok =
          TendrilNative.endpointMintEnrollmentToken(hostEp, "jni-m2m-host", null, 900);
      check(
          "enrollment_anchor_untrusted".equals(pairingCodeOf(enrollFresh)),
          "revoked trust anchor token must fail");

      Map<String, Object> selfInit =
          asObj(
              Json.parse(
                  TendrilNative.endpointEnrollInitiate(
                      cli2Ep,
                      ep,
                      null,
                      "jni-m2m-host",
                      hostStatic,
                      hostSigningHash,
                      0,
                      selfTok,
                      "jni-worker-2",
                      "machine")));
      selfPt.join(30000);
      activeBg[0] = null;
      check("active".equals(selfInit.get("status")), "self-issued M2M init must succeed");
      check(
          "active".equals(asObj(Json.parse(selfAcc[0])).get("status")),
          "self-issued M2M accept must succeed");
    } finally {
      TendrilNative.endpointClose(hostEp);
      if (activeBg[0] != null) {
        try {
          activeBg[0].join(5000);
        } catch (InterruptedException ignored) {
          Thread.currentThread().interrupt();
        }
      }
      TendrilNative.endpointFree(cli2Ep);
      TendrilNative.endpointFree(cliEp);
      TendrilNative.endpointFree(anchorEp);
      TendrilNative.endpointFree(hostEp);
    }
  }

  private static String pairingCodeOf(Runnable call) {
    try {
      call.run();
    } catch (TendrilPairingException e) {
      return e.getCode();
    }
    throw new AssertionError("expected a TendrilPairingException");
  }

  private static Map<String, Object> onlyPeer(long ep) {
    List<Object> peers = asArr(Json.parse(TendrilNative.endpointPeers(ep)));
    check(peers.size() == 1, "expected one peer: " + peers);
    return asObj(peers.get(0));
  }

  private static void verifyPeersPathAndPairingCodes() throws Exception {
    String dir = tempStateDir("tendril-jni-peers-");
    final long host = TendrilNative.endpointNew(dir, "jni-peers-host");
    final long client = TendrilNative.endpointNew(null, "jni-peers-client");
    boolean hostOpen = true;
    Thread accept = null;
    try {
      String addr = TendrilNative.endpointServeDirect(host, "127.0.0.1:0");
      check(asArr(Json.parse(TendrilNative.endpointPeers(host))).isEmpty(), "a new roster");

      // A malformed code is refused before any dial: nothing listens on this address.
      for (boolean v2 : new boolean[] {false, true}) {
        Runnable malformed =
            v2
                ? () ->
                    TendrilNative.endpointPairV2Initiate(
                        client, "127.0.0.1:9", null, "nonsense", "j", "jni", null)
                : () ->
                    TendrilNative.endpointPairInitiate(
                        client, "127.0.0.1:9", null, "nonsense", "j", "jni");
        check("pairing_code_invalid".equals(pairingCodeOf(malformed)), "malformed code, v2=" + v2);
      }

      // One accept call outlives a wrong code and takes the right one.
      String code = TendrilNative.endpointIssueCode(host, "lan");
      final String[] acc = new String[1];
      accept = new Thread(() -> acc[0] = TendrilNative.endpointPairAccept(host, 30000));
      accept.start();
      check(
          "pairing_auth_failed"
              .equals(
                  pairingCodeOf(
                      () ->
                          TendrilNative.endpointPairInitiate(
                              client, addr, null, "TND-0000-0000", "j", "jni"))),
          "wrong code");
      check(accept.isAlive(), "a wrong code ended the accept call");
      Map<String, Object> init =
          asObj(
              Json.parse(
                  TendrilNative.endpointPairInitiate(client, addr, null, code, "jni-phone", "jni")));
      accept.join(30000);
      String peerId = asStr(asObj(Json.parse(acc[0])).get("device_id"));
      String sas = asStr(init.get("sas"));

      Map<String, Object> peer = onlyPeer(host);
      check(
          peerId.equals(peer.get("peer_id"))
              && "pending".equals(peer.get("state"))
              && "device".equals(peer.get("direction"))
              && Boolean.FALSE.equals(peer.get("unlinked_key_hint"))
              && asArr(peer.get("shared_signing_key_peers")).isEmpty()
              && "jni-phone".equals(peer.get("name")),
          "pending peer: " + peer);
      check(
          "pairing_sas_mismatch"
              .equals(
                  pairingCodeOf(
                      () ->
                          TendrilNative.endpointConfirmPeer(host, peerId, "0000 0000 0000 0000"))),
          "wrong SAS");
      check(
          "pairing_sas_required"
              .equals(pairingCodeOf(() -> TendrilNative.endpointConfirmPeer(host, peerId, null))),
          "missing SAS");
      check(
          "peer_not_found"
              .equals(
                  pairingCodeOf(
                      () ->
                          TendrilNative.endpointConfirmPeer(host, "dev_0000000000000000", null))),
          "unknown peer");
      TendrilNative.endpointConfirmPeer(host, peerId, sas);
      TendrilNative.endpointConfirmPeer(client, "jni-peers-host", sas);
      check("active".equals(onlyPeer(host).get("state")), "active peer");
      Map<String, Object> clientHostRow = onlyPeer(client);
      check(
          "host".equals(clientHostRow.get("direction"))
              && Boolean.FALSE.equals(clientHostRow.get("unlinked_key_hint"))
              && asArr(clientHostRow.get("shared_signing_key_peers")).isEmpty(),
          "client host row: " + clientHostRow);

      verifyWriteLimitKey(host);
      verifyPathChecks(host, client, peerId, addr);

      // A trust anchor with the client's signing key goes with the client.
      byte[] clientSigning =
          b64UrlDecode(
              asStr(asObj(Json.parse(TendrilNative.endpointInfoJson(client))).get("signing_pub")));
      TendrilNative.endpointAddTrustAnchor(host, "jni-ci", clientSigning);
      List<Object> also =
          asArr(Json.parse(TendrilNative.endpointRevokePeerListing(host, peerId, null)));
      check(also.size() == 1, "one more revoked: " + also);
      Map<String, Object> anchor = asObj(also.get(0));
      check(
          "jni-ci".equals(anchor.get("id"))
              && "trust_anchor".equals(anchor.get("kind"))
              && "same_signing_key".equals(anchor.get("reason")),
          "also revoked: " + also);
      TendrilNative.endpointRevokePeer(host, peerId);
      Map<String, Object> revoked = onlyPeer(host);
      check("revoked".equals(revoked.get("state")), "revoked peer: " + revoked);
      TendrilNative.endpointClose(host);
      TendrilNative.endpointFree(host);
      hostOpen = false;
      long reopened = TendrilNative.endpointNew(dir, "jni-peers-host");
      try {
        check(revoked.equals(onlyPeer(reopened)), "reopened peer: " + onlyPeer(reopened));
      } finally {
        TendrilNative.endpointFree(reopened);
      }
    } finally {
      if (hostOpen) {
        TendrilNative.endpointClose(host);
      }
      if (accept != null) {
        accept.join(30000);
      }
      if (hostOpen) {
        TendrilNative.endpointFree(host);
      }
      TendrilNative.endpointFree(client);
    }
  }

  private static void verifyPeersSharedSigningKeyHint() throws Exception {
    String dir = tempStateDir("tendril-jni-hint-");
    long host = TendrilNative.endpointNew(dir, "jni-hint-host");
    boolean hostOpen = true;
    List<Long> clients = new ArrayList<>();
    try {
      String addr = TendrilNative.endpointServeDirect(host, "127.0.0.1:0");
      List<String> ids = new ArrayList<>();
      for (String label : new String[] {"a", "b", "c"}) {
        long cli = TendrilNative.endpointNew(null, "jni-hint-" + label);
        clients.add(cli);
        String code = TendrilNative.endpointIssueCode(host, "lan");
        final String[] acc = new String[1];
        Thread t = new Thread(() -> acc[0] = TendrilNative.endpointPairAccept(host, 30000));
        t.start();
        Map<String, Object> init =
            asObj(
                Json.parse(
                    TendrilNative.endpointPairInitiate(
                        cli, addr, null, code, "jni-" + label, "jni")));
        t.join(30000);
        String id = asStr(asObj(Json.parse(acc[0])).get("device_id"));
        String sas = asStr(init.get("sas"));
        TendrilNative.endpointConfirmPeer(host, id, sas);
        ids.add(id);
      }
      TendrilNative.endpointClose(host);
      TendrilNative.endpointFree(host);
      hostOpen = false;

      String idA = ids.get(0);
      String idB = ids.get(1);
      String idC = ids.get(2);
      Path rosterFile = Paths.get(dir).resolve("roster.json");
      Map<String, Object> doc = asObj(Json.parse(Files.readString(rosterFile)));
      Map<String, Object> entries = asObj(doc.get("entries"));
      asObj(entries.get(idB)).put("signing_pub", asObj(entries.get(idA)).get("signing_pub"));
      Files.writeString(rosterFile, Json.stringify(doc));
      Files.setPosixFilePermissions(
          rosterFile, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));

      long reopened = TendrilNative.endpointNew(dir, "jni-hint-host");
      try {
        Map<String, Map<String, Object>> byId = new LinkedHashMap<>();
        for (Object item : asArr(Json.parse(TendrilNative.endpointPeers(reopened)))) {
          Map<String, Object> row = asObj(item);
          byId.put(asStr(row.get("peer_id")), row);
        }
        check(
            Boolean.TRUE.equals(byId.get(idA).get("unlinked_key_hint"))
                && List.of(idB).equals(asArr(byId.get(idA).get("shared_signing_key_peers"))),
            "peer A hint: " + byId.get(idA));
        check(
            Boolean.TRUE.equals(byId.get(idB).get("unlinked_key_hint"))
                && List.of(idA).equals(asArr(byId.get(idB).get("shared_signing_key_peers"))),
            "peer B hint: " + byId.get(idB));
        check(
            Boolean.FALSE.equals(byId.get(idC).get("unlinked_key_hint"))
                && asArr(byId.get(idC).get("shared_signing_key_peers")).isEmpty(),
            "peer C hint: " + byId.get(idC));
      } finally {
        TendrilNative.endpointClose(reopened);
        TendrilNative.endpointFree(reopened);
      }
    } finally {
      if (hostOpen) {
        TendrilNative.endpointClose(host);
        TendrilNative.endpointFree(host);
      }
      for (long cli : clients) {
        TendrilNative.endpointClose(cli);
        TendrilNative.endpointFree(cli);
      }
    }
  }

  /** Closing an endpoint ends a waiting accept, and the free comes after the call returned. */
  private static void verifyCloseEndsWaitingAccept() throws Exception {
    String dir = Files.createTempDirectory("tendril-jni-close").toString();
    List<java.util.function.LongConsumer> accepts =
        List.of(
            ep -> TendrilNative.endpointPairAccept(ep, 60000),
            ep -> TendrilNative.sessionAccept(ep, 60000));
    for (java.util.function.LongConsumer accept : accepts) {
      long ep = TendrilNative.endpointNew(dir, "jni-close-host");
      TendrilNative.endpointServeDirect(ep, "127.0.0.1:0");
      boolean[] failed = {false};
      Thread waiting =
          new Thread(
              () -> {
                try {
                  accept.accept(ep);
                } catch (RuntimeException e) {
                  failed[0] = true;
                }
              });
      waiting.setDaemon(true);
      waiting.start();
      Thread.sleep(200);
      check(waiting.isAlive(), "the accept waits");
      TendrilNative.endpointClose(ep);
      waiting.join(10000);
      check(!waiting.isAlive(), "close ends the accept");
      TendrilNative.endpointFree(ep);
      check(failed[0], "an accept on a closed endpoint fails");
    }
  }

  /** The transport key that configureRoutes(sessionWriteTimeoutMs) sends. */
  private static void verifyWriteLimitKey(long host) {
    TendrilNative.endpointConfigureTransportsJson(host, "{\"session_write_timeout_ms\":1000}");
    for (int ms : new int[] {999, 120001}) {
      String refusal = null;
      try {
        TendrilNative.endpointConfigureTransportsJson(
            host, "{\"session_write_timeout_ms\":" + ms + "}");
      } catch (RuntimeException e) {
        refusal = e.getMessage();
      }
      check(
          refusal != null && refusal.contains("session_write_timeout_ms"),
          "write limit " + ms + " must be refused: " + refusal);
    }
  }

  private static String decodeCheckedPath(String encoded) throws Exception {
    return java.net.URLDecoder.decode(encoded.replace("+", "%2B"), "UTF-8");
  }

  /** The documented encoder: JavaScript's encodeURIComponent on each segment. */
  private static String encodeCheckedPath(String path) throws Exception {
    java.util.StringJoiner out = new java.util.StringJoiner("/");
    for (String segment : path.split("/", -1)) {
      out.add(
          java.net.URLEncoder.encode(segment, "UTF-8")
              .replace("+", "%20")
              .replace("%21", "!")
              .replace("%27", "'")
              .replace("%28", "(")
              .replace("%29", ")")
              .replace("%7E", "~"));
    }
    return out.toString();
  }

  /** Names every binding encodes to the same text. */
  private static final String[][] SHARED_PATHS = {
    {"/docs/a&b (1)+\u00e9?#%'!~", "/docs/a%26b%20(1)%2B%C3%A9%3F%23%25'!~"},
    {"/docs/e\u0301", "/docs/e%CC%81"}
  };

  private static void verifyPathChecks(long host, long client, String peerId, String addr)
      throws Exception {
    // The encoder and decoder the Kotlin docs name. Plain URLEncoder output writes a space as
    // "+", a plain plus sign here.
    String path = "/docs/Summer 2026 ~ \u00e9t\u00e9 (1)+?#%.txt";
    List<String> caps = new ArrayList<>(List.of("fs.read:/photos/*"));
    for (String[] shared : SHARED_PATHS) {
      String text = encodeCheckedPath(shared[0]);
      check(shared[1].equals(text), "shared encoding: " + text);
      check(shared[0].equals(decodeCheckedPath(text)), "shared decoding: " + text);
      caps.add("fs.read:" + text);
    }
    for (String name :
        List.of(path, "/docs/a+b c", "/docs/what?", "/docs/#1", "/docs/100%", "/docs/\u00e9t\u00e9")) {
      String text = encodeCheckedPath(name);
      check(name.equals(decodeCheckedPath(text)), "decoded once: " + text);
    }
    // The decoder must not read checked text as a URL, which would end this one at "..".
    for (String text : List.of("/photos/..?x", "/photos/..#x")) {
      check(text.equals(decodeCheckedPath(text)), "decoded as text: " + decodeCheckedPath(text));
    }
    String encoded = encodeCheckedPath(path);
    caps.add("fs.read:" + encoded);
    String formEncoded =
        "/docs/"
            + java.net.URLEncoder.encode(path.substring("/docs/".length()), StandardCharsets.UTF_8);
    check(formEncoded.startsWith("/docs/Summer+2026"), "URLEncoder form: " + formEncoded);

    String grant =
        TendrilNative.endpointMintGrant(host, peerId, Json.stringify(caps), 3600);
    long[] s =
        connectAndAccept(
            host,
            false,
            10000,
            () -> TendrilNative.sessionConnect(client, addr, null, "jni-peers-host", grant));
    try {
      check("direct".equals(TendrilNative.sessionPath(s[0])), "client path");
      check("direct".equals(TendrilNative.sessionPath(s[1])), "host path");
      for (long sessPtr : s) {
        String rawRoute = TendrilNative.sessionRouteJson(sessPtr);
        check(rawRoute != null && !rawRoute.contains("127.0.0.1"), "route privacy: " + rawRoute);
        java.util.Map<String, Object> routeObj = asObj(Json.parse(rawRoute));
        check("direct".equals(routeObj.get("provider")), "route provider: " + rawRoute);
        check("lan".equals(routeObj.get("path_class")), "route path_class: " + rawRoute);
        check(Boolean.FALSE.equals(routeObj.get("upgraded")), "route upgraded: " + rawRoute);
      }
      long hostSess = s[1];
      check(TendrilNative.sessionAuthorizePath(hostSess, "fs.read", "/photos/a.jpg"), "allowed");
      check(TendrilNative.sessionAuthorizePath(hostSess, "fs.read", encoded), "encoded " + encoded);
      for (String[] shared : SHARED_PATHS) {
        check(
            TendrilNative.sessionAuthorizePath(hostSess, "fs.read", shared[1]),
            "shared " + shared[1]);
      }
      for (String[] denied :
          new String[][] {
            {"fs.read", path},
            {"fs.read", formEncoded},
            {"fs.write", "/photos/a.jpg"},
            {"fs.read", "/music/a.mp3"},
            {"fs.read", "/photos/../etc/passwd"},
            {"fs.read", "/photos/%2e%2e/x"},
            {"fs.read", "/photos/%c3%a9"},
            {"fs.read", "/photos/%"},
            {"fs.read", "/photos/..?x"},
            {"fs.read", "/photos/..#x"}
          }) {
        check(
            !TendrilNative.sessionAuthorizePath(hostSess, denied[0], denied[1]),
            "must be denied: " + denied[0] + " " + denied[1]);
      }
    } finally {
      TendrilNative.sessionFree(s[0]);
      TendrilNative.sessionFree(s[1]);
    }
  }

  private static Path ensureRelayBinary(Path root) throws Exception {
    Path bin = root.resolve("target").resolve("debug").resolve("tendril-relay");
    if (Files.isExecutable(bin)) {
      return bin;
    }
    Process p =
        new ProcessBuilder("cargo", "build", "-p", "tendril-relay", "--bin", "tendril-relay")
            .directory(root.toFile())
            .redirectErrorStream(true)
            .start();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    int code = p.waitFor();
    check(code == 0, "failed to build tendril-relay: " + out);
    return bin;
  }

  private static final class RelayProcess implements AutoCloseable {
    final Process proc;
    final String v1Url;
    final String v2Url;

    RelayProcess(Path bin, Map<String, String> extraEnv, String... extraArgs) throws Exception {
      List<String> cmd = new ArrayList<>();
      cmd.add(bin.toString());
      cmd.add("--listen");
      cmd.add("127.0.0.1:0");
      cmd.add("--host");
      cmd.add("127.0.0.1");
      for (String a : extraArgs) {
        cmd.add(a);
      }
      ProcessBuilder pb = new ProcessBuilder(cmd);
      pb.redirectErrorStream(true);
      pb.environment().put("RUST_LOG", "info");
      if (extraEnv != null) {
        pb.environment().putAll(extraEnv);
      }
      this.proc = pb.start();
      BufferedReader br =
          new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8));
      StringBuilder logs = new StringBuilder();
      String found = null;
      long deadline = System.currentTimeMillis() + 10_000L;
      while (System.currentTimeMillis() < deadline) {
        if (!br.ready()) {
          if (!proc.isAlive()) {
            break;
          }
          Thread.sleep(20);
          continue;
        }
        String line = br.readLine();
        if (line == null) {
          break;
        }
        String clean = line.replaceAll("\u001b\\[[0-9;]*m", "");
        logs.append(clean).append('\n');
        int idx = clean.indexOf("ws://127.0.0.1:");
        if (idx >= 0) {
          String rest = clean.substring(idx);
          int end = rest.length();
          for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '"') {
              end = i;
              break;
            }
          }
          String cand = rest.substring(0, end);
          if (cand.endsWith("/v1/relay")) {
            found = cand;
            break;
          }
        }
      }
      if (found == null) {
        proc.destroyForcibly();
        throw new AssertionError("tendril-relay startup failed:\n" + logs);
      }
      this.v1Url = found;
      this.v2Url = found.substring(0, found.length() - "/v1/relay".length()) + "/v2/relay";
      Thread drain =
          new Thread(
              () -> {
                try {
                  while (br.readLine() != null) {}
                } catch (IOException ignored) {
                }
              });
      drain.setDaemon(true);
      drain.start();
    }

    @Override
    public void close() {
      proc.destroyForcibly();
      try {
        proc.waitFor();
      } catch (InterruptedException ignored) {
        Thread.currentThread().interrupt();
      }
    }
  }

  private static void verifyConfigureTransportsAndRelayAdmission(Path root) throws Exception {
    long cfgEp = TendrilNative.endpointNew(null, "jni-cfg-ep");
    try {
      TendrilNative.endpointConfigureTransportsJson(cfgEp, "{}");
      String secretSentinel = "jni-secret-sentinel-777";
      boolean unknownRejected = false;
      try {
        TendrilNative.endpointConfigureTransportsJson(
            cfgEp, "{\"relay_auth_secret\":\"" + secretSentinel + "\",\"unknown_field\":true}");
      } catch (IllegalStateException e) {
        unknownRejected = true;
        check(
            e.getMessage() == null || !e.getMessage().contains(secretSentinel),
            "configureTransportsJson leaked secret scalar");
      }
      check(unknownRejected, "unknown_field must be rejected");

      boolean scalarRejected = false;
      try {
        TendrilNative.endpointConfigureTransportsJson(cfgEp, "{\"relay_auth_secret\":98765}");
      } catch (IllegalStateException e) {
        scalarRejected = true;
        check(
            e.getMessage() == null || !e.getMessage().contains("98765"),
            "configureTransportsJson leaked scalar value");
      }
      check(scalarRejected, "scalar type mismatch must be rejected");
    } finally {
      TendrilNative.endpointFree(cfgEp);
    }

    Path relayBin = ensureRelayBinary(root);

    // 1. HMAC-gated relay (/v1/relay and /v2/relay)
    String hmacSecret = "jni-shared-relay-hmac-secret";
    try (RelayProcess relay =
        new RelayProcess(
            relayBin, Map.of("TENDRIL_RELAY_AUTH_SECRET", hmacSecret), "--auth-scope", "all")) {
      long hostEp = TendrilNative.endpointNew(null, "jni-hmac-host");
      long cliEp = TendrilNative.endpointNew(null, "jni-hmac-cli");
      try {
        boolean unauthRejected = false;
        try {
          TendrilNative.endpointServeRelay(hostEp, relay.v1Url, "127.0.0.1");
        } catch (IllegalStateException e) {
          unauthRejected = true;
        }
        check(unauthRejected, "unconfigured serveRelay must fail on HMAC relay");

        TendrilNative.endpointConfigureTransportsJson(
            hostEp, "{\"relay_auth_secret\":\"wrong-secret\"}");
        boolean wrongRejected = false;
        try {
          TendrilNative.endpointServeRelay(hostEp, relay.v1Url, "127.0.0.1");
        } catch (IllegalStateException e) {
          wrongRejected = true;
        }
        check(wrongRejected, "wrong-secret serveRelay must fail on HMAC relay");

        String okCfg = "{\"relay_auth_secret\":\"" + hmacSecret + "\"}";
        TendrilNative.endpointConfigureTransportsJson(hostEp, okCfg);
        String v1Ep = TendrilNative.endpointServeRelay(hostEp, relay.v1Url, "127.0.0.1");
        String code = TendrilNative.endpointIssueCode(hostEp, "remote");

        boolean cliUnauthRejected = false;
        try {
          TendrilNative.endpointPairV2Initiate(cliEp, v1Ep, "127.0.0.1", code, "c", "jni", null);
        } catch (IllegalStateException e) {
          cliUnauthRejected = true;
        }
        check(cliUnauthRejected, "unconfigured client pairV2Initiate must fail on HMAC relay");

        TendrilNative.endpointConfigureTransportsJson(cliEp, okCfg);
        final String[] accJson = new String[1];
        Thread accThread =
            new Thread(() -> accJson[0] = TendrilNative.endpointPairV2Accept(hostEp, 5000));
        accThread.start();
        Map<String, Object> initRes =
            asObj(
                Json.parse(
                    TendrilNative.endpointPairV2Initiate(
                        cliEp, v1Ep, "127.0.0.1", code, "jni-hmac-dev", "jni", null)));
        accThread.join(5000);
        Map<String, Object> accRes = asObj(Json.parse(accJson[0]));
        check(initRes.get("sas").equals(accRes.get("sas")), "HMAC v2 pair SAS mismatch");

        TendrilNative.endpointConfirmPeer(
            hostEp, asStr(accRes.get("device_id")), asStr(accRes.get("sas")));
        TendrilNative.endpointConfirmPeer(cliEp, "jni-hmac-host", asStr(initRes.get("sas")));
        String grantJson =
            TendrilNative.endpointMintGrant(
                hostEp, asStr(accRes.get("device_id")), "[\"fs.read\"]", 300);

        String v2Ep = TendrilNative.endpointServeRelayV2(hostEp, relay.v2Url, "127.0.0.1", null);
        TendrilNative.endpointConfigureTransportsJson(
            cliEp, "{\"relay_auth_secret\":\"wrong-secret\"}");
        boolean wrongV2Rejected = false;
        try {
          TendrilNative.sessionConnectV2(cliEp, v2Ep, "127.0.0.1", "jni-hmac-host", grantJson);
        } catch (IllegalStateException e) {
          wrongV2Rejected = true;
        }
        check(wrongV2Rejected, "wrong-secret sessionConnectV2 must fail on /v2/relay");
        TendrilNative.endpointConfigureTransportsJson(cliEp, okCfg);

        final long[] hostSess = new long[1];
        Thread sAccThread =
            new Thread(() -> hostSess[0] = TendrilNative.sessionAcceptV2(hostEp, 5000));
        sAccThread.start();
        long cliSess =
            TendrilNative.sessionConnectV2(cliEp, v2Ep, "127.0.0.1", "jni-hmac-host", grantJson);
        sAccThread.join(5000);
        try {
          check(
              "jni-hmac-host".equals(TendrilNative.sessionPeerId(cliSess)),
              "HMAC cliSess.peerId mismatch");
          check(
              asStr(accRes.get("device_id")).equals(TendrilNative.sessionPeerId(hostSess[0])),
              "HMAC hostSess.peerId mismatch");
          TendrilNative.sessionSendData(cliSess, "jni-hmac-v2".getBytes(StandardCharsets.UTF_8));
          Map<String, Object> ev =
              asObj(Json.parse(TendrilNative.sessionPollEvent(hostSess[0], 3000)));
          check("data".equals(ev.get("event")), "expected data event on HMAC v2 session");
          String payload =
              new String(b64UrlDecode(asStr(ev.get("data_b64"))), StandardCharsets.UTF_8);
          check("jni-hmac-v2".equals(payload), "unexpected HMAC v2 payload: " + payload);
          TendrilNative.sessionClose(cliSess, 1000, "done");
        } finally {
          TendrilNative.sessionFree(cliSess);
          if (hostSess[0] != 0) {
            TendrilNative.sessionFree(hostSess[0]);
          }
        }
      } finally {
        TendrilNative.endpointClose(hostEp);
        TendrilNative.endpointFree(cliEp);
        TendrilNative.endpointFree(hostEp);
      }
    }

    // 2. Ticket-gated relay (/v1/relay and /v2/relay)
    long issuerEp = TendrilNative.endpointNew(null, "jni-ticket-issuer");
    try {
      Map<String, Object> issuerInfo = asObj(Json.parse(TendrilNative.endpointInfoJson(issuerEp)));
      String issuerPub = asStr(issuerInfo.get("relay_pub"));
      String regTicket =
          TendrilNative.endpointMintRelayTicket(issuerEp, "127.0.0.1", "register", "*", 300);
      String dialTicket =
          TendrilNative.endpointMintRelayTicket(issuerEp, "127.0.0.1", "dial", "*", 300);

      try (RelayProcess tRelay =
          new RelayProcess(relayBin, null, "--issuer-pub", issuerPub, "--auth-scope", "all")) {
        long tHost = TendrilNative.endpointNew(null, "jni-ticket-host");
        long tCli = TendrilNative.endpointNew(null, "jni-ticket-cli");
        try {
          TendrilNative.endpointConfigureTransportsJson(tHost, "{\"relay_ticket\":" + dialTicket + "}");
          boolean wrongRoleReg = false;
          try {
            TendrilNative.endpointServeRelay(tHost, tRelay.v1Url, "127.0.0.1");
          } catch (IllegalStateException e) {
            wrongRoleReg = true;
          }
          check(wrongRoleReg, "dial-role ticket must be rejected for serveRelay");

          TendrilNative.endpointConfigureTransportsJson(tHost, "{\"relay_ticket\":" + regTicket + "}");
          String tV1Ep = TendrilNative.endpointServeRelay(tHost, tRelay.v1Url, "127.0.0.1");
          String tCode = TendrilNative.endpointIssueCode(tHost, "remote");

          TendrilNative.endpointConfigureTransportsJson(tCli, "{\"relay_ticket\":" + regTicket + "}");
          boolean wrongRoleDial = false;
          try {
            TendrilNative.endpointPairV2Initiate(
                tCli, tV1Ep, "127.0.0.1", tCode, "tc", "jni", null);
          } catch (IllegalStateException e) {
            wrongRoleDial = true;
          }
          check(wrongRoleDial, "register-role ticket must be rejected for pairV2Initiate");

          TendrilNative.endpointConfigureTransportsJson(tCli, "{\"relay_ticket\":" + dialTicket + "}");
          final String[] tAccJson = new String[1];
          Thread tAccThread =
              new Thread(() -> tAccJson[0] = TendrilNative.endpointPairV2Accept(tHost, 5000));
          tAccThread.start();
          Map<String, Object> tInit =
              asObj(
                  Json.parse(
                      TendrilNative.endpointPairV2Initiate(
                          tCli, tV1Ep, "127.0.0.1", tCode, "tc", "jni", null)));
          tAccThread.join(5000);
          Map<String, Object> tAcc = asObj(Json.parse(tAccJson[0]));
          check(tInit.get("sas").equals(tAcc.get("sas")), "ticket v2 pair SAS mismatch");
          TendrilNative.endpointConfirmPeer(
              tHost, asStr(tAcc.get("device_id")), asStr(tAcc.get("sas")));
          TendrilNative.endpointConfirmPeer(tCli, "jni-ticket-host", asStr(tInit.get("sas")));
          String tGrant =
              TendrilNative.endpointMintGrant(
                  tHost, asStr(tAcc.get("device_id")), "[\"fs.read\"]", 300);

          String tV2Ep = TendrilNative.endpointServeRelayV2(tHost, tRelay.v2Url, "127.0.0.1", null);
          final long[] tHostSess = new long[1];
          Thread tsAcc =
              new Thread(() -> tHostSess[0] = TendrilNative.sessionAcceptV2(tHost, 5000));
          tsAcc.start();
          long tCliSess =
              TendrilNative.sessionConnectV2(tCli, tV2Ep, "127.0.0.1", "jni-ticket-host", tGrant);
          tsAcc.join(5000);
          try {
            check(
                "jni-ticket-host".equals(TendrilNative.sessionPeerId(tCliSess)),
                "ticket cliSess.peerId mismatch");
            check(
                asStr(tAcc.get("device_id")).equals(TendrilNative.sessionPeerId(tHostSess[0])),
                "ticket hostSess.peerId mismatch");
            TendrilNative.sessionSendData(
                tCliSess, "jni-ticket-v2".getBytes(StandardCharsets.UTF_8));
            Map<String, Object> tev =
                asObj(Json.parse(TendrilNative.sessionPollEvent(tHostSess[0], 3000)));
            check("data".equals(tev.get("event")), "expected data event on ticket v2 session");
            String tp =
                new String(b64UrlDecode(asStr(tev.get("data_b64"))), StandardCharsets.UTF_8);
            check("jni-ticket-v2".equals(tp), "unexpected ticket v2 payload: " + tp);
            TendrilNative.sessionClose(tCliSess, 1000, "done");
          } finally {
            TendrilNative.sessionFree(tCliSess);
            if (tHostSess[0] != 0) {
              TendrilNative.sessionFree(tHostSess[0]);
            }
          }
        } finally {
          TendrilNative.endpointClose(tHost);
          TendrilNative.endpointFree(tCli);
          TendrilNative.endpointFree(tHost);
        }
      }
    } finally {
      TendrilNative.endpointFree(issuerEp);
    }
  }

  private static void verifyWireV2ConformancePeer(Path peerBin) throws Exception {
    try (PeerDriver peer = new PeerDriver(peerBin)) {
      long cliEp = TendrilNative.endpointNew(null, "jni-v2-cli");
      try {
        peer.call(Map.of("op", "init", "host_id", "rust-jni-v2"));
        String ep = asStr(peer.call(Map.of("op", "serve_direct")).get("endpoint"));
        String code = asStr(peer.call(Map.of("op", "issue_code", "kind", "lan")).get("code"));

        peer.send(Map.of("op", "pair_v2_accept", "timeout_ms", 5000));
        Map<String, Object> initRes =
            asObj(
                Json.parse(
                    TendrilNative.endpointPairV2Initiate(
                        cliEp, ep, null, code, "jni-v2-dev", "jni", null)));
        Map<String, Object> peerPair = peer.recv();
        check(Boolean.TRUE.equals(peerPair.get("ok")), "peer pair_v2_accept failed");
        check(initRes.get("sas").equals(peerPair.get("sas")), "v2 SAS mismatch");
        String cliDevId = asStr(peerPair.get("device_id"));

        peer.call(Map.of("op", "confirm", "peer_id", cliDevId, "sas", asStr(initRes.get("sas"))));
        Object grantObj =
            peer.call(Map.of("op", "mint", "peer_id", cliDevId, "caps", List.of("fs.read")))
                .get("grant");
        String grantJson = Json.stringify(grantObj);
        TendrilNative.endpointConfirmPeer(cliEp, "rust-jni-v2", asStr(initRes.get("sas")));

        peer.send(Map.of("op", "accept_v2", "timeout_ms", 5000));
        long sess = TendrilNative.sessionConnectV2(cliEp, ep, null, "rust-jni-v2", grantJson);
        try {
          check(Boolean.TRUE.equals(peer.recv().get("ok")), "peer accept_v2 failed");
          check("rust-jni-v2".equals(TendrilNative.sessionPeerId(sess)), "expected rust-jni-v2 peerId on v2 session");
          TendrilNative.sessionSendData(sess, "jni-v2-hello".getBytes(StandardCharsets.UTF_8));
          Map<String, Object> ev = peer.call(Map.of("op", "recv", "timeout_ms", 2000));
          check(
              "data".equals(ev.get("event")) && "jni-v2-hello".equals(ev.get("data_utf8")),
              "unexpected v2 recv: " + ev);
          TendrilNative.sessionRekey(sess);
          peer.call(Map.of("op", "send", "data_utf8", "rust-v2-reply"));
          String got = null;
          for (int i = 0; i < 4; i++) {
            Map<String, Object> jev =
                asObj(Json.parse(TendrilNative.sessionPollEvent(sess, 2000)));
            if ("data".equals(jev.get("event"))) {
              got = new String(b64UrlDecode(asStr(jev.get("data_b64"))), StandardCharsets.UTF_8);
              break;
            }
          }
          check("rust-v2-reply".equals(got), "unexpected rust v2 reply: " + got);
          check(TendrilNative.sessionAuthorize(sess, "fs.read"), "fs.read should be allowed");
          check(!TendrilNative.sessionAuthorize(sess, "shell.exec"), "shell.exec should be denied");

          // SEC-21 regression: exercise sessionSendData large-frame heap path (>4096 bytes)
          // and utf8_to_jstring decoding on pollEvent.
          byte[] largePayload = new byte[8192];
          byte[] marker = "SEC21_LARGE_FRAME_SECRET_".getBytes(StandardCharsets.UTF_8);
          for (int i = 0; i < largePayload.length; i++) {
            largePayload[i] = marker[i % marker.length];
          }
          TendrilNative.sessionSendData(sess, largePayload);
          String largeGot = null;
          for (int i = 0; i < 4; i++) {
            Map<String, Object> largeEv = peer.call(Map.of("op", "recv", "timeout_ms", 2000));
            if ("data".equals(largeEv.get("event"))) {
              largeGot = asStr(largeEv.get("data_utf8"));
              break;
            }
          }
          check(
              new String(largePayload, StandardCharsets.UTF_8).equals(largeGot),
              "unexpected large-frame recv");

          peer.call(Map.of("op", "send", "data_utf8", "SEC21_POLL_SECRET_UTF8"));
          String pollGot = null;
          for (int i = 0; i < 4; i++) {
            Map<String, Object> jev =
                asObj(Json.parse(TendrilNative.sessionPollEvent(sess, 2000)));
            if ("data".equals(jev.get("event"))) {
              pollGot =
                  new String(b64UrlDecode(asStr(jev.get("data_b64"))), StandardCharsets.UTF_8);
              break;
            }
          }
          check("SEC21_POLL_SECRET_UTF8".equals(pollGot), "unexpected poll secret: " + pollGot);

          // SEC-21 regression: exercise endpointNewFromState roster zeroization path.
          String idJson = TendrilNative.endpointExportIdentityJson(cliEp);
          try {
            TendrilNative.endpointNewFromState(idJson, "{\"SEC21_ROSTER_SECRET\":true}", "h");
            throw new AssertionError("expected invalid roster json to fail");
          } catch (IllegalStateException expected) {
            // Expected: c_roster is zeroized before free on return.
          }

          TendrilNative.sessionClose(sess, 1000, "done");
        } finally {
          TendrilNative.sessionFree(sess);
        }
        peer.call(Map.of("op", "shutdown"));
      } finally {
        TendrilNative.endpointFree(cliEp);
      }
    }
  }


  private static String tempStateDir(String prefix) throws IOException {
    Path dir = Files.createTempDirectory(prefix);
    dir.toFile().deleteOnExit();
    return dir.toString();
  }

  private static void groupEnroll(long host, Map<String, Object> hostInfo, String hostAddr, long peer, String peerId)
      throws Exception {
    byte[] hostStatic = b64UrlDecode(asStr(hostInfo.get("static_pub")));
    byte[] hostSigning = b64UrlDecode(asStr(hostInfo.get("signing_pub")));
    String hostId = asStr(hostInfo.get("host_id"));
    String token = TendrilNative.endpointMintEnrollmentToken(host, hostId, peerId, 900);
    final Throwable[] failure = new Throwable[1];
    Thread accept =
        new Thread(
            () -> {
              try {
                TendrilNative.endpointPairAccept(host, 10000);
              } catch (Throwable t) {
                failure[0] = t;
              }
            });
    accept.start();
    Map<String, Object> res =
        asObj(
            Json.parse(
                TendrilNative.endpointEnrollInitiate(
                    peer, hostAddr, null, hostId, hostStatic, hostSigning, 0, token, "peer", "machine")));
    accept.join(10000);
    check(failure[0] == null, "enroll accept failed: " + failure[0]);
    check("active".equals(res.get("status")), "expected active enrollment: " + res);
  }

  private static Map<String, Object> waitGroupEvent(long group, String want) {
    long deadline = System.nanoTime() + 15_000_000_000L;
    while (System.nanoTime() < deadline) {
      String raw = TendrilNative.groupPollEvent(group, 500);
      if (raw == null) {
        continue;
      }
      Map<String, Object> ev = asObj(Json.parse(raw));
      if (want.equals(ev.get("event"))) {
        return ev;
      }
    }
    throw new AssertionError("no " + want + " event in time");
  }

  private static String freeLoopbackAddr() throws Exception {
    try (java.net.ServerSocket probe =
        new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
      return "127.0.0.1:" + probe.getLocalPort();
    }
  }

  private static void verifyGroupMesh() throws Exception {
    long a = TendrilNative.endpointNew(tempStateDir("tendril-jni-ga-"), null);
    long b = TendrilNative.endpointNew(tempStateDir("tendril-jni-gb-"), null);
    long c = TendrilNative.endpointNew(tempStateDir("tendril-jni-gc-"), null);
    long mem = TendrilNative.endpointNewFromState(null, null, null);
    long ga = 0;
    long gb = 0;
    long gc = 0;
    try {
      Map<String, Object> aInfo = asObj(Json.parse(TendrilNative.endpointInfoJson(a)));
      Map<String, Object> bInfo = asObj(Json.parse(TendrilNative.endpointInfoJson(b)));
      Map<String, Object> cInfo = asObj(Json.parse(TendrilNative.endpointInfoJson(c)));
      String aId = asStr(aInfo.get("device_id"));
      String bId = asStr(bInfo.get("device_id"));
      String cId = asStr(cInfo.get("device_id"));
      String aAddr = TendrilNative.endpointServeDirect(a, "127.0.0.1:0");
      String bAddr = freeLoopbackAddr();
      String cAddr = freeLoopbackAddr();
      groupEnroll(a, aInfo, aAddr, b, bId);
      groupEnroll(a, aInfo, aAddr, c, cId);

      String created =
          TendrilNative.groupCreate(a, "jni-mesh", 1, Json.stringify(List.of(aAddr)));
      String gid = asStr(asObj(Json.parse(created)).get("group_id"));
      check(!created.contains("rendezvous_key"), "manifest must not carry the rendezvous key");
      TendrilNative.groupAddMember(a, gid, bId, null, Json.stringify(List.of(bAddr)));
      String manifest =
          TendrilNative.groupAddMember(a, gid, cId, null, Json.stringify(List.of(cAddr)));
      check(gid.equals(TendrilNative.groupIngestManifest(b, manifest, aId)), "ingest b");
      check(gid.equals(TendrilNative.groupIngestManifest(c, manifest, aId)), "ingest c");

      ga = TendrilNative.groupOpen(a, gid, "127.0.0.1:0");
      gb = TendrilNative.groupOpen(b, gid, bAddr);
      gc = TendrilNative.groupOpen(c, gid, cAddr);

      String bound = TendrilNative.groupLocalEndpoint(ga);
      check(bound != null && bound.contains("127.0.0.1:"), "listener endpoint: " + bound);
      check(bAddr.equals(TendrilNative.groupLocalEndpoint(gb)), "member listener endpoint");
      check(TendrilNative.groupPollEvent(gb, 0) == null, "idle poll returns null");
      Map<String, Object> synced = asObj(Json.parse(TendrilNative.groupSync(ga)));
      check(asArr(synced.get("delivered")).size() == 2, "sync reaches both members: " + synced);

      byte[] payload = "hello-jni-group".getBytes(StandardCharsets.UTF_8);
      Map<String, Object> report =
          asObj(Json.parse(TendrilNative.groupBroadcast(ga, null, payload)));
      check(asArr(report.get("delivered")).size() == 2, "expected two deliveries: " + report);
      check(asArr(report.get("failed")).isEmpty(), "unexpected failures: " + report);
      for (long g : new long[] {gb, gc}) {
        Map<String, Object> ev = waitGroupEvent(g, "app_data");
        check(aId.equals(ev.get("sender_device_id")), "sender mismatch: " + ev);
        check(!ev.containsKey("group_id"), "canonical event shape: " + ev);
        check(
            "hello-jni-group"
                .equals(new String(b64UrlDecode(asStr(ev.get("payload_b64"))), StandardCharsets.UTF_8)),
            "payload mismatch: " + ev);
      }

      TendrilNative.groupAuthorizePeer(ga, bId, "group.send:" + gid);
      boolean adminRefused = false;
      try {
        TendrilNative.groupAuthorizePeer(ga, bId, "group.admin:" + gid);
      } catch (IllegalStateException e) {
        adminRefused = true;
      }
      check(adminRefused, "authorizePeer must refuse a missing capability");

      String revoked = TendrilNative.groupRemoveMember(a, gid, cId);
      check(gid.equals(TendrilNative.groupIngestManifest(b, revoked, aId)), "ingest revocation");
      check(cId.equals(waitGroupEvent(gb, "member_revoked").get("device_id")), "revoked device");

      boolean memEndpointRefused = false;
      try {
        TendrilNative.groupIngestManifest(mem, manifest, aId);
      } catch (IllegalStateException e) {
        memEndpointRefused = e.getMessage() != null && e.getMessage().contains("state directory");
      }
      check(memEndpointRefused, "in-memory endpoint must refuse group operations");

      boolean unknownRefused = false;
      try {
        TendrilNative.groupOpen(a, "no-such-group", null);
      } catch (IllegalStateException e) {
        unknownRefused = e.getMessage() != null && e.getMessage().contains("(-2)");
      }
      check(unknownRefused, "unknown group must map to not-found");

      TendrilNative.groupClose(ga);
      TendrilNative.groupClose(ga);
      boolean closedRefused = false;
      try {
        TendrilNative.groupBroadcast(ga, null, payload);
      } catch (IllegalStateException e) {
        closedRefused = e.getMessage() != null && e.getMessage().contains("(-5)");
      }
      check(closedRefused, "broadcast after close must map to closed");
      TendrilNative.groupFree(ga);
      ga = 0;
      TendrilNative.groupFree(0);
      TendrilNative.groupClose(0);
    } finally {
      for (long g : new long[] {ga, gb, gc}) {
        if (g != 0) {
          TendrilNative.groupFree(g);
        }
      }
      for (long ep : new long[] {a, b, c, mem}) {
        TendrilNative.endpointClose(ep);
        TendrilNative.endpointFree(ep);
      }
    }
  }

  private static Map<String, Object> broadcastUntilDelivered(long group, byte[] payload, int want)
      throws Exception {
    long deadline = System.nanoTime() + 15_000_000_000L;
    while (true) {
      Map<String, Object> report =
          asObj(Json.parse(TendrilNative.groupBroadcast(group, null, payload)));
      if (asArr(report.get("delivered")).size() == want || System.nanoTime() > deadline) {
        return report;
      }
      Thread.sleep(200);
    }
  }

  private static void verifySealedGroupState() throws Exception {
    long a = TendrilNative.endpointNew(tempStateDir("tendril-jni-sa-"), null);
    String bDir = tempStateDir("tendril-jni-sb-");
    long b = TendrilNative.endpointNewSealed(bDir, null, null, null);
    long ga = 0;
    long gb = 0;
    try {
      Map<String, Object> aInfo = asObj(Json.parse(TendrilNative.endpointInfoJson(a)));
      String aId = asStr(aInfo.get("device_id"));
      String bId = asStr(asObj(Json.parse(TendrilNative.endpointInfoJson(b))).get("device_id"));
      String bIdentity = TendrilNative.endpointExportIdentityJson(b);
      String aAddr = TendrilNative.endpointServeDirect(a, "127.0.0.1:0");
      String bAddr = freeLoopbackAddr();
      groupEnroll(a, aInfo, aAddr, b, bId);

      String created =
          TendrilNative.groupCreate(a, "jni-sealed", 1, Json.stringify(List.of(aAddr)));
      String gid = asStr(asObj(Json.parse(created)).get("group_id"));
      String manifest =
          TendrilNative.groupAddMember(a, gid, bId, null, Json.stringify(List.of(bAddr)));
      check(gid.equals(TendrilNative.groupIngestManifest(b, manifest, aId)), "sealed ingest");

      ga = TendrilNative.groupOpen(a, gid, null);
      gb = TendrilNative.groupOpen(b, gid, bAddr);
      byte[] first = "sealed-before".getBytes(StandardCharsets.UTF_8);
      Map<String, Object> report = broadcastUntilDelivered(ga, first, 1);
      check(asArr(report.get("delivered")).size() == 1, "sealed delivery: " + report);
      waitGroupEvent(gb, "app_data");
      TendrilNative.groupFree(gb);
      gb = 0;
      TendrilNative.endpointClose(b);
      TendrilNative.endpointFree(b);
      b = 0;

      Path dir = Paths.get(bDir);
      check(Files.isRegularFile(dir.resolve("rt-groups.sealed")), "rt-groups.sealed missing");
      check(Files.isRegularFile(dir.resolve("rt-roster.sealed")), "rt-roster.sealed missing");
      for (String plain : new String[] {"identity.json", "roster.json", "groups.json"}) {
        check(!Files.exists(dir.resolve(plain)), "plaintext state written: " + plain);
      }
      String noIdentityErr = null;
      try {
        TendrilNative.endpointNewSealed(bDir, null, null, null);
      } catch (RuntimeException e) {
        noIdentityErr = e.getMessage();
      }
      check(
          noIdentityErr != null && noIdentityErr.contains("no identity was supplied"),
          "existing sealed state without identity must refuse: " + noIdentityErr);

      b = TendrilNative.endpointNewSealed(bDir, bIdentity, null, null);
      gb = TendrilNative.groupOpen(b, gid, bAddr);
      byte[] second = "sealed-after".getBytes(StandardCharsets.UTF_8);
      report = broadcastUntilDelivered(ga, second, 1);
      check(asArr(report.get("delivered")).size() == 1, "delivery after restart: " + report);
      Map<String, Object> ev = waitGroupEvent(gb, "app_data");
      check(
          "sealed-after"
              .equals(new String(b64UrlDecode(asStr(ev.get("payload_b64"))), StandardCharsets.UTF_8)),
          "payload after restart: " + ev);
    } finally {
      for (long g : new long[] {ga, gb}) {
        if (g != 0) {
          TendrilNative.groupFree(g);
        }
      }
      for (long ep : new long[] {a, b}) {
        if (ep != 0) {
          TendrilNative.endpointClose(ep);
          TendrilNative.endpointFree(ep);
        }
      }
    }
  }

  // ---- Pairing URIs and routes -------------------------------------------------------------

  private static long newEp(String prefix, String hostId) throws IOException {
    return TendrilNative.endpointNew(tempStateDir(prefix), hostId);
  }

  private static String deviceIdOf(long ep) {
    return asStr(asObj(Json.parse(TendrilNative.endpointInfoJson(ep))).get("device_id"));
  }

  private static String hostIdOf(long ep) {
    return asStr(asObj(Json.parse(TendrilNative.endpointInfoJson(ep))).get("host_id"));
  }

  private static Map<String, Object> issue(long host, String optionsJson) {
    return asObj(Json.parse(TendrilNative.endpointIssuePairingUri(host, optionsJson)));
  }

  private static long seqOf(Map<String, Object> m, String key) {
    return ((Number) m.get(key)).longValue();
  }

  /** Pairs [client] with [host] over a scanned URI and confirms on the host; returns the client result. */
  private static Map<String, Object> pairViaUri(long host, long client, String uri, boolean v2)
      throws Exception {
    final String[] hostRes = new String[1];
    final Throwable[] failure = new Throwable[1];
    Thread accept =
        new Thread(
            () -> {
              try {
                hostRes[0] =
                    v2
                        ? TendrilNative.endpointPairV2Accept(host, 15000)
                        : TendrilNative.endpointPairAccept(host, 15000);
              } catch (Throwable t) {
                failure[0] = t;
              }
            });
    accept.start();
    Map<String, Object> res;
    try {
      res =
          asObj(
              Json.parse(
                  v2
                      ? TendrilNative.endpointPairV2Uri(client, uri, "jni-client", "machine", null)
                      : TendrilNative.endpointPairUri(client, uri, "jni-client", "machine", null)));
    } finally {
      accept.join(20000);
    }
    check(failure[0] == null, "host accept failed: " + failure[0]);
    Map<String, Object> hostMap = asObj(Json.parse(hostRes[0]));
    check(asStr(res.get("sas")).equals(asStr(hostMap.get("sas"))), "sas mismatch");
    TendrilNative.endpointConfirmPeer(host, asStr(hostMap.get("device_id")), asStr(hostMap.get("sas")));
    return res;
  }

  /** Runs [connect] on this thread while [host] accepts; returns {client, host} session handles. */
  private static long[] connectAndAccept(
      long host, boolean v2, long acceptMs, java.util.function.LongSupplier connect) throws Exception {
    final long[] hostSess = new long[1];
    final Throwable[] failure = new Throwable[1];
    Thread accept =
        new Thread(
            () -> {
              try {
                hostSess[0] =
                    v2 ? TendrilNative.sessionAcceptV2(host, acceptMs) : TendrilNative.sessionAccept(host, acceptMs);
              } catch (Throwable t) {
                failure[0] = t;
              }
            });
    accept.start();
    long client = 0;
    RuntimeException connectErr = null;
    try {
      client = connect.getAsLong();
    } catch (RuntimeException e) {
      connectErr = e;
    }
    accept.join(acceptMs + 5000);
    if (connectErr != null) {
      if (hostSess[0] != 0) {
        TendrilNative.sessionFree(hostSess[0]);
      }
      throw connectErr;
    }
    check(failure[0] == null && hostSess[0] != 0, "host accept failed: " + failure[0]);
    return new long[] {client, hostSess[0]};
  }

  private static long[] connectStored(long client, long host, String hostId, String grant, boolean v2)
      throws Exception {
    return connectStored(client, host, hostId, grant, v2, 10000);
  }

  private static long[] connectStored(
      long client, long host, String hostId, String grant, boolean v2, long acceptMs) throws Exception {
    return connectAndAccept(
        host,
        v2,
        acceptMs,
        () ->
            v2
                ? TendrilNative.sessionConnectV2(client, null, null, hostId, grant)
                : TendrilNative.sessionConnect(client, "", null, hostId, grant));
  }

  private static void expectData(long sess, String want) {
    long deadline = System.nanoTime() + 10_000_000_000L;
    while (System.nanoTime() < deadline) {
      Map<String, Object> ev = asObj(Json.parse(TendrilNative.sessionPollEvent(sess, 500)));
      if ("data".equals(ev.get("event"))) {
        String got = new String(b64UrlDecode(asStr(ev.get("data_b64"))), StandardCharsets.UTF_8);
        check(want.equals(got), "data mismatch: " + got);
        return;
      }
    }
    throw new AssertionError("no data event");
  }

  private static void roundTrip(long a, long b, String text) {
    TendrilNative.sessionSendData(a, text.getBytes(StandardCharsets.UTF_8));
    expectData(b, text);
  }

  private static List<String> routesOf(long ep, String peerId, String source) {
    Map<String, Object> view = asObj(Json.parse(TendrilNative.endpointPeerRoutes(ep, peerId)));
    List<String> out = new ArrayList<>();
    for (Object r : asArr(view.get("routes"))) {
      Map<String, Object> route = asObj(r);
      if (source.equals(route.get("source"))) {
        out.add(asStr(route.get("hint")));
      }
    }
    java.util.Collections.sort(out);
    return out;
  }

  private static String snapshot(String... networks) {
    return "{\"networks\":[" + String.join(",", networks) + "]}";
  }

  private static String network(String id, String iface, int ifIndex, String transports, String... addrs) {
    List<String> quoted = new ArrayList<>();
    for (String a : addrs) {
      quoted.add("\"" + a + "\"");
    }
    return "{\"id\":\"" + id + "\",\"iface\":\"" + iface + "\",\"if_index\":" + ifIndex
        + ",\"transports\":[" + transports + "],\"addrs\":[" + String.join(",", quoted) + "]}";
  }

  /** Polls the session (route sets never reach its stream) until the client records [seq] as applied. */
  private static void waitRouteSet(long client, long clientSess, String hostId, long seq) {
    long deadline = System.nanoTime() + 15_000_000_000L;
    while (System.nanoTime() < deadline) {
      Map<String, Object> ev = asObj(Json.parse(TendrilNative.sessionPollEvent(clientSess, 250)));
      check("would_block".equals(ev.get("status")), "route sets never reach the event stream: " + ev);
      Map<String, Object> view = asObj(Json.parse(TendrilNative.endpointPeerRoutes(client, hostId)));
      Object last = view.get("last_route_set");
      if (last != null) {
        Map<String, Object> lastMap = asObj(last);
        if ("applied".equals(lastMap.get("outcome")) && seqOf(lastMap, "seq") == seq) {
          return;
        }
      }
    }
    throw new AssertionError("route set " + seq + " not applied");
  }

  private static String recoveryOptions(boolean v2, String grant, String uri, boolean replace) {
    return "{\"wire\":" + (v2 ? 2 : 1) + ",\"grant\":" + grant + ",\"recovery_uri\":"
        + Json.stringify(uri) + (replace ? ",\"replace_routes\":true" : "") + "}";
  }

  private static void verifyPairingUriFlow(boolean v2) throws Exception {
    String label = v2 ? "v2" : "v1";
    long host = newEp("tendril-jni-ph-", "jni-routes-host-" + label);
    long client = newEp("tendril-jni-pc-", null);
    long[] sessions = null;
    try {
      String listen = TendrilNative.endpointServeDirect(host, "127.0.0.1:0");
      Map<String, Object> issued = issue(host, null);
      String uri = asStr(issued.get("uri"));
      check(uri.contains("&rq=") && uri.contains("&rs="), label + " URI is signed: " + uri);
      check(seqOf(issued, "route_seq") >= 1, label + " route_seq");
      check(seqOf(issued, "uri_len") == uri.length(), label + " uri_len");
      check(seqOf(issued, "qr_version_m") >= 1, label + " qr_version_m");
      check(asArr(issued.get("dropped")).isEmpty(), label + " dropped: " + issued.get("dropped"));
      check(new java.net.URI(uri).toString().equals(uri), label + " builder URI is a java.net.URI fixpoint");

      Map<String, Object> res = pairViaUri(host, client, uri, v2);
      check("active".equals(res.get("status")), label + " status: " + res);
      check("verified".equals(res.get("route_check")), label + " route_check: " + res);
      check(Boolean.TRUE.equals(res.get("committed")), label + " committed: " + res);
      String hostId = hostIdOf(host);
      check(hostId.equals(res.get("host_id")), label + " host_id");
      check(routesOf(client, hostId, "signed").equals(List.of("direct:" + listen)), label + " signed routes");
      Map<String, Object> view = asObj(Json.parse(TendrilNative.endpointPeerRoutes(client, hostId)));
      check(seqOf(asObj(view.get("route_meta")), "seq") == seqOf(issued, "route_seq"), label + " route_meta");

      String grant =
          TendrilNative.endpointMintGrant(
              host, deviceIdOf(client), Json.stringify(List.of("fs.read")), 3600);
      sessions = connectStored(client, host, hostId, grant, v2);
      roundTrip(sessions[0], sessions[1], "stored-" + label);
      TendrilNative.sessionFree(sessions[0]);
      TendrilNative.sessionFree(sessions[1]);
      sessions = null;

      // Route setter: atomic, operator-only.
      TendrilNative.endpointSetPeerRoutes(client, hostId, Json.stringify(List.of("127.0.0.1:1", "127.0.0.1:2")));
      TendrilNative.endpointSetPeerRoutes(client, hostId, Json.stringify(List.of("127.0.0.1:3")));
      check(routesOf(client, hostId, "operator").equals(List.of("direct:127.0.0.1:3")), label + " operator");
      boolean rejected = false;
      try {
        TendrilNative.endpointSetPeerRoutes(client, hostId, Json.stringify(List.of("127.0.0.1:4", "host#frag")));
      } catch (IllegalStateException e) {
        rejected = true;
      }
      check(rejected, label + " bad entry rejects the list");
      check(routesOf(client, hostId, "operator").equals(List.of("direct:127.0.0.1:3")), label + " atomic");
      TendrilNative.endpointClearPeerRoutes(client, hostId, null);
      check(routesOf(client, hostId, "operator").isEmpty(), label + " operator cleared");
      check(routesOf(client, hostId, "signed").size() == 1, label + " signed kept");

      // Recovery with an equal rq: the URI's hints are dialed, the stored routes stay untouched.
      TendrilNative.endpointClearPeerRoutes(client, hostId, "signed");
      Map<String, Object> same = issue(host, null);
      String sameOptions = recoveryOptions(v2, grant, asStr(same.get("uri")), false);
      sessions =
          connectAndAccept(
              host, v2, 10000, () -> TendrilNative.sessionConnectWithOptions(client, hostId, sameOptions));
      roundTrip(sessions[0], sessions[1], "recovery-" + label);
      TendrilNative.sessionFree(sessions[0]);
      TendrilNative.sessionFree(sessions[1]);
      sessions = null;
      check(routesOf(client, hostId, "signed").isEmpty(), label + " equal rq leaves routes untouched");

      // Offline apply of a fresh signed URI after the host's set changes.
      TendrilNative.endpointServeDirect(host, "127.0.0.1:0");
      Map<String, Object> fresh = issue(host, null);
      check(seqOf(fresh, "route_seq") == seqOf(same, "route_seq") + 1, label + " set change bumps seq");
      Map<String, Object> applied =
          asObj(Json.parse(TendrilNative.endpointApplyRouteUri(client, asStr(fresh.get("uri")), null)));
      check(Boolean.TRUE.equals(applied.get("applied")), label + " apply: " + applied);
      check(routesOf(client, hostId, "signed").size() == 2, label + " applied routes");

      // With every route cleared, a connect has nothing to dial; a recovery URI approved with
      // replace_routes dials its hints and restores the signed routes.
      TendrilNative.endpointClearPeerRoutes(client, hostId, "all");
      boolean noRoutes = false;
      try {
        connectStored(client, host, hostId, grant, v2, 1500);
      } catch (IllegalStateException e) {
        noRoutes = e.getMessage() != null && e.getMessage().contains("no dialable stored routes");
      }
      check(noRoutes, label + " cleared routes cannot connect");
      String replaceOptions = recoveryOptions(v2, grant, asStr(fresh.get("uri")), true);
      sessions =
          connectAndAccept(
              host, v2, 10000, () -> TendrilNative.sessionConnectWithOptions(client, hostId, replaceOptions));
      roundTrip(sessions[0], sessions[1], "replace-" + label);
      check(routesOf(client, hostId, "signed").size() == 2, label + " recovery replaced routes");

      boolean badOption = false;
      try {
        TendrilNative.sessionConnectWithOptions(client, hostId, "{\"wire\":3}");
      } catch (IllegalStateException e) {
        badOption = true;
      }
      check(badOption, label + " bad options are refused");
    } finally {
      if (sessions != null) {
        TendrilNative.sessionFree(sessions[0]);
        TendrilNative.sessionFree(sessions[1]);
      }
      TendrilNative.endpointClose(host);
      TendrilNative.endpointClose(client);
      TendrilNative.endpointFree(host);
      TendrilNative.endpointFree(client);
    }
  }

  /** Multi-network snapshots through refreshRoutes: seq bumps, retention across NULL, delivery to live sessions. */
  private static void verifyRefreshRoutes() throws Exception {
    long host = newEp("tendril-jni-rh-", "jni-refresh-host");
    long client = newEp("tendril-jni-rc-", null);
    long[] sessions = null;
    try {
      String loopback = TendrilNative.endpointServeDirect(host, "127.0.0.1:0");
      String any = TendrilNative.endpointServeDirect(host, "0.0.0.0:0");
      String port = any.substring(any.lastIndexOf(':') + 1);
      String wifi = network("n1", "wlan0", 3, "\"wifi\"", "10.255.77.20/24");
      String tun = network("n2", "tun0", 4, "\"vpn\"", "100.101.1.2");
      String cell = network("n3", "rmnet0", 5, "\"cellular\"", "100.70.3.4", "203.0.113.7");

      Map<String, Object> first =
          asObj(Json.parse(TendrilNative.endpointRefreshRoutes(host, snapshot(wifi, tun, cell))));
      long seq0 = seqOf(first, "route_seq");
      Map<String, Object> issued = issue(host, null);
      check(seqOf(issued, "route_seq") == seq0, "issuance uses the refreshed set");
      String uri = asStr(issued.get("uri"));
      check(uri.contains("10.255.77.20"), "wifi LAN address advertised: " + uri);
      check(uri.contains("100.101.1.2"), "vpn address advertised: " + uri);
      check(!uri.contains("100.70.3.4") && !uri.contains("203.0.113.7"), "cellular addresses withheld: " + uri);
      check(uri.contains("overlay"), "vpn address is an overlay hint: " + uri);

      Map<String, Object> res = pairViaUri(host, client, uri, false);
      String hostId = hostIdOf(host);
      String grant =
          TendrilNative.endpointMintGrant(
              host, asStr(res.get("device_id")), Json.stringify(List.of("fs.read")), 3600);
      // A client that learned its routes from a URI reports route_seq 0, so the host's current set
      // is the first host-initiated frame of its first session.
      sessions = connectStored(client, host, hostId, grant, false);
      waitRouteSet(client, sessions[0], hostId, seq0);
      TendrilNative.sessionFree(sessions[0]);
      TendrilNative.sessionFree(sessions[1]);
      sessions = connectStored(client, host, hostId, grant, false);

      Map<String, Object> again =
          asObj(Json.parse(TendrilNative.endpointRefreshRoutes(host, snapshot(wifi, tun, cell))));
      check(Boolean.FALSE.equals(again.get("changed")) && seqOf(again, "route_seq") == seq0, "same snapshot: " + again);
      Map<String, Object> timer = asObj(Json.parse(TendrilNative.endpointRefreshRoutes(host, null)));
      check(Boolean.FALSE.equals(timer.get("changed")) && seqOf(timer, "route_seq") == seq0,
          "timer refresh reuses the retained snapshot: " + timer);

      Map<String, Object> noWifi =
          asObj(Json.parse(TendrilNative.endpointRefreshRoutes(host, snapshot(tun, cell))));
      check(Boolean.TRUE.equals(noWifi.get("changed")) && seqOf(noWifi, "route_seq") == seq0 + 1, "wifi lost: " + noWifi);
      waitRouteSet(client, sessions[0], hostId, seq0 + 1);
      List<String> signed = routesOf(client, hostId, "signed");
      check(!signed.contains("direct:10.255.77.20:" + port), "lost LAN route removed: " + signed);
      check(signed.contains("direct:" + loopback), "loopback route kept: " + signed);

      Map<String, Object> empty = asObj(Json.parse(TendrilNative.endpointRefreshRoutes(host, snapshot())));
      check(Boolean.FALSE.equals(empty.get("changed")), "an empty snapshot is debounced: " + empty);

      boolean badSnapshot = false;
      try {
        TendrilNative.endpointRefreshRoutes(host, "{\"networks\":1}");
      } catch (IllegalStateException e) {
        badSnapshot = true;
      }
      check(badSnapshot, "malformed snapshot is refused");
      roundTrip(sessions[1], sessions[0], "still-open");
    } finally {
      if (sessions != null) {
        TendrilNative.sessionFree(sessions[0]);
        TendrilNative.sessionFree(sessions[1]);
      }
      TendrilNative.endpointClose(host);
      TendrilNative.endpointClose(client);
      TendrilNative.endpointFree(host);
      TendrilNative.endpointFree(client);
    }
  }

  /** A sealed host keeps its route sequence across close and reopen; config keys are accepted. */
  private static void verifySealedRouteSeq() throws Exception {
    String dir = tempStateDir("tendril-jni-seq-");
    long first = TendrilNative.endpointNewSealed(dir, null, null, "jni-seq-host");
    String identity = TendrilNative.endpointExportIdentityJson(first);
    TendrilNative.endpointFree(first);
    long seqB;
    long ep = TendrilNative.endpointNewSealed(dir, identity, null, null);
    try {
      TendrilNative.endpointConfigureTransportsJson(
          ep,
          "{\"advertise\":\"explicit\",\"advertised_endpoints\":[\"192.168.40.1:4100\"],"
              + "\"relay_auth_origins\":[\"https://relay.example\"],\"route_policy\":\"all_signed\","
              + "\"sign_routes\":true}");
      long a = seqOf(issue(ep, null), "route_seq");
      TendrilNative.endpointConfigureTransportsJson(
          ep, "{\"advertise\":\"explicit\",\"advertised_endpoints\":[\"192.168.40.1:4101\"]}");
      seqB = seqOf(issue(ep, null), "route_seq");
      check(seqB == a + 1, "changed set bumps the sequence");
    } finally {
      TendrilNative.endpointClose(ep);
      TendrilNative.endpointFree(ep);
    }
    ep = TendrilNative.endpointNewSealed(dir, identity, null, null);
    try {
      TendrilNative.endpointConfigureTransportsJson(
          ep, "{\"advertise\":\"explicit\",\"advertised_endpoints\":[\"192.168.40.1:4101\"]}");
      check(seqOf(issue(ep, null), "route_seq") == seqB, "unchanged set keeps the persisted sequence");
      TendrilNative.endpointConfigureTransportsJson(
          ep, "{\"advertise\":\"explicit\",\"advertised_endpoints\":[\"192.168.40.1:4102\"]}");
      check(seqOf(issue(ep, null), "route_seq") == seqB + 1, "a changed set bumps from the persisted sequence");
    } finally {
      TendrilNative.endpointClose(ep);
      TendrilNative.endpointFree(ep);
    }
  }

  // ---- spec/vectors/routes.json replay ----------------------------------------------------

  private static final java.util.Set<String> ROUTES_COVERED_SECTIONS =
      java.util.Set.of("pairing_route_statement", "pairing_route_check");

  // Sections the Kotlin API cannot reach, with the reason.
  private static final Map<String, String> ROUTES_SKIPPED_SECTIONS =
      Map.of(
          "route_set",
          "verify_route_set is not in the C ABI, so the signed route set vectors cannot be replayed;"
              + " only its host keys pin the vector host here",
          "session_hello_route_seq",
          "SessionHello is built inside the core handshake; no binding exposes the wire JSON.");

  // URIs naming a host key the pinned vector host does not hold: the offline apply path can only
  // report that no paired host matches.
  private static final java.util.Set<String> ROUTES_NO_HOST_MATCH_CASES =
      java.util.Set.of("route_key_rotated", "route_key_rotated_stale_rs", "unchained_key");

  // Case fields the offline apply path does not model. A new field must fail the field check
  // until it is covered or listed here with a reason.
  private static final java.util.Set<String> ROUTES_COVERED_CASE_FIELDS =
      java.util.Set.of("name", "uri", "route_check");
  private static final Map<String, String> ROUTES_HANDSHAKE_ONLY_FIELDS =
      Map.ofEntries(
          Map.entry("pin_ok", "outcome of the host key pin check in the pairing handshake"),
          Map.entry("commit_error", "error raised when the handshake commits the pairing"),
          Map.entry("relay_pub_ok", "rp relay key check, made by the pairing initiator"),
          Map.entry("operator_relay_key_hex", "operator relay key given to the pairing initiator"),
          Map.entry("responder", "which identity answers the handshake in the replay"),
          Map.entry("wires", "wire versions the handshake replay runs on"),
          Map.entry("presented_static_pub_hex", "key material the responder presents"),
          Map.entry("presented_ed25519_pub_hex", "key material the responder presents"),
          Map.entry("presented_signing_pub_sha256_hex", "key material the responder presents"),
          Map.entry("presented_rotation_seq", "rotation chain length the responder presents"));

  private static String queryParam(String uri, String name) {
    String query = uri.substring(uri.indexOf('?') + 1);
    for (String pair : query.split("&")) {
      if (pair.startsWith(name + "=")) {
        return pair.substring(name.length() + 1);
      }
    }
    throw new AssertionError("no " + name + " in " + uri);
  }

  /** A fresh endpoint pinned to the vector host through a hand-written roster.json. */
  private static long vectorClient(Map<String, Object> routeSet, String hostId) throws IOException {
    byte[] staticPub = hexDecode(asStr(routeSet.get("static_pub_hex")));
    List<Object> staticList = new ArrayList<>();
    for (byte b : staticPub) {
      staticList.add(b & 0xff);
    }
    Map<String, Object> entry = new LinkedHashMap<>();
    entry.put("device_id", hostId);
    entry.put("name", "vector-host");
    entry.put("kind", "host");
    entry.put("static_pub", staticList);
    entry.put("signing_pub", b64Url(hexDecode(asStr(routeSet.get("signing_pub_hex")))));
    entry.put("rotation_seq", 0);
    entry.put("state", "active");
    entry.put("min_wire_version", 1);
    Map<String, Object> roster = new LinkedHashMap<>();
    roster.put("entries", Map.of(hostId, entry));
    roster.put("crls", Map.of());
    Path dir = Paths.get(tempStateDir("tendril-jni-rv-"));
    Path file = dir.resolve("roster.json");
    Files.writeString(file, Json.stringify(roster));
    Files.setPosixFilePermissions(file, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
    return TendrilNative.endpointNew(dir.toString(), "jni-routes-vectors");
  }

  private static String applyError(long ep, String uri) {
    try {
      TendrilNative.endpointApplyRouteUri(ep, uri, null);
    } catch (IllegalStateException e) {
      return e.getMessage();
    }
    throw new AssertionError("apply_route_uri accepted " + uri);
  }

  private static void verifyRoutesVectorCoverage(Map<String, Object> vectors) {
    java.util.Set<String> expected = new java.util.TreeSet<>(ROUTES_COVERED_SECTIONS);
    expected.addAll(ROUTES_SKIPPED_SECTIONS.keySet());
    check(
        expected.equals(new java.util.TreeSet<>(vectors.keySet())),
        "routes.json sections must be covered or skipped: " + vectors.keySet());
    for (String reason : ROUTES_SKIPPED_SECTIONS.values()) {
      check(!reason.isEmpty(), "skipped section needs a reason");
    }
    for (String reason : ROUTES_HANDSHAKE_ONLY_FIELDS.values()) {
      check(!reason.isEmpty(), "handshake-only field needs a reason");
    }
    java.util.Set<String> known = new java.util.HashSet<>(ROUTES_COVERED_CASE_FIELDS);
    known.addAll(ROUTES_HANDSHAKE_ONLY_FIELDS.keySet());
    java.util.Set<String> names = new java.util.HashSet<>();
    for (Object c : asArr(asObj(vectors.get("pairing_route_check")).get("cases"))) {
      Map<String, Object> cs = asObj(c);
      names.add(asStr(cs.get("name")));
      check(known.containsAll(cs.keySet()), "unexpected case field in " + cs.get("name") + ": " + cs.keySet());
    }
    check(names.containsAll(ROUTES_NO_HOST_MATCH_CASES), "no-host-match cases must exist: " + names);
  }

  private static void verifyRoutesVectors(Path root) throws Exception {
    Map<String, Object> vectors = loadVector(root, "routes.json");
    verifyRoutesVectorCoverage(vectors);
    Map<String, Object> routeSet = asObj(vectors.get("route_set"));
    String hostId = TendrilNative.deviceId(hexDecode(asStr(routeSet.get("static_pub_hex"))));
    String hostK = b64Url(hexDecode(asStr(routeSet.get("static_pub_hex"))));
    Map<String, Object> stmt = asObj(vectors.get("pairing_route_statement"));
    check(
        b64Url(hexDecode(asStr(routeSet.get("sh_hex")))).equals(queryParam(asStr(stmt.get("uri")), "sh")),
        "statement sh matches the vector host");

    // Statement: every hint applies as a signed route.
    long ep = vectorClient(routeSet, hostId);
    try {
      Map<String, Object> applied =
          asObj(Json.parse(TendrilNative.endpointApplyRouteUri(ep, asStr(stmt.get("uri")), null)));
      check(hostId.equals(applied.get("peer_id")), "applied peer: " + applied);
      check(Boolean.TRUE.equals(applied.get("applied")), "applied: " + applied);
      check(applied.get("reason") == null, "reason: " + applied);
      check(seqOf(applied, "route_seq") == seqOf(stmt, "route_seq"), "route_seq: " + applied);
      List<String> want = new ArrayList<>();
      for (Object h : asArr(stmt.get("hints"))) {
        want.add(asStr(h));
      }
      java.util.Collections.sort(want);
      check(routesOf(ep, hostId, "signed").equals(want), "signed hints: " + routesOf(ep, hostId, "signed"));
    } finally {
      TendrilNative.endpointFree(ep);
    }

    // Statement with a tampered rq does not verify and stores nothing.
    String uri = asStr(stmt.get("uri"));
    String tampered = uri.replace("&rq=7", "&rq=8");
    check(!uri.equals(tampered), "rq=7 present in the statement URI");
    ep = vectorClient(routeSet, hostId);
    try {
      check(applyError(ep, tampered).contains("does not verify"), "tampered rq must not verify");
      check(routesOf(ep, hostId, "signed").isEmpty(), "tampered rq stored routes");
    } finally {
      TendrilNative.endpointFree(ep);
    }

    // Check cases.
    for (Object c : asArr(asObj(vectors.get("pairing_route_check")).get("cases"))) {
      Map<String, Object> cs = asObj(c);
      String name = asStr(cs.get("name"));
      String caseUri = asStr(cs.get("uri"));
      ep = vectorClient(routeSet, hostId);
      try {
        String uriK = queryParam(caseUri, "k");
        if (ROUTES_NO_HOST_MATCH_CASES.contains(name)) {
          check(!uriK.equals(hostK), name + " names another host key");
          check(applyError(ep, caseUri).contains("no paired host matches"), name + " host match");
          continue;
        }
        check(uriK.equals(hostK), name + " names the vector host key");
        String outcome = asStr(cs.get("route_check"));
        if ("verified".equals(outcome)) {
          Map<String, Object> res =
              asObj(Json.parse(TendrilNative.endpointApplyRouteUri(ep, caseUri, null)));
          check(Boolean.TRUE.equals(res.get("applied")), name + " applied: " + res);
          check(!routesOf(ep, hostId, "signed").isEmpty(), name + " stored signed routes");
        } else if ("unsigned".equals(outcome)) {
          check(applyError(ep, caseUri).contains("not host-signed"), name + " unsigned");
        } else {
          check("invalid".equals(outcome), name + " unknown outcome " + outcome);
          check(applyError(ep, caseUri).contains("does not verify"), name + " invalid");
        }
      } finally {
        TendrilNative.endpointFree(ep);
      }
    }
  }

  private static final String PHOTO_CAPS = "[\"fs.read:/photos/*\"]";

  /** A host and a client paired over one wire, with nothing granted. */
  private static RefusalFixture grantFixture(boolean v2) throws Exception {
    RefusalFixture f = new RefusalFixture();
    f.host = newEp("tendril-jni-gr-h-", "jni-grant-host-" + (v2 ? "v2" : "v1"));
    f.client = newEp("tendril-jni-gr-c-", null);
    TendrilNative.endpointServeDirect(f.host, "127.0.0.1:0");
    pairViaUri(f.host, f.client, asStr(issue(f.host, null).get("uri")), v2);
    f.hostId = hostIdOf(f.host);
    f.clientId = deviceIdOf(f.client);
    return f;
  }

  /** Connects with no grant option but skip_held_grant; returns {client, host}. */
  private static long[] connectHeld(RefusalFixture f, boolean v2, boolean skip) throws Exception {
    String options = "{\"wire\":" + (v2 ? 2 : 1) + (skip ? ",\"skip_held_grant\":true}" : "}");
    return connectAndAccept(
        f.host,
        v2,
        10000,
        () -> TendrilNative.sessionConnectWithOptions(f.client, f.hostId, options));
  }

  private static void freeAll(long[] sessions) {
    TendrilNative.sessionFree(sessions[0]);
    TendrilNative.sessionFree(sessions[1]);
  }

  private static boolean allowsPhoto(long sess) {
    return TendrilNative.sessionAuthorizePath(sess, "fs.read", "/photos/a.jpg");
  }

  private static String grantCodeOf(Runnable call) {
    try {
      call.run();
    } catch (TendrilGrantException e) {
      return e.getCode();
    }
    throw new AssertionError("expected a TendrilGrantException");
  }

  private static boolean isEnded(String code) {
    return "closed".equals(code) || "session_closed".equals(code);
  }

  private static void verifySessionGrant(boolean v2) throws Exception {
    String wire = v2 ? "v2" : "v1";
    RefusalFixture f = grantFixture(v2);
    try {
      long[] s = connectHeld(f, v2, false);
      try {
        check(!allowsPhoto(s[1]), wire + " allowed before any grant");
        String grant = TendrilNative.sessionGrant(s[1], PHOTO_CAPS, 3600);
        check(f.clientId.equals(asObj(Json.parse(grant)).get("subject")), wire + " grant: " + grant);
        check(allowsPhoto(s[1]), wire + " not allowed right after the grant");
        Map<String, Object> event = asObj(Json.parse(TendrilNative.sessionPollEvent(s[0], 10000)));
        check("grant_updated".equals(event.get("event")), wire + " client event: " + event);

        // A dialed session grants nothing, and it is not a coded failure.
        boolean dialedRefused = false;
        try {
          TendrilNative.sessionGrant(s[0], PHOTO_CAPS, 60);
        } catch (TendrilGrantException e) {
          throw new AssertionError("a dialed session has no grant code", e);
        } catch (IllegalStateException e) {
          dialedRefused = true;
        }
        check(dialedRefused, wire + " a dialed session granted");
        boolean negative = false;
        try {
          TendrilNative.sessionGrant(s[1], PHOTO_CAPS, -1);
        } catch (IllegalArgumentException e) {
          negative = true;
        }
        check(negative, wire + " a negative lifetime was accepted");
        check(
            "invalid_timestamp"
                .equals(grantCodeOf(() -> TendrilNative.sessionGrant(s[1], PHOTO_CAPS, 0))),
            wire + " lifetime of 0");
        check(
            "invalid_capability"
                .equals(
                    grantCodeOf(
                        () -> TendrilNative.sessionGrant(s[1], "[\"no spaces\"]", 60))),
            wire + " bad capability");
        TendrilNative.sessionClose(s[0], 1000, "done");
      } finally {
        freeAll(s);
      }

      // The client keeps the grant: with no option, without it, and with it again.
      for (boolean skip : new boolean[] {false, true, false}) {
        long[] again = connectHeld(f, v2, skip);
        try {
          check(allowsPhoto(again[1]) != skip, wire + " reconnect, skip=" + skip);
        } finally {
          freeAll(again);
        }
      }

      long[] last = connectHeld(f, v2, false);
      try {
        TendrilNative.endpointRevokePeer(f.host, f.clientId);
        check(
            "peer_revoked"
                .equals(grantCodeOf(() -> TendrilNative.sessionGrant(last[1], PHOTO_CAPS, 60))),
            wire + " revoked peer");
      } finally {
        freeAll(last);
      }
    } finally {
      closeFixture(f);
    }
    RefusalFixture g = grantFixture(v2);
    try {
      long[] s = connectHeld(g, v2, false);
      try {
        TendrilNative.sessionClose(s[1], 1000, "done");
        String ended = grantCodeOf(() -> TendrilNative.sessionGrant(s[1], PHOTO_CAPS, 60));
        check(isEnded(ended), wire + " closed session: " + ended);
      } finally {
        freeAll(s);
      }
    } finally {
      closeFixture(g);
    }
  }

  /** The order of TendrilSession.close: shutdown ends a blocked grant, then comes the free. */
  private static void verifyShutdownEndsBlockedGrant() throws Exception {
    RefusalFixture f = grantFixture(false);
    try {
      // The client never polls, so writes to it fill the path and then hold the writer.
      long[] s = connectHeld(f, false, false);
      final long host = s[1];
      java.util.concurrent.atomic.AtomicInteger written =
          new java.util.concurrent.atomic.AtomicInteger();
      Thread writer =
          new Thread(
              () -> {
                byte[] chunk = new byte[60000];
                try {
                  while (written.get() < 4096) {
                    TendrilNative.sessionSendData(host, chunk);
                    written.incrementAndGet();
                  }
                } catch (IllegalStateException ended) {
                  // the shutdown
                }
              });
      writer.setDaemon(true);
      writer.start();
      for (int before = -1; before != written.get(); ) {
        before = written.get();
        Thread.sleep(1000);
      }
      check(writer.isAlive(), "every write to a peer that reads nothing went through");
      final String[] code = new String[1];
      Thread granting =
          new Thread(
              () ->
                  code[0] = grantCodeOf(() -> TendrilNative.sessionGrant(host, PHOTO_CAPS, 60)));
      granting.setDaemon(true);
      granting.start();
      granting.join(1000);
      check(granting.isAlive(), "the grant did not wait for the writer");
      TendrilNative.sessionShutdown(host);
      granting.join(10000);
      writer.join(10000);
      check(!granting.isAlive() && !writer.isAlive(), "shutdown ends the blocked calls");
      // Without the shutdown it fails with `timeout`, by the write limit of 30 s.
      check("closed".equals(code[0]), "grant ended by shutdown: " + code[0]);
      freeAll(s);
    } finally {
      closeFixture(f);
    }
  }

  private static String failureOf(Runnable call) {
    try {
      call.run();
    } catch (IllegalStateException e) {
      return String.valueOf(e.getMessage());
    }
    throw new AssertionError("call did not fail");
  }

  /** relay_host reaches the dialer, routes_reason reports why a pairing wrote no route, unknown peers are NOT_FOUND. */
  private static void verifyRelayHostRoutesReasonAndUnknownPeer() throws Exception {
    long host = newEp("tendril-jni-rr-h-", "jni-rr-host");
    long stateful = newEp("tendril-jni-rr-c-", null);
    try {
      TendrilNative.endpointServeDirect(host, "127.0.0.1:0");
      Map<String, Object> defaultIssued = issue(host, null);
      String signed = asStr(defaultIssued.get("uri"));
      check(!signed.contains("&exp="), "default URI must omit exp: " + signed);
      check(defaultIssued.containsKey("expires_at") && defaultIssued.get("expires_at") == null, "default expires_at null: " + defaultIssued);
      Map<String, Object> expIssued = issue(host, "{\"include_exp\":true}");
      String expUri = asStr(expIssued.get("uri"));
      long expVal = seqOf(expIssued, "expires_at");
      check(expUri.contains("&exp=" + expVal + "&rq="), "include_exp URI must place exp before rq: " + expUri);
      Map<String, Object> res = pairViaUri(host, stateful, signed, false);
      check(res.containsKey("routes_reason") && res.get("routes_reason") == null, "verified pairing routes_reason: " + res);
      String hostId = hostIdOf(host);

      // An unsigned URI persists nothing and says why.
      long unsignedClient = newEp("tendril-jni-rr-u-", null);
      try {
        String plain = asStr(issue(host, "{\"sign_routes\":false}").get("uri"));
        check(!plain.contains("&rs="), "sign_routes=false must not sign: " + plain);
        Map<String, Object> uns = pairViaUri(host, unsignedClient, plain, false);
        check("unsigned".equals(uns.get("route_check")), "unsigned route_check: " + uns);
        check("unsigned_uri".equals(uns.get("routes_reason")), "unsigned routes_reason: " + uns);
      } finally {
        TendrilNative.endpointFree(unsignedClient);
      }

      // relay_host reaches the iroh dialer, whose relay mode parser rejects the value. A dropped
      // key fails later (peer or route errors) and a misspelled one fails as invalid options.
      String grant =
          TendrilNative.endpointMintGrant(host, deviceIdOf(stateful), Json.stringify(List.of("fs.read")), 3600);
      String bad =
          "{\"grant\":" + grant + ",\"endpoint\":\"iroh://peer\",\"relay_host\":\"not-a-relay-mode\"}";
      String msg = failureOf(() -> TendrilNative.sessionConnectWithOptions(stateful, hostId, bad));
      check(msg.contains("invalid p2p relay mode"), "relay_host must reach the dialer: " + msg);
      check(!msg.contains("invalid options_json"), "relay_host must be a known option: " + msg);

      // An unknown peer is NOT_FOUND for the setter and the getter.
      for (String unknown : List.of("dev_unknown")) {
        String set =
            failureOf(() -> TendrilNative.endpointSetPeerRoutes(stateful, unknown, Json.stringify(List.of("127.0.0.1:5"))));
        check(set.contains("(-2)"), "setPeerRoutes unknown peer: " + set);
        String get = failureOf(() -> TendrilNative.endpointPeerRoutes(stateful, unknown));
        check(get.contains("(-2)"), "peerRoutes unknown peer: " + get);
      }
    } finally {
      TendrilNative.endpointFree(host);
      TendrilNative.endpointFree(stateful);
    }
  }

  /** p2p_port_mapping and p2p_bind_addrs reach the listener and are validated. */
  private static void verifyP2pNetOptions() {
    long ep = TendrilNative.endpointNew(null, "jni-p2p-net");
    try {
      TendrilNative.endpointConfigureTransportsJson(
          ep, "{\"p2p_port_mapping\":false,\"p2p_bind_addrs\":[\"127.0.0.1:0\"]}");
      String addr = TendrilNative.endpointServeP2p(ep, "disabled");
      java.util.regex.Matcher m = java.util.regex.Pattern.compile("[?&]addr=([^&]+)").matcher(addr);
      int hints = 0;
      while (m.find()) {
        hints++;
        check(m.group(1).startsWith("127.0.0.1:"), "p2p hint outside the bind address: " + addr);
      }
      check(hints > 0, "p2p endpoint carries address hints: " + addr);
      String v2Addr = TendrilNative.endpointServeP2pV2(ep, "disabled", null);
      check("iroh://v2".equals(v2Addr), "expected iroh://v2 from ServeP2pV2, got: " + v2Addr);
      TendrilNative.endpointConfigureTransportsJson(ep, "{\"p2p_ephemeral\":true,\"p2p_port_mapping\":false}");
      String eph1 = TendrilNative.endpointServeP2p(ep, "disabled");
      String eph2 = TendrilNative.endpointServeP2p(ep, "disabled");
      String id1 = eph1.split("\\?", 2)[0];
      String id2 = eph2.split("\\?", 2)[0];
      check(!id1.equals(id2), "ephemeral serveP2p should rotate EndpointId: " + id1 + " vs " + id2);
    } finally {
      TendrilNative.endpointFree(ep);
    }
    long bad = TendrilNative.endpointNew(null, "jni-p2p-net-bad");
    try {
      for (String addrs : List.of("[\"not-an-addr\"]", "[\"127.0.0.1:0\",\"127.0.0.2:0\"]")) {
        String msg =
            failureOf(
                () -> TendrilNative.endpointConfigureTransportsJson(bad, "{\"p2p_bind_addrs\":" + addrs + "}"));
        check(msg.contains("p2p_bind_addrs"), "bind addrs error names the key: " + msg);
      }
      failureOf(() -> TendrilNative.endpointConfigureTransportsJson(bad, "{\"p2p_port_mapping\":\"no\"}"));
      TendrilNative.endpointConfigureTransportsJson(bad, "{\"p2p_relay_mode\":\"n0\",\"p2p_port_mapping\":true}");
    } finally {
      TendrilNative.endpointFree(bad);
    }
  }

  private static void verifyLowPowerAndExternalMonitor() throws Exception {
    Path dir = Paths.get(tempStateDir("tendril-jni-lowpower-"));
    long host = 0;
    long cli = 0;
    long[] sessions = null;
    try {
      host =
          TendrilNative.endpointNewSealedWithOptions(
              dir.resolve("host").toString(),
              null,
              null,
              "jni-lp-host",
              "{\"power_profile\":\"low_power\"}");
      cli = TendrilNative.endpointNew(null, "jni-lp-cli");
      final long cliHandle = cli;
      TendrilNative.endpointConfigureTransportsJson(
          cliHandle, "{\"power_profile\":\"low_power\"}");
      String listen = TendrilNative.endpointServeDirect(host, "127.0.0.1:0");
      String uri = asStr(issue(host, null).get("uri"));
      Map<String, Object> paired = pairViaUri(host, cliHandle, uri, true);
      String hostId = hostIdOf(host);
      String grant =
          TendrilNative.endpointMintGrant(
              host, asStr(paired.get("device_id")), Json.stringify(List.of("fs.read")), 3600);

      String idleZeroErr =
          failureOf(
              () ->
                  TendrilNative.sessionConnectWithOptions(
                      cliHandle, hostId, "{\"wire\":2,\"idle_timeout_ms\":0}"));
      check(idleZeroErr.contains("idle_timeout_ms"), "expected idle_timeout_ms error: " + idleZeroErr);

      TendrilNative.endpointSetExternalPathMonitor(host, true);
      TendrilNative.endpointRefreshRoutes(host, null);
      TendrilNative.endpointSetExternalPathMonitor(host, false);

      String wakeErr =
          failureOf(
              () ->
                  TendrilNative.endpointConfigureTransportsJson(
                      cliHandle, "{\"wake_retry_max_delay_ms\":2000}"));
      check(wakeErr.contains("wake_url"), "expected wake_url error: " + wakeErr);

      sessions =
          connectAndAccept(
              host,
              true,
              10000,
              () ->
                  TendrilNative.sessionConnectWithOptions(
                      cliHandle,
                      hostId,
                      Json.stringify(
                          Map.of(
                              "wire",
                              2,
                              "grant",
                              Json.parse(grant),
                              "idle_timeout_ms",
                              5000))));
      roundTrip(sessions[0], sessions[1], "jni-low-power-" + listen);
    } finally {
      if (sessions != null) {
        TendrilNative.sessionFree(sessions[0]);
        TendrilNative.sessionFree(sessions[1]);
      }
      if (host != 0) {
        TendrilNative.endpointClose(host);
        long closedHost = host;
        failureOf(() -> TendrilNative.endpointSetExternalPathMonitor(closedHost, true));
        TendrilNative.endpointFree(host);
      }
      if (cli != 0) {
        TendrilNative.endpointClose(cli);
        TendrilNative.endpointFree(cli);
      }
    }
  }

  private static void verifyPairingUriRoutes(Path root) throws Exception {
    verifyPairingUriFlow(false);
    verifyPairingUriFlow(true);
    verifyRefreshRoutes();
    verifySealedRouteSeq();
    verifyRoutesVectors(root);
    verifyRelayHostRoutesReasonAndUnknownPeer();
    verifyP2pNetOptions();
    verifyLowPowerAndExternalMonitor();
  }

  /** A paired host and client; the host knows the client by [clientId] and mints [grant]. */
  private static final class RefusalFixture {
    long host;
    long client;
    String hostId;
    String clientId;
    String grant;
  }

  private static RefusalFixture refusalFixture(boolean v2) throws Exception {
    RefusalFixture f = new RefusalFixture();
    f.host = newEp("tendril-jni-rf-h-", "jni-refusal-host-" + (v2 ? "v2" : "v1"));
    f.client = newEp("tendril-jni-rf-c-", null);
    TendrilNative.endpointServeDirect(f.host, "127.0.0.1:0");
    String uri = asStr(issue(f.host, null).get("uri"));
    pairViaUri(f.host, f.client, uri, v2);
    f.hostId = hostIdOf(f.host);
    f.clientId = deviceIdOf(f.client);
    f.grant =
        TendrilNative.endpointMintGrant(f.host, f.clientId, Json.stringify(List.of("fs.read")), 3600);
    return f;
  }

  private static void closeFixture(RefusalFixture f) {
    TendrilNative.endpointClose(f.host);
    TendrilNative.endpointClose(f.client);
    TendrilNative.endpointFree(f.host);
    TendrilNative.endpointFree(f.client);
  }

  /** The failure of a v2 connect that the host refuses, or null when the connect fails another way. */
  private static TendrilRefusedException refusedV2Connect(RefusalFixture f) throws Exception {
    try {
      long[] s = connectStored(f.client, f.host, f.hostId, f.grant, true, 3000);
      TendrilNative.sessionFree(s[0]);
      TendrilNative.sessionFree(s[1]);
    } catch (TendrilRefusedException e) {
      return e;
    } catch (IllegalStateException e) {
      return null;
    }
    throw new AssertionError("a revoked peer connected");
  }

  private static void verifyRefusal() throws Exception {
    // v2: the refusal arrives at connect as a typed exception.
    RefusalFixture f = refusalFixture(true);
    try {
      TendrilNative.endpointRevokePeer(f.host, f.clientId);
      TendrilRefusedException e = refusedV2Connect(f);
      check(e != null, "v2 revoked connect must throw TendrilRefusedException");
      check(e instanceof IllegalStateException, "refusal stays an IllegalStateException");
      check(e.getReason() == TendrilRefusedException.Reason.REVOKED, "reason: " + e.getReason());
      check(e.getCloseCode() == 4001, "close code: " + e.getCloseCode());
      check("refused_revoked".equals(e.getCode()), "code: " + e.getCode());
      check(String.valueOf(e.getMessage()).contains("revoked"), "message: " + e.getMessage());
      check(
          String.valueOf(e.getMessage()).startsWith("tendril ffi error (-8):"),
          "a refused connect formats -8: " + e.getMessage());
      // The refusal code must not leak into the next failing call on this thread: a different,
      // non-refusal FFI failure is a plain IllegalStateException.
      try {
        TendrilNative.endpointClearRefusalNotice(f.host, "no-such-peer");
        throw new AssertionError("clearing an unknown peer succeeded");
      } catch (TendrilRefusedException leaked) {
        throw new AssertionError("a refusal code leaked into the next failure: " + leaked.getMessage());
      } catch (IllegalStateException plain) {
        check(
            plain.getClass() == IllegalStateException.class,
            "plain failure class: " + plain.getClass());
        check(!String.valueOf(plain.getMessage()).startsWith("tendril ffi error (-8)"), "plain rc");
      }
    } finally {
      closeFixture(f);
    }

    // v1: connect returns first; the closed event carries the refusal and later calls throw it.
    f = refusalFixture(false);
    long clientSess = 0;
    long[] hostSess = new long[1];
    Thread accept = null;
    try {
      TendrilNative.endpointRevokePeer(f.host, f.clientId);
      final long host = f.host;
      accept =
          new Thread(
              () -> {
                try {
                  hostSess[0] = TendrilNative.sessionAccept(host, 3000);
                } catch (RuntimeException ignored) {
                  // the host side of a refused session is not under test
                }
              });
      accept.start();
      clientSess = TendrilNative.sessionConnect(f.client, "", null, f.hostId, f.grant);
      Map<String, Object> closed = null;
      long deadline = System.nanoTime() + 10_000_000_000L;
      while (closed == null && System.nanoTime() < deadline) {
        Map<String, Object> ev = asObj(Json.parse(TendrilNative.sessionPollEvent(clientSess, 500)));
        if ("closed".equals(ev.get("event"))) {
          closed = ev;
        }
      }
      check(closed != null, "v1 refusal produced no closed event");
      check("revoked".equals(closed.get("refusal")), "closed refusal: " + closed);
      check(((Number) closed.get("code")).intValue() == 4001, "closed code: " + closed);
      check(
          "eof".equals(asObj(Json.parse(TendrilNative.sessionPollEvent(clientSess, 500))).get("status")),
          "closed is followed by eof");
      try {
        TendrilNative.sessionSendData(clientSess, new byte[] {'x'});
        throw new AssertionError("sendData after a refusal succeeded");
      } catch (TendrilRefusedException e) {
        check(e.getReason() == TendrilRefusedException.Reason.REVOKED, "sendData reason");
        check(e.getCloseCode() == 4001, "sendData close code");
      }
      try {
        TendrilNative.sessionRekey(clientSess);
        throw new AssertionError("rekey after a refusal succeeded");
      } catch (TendrilRefusedException e) {
        check("refused_revoked".equals(e.getCode()), "rekey code: " + e.getCode());
      }
      try {
        TendrilNative.sessionClose(clientSess, 1000, "");
        throw new AssertionError("close after a refusal succeeded");
      } catch (TendrilRefusedException e) {
        check(e.getCloseCode() == 4001, "close close code");
      }
    } finally {
      if (clientSess != 0) {
        TendrilNative.sessionShutdown(clientSess);
      }
      if (accept != null) {
        accept.join(8000);
      }
      if (clientSess != 0) {
        TendrilNative.sessionFree(clientSess);
      }
      if (hostSess[0] != 0) {
        TendrilNative.sessionFree(hostSess[0]);
      }
      closeFixture(f);
    }

    // Endpoint calls. Each case uses a fresh host: a host sends one notice per peer in a window.
    f = refusalFixture(true);
    try {
      TendrilNative.endpointRevokePeerWithOptions(f.host, f.clientId, "{\"notify\":false}");
      check(refusedV2Connect(f) == null, "a silent revoke must not refuse");
    } finally {
      closeFixture(f);
    }
    f = refusalFixture(true);
    try {
      TendrilNative.endpointSetRefusalPolicyJson(f.host, "{\"pending\":true,\"revoked_notice_ttl_secs\":0}");
      TendrilNative.endpointRevokePeerWithOptions(f.host, f.clientId, null);
      check(refusedV2Connect(f) == null, "ttl 0 records no notice");
    } finally {
      closeFixture(f);
    }
    f = refusalFixture(true);
    try {
      TendrilNative.endpointRevokePeerWithOptions(f.host, f.clientId, null);
      TendrilNative.endpointClearRefusalNotice(f.host, f.clientId);
      check(refusedV2Connect(f) == null, "a cleared notice must not refuse");
      boolean unknown = false;
      try {
        TendrilNative.endpointClearRefusalNotice(f.host, "no-such-peer");
      } catch (IllegalStateException e) {
        unknown = true;
      }
      check(unknown, "clearing an unknown peer must fail");
    } finally {
      closeFixture(f);
    }
    f = refusalFixture(true);
    try {
      TendrilNative.endpointSetRefusalPolicyJson(f.host, "{\"pending\":true,\"revoked_notice_ttl_secs\":60}");
      TendrilNative.endpointRevokePeerWithOptions(f.host, f.clientId, "{\"notify\":true}");
      check(refusedV2Connect(f) != null, "notify true refuses");
      boolean inboundRefused = false;
      try {
        TendrilNative.endpointForgetHost(f.host, f.clientId, "{\"force\":true}");
      } catch (TendrilPairingException e) {
        inboundRefused = "protocol_violation".equals(e.getCode());
      }
      check(inboundRefused, "host-side inbound peer must refuse forgetHost");
      TendrilNative.endpointForgetHost(f.client, f.hostId, null);
      boolean missing = false;
      try {
        TendrilNative.endpointForgetHost(f.client, f.hostId, null);
      } catch (TendrilPairingException e) {
        missing = "peer_not_found".equals(e.getCode());
      }
      check(missing, "forgetting an already-forgotten host must fail peer_not_found");
    } finally {
      closeFixture(f);
    }
  }

  // ---- Meeting mailboxes -------------------------------------------------------------------

  private static String meetingCodeOf(Runnable call) {
    try {
      call.run();
    } catch (TendrilMeetingException e) {
      return e.getCode();
    }
    throw new AssertionError("call did not fail with a TendrilMeetingException");
  }

  /** B1: the derivation, rejection and host rejection vectors reach the right core function. */
  private static void verifyMeetingVectors(Path root) throws IOException {
    Map<String, Object> vectors = loadVector(root, "meeting.json");

    for (Object raw : asArr(vectors.get("derivations"))) {
      Map<String, Object> c = asObj(raw);
      String name = asStr(c.get("name"));
      String code = asStr(c.get("code"));
      String input = asStr(c.get("relay_host_input"));
      long epoch = ((Number) c.get("epoch")).longValue();
      byte[] got =
          "url".equals(c.get("relay_host_input_kind"))
              ? TendrilNative.meetingMailboxPubForUrl(code, input, epoch)
              : TendrilNative.meetingMailboxPub(code, input, epoch);
      check(
          asStr(c.get("mailbox_pub_hex")).equals(hexEncode(got)),
          "meeting mailbox_pub mismatch: " + name);
    }

    for (Object raw : asArr(vectors.get("rejections"))) {
      Map<String, Object> c = asObj(raw);
      String code = asStr(c.get("code"));
      for (boolean forUrl : new boolean[] {false, true}) {
        String got =
            meetingCodeOf(
                () -> {
                  if (forUrl) {
                    TendrilNative.meetingMailboxPubForUrl(code, "wss://relay.example.com/v1/relay", 2000000L);
                  } else {
                    TendrilNative.meetingMailboxPub(code, "relay.example.com", 2000000L);
                  }
                });
        check(asStr(c.get("expected_error")).equals(got), "meeting rejection mismatch: " + c.get("name"));
      }
    }

    for (Object raw : asArr(vectors.get("host_rejections"))) {
      Map<String, Object> c = asObj(raw);
      String input = asStr(c.get("relay_host_input"));
      boolean forUrl = "url".equals(c.get("input_kind"));
      String got =
          meetingCodeOf(
              () -> {
                if (forUrl) {
                  TendrilNative.meetingMailboxPubForUrl("TND-4F9K-22XQ-8N3P", input, 2000000L);
                } else {
                  TendrilNative.meetingMailboxPub("TND-4F9K-22XQ-8N3P", input, 2000000L);
                }
              });
      check(asStr(c.get("expected_error")).equals(got), "meeting host rejection mismatch: " + c.get("name"));
    }
  }

  /** B2: open, pair, wait, confirm needs the SAS, and the typed failures. */
  private static void verifyMeetingFlow(Path root) throws Exception {
    long host = TendrilNative.endpointNew(null, "jni-meeting-host");
    long client = TendrilNative.endpointNew(null, "jni-meeting-client");
    try (RelayProcess relay =
        new RelayProcess(
            ensureRelayBinary(root),
            null,
            "--allow-mailbox",
            asStr(asObj(Json.parse(TendrilNative.endpointInfoJson(host))).get("relay_pub")),
            "--auth-scope",
            "register-only",
            "--delegated-meeting-tickets")) {
      Map<String, Object> opened =
          asObj(Json.parse(TendrilNative.endpointMeetingOpen(host, relay.v1Url, null)));
      String id = asStr(opened.get("meeting_id"));
      String code = asStr(opened.get("code"));
      check(id.length() == 32 && code.startsWith("TND-"), "meeting id or code shape");
      check("ticket".equals(opened.get("admission")), "meeting admission");
      check(
          ((Number) opened.get("expires_at")).longValue() - ((Number) opened.get("issued_at")).longValue() == 900L,
          "meeting lifetime");

      check(
          "would_block".equals(asObj(Json.parse(TendrilNative.endpointMeetingWait(host, id, 50L))).get("status")),
          "wait times out as would_block");

      Map<String, Object> paired =
          asObj(
              Json.parse(
                  TendrilNative.endpointPairMeeting(
                      client, relay.v1Url, code, "{\"name\":\"jni-phone\",\"kind\":\"android\"}")));
      check("pending".equals(paired.get("state")), "client records the host pending");
      check(hostIdOf(host).equals(paired.get("host_id")), "paired host id");

      Map<String, Object> event =
          asObj(Json.parse(TendrilNative.endpointMeetingWait(host, id, 20_000L)));
      check("paired".equals(event.get("event")), "paired event: " + event);
      check(asStr(paired.get("sas")).equals(event.get("sas")), "both sides show one SAS");
      String peer = asStr(event.get("peer_id"));
      check(deviceIdOf(client).equals(peer), "paired peer id");

      boolean needsSas = false;
      try {
        TendrilNative.endpointConfirmPeer(host, peer, null);
      } catch (IllegalStateException e) {
        needsSas = true;
      }
      check(needsSas, "a meeting peer is not confirmed without its SAS");
      TendrilNative.endpointConfirmPeer(host, peer, asStr(event.get("sas")));

      TendrilNative.endpointMeetingClose(host, id);
      check(
          "meeting_not_found".equals(meetingCodeOf(() -> TendrilNative.endpointMeetingWait(host, id, 1L))),
          "a closed meeting is not found");
      TendrilNative.endpointMeetingClose(host, id);

      check(
          "meeting_not_found".equals(meetingCodeOf(() -> TendrilNative.endpointPairMeeting(client, relay.v1Url, code, null))),
          "a closed meeting does not pair again");
    } finally {
      TendrilNative.endpointFree(client);
      TendrilNative.endpointFree(host);
    }

    long ep = TendrilNative.endpointNew(null, "jni-meeting-errors");
    try {
      check(
          "pairing_code_invalid".equals(
              meetingCodeOf(() -> TendrilNative.endpointPairMeeting(ep, "ws://127.0.0.1:9/v1/relay", "TND-4F9K-22XQ", null))),
          "a short code is invalid");
      check(
          "invalid_pairing_uri".equals(
              meetingCodeOf(() -> TendrilNative.endpointMeetingOpen(ep, "wss://relay.example.com/v2/relay", null))),
          "a /v2/relay url is invalid");
      boolean badOptions = false;
      try {
        TendrilNative.endpointMeetingOpen(ep, "wss://relay.example.com/v1/relay", "{\"ttl_secs\":901}");
      } catch (TendrilMeetingException e) {
        throw new AssertionError("an argument failure has no meeting code", e);
      } catch (IllegalStateException e) {
        badOptions = true;
      }
      check(badOptions, "ttl above 900 is refused");
    } finally {
      TendrilNative.endpointFree(ep);
    }
  }

  // Byte streams: the public TendrilByteStream over the JNI calls, on wire v1 and v2.

  private interface IoTask {
    void run() throws Exception;
  }

  /** A thread whose failure the test sees. */
  private static final class Task {
    private final Thread thread;
    private volatile Throwable failure;

    private Task(IoTask body) {
      thread =
          new Thread(
              () -> {
                try {
                  body.run();
                } catch (Throwable t) {
                  failure = t;
                }
              });
      thread.setDaemon(true);
      thread.start();
    }

    Throwable end(String what) throws InterruptedException {
      thread.join(60_000);
      check(!thread.isAlive(), what + " did not return");
      return failure;
    }

    void ok(String what) throws InterruptedException {
      Throwable t = end(what);
      check(t == null, what + " failed: " + t);
    }

    boolean running() {
      return thread.isAlive();
    }
  }

  private static RefusalFixture streamFixture(boolean v2) throws Exception {
    RefusalFixture f = grantFixture(v2);
    TendrilNative.endpointConfigureTransportsJson(
        f.host, "{\"accept_streams\":true,\"max_streams_per_peer\":64}");
    return f;
  }

  /** Returns {client, host} sessions that carry a stream. */
  private static long[] streamSessions(RefusalFixture f, boolean v2, String grant) throws Exception {
    String options =
        "{\"wire\":" + (v2 ? 2 : 1) + ",\"stream\":true"
            + (grant == null ? "}" : ",\"grant\":" + grant + "}");
    return connectAndAccept(
        f.host, v2, 10000, () -> TendrilNative.sessionConnectWithOptions(f.client, f.hostId, options));
  }

  private static TendrilByteStream openStream(long session, String options) {
    try {
      return TendrilByteStream.open(session, options, 10_000);
    } catch (IOException e) {
      throw new AssertionError("open failed: " + e, e);
    }
  }

  /** Opens both sides; returns {client, host} streams. */
  private static TendrilByteStream[] openBoth(long[] sessions, String clientOpts, String hostOpts)
      throws Exception {
    TendrilByteStream[] out = new TendrilByteStream[2];
    Task host = new Task(() -> out[1] = TendrilByteStream.open(sessions[1], hostOpts, 10_000));
    out[0] = TendrilByteStream.open(sessions[0], clientOpts, 10_000);
    host.ok("host open");
    return out;
  }

  private static TendrilByteStream[] streamPair(
      RefusalFixture f, boolean v2, String clientOpts, String hostOpts) throws Exception {
    long[] sessions = streamSessions(f, v2, null);
    TendrilByteStream[] pair = openBoth(sessions, clientOpts, hostOpts);
    // A stream outlives its session.
    freeAll(sessions);
    return pair;
  }

  private static byte[] randomBytes(int n, long seed) {
    byte[] data = new byte[n];
    new java.util.Random(seed).nextBytes(data);
    return data;
  }

  private static byte[] readAll(TendrilByteStream stream) throws IOException {
    return stream.getInputStream().readAllBytes();
  }

  private static String streamFailure(IoTask call) {
    try {
      call.run();
    } catch (TendrilStreamException e) {
      return e.getCode();
    } catch (TendrilStreamStateException e) {
      return e.getCode();
    } catch (Exception e) {
      return e.getClass().getSimpleName();
    }
    return "ok";
  }

  private static void checkStreamCode(String want, String what, IoTask call) {
    String got = streamFailure(call);
    check(want.equals(got), what + ": want " + want + ", got " + got);
  }

  private static void closeBoth(TendrilByteStream[] pair) throws Exception {
    Task other = new Task(() -> pair[1].close());
    pair[0].close();
    other.ok("peer close");
  }

  private static void streamBulk(RefusalFixture f, boolean v2) throws Exception {
    TendrilByteStream[] pair = streamPair(f, v2, null, null);
    byte[][] data = {randomBytes(8 << 20, 1), randomBytes(8 << 20, 2)};
    Task[] tasks = new Task[4];
    for (int i = 0; i < 2; i++) {
      TendrilByteStream from = pair[i];
      TendrilByteStream to = pair[1 - i];
      byte[] bytes = data[i];
      tasks[2 * i] =
          new Task(
              () -> {
                from.getOutputStream().write(bytes);
                from.shutdownOutput();
              });
      tasks[2 * i + 1] =
          new Task(
              () -> {
                java.security.MessageDigest sha = java.security.MessageDigest.getInstance("SHA-256");
                byte[] want = sha.digest(bytes);
                byte[] got = sha.digest(readAll(to));
                check(java.util.Arrays.equals(want, got), "bulk checksum differs");
              });
    }
    for (Task t : tasks) {
      t.ok("bulk transfer");
    }
    closeBoth(pair);
  }

  /** A write with a time limit needs no wait when no other write runs, also when interrupted. */
  private static void streamWriteOnAnInterruptedThread(RefusalFixture f, boolean v2)
      throws Exception {
    TendrilByteStream[] pair = streamPair(f, v2, null, null);
    pair[0].setWriteTimeout(5_000);
    Task write =
        new Task(
            () -> {
              Thread.currentThread().interrupt();
              pair[0].getOutputStream().write(7);
              check(Thread.interrupted(), "the interrupt of the thread was lost");
            });
    write.ok("write on an interrupted thread");
    check(pair[1].getInputStream().read() == 7, "the byte did not arrive");
    pair[0].abort();
    pair[1].abort();
  }

  private static void streamHalfClose(RefusalFixture f, boolean v2) throws Exception {
    long[] sessions = streamSessions(f, v2, null);
    check(TendrilNative.sessionIsStream(sessions[0]), "client is not a stream session");
    check(TendrilNative.sessionIsStream(sessions[1]), "host is not a stream session");
    checkStreamCode(
        "stream_session",
        "send on a stream session",
        () -> TendrilNative.sessionSendData(sessions[0], new byte[] {1}));
    checkStreamCode(
        "stream_invalid_config",
        "window of 1",
        () -> TendrilByteStream.open(sessions[0], "{\"window\":1}", 10_000));
    TendrilByteStream[] pair = openBoth(sessions, null, null);
    checkStreamCode(
        "stream_already_open",
        "second open",
        () -> TendrilByteStream.open(sessions[0], null, 10_000));
    TendrilByteStream c = pair[0];
    TendrilByteStream h = pair[1];
    c.getOutputStream().write("request".getBytes(StandardCharsets.UTF_8));
    c.shutdownOutput();
    checkStreamCode("stream_closed", "write after shutdownOutput", () -> c.getOutputStream().write(1));
    check("request".equals(new String(readAll(h), StandardCharsets.UTF_8)), "host read");
    for (int b : "answer".getBytes(StandardCharsets.UTF_8)) {
      h.getOutputStream().write(b);
    }
    h.shutdownOutput();
    check(c.getInputStream().read() == 'a', "one byte read");
    check("nswer".equals(new String(readAll(c), StandardCharsets.UTF_8)), "client read");
    check(c.getInputStream().read() == -1, "read after the end");
    closeBoth(pair);
    checkStreamCode("stream_closed", "read after close", () -> c.getInputStream().read());
    checkStreamCode("stream_closed", "write after close", () -> c.getOutputStream().write(1));
    checkStreamCode("stream_closed", "shutdownOutput after close", c::shutdownOutput);
    c.close();
    c.abort();
    c.close();
    freeAll(sessions);

    long[] messages = connectHeld(f, v2, false);
    check(!TendrilNative.sessionIsStream(messages[0]), "a message session is a stream");
    checkStreamCode(
        "stream_not_negotiated",
        "open on a message session",
        () -> TendrilByteStream.open(messages[0], null, 10_000));
    freeAll(messages);
  }

  /** Reads and writes end at random time limits, and every byte arrives once and in order. */
  private static void streamTimeoutsLoseNoByte(RefusalFixture f, boolean v2) throws Exception {
    TendrilByteStream[] pair = streamPair(f, v2, null, "{\"window\":65536}");
    TendrilByteStream c = pair[0];
    TendrilByteStream h = pair[1];
    byte[] data = randomBytes(3 << 20, 3);
    java.util.concurrent.atomic.AtomicInteger writeTimeouts =
        new java.util.concurrent.atomic.AtomicInteger();
    Task writer =
        new Task(
            () -> {
              java.util.Random rng = new java.util.Random(4);
              for (int off = 0; off < data.length; ) {
                int size = Math.min(1 + rng.nextInt(200_000), data.length - off);
                c.setWriteTimeout(1 + rng.nextInt(3));
                try {
                  c.getOutputStream().write(data, off, size);
                  off += size;
                } catch (java.net.SocketTimeoutException e) {
                  off += e.bytesTransferred;
                  writeTimeouts.incrementAndGet();
                }
              }
              c.shutdownOutput();
            });
    java.util.Random rng = new java.util.Random(5);
    java.io.ByteArrayOutputStream got = new java.io.ByteArrayOutputStream();
    byte[] buf = new byte[40_000];
    int readTimeouts = 0;
    long end = System.nanoTime() + 60_000_000_000L;
    while (System.nanoTime() < end) {
      h.setSoTimeout(1 + rng.nextInt(3));
      try {
        int n = h.getInputStream().read(buf, 0, 1 + rng.nextInt(buf.length));
        if (n < 0) {
          break;
        }
        got.write(buf, 0, n);
      } catch (java.net.SocketTimeoutException e) {
        readTimeouts++;
      }
      if (rng.nextInt(20) == 0) {
        Thread.sleep(5);
      }
    }
    writer.ok("writer");
    check(
        java.util.Arrays.equals(data, got.toByteArray()),
        "received " + got.size() + " of " + data.length + " bytes, or other bytes");
    check(
        writeTimeouts.get() > 0 && readTimeouts > 0,
        "no time limit ended a call: " + writeTimeouts.get() + " writes, " + readTimeouts + " reads");
    h.abort();
    c.abort();
  }

  /** The count of a write that a time limit or a close ends is what the peer gets. */
  private static void streamWriteCounts(RefusalFixture f, boolean v2) throws Exception {
    byte[] data = randomBytes(8 << 20, 6);
    for (boolean close : new boolean[] {false, true}) {
      TendrilByteStream[] pair = streamPair(f, v2, null, null);
      TendrilByteStream c = pair[0];
      TendrilByteStream h = pair[1];
      int[] accepted = new int[1];
      c.setWriteTimeout(close ? 0 : 500);
      Task writer =
          new Task(
              () -> {
                try {
                  c.getOutputStream().write(data);
                  throw new AssertionError("a write nobody reads ended");
                } catch (java.net.SocketTimeoutException e) {
                  check(!close, "timed out without a limit");
                  accepted[0] = e.bytesTransferred;
                } catch (TendrilStreamException e) {
                  check(close && e.getCode().equals("stream_closed"), "write: " + e.getCode());
                  accepted[0] = e.getBytesTransferred();
                }
              });
      Task closer = null;
      if (close) {
        Thread.sleep(500);
        closer = new Task(c::close);
      }
      writer.ok("writer");
      check(accepted[0] > 0 && accepted[0] < data.length, "accepted " + accepted[0]);
      if (!close) {
        c.shutdownOutput();
      }
      check(
          java.util.Arrays.equals(java.util.Arrays.copyOf(data, accepted[0]), readAll(h)),
          "the peer did not get the " + accepted[0] + " accepted bytes");
      if (close) {
        h.close();
        closer.ok("close beside a blocked write");
      } else {
        closeBoth(pair);
      }
    }
  }

  private static void streamEndsBlockedCalls(RefusalFixture f, boolean v2) throws Exception {
    for (boolean abort : new boolean[] {false, true}) {
      TendrilByteStream[] pair = streamPair(f, v2, null, null);
      TendrilByteStream c = pair[0];
      Task reader =
          new Task(
              () -> checkStreamCode("stream_closed", "blocked read", () -> c.getInputStream().read()));
      Task writer =
          new Task(
              () ->
                  checkStreamCode(
                      "stream_closed",
                      "blocked write",
                      () -> c.getOutputStream().write(new byte[8 << 20])));
      Thread.sleep(300);
      check(reader.running() && writer.running(), "the calls did not block");
      if (abort) {
        c.abort();
      } else {
        // The peer never reads, so nothing can be delivered.
        checkStreamCode("stream_timeout", "close", () -> c.close(300));
        checkStreamCode("stream_timeout", "second close", c::close);
      }
      reader.ok("blocked read");
      writer.ok("blocked write");
      checkStreamCode("stream_reset", "peer read", () -> readAll(pair[1]));
      pair[1].abort();
    }

    TendrilByteStream[] pair = streamPair(f, v2, null, null);
    Task[] closers = {
      new Task(() -> checkStreamCode("stream_closed", "close", () -> pair[0].close(60_000))),
      new Task(() -> checkStreamCode("stream_closed", "close", () -> pair[0].close(60_000))),
    };
    Thread.sleep(300);
    pair[0].abort();
    for (Task t : closers) {
      t.ok("close ended by abort");
    }
    pair[1].abort();
  }

  /** Close and abort free the handle only after the last running call returned. */
  private static void streamFreeWaitsForCalls(RefusalFixture f, boolean v2) throws Exception {
    for (boolean abort : new boolean[] {false, true}) {
      TendrilByteStream[] pair = streamPair(f, v2, null, null);
      TendrilByteStream c = pair[0];
      c.acquire();
      Task end =
          new Task(
              () -> {
                if (abort) {
                  c.abort();
                } else {
                  streamFailure(() -> c.close(100));
                }
              });
      Thread.sleep(500);
      check(end.running(), "the handle was freed beside a running call");
      c.release();
      end.ok("end after the last call");
      pair[1].abort();
    }
  }

  /** Every method beside close and abort, for the free of the handle. */
  private static void streamCloseRaces(RefusalFixture f, boolean v2) throws Exception {
    java.util.Random rng = new java.util.Random(7);
    for (int round = 0; round < 12; round++) {
      TendrilByteStream[] pair = streamPair(f, v2, null, null);
      TendrilByteStream c = pair[0];
      TendrilByteStream h = pair[1];
      IoTask[] calls = {
        () -> c.getInputStream().read(new byte[1024]),
        () -> c.getOutputStream().write(new byte[200_000]),
        () -> c.getOutputStream().write(new byte[10]),
        () -> {
          c.setSoTimeout(rng.nextInt(2));
          c.setWriteTimeout(rng.nextInt(2));
        },
        c::shutdownOutput,
        () -> h.getInputStream().read(new byte[1024]),
        () -> h.getOutputStream().write(new byte[1024]),
      };
      java.util.concurrent.atomic.AtomicBoolean stop = new java.util.concurrent.atomic.AtomicBoolean();
      List<Task> tasks = new ArrayList<>();
      for (IoTask call : calls) {
        tasks.add(
            new Task(
                () -> {
                  while (!stop.get()) {
                    try {
                      call.run();
                    } catch (IOException expected) {
                      // Closed, reset or timed out.
                    }
                  }
                }));
      }
      Thread.sleep(rng.nextInt(20));
      Task[] ends = {
        new Task(() -> streamFailure(() -> c.close(20))),
        new Task(c::abort),
        new Task(() -> streamFailure(() -> c.close(20))),
      };
      for (Task t : ends) {
        t.ok("close race");
      }
      stop.set(true);
      h.abort();
      for (Task t : tasks) {
        t.ok("call beside close");
      }
    }
  }

  private static void streamCapabilityAndRevoke(RefusalFixture f, boolean v2) throws Exception {
    String gate = "{\"required_cap\":\"stream.test\"}";
    long[] sessions = streamSessions(f, v2, null);
    Task host =
        new Task(
            () ->
                checkStreamCode(
                    "stream_denied",
                    "host open without the capability",
                    () -> TendrilByteStream.open(sessions[1], gate, 10_000)));
    checkStreamCode(
        "stream_denied",
        "client open without the capability",
        () -> TendrilByteStream.open(sessions[0], null, 10_000));
    host.ok("denied host open");
    freeAll(sessions);

    String grant =
        TendrilNative.endpointMintGrant(
            f.host, f.clientId, Json.stringify(List.of("stream.test")), 3600);
    long[] granted = streamSessions(f, v2, grant);
    TendrilByteStream[] pair = openBoth(granted, null, gate);
    freeAll(granted);
    pair[0].getOutputStream().write(1);
    check(pair[1].getInputStream().read() == 1, "read with the capability");

    Task hostRead =
        new Task(
            () ->
                checkStreamCode(
                    "peer_revoked", "host read", () -> pair[1].getInputStream().read()));
    Task clientRead =
        new Task(
            () -> {
              String code = streamFailure(() -> pair[0].getInputStream().read());
              check(
                  code.equals("stream_reset") || code.startsWith("refused_"), "client read: " + code);
            });
    Thread.sleep(200);
    TendrilNative.endpointRevokePeer(f.host, f.clientId);
    hostRead.ok("host read at a revoke");
    clientRead.ok("client read at a revoke");
    pair[0].abort();
    pair[1].abort();
  }

  private static void streamOpenEnds(RefusalFixture f, boolean v2) throws Exception {
    long[] sessions = streamSessions(f, v2, null);
    Task open = new Task(() -> TendrilByteStream.open(sessions[0], null, 60_000));
    Thread.sleep(300);
    check(open.running(), "open did not wait for the peer");
    TendrilNative.sessionShutdown(sessions[0]);
    check(open.end("open ended by shutdown") instanceof TendrilStreamException, "open succeeded");
    freeAll(sessions);

    TendrilNative.endpointConfigureTransportsJson(f.host, "{\"accept_streams\":false}");
    try {
      long[] refused = streamSessions(f, v2, null);
      freeAll(refused);
      throw new AssertionError("a host without accept_streams took a stream");
    } catch (TendrilStreamStateException e) {
      check(e.getCode().equals("stream_unsupported"), "connect: " + e.getCode());
    }
  }

  private static void verifyByteStreams(boolean v2) throws Exception {
    RefusalFixture f = streamFixture(v2);
    try {
      streamWriteOnAnInterruptedThread(f, v2);
      streamHalfClose(f, v2);
      streamBulk(f, v2);
      streamTimeoutsLoseNoByte(f, v2);
      streamWriteCounts(f, v2);
      streamEndsBlockedCalls(f, v2);
      streamFreeWaitsForCalls(f, v2);
      streamCloseRaces(f, v2);
      streamOpenEnds(f, v2);
    } finally {
      closeFixture(f);
    }
    // The last part revokes the client.
    RefusalFixture revoked = streamFixture(v2);
    try {
      streamCapabilityAndRevoke(revoked, v2);
    } finally {
      closeFixture(revoked);
    }
  }

  public static void main(String[] args) throws Exception {
    Path root = Paths.get("").toAbsolutePath().normalize();
    Path peerBin = root.resolve("target").resolve("debug").resolve("tendril-conformance-peer");
    if (args.length == 1 && args[0].equals("refusal")) {
      verifyRefusal();
      System.out.println("JNI_REFUSAL_OK=true");
      return;
    }
    if (args.length == 1 && args[0].equals("stream")) {
      verifyByteStreams(false);
      verifyByteStreams(true);
      System.out.println("JNI_STREAM_OK=true");
      return;
    }
    verifyVectors(root);
    verifyMeetingVectors(root);
    System.out.println("JNI_VECTORS_OK=true");
    verifyLiveInterop(peerBin);
    verifyServeP2pLoopback();
    verifyJniSecurityHardening();
    System.out.println("JNI_LIVE_INTEROP_OK=true");
    verifyM2mEnrollment();
    System.out.println("JNI_M2M_OK=true");
    verifyPeersPathAndPairingCodes();
    verifyPeersSharedSigningKeyHint();
    verifyCloseEndsWaitingAccept();
    System.out.println("JNI_PEERS_PATH_OK=true");
    verifySessionGrant(false);
    verifySessionGrant(true);
    verifyShutdownEndsBlockedGrant();
    System.out.println("JNI_GRANT_OK=true");
    verifyConfigureTransportsAndRelayAdmission(root);
    testServeRelayV2ZeroPeerAndAwaitHostConfirmation(ensureRelayBinary(root));
    verifyWireV2ConformancePeer(peerBin);
    System.out.println("JNI_V2_RELAY_OK=true");
    verifyGroupMesh();
    System.out.println("JNI_GROUP_OK=true");
    verifySealedGroupState();
    System.out.println("JNI_SEALED_GROUP_OK=true");
    verifyPairingUriRoutes(root);
    System.out.println("JNI_PAIRING_URI_ROUTES_OK=true");
    verifyRefusal();
    System.out.println("JNI_REFUSAL_OK=true");
    verifyByteStreams(false);
    verifyByteStreams(true);
    System.out.println("JNI_STREAM_OK=true");
    verifyMeetingFlow(root);
    System.out.println("JNI_MEETING_OK=true");
    verifyGroupV2();
    verifyGroupV2RemoveMember();
    System.out.println("JNI_GROUP_V2_OK=true");
    verifyShares();
    System.out.println("JNI_SHARE_OK=true");
  }

  private static void checkShareCode(String expectedCode, Runnable call) {
    try {
      call.run();
    } catch (TendrilCodedException e) {
      check(
          expectedCode.equals(e.getCode()),
          "expected TendrilCodedException code " + expectedCode + ", got " + e.getCode());
      return;
    }
    throw new AssertionError("expected TendrilCodedException code " + expectedCode);
  }

  private static String extractShareQueryParam(String uri, String name) {
    int q = uri.indexOf('?');
    if (q < 0) {
      return null;
    }
    for (String pair : uri.substring(q + 1).split("&")) {
      int eq = pair.indexOf('=');
      if (eq > 0 && pair.substring(0, eq).equals(name)) {
        return pair.substring(eq + 1);
      }
    }
    return null;
  }

  private static void verifyShares() throws Exception {
    long ep = TendrilNative.endpointNew(null, "jni-share-host");
    try {
      Map<String, Object> info = asObj(Json.parse(TendrilNative.endpointInfoJson(ep)));
      String k = asStr(info.get("static_pub"));
      String sh = asStr(info.get("signing_pub_hash"));
      String rp = asStr(info.get("relay_pub"));

      String issueOpts =
          Json.stringify(
              Map.of(
                  "caps", List.of("fs.read"),
                  "label", "jni-share",
                  "ttl_secs", 600L,
                  "audience", "claim",
                  "max_devices", 2,
                  "max_concurrent", 4));
      Map<String, Object> issued = asObj(Json.parse(TendrilNative.issueShareUri(ep, issueOpts)));
      String sid = asStr(issued.get("share_id"));
      String uri = asStr(issued.get("uri"));
      String sk = extractShareQueryParam(uri, "sk");
      check(sid.startsWith("shr_"), "expected shr_ share id: " + sid);
      check(sk != null && sk.length() == 43, "missing sk in issued share URI");
      check("claim".equals(issued.get("audience")), "unexpected audience: " + issued.get("audience"));

      for (String wrapped : List.of(uri, "#" + uri, "https://app.example/open#" + uri)) {
        String parsedRaw = TendrilNative.parseShareUriJson(wrapped);
        check(!parsedRaw.contains("\"sk\""), "parseShareUriJson leaked sk key");
        check(!parsedRaw.contains(sk), "parseShareUriJson leaked sk value");
        Map<String, Object> parsed = asObj(Json.parse(parsedRaw));
        check(((Number) parsed.get("v")).intValue() == 1, "expected v=1");
        check(sid.equals(parsed.get("sid")), "sid mismatch");
        check("claim".equals(parsed.get("aud")), "aud mismatch");
      }

      String dummyRs = "A".repeat(86);
      String base =
          "tendril://share?v=1&host=share-host&sid=shr_0123456789abcdef&sk="
              + sk
              + "&k="
              + k
              + "&sh="
              + sh;
      String unsigned = base + "&ep=wt%3A%2F%2F127.0.0.1%3A4433";
      String missingRs = unsigned + "&rq=1";
      String longHint = "wss%3A%2F%2Frelay.example%2F" + "a".repeat(220);
      List<String> badUris =
          List.of(
              "https://app.example/open?sk=" + sk + "#" + uri,
              "https://app.example/open?%73%6b%3dabc#" + uri,
              "https://app.example/open?u=tendril://share#" + uri,
              "https://app.example/open?u=tendril%3A%2F%2Fshare#" + uri,
              "https://app.example/" + "a".repeat(2050) + "#" + uri,
              base + "&rp=" + rp + "&ep=" + longHint + "," + longHint + "," + longHint + "," + longHint + "&rq=1&rs=" + dummyRs,
              unsigned,
              missingRs,
              base + "&ep=wss%3A%2F%2Frelay.example%2Fv2%2Frelay&rq=1&rs=" + dummyRs,
              base + "&ep=iroh%3A%2F%2Fv2&rq=1&rs=" + dummyRs,
              base + "&ep=local%3Atendril&rq=1&rs=" + dummyRs,
              base + "&ep=unix%3A%2F%2F%2Ftmp%2Ftendril.sock&rq=1&rs=" + dummyRs);
      for (String bad : badUris) {
        checkShareCode("invalid_share_uri", () -> TendrilNative.parseShareUriJson(bad));
      }

      long pastExp = java.time.Instant.now().getEpochSecond() - 120L;
      String expiredUri = base + "&ep=wt%3A%2F%2F127.0.0.1%3A4433&exp=" + pastExp + "&rq=1&rs=" + dummyRs;
      checkShareCode("share_expired", () -> TendrilNative.connectShare(ep, expiredUri, null));
      checkShareCode("invalid_share_uri", () -> TendrilNative.connectShare(ep, unsigned, null));

      String listRaw = TendrilNative.listSharesJson(ep);
      check(!listRaw.contains("\"sk\""), "listSharesJson leaked sk");
      check(!listRaw.contains("transport_seed"), "listSharesJson leaked transport_seed");
      List<Object> list = asArr(Json.parse(listRaw));
      check(list.size() == 1, "expected 1 share, got " + list.size());
      check(sid.equals(asObj(list.get(0)).get("share_id")), "list share_id mismatch");

      checkShareCode(
          "peer_not_found", () -> TendrilNative.kickShareDevice(ep, sid, "dev_0000000000000000"));
      TendrilNative.withdrawShare(ep, sid);
      checkShareCode("share_not_found", () -> TendrilNative.withdrawShare(ep, sid));
      checkShareCode(
          "share_not_found", () -> TendrilNative.kickShareDevice(ep, sid, "dev_0000000000000000"));
      check(asArr(Json.parse(TendrilNative.listSharesJson(ep))).isEmpty(), "expected empty share list");

      for (List<String> disallowed :
          List.of(
              List.<String>of(),
              List.of("session.open"),
              List.of("pair.mint"),
              List.of("roster.write"),
              List.of("group.add"),
              List.of("share.redeem"))) {
        String badOpts = Json.stringify(Map.of("caps", disallowed));
        checkShareCode("share_capability_disallowed", () -> TendrilNative.issueShareUri(ep, badOpts));
      }
    } finally {
      TendrilNative.endpointClose(ep);
      TendrilNative.endpointFree(ep);
    }
  }

  private static void checkGroupV2Code(String expectedCode, Runnable call) {
    try {
      call.run();
    } catch (TendrilGroupV2Exception e) {
      check(
          expectedCode.equals(e.getCode()),
          "expected TendrilGroupV2Exception code " + expectedCode + ", got " + e.getCode());
      return;
    }
    throw new AssertionError("expected TendrilGroupV2Exception code " + expectedCode);
  }

  private static String rfc3339Offset(long offsetSecs) {
    return java.time.Instant.now()
        .plusSeconds(offsetSecs)
        .truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        .toString();
  }

  private static void verifyGroupV2() throws Exception {
    Path dir = Files.createTempDirectory("tendril-jni-group-v2-");
    Path otherDir = Files.createTempDirectory("tendril-jni-group-v2-peer-");
    long ep = TendrilNative.endpointNew(dir.toString(), null);
    long peer = TendrilNative.endpointNew(otherDir.toString(), null);
    long g = 0;
    try {
      Map<String, Object> info = asObj(Json.parse(TendrilNative.endpointInfoJson(ep)));
      String deviceId = asStr(info.get("device_id"));
      String staticPub = asStr(info.get("static_pub"));
      String signingPub = asStr(info.get("signing_pub"));
      String signingPubHash = asStr(info.get("signing_pub_hash"));
      String relayPub = asStr(info.get("relay_pub"));

      Map<String, Object> peerInfo = asObj(Json.parse(TendrilNative.endpointInfoJson(peer)));
      String peerDeviceId = asStr(peerInfo.get("device_id"));

      Map<String, Object> anchor =
          Map.of(
              "v", 2,
              "salt", b64Url(new byte[] {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7}),
              "threshold", 1,
              "initial_roots",
                  List.of(
                      Map.of(
                          "device_id", deviceId,
                          "signing_pub_hash", signingPubHash,
                          "votes", 1)));
      String anchorJson = Json.stringify(anchor);
      String derived = TendrilNative.groupV2DeriveGenesisJson(anchorJson);
      check(derived.contains("grp_"), "derived genesis must include grp_ id");
      Map<String, Object> derivedObj = asObj(Json.parse(derived));
      String derivedGid = asStr(derivedObj.get("group_id"));
      String derivedGh = asStr(derivedObj.get("genesis_hash"));

      // Oversize manifest proposal error code.
      checkGroupV2Code(
          "group_manifest_too_large",
          () -> TendrilNative.groupV2AssembleManifest(" ".repeat(256 * 1024 + 1), "[]"));

      // R12 equivocation guard throws typed TendrilGroupV2Exception.
      TendrilNative.groupV2RegisterPinnedGenesis(ep, derivedGh, 0L, null);
      Map<String, Object> member = new LinkedHashMap<>();
      member.put("device_id", deviceId);
      member.put("static_pub", staticPub);
      member.put("name", "root");
      member.put("mode", "root");
      member.put("signing_pub_hash", signingPubHash);
      member.put("relay_pub", relayPub);
      member.put("endpoints", List.of());
      member.put("caps", List.of("group.send:" + derivedGid, "group.recv:" + derivedGid));

      Map<String, Object> proposal = new LinkedHashMap<>();
      proposal.put("v", 2);
      proposal.put("group_id", derivedGid);
      proposal.put("genesis_hash", derivedGh);
      proposal.put("name", "jni-eq");
      proposal.put("seq", 1);
      proposal.put("root_epoch", 1);
      proposal.put("rv_seq", 0);
      proposal.put("min_wire_version", 1);
      proposal.put("ts", rfc3339Offset(0L));
      proposal.put("expires_at", rfc3339Offset(3600L));
      proposal.put("sig_scheme", "hybrid-ed25519-mldsa65-v1");
      proposal.put("threshold", 1);
      proposal.put("roots", List.of(Map.of("device_id", deviceId, "votes", 1)));
      proposal.put("genesis", anchor);
      proposal.put("root_signing_pubs", Map.of(deviceId, signingPub));
      proposal.put("members", List.of(member));
      proposal.put("revoked_members", List.of());
      String proposalJson = Json.stringify(proposal);
      checkGroupV2Code(
          "group_bundle_too_large",
          () ->
              TendrilNative.groupV2AssembleManifest(
                  proposalJson, " ".repeat(2 * 1024 * 1024 + 1)));
      TendrilNative.groupV2PrepareAndSignManifest(ep, proposalJson, null);
      proposal.put("name", "jni-eq-fork");
      String forkJson = Json.stringify(proposal);
      checkGroupV2Code(
          "group_equivocation",
          () -> TendrilNative.groupV2PrepareAndSignManifest(ep, forkJson, null));

      String m1Json = TendrilNative.groupV2InitSingle(ep, "jni-v2", 2, null, 3600L);
      check(!m1Json.contains("group_rendezvous_key"), "secret leaked in init_single");
      check(!m1Json.contains("edge_bootstrap_key"), "edge secret leaked in init_single");
      Map<String, Object> m1 = asObj(Json.parse(m1Json));
      String gid = asStr(m1.get("group_id"));
      String gh = asStr(m1.get("genesis_hash"));
      String listJson = TendrilNative.groupV2ListJson(ep);
      check(listJson.contains(gid), "list_json must include initialized group");

      checkGroupV2Code("group_unauthorized", () -> TendrilNative.groupV2Forget(ep, gid));

      g = TendrilNative.groupV2Open(ep, gid, null, false);
      check(TendrilNative.groupV2LocalEndpoint(g) == null, "null listen addr gives null endpoint");
      String pinsJson = TendrilNative.groupV2VerifiedMemberPinsJson(g);
      check(pinsJson.contains(deviceId), "verified pins must include local root");
      check(TendrilNative.groupV2PollEvent(g, 0L) == null, "idle poll returns null");

      // Revoking a device via CRL throws typed group_member_revoked on authorizePeer.
      Map<String, Object> crlUnsigned = new LinkedHashMap<>();
      crlUnsigned.put("v", 2);
      crlUnsigned.put("group_id", gid);
      crlUnsigned.put("genesis_hash", gh);
      crlUnsigned.put("root_epoch", 1);
      crlUnsigned.put("seq", 1);
      crlUnsigned.put("revoked_devices", List.of(peerDeviceId));
      crlUnsigned.put("revoked_nonces", List.of());
      crlUnsigned.put("ts", rfc3339Offset(2L));
      String crlUnsignedJson = Json.stringify(crlUnsigned);
      String crlShare = TendrilNative.groupV2SignCrl(ep, crlUnsignedJson);
      String crlJson = TendrilNative.groupV2AssembleCrl(crlUnsignedJson, "[" + crlShare + "]");
      TendrilNative.groupV2IngestCrl(ep, crlJson);
      final long groupHandle = g;
      checkGroupV2Code(
          "group_member_revoked",
          () -> TendrilNative.groupV2AuthorizePeer(groupHandle, peerDeviceId, "group.send:" + gid));

      // Parked pollEvent wakes promptly and throws IllegalStateException on close.
      final Throwable[] pollErr = new Throwable[1];
      long pollT0 = System.nanoTime();
      Thread pollThread =
          new Thread(
              () -> {
                try {
                  for (int i = 0; i < 16; i++) {
                    TendrilNative.groupV2PollEvent(groupHandle, 30000L);
                  }
                } catch (Throwable t) {
                  pollErr[0] = t;
                }
              });
      pollThread.start();
      Thread.sleep(150L);
      TendrilNative.groupV2Close(g);
      pollThread.join(2000L);
      long pollElapsedMs = (System.nanoTime() - pollT0) / 1_000_000L;
      check(pollElapsedMs < 1500L, "groupV2Close wakeup stalled: " + pollElapsedMs + "ms");
      check(
          pollErr[0] instanceof IllegalStateException,
          "expected IllegalStateException on close wakeup, got " + pollErr[0]);

      TendrilNative.groupV2Close(g);
      boolean closedFailed = false;
      try {
        TendrilNative.groupV2Sync(g);
      } catch (IllegalStateException e) {
        closedFailed = true;
      }
      check(closedFailed, "sync after close must fail");
    } finally {
      if (g != 0) {
        TendrilNative.groupV2Free(g);
      }
      TendrilNative.endpointClose(peer);
      TendrilNative.endpointFree(peer);
      TendrilNative.endpointClose(ep);
      TendrilNative.endpointFree(ep);
    }
  }

  private static String makeCouncilV2ForRemovalTest(
      long r1,
      Map<String, Object> i1,
      long r2,
      Map<String, Object> i2,
      Map<String, Object> im,
      byte[] salt,
      int wire)
      throws Exception {
    List<Map<String, Object>> initRoots = new ArrayList<>();
    for (Map<String, Object> info : List.of(i1, i2)) {
      Map<String, Object> r = new LinkedHashMap<>();
      r.put("device_id", asStr(info.get("device_id")));
      r.put("signing_pub_hash", asStr(info.get("signing_pub_hash")));
      r.put("votes", 1);
      initRoots.add(r);
    }
    initRoots.sort(java.util.Comparator.comparing(m -> asStr(m.get("device_id"))));
    Map<String, Object> anchor = new LinkedHashMap<>();
    anchor.put("v", 2);
    anchor.put("salt", b64Url(salt));
    anchor.put("threshold", 2);
    anchor.put("initial_roots", initRoots);
    Map<String, Object> derived =
        asObj(Json.parse(TendrilNative.groupV2DeriveGenesisJson(Json.stringify(anchor))));
    String cGid = asStr(derived.get("group_id"));
    String cGh = asStr(derived.get("genesis_hash"));
    List<String> caps = List.of("group.send:" + cGid, "group.recv:" + cGid);

    List<Map<String, Object>> roots = new ArrayList<>();
    for (Map<String, Object> info : List.of(i1, i2)) {
      Map<String, Object> r = new LinkedHashMap<>();
      r.put("device_id", asStr(info.get("device_id")));
      r.put("votes", 1);
      roots.add(r);
    }
    roots.sort(java.util.Comparator.comparing(m -> asStr(m.get("device_id"))));

    List<Map<String, Object>> members = new ArrayList<>();
    Object[][] spec = {{i1, "r1", "root"}, {i2, "r2", "root"}, {im, "mesh", "mesh"}};
    for (Object[] row : spec) {
      @SuppressWarnings("unchecked")
      Map<String, Object> info = (Map<String, Object>) row[0];
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("device_id", asStr(info.get("device_id")));
      m.put("static_pub", asStr(info.get("static_pub")));
      m.put("name", (String) row[1]);
      m.put("mode", (String) row[2]);
      m.put("signing_pub_hash", asStr(info.get("signing_pub_hash")));
      m.put("relay_pub", asStr(info.get("relay_pub")));
      m.put("endpoints", List.of());
      m.put("caps", caps);
      members.add(m);
    }
    members.sort(java.util.Comparator.comparing(m -> asStr(m.get("device_id"))));

    Map<String, Object> rootPubs = new LinkedHashMap<>();
    rootPubs.put(asStr(i1.get("device_id")), asStr(i1.get("signing_pub")));
    rootPubs.put(asStr(i2.get("device_id")), asStr(i2.get("signing_pub")));

    Map<String, Object> body = new LinkedHashMap<>();
    body.put("v", 2);
    body.put("group_id", cGid);
    body.put("genesis_hash", cGh);
    body.put("name", "jni-rm-council-v" + wire);
    body.put("seq", 1);
    body.put("root_epoch", 1);
    body.put("rv_seq", wire == 1 ? 0 : 1);
    body.put("min_wire_version", wire);
    body.put("ts", rfc3339Offset(0L));
    body.put("expires_at", rfc3339Offset(86400L));
    body.put("sig_scheme", "hybrid-ed25519-mldsa65-v1");
    body.put("threshold", 2);
    body.put("roots", roots);
    body.put("genesis", anchor);
    body.put("root_signing_pubs", rootPubs);
    if (wire == 2) {
      byte[] rvH = new byte[32];
      rvH[0] = 1;
      byte[] edgeH = new byte[32];
      edgeH[0] = 2;
      body.put("rendezvous_key_hash", b64Url(rvH));
      body.put("edge_bootstrap_hash", b64Url(edgeH));
    }
    body.put("members", members);
    body.put("revoked_members", List.of());
    String bodyJson = Json.stringify(body);
    TendrilNative.groupV2RegisterPinnedGenesis(r1, cGh, 0L, null);
    TendrilNative.groupV2RegisterPinnedGenesis(r2, cGh, 0L, null);
    String s1 = TendrilNative.groupV2PrepareAndSignManifest(r1, bodyJson, null);
    String s2 = TendrilNative.groupV2PrepareAndSignManifest(r2, bodyJson, null);
    String signed = TendrilNative.groupV2AssembleManifest(bodyJson, "[" + s1 + "," + s2 + "]");
    TendrilNative.groupV2IngestManifest(r1, signed, null, null);
    TendrilNative.groupV2IngestManifest(r2, signed, null, null);
    return cGid;
  }

  private static void verifyGroupV2RemoveMember() throws Exception {
    Path d1 = Files.createTempDirectory("tendril-jni-group-v2-rm1-");
    Path d2 = Files.createTempDirectory("tendril-jni-group-v2-rm2-");
    Path dm = Files.createTempDirectory("tendril-jni-group-v2-rmm-");
    long r1 = TendrilNative.endpointNew(d1.toString(), null);
    long r2 = TendrilNative.endpointNew(d2.toString(), null);
    long member = TendrilNative.endpointNew(dm.toString(), null);
    try {
      Map<String, Object> i1 = asObj(Json.parse(TendrilNative.endpointInfoJson(r1)));
      Map<String, Object> i2 = asObj(Json.parse(TendrilNative.endpointInfoJson(r2)));
      Map<String, Object> im = asObj(Json.parse(TendrilNative.endpointInfoJson(member)));
      String r1Id = asStr(i1.get("device_id"));
      String memberId = asStr(im.get("device_id"));

      // 1. Single-root wire_v2: add mesh member at seq=2, remove at seq=3 with rv_seq 1->2.
      Map<String, Object> m1 =
          asObj(Json.parse(TendrilNative.groupV2InitSingle(r1, "jni-rm-v2", 2, null, 86400L)));
      String gid = asStr(m1.get("group_id"));
      String oldRvHash = asStr(m1.get("rendezvous_key_hash"));
      String oldEdgeHash = asStr(m1.get("edge_bootstrap_hash"));

      Map<String, Object> m2Body = new LinkedHashMap<>(m1);
      m2Body.remove("sigs");
      m2Body.remove("genesis");
      m2Body.remove("root_signing_pubs");
      m2Body.put("seq", 2);
      List<Map<String, Object>> members = new ArrayList<>();
      for (Object item : asArr(m1.get("members"))) {
        members.add(asObj(item));
      }
      Map<String, Object> meshMember = new LinkedHashMap<>();
      meshMember.put("device_id", memberId);
      meshMember.put("static_pub", asStr(im.get("static_pub")));
      meshMember.put("name", "mesh");
      meshMember.put("mode", "mesh");
      meshMember.put("signing_pub_hash", asStr(im.get("signing_pub_hash")));
      meshMember.put("relay_pub", asStr(im.get("relay_pub")));
      meshMember.put("endpoints", List.of());
      meshMember.put("caps", List.of("group.send:" + gid, "group.recv:" + gid));
      members.add(meshMember);
      members.sort(java.util.Comparator.comparing(m -> asStr(m.get("device_id"))));
      m2Body.put("members", members);
      String m2BodyJson = Json.stringify(m2Body);
      String addShare = TendrilNative.groupV2PrepareAndSignManifest(r1, m2BodyJson, null);
      String m2Signed = TendrilNative.groupV2AssembleManifest(m2BodyJson, "[" + addShare + "]");
      TendrilNative.groupV2IngestManifest(r1, m2Signed, null, null);

      String rmRaw = TendrilNative.groupV2RemoveMember(r1, gid, memberId, 3600L, false);
      check(!rmRaw.contains("group_rendezvous_key"), "secret leaked in removeMember");
      check(!rmRaw.contains("edge_bootstrap_key"), "edge secret leaked in removeMember");
      Map<String, Object> rm = asObj(Json.parse(rmRaw));
      check("signed".equals(rm.get("status")), "expected status=signed: " + rm);
      Map<String, Object> manifest = asObj(rm.get("manifest"));
      check(((Number) manifest.get("seq")).longValue() == 3L, "expected seq=3: " + manifest);
      check(((Number) manifest.get("rv_seq")).longValue() == 2L, "expected rv_seq=2: " + manifest);
      check(!oldRvHash.equals(asStr(manifest.get("rendezvous_key_hash"))), "rv hash unchanged");
      check(!oldEdgeHash.equals(asStr(manifest.get("edge_bootstrap_hash"))), "edge hash unchanged");
      check(
          List.of(memberId).equals(asArr(manifest.get("revoked_members"))),
          "unexpected revoked_members: " + manifest.get("revoked_members"));

      checkGroupV2Code(
          "group_member_revoked",
          () -> TendrilNative.groupV2RemoveMember(r1, gid, memberId, 3600L, false));
      checkGroupV2Code(
          "group_unauthorized",
          () -> TendrilNative.groupV2RemoveMember(r1, gid, r1Id, 3600L, false));
      checkGroupV2Code(
          "peer_not_found",
          () -> TendrilNative.groupV2RemoveMember(r1, gid, "dev_0000000000000000", 3600L, false));
      checkGroupV2Code(
          "group_not_found",
          () -> TendrilNative.groupV2RemoveMember(r1, "grp_missing", memberId, 3600L, false));
      checkGroupV2Code(
          "invalid_group_manifest",
          () -> TendrilNative.groupV2RemoveMember(r1, gid, memberId, 0L, false));
      boolean negRejected = false;
      try {
        TendrilNative.groupV2RemoveMember(r1, gid, memberId, -1L, false);
      } catch (IllegalArgumentException e) {
        negRejected = true;
      }
      check(negRejected, "negative ttl_secs must throw IllegalArgumentException");

      // 2. Multi-root 2-of-2: wire_v1 returns signable proposal; wire_v2 fails closed.
      String c1Gid =
          makeCouncilV2ForRemovalTest(
              r1, i1, r2, i2, im, "jni-rm-council-1".getBytes(StandardCharsets.UTF_8), 1);
      String propRaw = TendrilNative.groupV2RemoveMember(r1, c1Gid, memberId, 3600L, false);
      check(!propRaw.contains("group_rendezvous_key"), "secret leaked in proposal");
      Map<String, Object> propWrap = asObj(Json.parse(propRaw));
      check("proposal".equals(propWrap.get("status")), "expected status=proposal: " + propWrap);
      Map<String, Object> proposal = asObj(propWrap.get("proposal"));
      check(((Number) proposal.get("seq")).longValue() == 2L, "expected proposal seq=2");
      check(((Number) proposal.get("rv_seq")).longValue() == 0L, "expected proposal rv_seq=0");
      check(
          List.of(memberId).equals(asArr(proposal.get("revoked_members"))),
          "unexpected proposal revoked_members");
      String propJson = Json.stringify(proposal);
      String ps1 = TendrilNative.groupV2PrepareAndSignManifest(r1, propJson, null);
      String ps2 = TendrilNative.groupV2PrepareAndSignManifest(r2, propJson, null);
      String m2Council = TendrilNative.groupV2AssembleManifest(propJson, "[" + ps1 + "," + ps2 + "]");
      Map<String, Object> ingested =
          asObj(Json.parse(TendrilNative.groupV2IngestManifest(r1, m2Council, null, null)));
      check(((Number) ingested.get("seq")).longValue() == 2L, "expected ingested seq=2");

      String c2Gid =
          makeCouncilV2ForRemovalTest(
              r1, i1, r2, i2, im, "jni-rm-council-2".getBytes(StandardCharsets.UTF_8), 2);
      checkGroupV2Code(
          "group_unauthorized",
          () -> TendrilNative.groupV2RemoveMember(r1, c2Gid, memberId, 3600L, false));
    } finally {
      TendrilNative.endpointClose(member);
      TendrilNative.endpointFree(member);
      TendrilNative.endpointClose(r2);
      TendrilNative.endpointFree(r2);
      TendrilNative.endpointClose(r1);
      TendrilNative.endpointFree(r1);
    }
  }

  private static void testServeRelayV2ZeroPeerAndAwaitHostConfirmation(Path relayBin)
      throws Exception {
    try (RelayProcess relay = new RelayProcess(relayBin, null)) {
      long host = TendrilNative.endpointNew(null, "jni-await-host");
      long client = TendrilNative.endpointNew(null, "jni-await-cli");
      try {
        String gotEp = TendrilNative.endpointServeRelayV2(host, relay.v2Url, "127.0.0.1", null);
        check(!gotEp.contains("#"), "0-peer endpointServeRelayV2 must return base URL: " + gotEp);

        String direct = TendrilNative.endpointServeDirect(host, "127.0.0.1:0");
        String code = TendrilNative.endpointIssueCode(host, "lan");
        final String[] accRaw = new String[1];
        Thread pAcc = new Thread(() -> accRaw[0] = TendrilNative.endpointPairV2Accept(host, 10000));
        pAcc.start();
        Map<String, Object> initRes =
            asObj(
                Json.parse(
                    TendrilNative.endpointPairV2Initiate(
                        client, direct, null, code, "jni-await-cli", "kotlin", null)));
        pAcc.join(10000);
        Map<String, Object> accRes = asObj(Json.parse(accRaw[0]));
        TendrilNative.endpointConfirmPeer(client, "jni-await-host", asStr(initRes.get("sas")));

        boolean badTimeout = false;
        try {
          TendrilNative.sessionAwaitHostConfirmation(client, "jni-await-host", 0L, null);
        } catch (IllegalArgumentException e) {
          badTimeout = true;
        }
        check(badTimeout, "timeoutMs=0 must throw IllegalArgumentException");

        boolean badWire = false;
        try {
          TendrilNative.sessionAwaitHostConfirmation(
              client, "jni-await-host", 5000L, "{\"wire\":1}");
        } catch (IllegalStateException e) {
          badWire = true;
        }
        check(badWire, "wire=1 must fail sessionAwaitHostConfirmation");

        final long[] hostSess = new long[1];
        Thread sAcc =
            new Thread(
                () -> {
                  long deadline = System.currentTimeMillis() + 15000L;
                  while (System.currentTimeMillis() < deadline) {
                    try {
                      hostSess[0] = TendrilNative.sessionAcceptV2(host, 2500);
                      return;
                    } catch (RuntimeException ignored) {
                      // retry accept window until client connects after confirm
                    }
                  }
                });
        sAcc.start();
        Thread confirm =
            new Thread(
                () -> {
                  try {
                    Thread.sleep(400L);
                    TendrilNative.endpointConfirmPeer(
                        host, asStr(accRes.get("device_id")), asStr(accRes.get("sas")));
                  } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                  }
                });
        confirm.start();

        String opts =
            Json.stringify(
                Map.of(
                    "wire", 2,
                    "endpoint", relay.v2Url,
                    "relay_host", "127.0.0.1"));
        long cliSess =
            TendrilNative.sessionAwaitHostConfirmation(client, "jni-await-host", 15000L, opts);
        confirm.join(5000);
        sAcc.join(15000);
        try {
          check(
              "jni-await-host".equals(TendrilNative.sessionPeerId(cliSess)),
              "awaited cliSess.peerId mismatch");
          check(hostSess[0] != 0, "expected host session to accept awaited client");
          TendrilNative.sessionClose(cliSess, 1000, "done");
        } finally {
          TendrilNative.sessionFree(cliSess);
          if (hostSess[0] != 0) {
            TendrilNative.sessionFree(hostSess[0]);
          }
        }
      } finally {
        TendrilNative.endpointClose(host);
        TendrilNative.endpointFree(host);
        TendrilNative.endpointClose(client);
        TendrilNative.endpointFree(client);
      }
    }
  }
}
