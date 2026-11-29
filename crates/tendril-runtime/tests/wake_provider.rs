use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use serde_json::Value;
use tendril_runtime::providers::egress::{
    EgressAddrPolicy, HostResolver, SkipReason, with_addr_policy,
};
use tendril_runtime::{
    ApnsPayload, ApnsPushMode, HttpWakeProvider, MAX_WAKE_ENDPOINT_URL_LEN, MemoryWakeProvider,
    NoopWakeProvider, RuntimeError, WAKE_EPOCH_SECS, WakeAdapterKind, WakeConfigSpec, WakeOutcome,
    WakeProvider, WakeSecret, WakeTag, WakeTarget, build_wake_provider, derive_epoch_wake_tag,
    validate_wake_endpoint_url, verify_epoch_wake_tag_window, wake_epoch, wake_epoch_start_secs,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn read_one_http_request(listener: &TcpListener) -> (String, Value) {
    loop {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let mut header_end = None;
        loop {
            let n = stream.read(&mut tmp).await.expect("read");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                break;
            }
        }
        let Some(header_end) = header_end else {
            continue;
        };
        let headers_str = std::str::from_utf8(&buf[..header_end])
            .expect("utf8 headers")
            .to_owned();
        if !headers_str.starts_with("POST ") {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            continue;
        }
        let content_len = headers_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .expect("content-length header");
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).await.expect("read body");
            assert!(n > 0, "unexpected EOF before body");
            buf.extend_from_slice(&tmp[..n]);
        }
        let body_json: Value =
            serde_json::from_slice(&buf[header_end..header_end + content_len]).expect("valid json");

        stream
            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .expect("write response");
        stream.flush().await.expect("flush");
        return (headers_str, body_json);
    }
}

#[tokio::test]
async fn noop_wake_provider_is_pull_only_baseline() {
    let provider = NoopWakeProvider;
    let target =
        WakeTarget::new(WakeAdapterKind::UnifiedPush, "https://push.example/up/abc").unwrap();
    let secret = WakeSecret::from_bytes([0x11; 32]);
    let tag = secret.derive_tag(1_700_000_000);

    let outcome = provider.notify(&target, &tag, 1_700_000_000).await.unwrap();
    assert_eq!(outcome, WakeOutcome::Noop);
}

#[test]
fn epoch_wake_tag_is_deterministic_and_unlinkable_across_epochs_and_secrets() {
    let secret_a = [0x42; 32];
    let secret_b = [0x43; 32];
    let t0 = 1_700_002_800; // aligned epoch boundary? check via wake_epoch
    let e0 = wake_epoch(t0);
    let same_epoch = e0 * WAKE_EPOCH_SECS + WAKE_EPOCH_SECS - 1;
    let next_epoch = (e0 + 1) * WAKE_EPOCH_SECS;

    let tag_a1 = derive_epoch_wake_tag(&secret_a, e0 * WAKE_EPOCH_SECS);
    let tag_a2 = derive_epoch_wake_tag(&secret_a, same_epoch);
    let tag_next = derive_epoch_wake_tag(&secret_a, next_epoch);
    let tag_b = derive_epoch_wake_tag(&secret_b, e0 * WAKE_EPOCH_SECS);

    assert_eq!(tag_a1, tag_a2);
    assert_ne!(tag_a1, tag_next);
    assert_ne!(tag_a1, tag_b);

    let encoded = tag_a1.to_b64url();
    let decoded = WakeTag::from_b64url(&encoded).unwrap();
    assert_eq!(decoded, tag_a1);

    let center_secs = e0 * WAKE_EPOCH_SECS;
    let prev_tag = derive_epoch_wake_tag(&secret_a, center_secs - WAKE_EPOCH_SECS);
    let two_hours_later = derive_epoch_wake_tag(&secret_a, center_secs + 2 * WAKE_EPOCH_SECS);
    assert!(verify_epoch_wake_tag_window(
        &secret_a,
        &prev_tag,
        center_secs
    ));
    assert!(verify_epoch_wake_tag_window(
        &secret_a,
        &tag_a1,
        center_secs
    ));
    assert!(verify_epoch_wake_tag_window(
        &secret_a,
        &tag_next,
        center_secs
    ));
    assert!(!verify_epoch_wake_tag_window(
        &secret_a,
        &two_hours_later,
        center_secs
    ));
    assert!(!verify_epoch_wake_tag_window(
        &secret_b,
        &tag_a1,
        center_secs
    ));
}

#[tokio::test]
async fn memory_wake_provider_records_and_coalesces() {
    let provider = MemoryWakeProvider::with_cooldown_secs(5);
    let target = WakeTarget::new(WakeAdapterKind::Webhook, "https://hook.example/wake").unwrap();
    let secret = WakeSecret::generate().unwrap();
    let now = 1_700_005_000;
    let tag = secret.derive_tag(now);

    assert_eq!(
        provider.notify(&target, &tag, now).await.unwrap(),
        WakeOutcome::Delivered
    );
    assert_eq!(
        provider.notify(&target, &tag, now + 4).await.unwrap(),
        WakeOutcome::Coalesced
    );
    assert_eq!(
        provider.notify(&target, &tag, now + 5).await.unwrap(),
        WakeOutcome::Delivered
    );

    let recorded = provider.recorded();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].tag, tag);
    assert_eq!(recorded[0].epoch_s, wake_epoch_start_secs(now));
}

#[tokio::test]
async fn http_wake_provider_delivers_all_adapter_envelopes_and_coalesces() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let provider = HttpWakeProvider::new().with_cooldown_secs(5);
    let secret = WakeSecret::from_bytes([0x5a; 32]);
    let now = 1_700_010_123;
    let tag = secret.derive_tag(now);
    let expected_epoch_s = wake_epoch_start_secs(now);

    let server = tokio::spawn(async move {
        let mut captured = Vec::new();
        for _ in 0..4 {
            captured.push(read_one_http_request(&listener).await);
        }
        captured
    });

    // 1. UnifiedPush + coalescing check
    let up_target = WakeTarget::new(
        WakeAdapterKind::UnifiedPush,
        &format!("http://{addr}/up/token123"),
    )
    .unwrap();
    assert_eq!(
        provider.notify(&up_target, &tag, now).await.unwrap(),
        WakeOutcome::Delivered
    );
    assert_eq!(
        provider.notify(&up_target, &tag, now + 2).await.unwrap(),
        WakeOutcome::Coalesced
    );

    // 2. Webhook with bearer token
    let wh_target = WakeTarget::new(WakeAdapterKind::Webhook, &format!("http://{addr}/webhook"))
        .unwrap()
        .with_auth_token("super-secret-bearer-token")
        .unwrap();
    assert_eq!(
        provider.notify(&wh_target, &tag, now).await.unwrap(),
        WakeOutcome::Delivered
    );

    // 3. APNs silent background push
    let apns_target = WakeTarget::new(
        WakeAdapterKind::Apns,
        &format!("http://{addr}/3/device/opaque"),
    )
    .unwrap()
    .with_auth_token("apns-jwt-secret")
    .unwrap();
    assert_eq!(
        provider.notify(&apns_target, &tag, now).await.unwrap(),
        WakeOutcome::Delivered
    );

    // 4. FCM high-priority data-only push
    let fcm_target = WakeTarget::new(
        WakeAdapterKind::Fcm,
        &format!("http://{addr}/v1/projects/p/messages:send"),
    )
    .unwrap()
    .with_auth_token("fcm-oauth-secret")
    .unwrap();
    assert_eq!(
        provider.notify(&fcm_target, &tag, now).await.unwrap(),
        WakeOutcome::Delivered
    );

    let captured = server.await.unwrap();
    assert_eq!(captured.len(), 4);

    // Verify UnifiedPush
    let (up_hdrs, up_body) = &captured[0];
    assert!(up_hdrs.starts_with("POST /up/token123 HTTP/1.1\r\n"));
    let up_obj = up_body.as_object().unwrap();
    assert_eq!(up_obj.len(), 3);
    assert_eq!(up_obj["v"], 1);
    assert_eq!(up_obj["wake_tag"], tag.to_b64url());
    assert_eq!(up_obj["epoch_s"], expected_epoch_s);

    // Verify Webhook
    let (wh_hdrs, wh_body) = &captured[1];
    assert!(wh_hdrs.contains("Authorization: Bearer super-secret-bearer-token\r\n"));
    assert_eq!(wh_body["wake_tag"], tag.to_b64url());

    // Verify APNs
    let (apns_hdrs, apns_body) = &captured[2];
    assert!(apns_hdrs.contains("apns-push-type: background\r\n"));
    assert!(apns_hdrs.contains("apns-priority: 5\r\n"));
    assert!(apns_hdrs.contains("Authorization: Bearer apns-jwt-secret\r\n"));
    let apns_obj = apns_body.as_object().unwrap();
    assert_eq!(apns_obj.len(), 4);
    assert_eq!(apns_obj["aps"]["content-available"], 1);
    assert!(apns_obj["aps"].get("alert").is_none());
    assert_eq!(apns_obj["v"], 1);
    assert_eq!(apns_obj["wake_tag"], tag.to_b64url());
    assert_eq!(apns_obj["epoch_s"], expected_epoch_s);

    // Verify FCM
    let (fcm_hdrs, fcm_body) = &captured[3];
    assert!(fcm_hdrs.contains("Authorization: Bearer fcm-oauth-secret\r\n"));
    let msg = fcm_body["message"].as_object().unwrap();
    assert!(msg.get("notification").is_none());
    assert_eq!(msg["android"]["priority"], "high");
    assert_eq!(msg["data"]["v"], "1");
    assert_eq!(msg["data"]["wake_tag"], tag.to_b64url());
    assert_eq!(msg["data"]["epoch_s"], expected_epoch_s.to_string());
}

#[test]
fn ssrf_url_validation_and_debug_redaction_fail_closed() {
    // Non-loopback cleartext HTTP rejected
    assert!(validate_wake_endpoint_url("http://example.com/wake").is_err());
    assert!(validate_wake_endpoint_url("ftp://example.com/wake").is_err());

    // Metadata and link-local addresses rejected
    assert!(validate_wake_endpoint_url("https://169.254.169.254/latest/meta-data").is_err());
    assert!(
        validate_wake_endpoint_url("https://metadata.google.internal/computeMetadata").is_err()
    );
    assert!(validate_wake_endpoint_url("https://[fe80::1]/wake").is_err());

    // Credentials and fragments rejected
    assert!(validate_wake_endpoint_url("https://user:pass@example.com/wake").is_err());
    assert!(validate_wake_endpoint_url("https://example.com/wake#frag").is_err());

    // Oversized URL rejected
    let long_path = "a".repeat(MAX_WAKE_ENDPOINT_URL_LEN);
    assert!(validate_wake_endpoint_url(&format!("https://example.com/{long_path}")).is_err());

    // Loopback HTTP allowed
    assert!(validate_wake_endpoint_url("http://127.0.0.1:8080/wake").is_ok());
    assert!(validate_wake_endpoint_url("http://[::1]:8080/wake").is_ok());
    assert!(validate_wake_endpoint_url("http://localhost:8080/wake").is_ok());

    // Debug output never leaks secrets
    let secret = WakeSecret::from_bytes([0x99; 32]);
    let secret_dbg = format!("{secret:?}");
    assert!(!secret_dbg.contains("99"));
    assert!(secret_dbg.contains("REDACTED"));

    let target = WakeTarget::new(WakeAdapterKind::Webhook, "https://push.example/wake")
        .unwrap()
        .with_auth_token("tok-do-not-leak")
        .unwrap();
    let target_dbg = format!("{target:?}");
    assert!(!target_dbg.contains("tok-do-not-leak"));
    assert!(target_dbg.contains("REDACTED"));
}

#[tokio::test]
async fn notify_best_effort_skips_stalling_or_error_endpoint() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Accept and hold open without replying to trigger timeout
    let _stall = tokio::spawn(async move {
        let (_sock, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let provider = HttpWakeProvider::new().with_timeout(Duration::from_millis(100));
    let target =
        WakeTarget::new(WakeAdapterKind::Webhook, &format!("http://{addr}/stall")).unwrap();
    let tag = WakeSecret::from_bytes([0x07; 32]).derive_tag(1_700_000_000);

    let outcome = provider
        .notify_best_effort(&target, &tag, 1_700_000_000)
        .await;
    assert_eq!(outcome, WakeOutcome::Skipped);
}

#[tokio::test]
async fn http_wake_provider_delivers_mutable_alert_apns_and_rejects_apns_h2() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let provider = HttpWakeProvider::new().with_cooldown_secs(0);
    let secret = WakeSecret::from_bytes([0x88; 32]);
    let now = 1_700_050_000;
    let tag = secret.derive_tag(now);
    let expected_epoch_s = wake_epoch_start_secs(now);

    let server = tokio::spawn(async move { read_one_http_request(&listener).await });

    let target = WakeTarget::new(
        WakeAdapterKind::Apns,
        &format!("http://{addr}/3/device/opaque"),
    )
    .unwrap()
    .with_apns_mode(ApnsPushMode::MutableAlert)
    .unwrap()
    .with_apns_loc_key("CUSTOM_WAKE_KEY")
    .unwrap()
    .with_apns_topic("dev.tendril.ios")
    .unwrap();

    assert_eq!(
        provider.notify(&target, &tag, now).await.unwrap(),
        WakeOutcome::Delivered
    );

    let (hdrs, body) = server.await.unwrap();
    assert!(hdrs.contains("apns-push-type: alert\r\n"));
    assert!(hdrs.contains("apns-priority: 10\r\n"));
    assert!(hdrs.contains("apns-topic: dev.tendril.ios\r\n"));
    let obj = body.as_object().unwrap();
    assert_eq!(obj["v"], 1);
    assert_eq!(obj["wake_tag"], tag.to_b64url());
    assert_eq!(obj["epoch_s"], expected_epoch_s);
    assert_eq!(obj["aps"]["mutable-content"], 1);
    assert!(obj["aps"].get("content-available").is_none());
    assert_eq!(obj["aps"]["alert"]["loc-key"], "CUSTOM_WAKE_KEY");

    // HttpWakeProvider must fail closed if given an ApnsH2 target.
    let h2_target = WakeTarget::new(
        WakeAdapterKind::ApnsH2,
        "https://api.push.apple.com/3/device/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    assert!(provider.notify(&h2_target, &tag, now).await.is_err());

    // ApnsPayload::to_json_bytes validates loc-key even on manually constructed payloads.
    let mut bad_payload = ApnsPayload::mutable_alert(&tag, now, "GOOD_KEY").unwrap();
    bad_payload.aps.alert.as_mut().unwrap().loc_key = "bad space".to_owned();
    assert!(bad_payload.to_json_bytes().is_err());
}

#[test]
fn wake_config_spec_validation_and_defaults() {
    assert!(
        build_wake_provider(WakeConfigSpec::default())
            .unwrap()
            .is_none()
    );

    let mut orphan_opt = WakeConfigSpec::default();
    orphan_opt.wake_pre_wake = Some(true);
    assert!(build_wake_provider(orphan_opt).is_err());

    let mut apns_fields_on_http1 = WakeConfigSpec::default();
    apns_fields_on_http1.wake_url = Some("https://gateway.example/push".to_owned());
    apns_fields_on_http1.wake_adapter = Some(WakeAdapterKind::Apns);
    apns_fields_on_http1.wake_secret_b64 = Some(tendril_core::crypto::b64url_encode(&[0x12; 32]));
    apns_fields_on_http1.wake_apns_team_id = Some("TEAM123".to_owned());
    assert!(build_wake_provider(apns_fields_on_http1).is_err());

    let mut valid_webhook = WakeConfigSpec::default();
    valid_webhook.wake_url = Some("https://hook.example/wake".to_owned());
    valid_webhook.wake_adapter = Some(WakeAdapterKind::Webhook);
    valid_webhook.wake_secret_b64 = Some(tendril_core::crypto::b64url_encode(&[0x12; 32]));
    valid_webhook.wake_pre_wake = Some(true);
    valid_webhook.wake_retry_delay_ms = Some(250);
    valid_webhook.wake_max_attempts = Some(4);
    valid_webhook.wake_timeout_ms = Some(1_500);
    valid_webhook.wake_coalesce_secs = Some(9);
    let settings = build_wake_provider(valid_webhook).unwrap().unwrap();
    let dial = settings.to_dial_options();
    assert!(dial.pre_wake);
    assert_eq!(dial.retry_delay, Duration::from_millis(250));
    assert_eq!(dial.max_attempts, 4);
    assert_eq!(dial.wake_timeout, Duration::from_millis(1_500));
    assert_eq!(settings.coalesce_secs, 9);
}

#[test]
fn wake_url_literals_refuse_every_blocked_class() {
    for url in [
        "https://[2001::1]/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://[fec0::1]/",
        "https://224.0.0.1/",
        "https://0.1.2.3/",
        "https://240.0.0.1/",
        "https://[::ffff:0:a9fe:a9fe]/",
    ] {
        let err = validate_wake_endpoint_url(url).expect_err(url);
        assert!(
            matches!(&err, RuntimeError::Protocol(m) if m.contains("blocked address")),
            "{url}: {err:?}"
        );
    }
    for url in ["http://[64:ff9b::7f00:1]/", "http://[::ffff:0:7f00:1]/"] {
        let err = validate_wake_endpoint_url(url).expect_err(url);
        assert!(
            matches!(&err, RuntimeError::Protocol(m) if m.contains("cleartext")),
            "{url}: {err:?}"
        );
    }
    for url in [
        "https://10.0.0.1/",
        "https://[fd00::1]/",
        "http://127.0.0.1:8080/",
    ] {
        validate_wake_endpoint_url(url).expect(url);
    }
}

#[test]
fn blocked_literal_wake_url_fails_at_target_and_config() {
    let url = "https://[2001::1]:9/hook";
    assert!(WakeTarget::new(WakeAdapterKind::Webhook, url).is_err());

    let mut spec = WakeConfigSpec::default();
    spec.wake_url = Some(url.to_owned());
    spec.wake_adapter = Some(WakeAdapterKind::Webhook);
    spec.wake_secret_b64 = Some(tendril_core::crypto::b64url_encode(&[0x12; 32]));
    assert!(build_wake_provider(spec).is_err());
}

struct FixedResolver(IpAddr);

#[async_trait]
impl HostResolver for FixedResolver {
    async fn resolve(&self, _host: &str, port: u16) -> Result<Vec<SocketAddr>, RuntimeError> {
        Ok(vec![SocketAddr::new(self.0, port)])
    }
}

#[tokio::test]
async fn http_wake_applies_scoped_resolver_and_http_rule() {
    let stub = FixedResolver("8.8.8.8".parse().unwrap());
    let policy = Arc::new(EgressAddrPolicy::new(Arc::new(stub)));
    let provider = HttpWakeProvider::new().with_cooldown_secs(0);
    let target = WakeTarget::new(WakeAdapterKind::Webhook, "http://wake.localhost:9/hook")
        .unwrap()
        .with_auth_token("tok")
        .unwrap();
    let secret = WakeSecret::from_bytes([0x21; 32]);
    let tag = secret.derive_tag(1_700_000_000);

    let err = with_addr_policy(policy, provider.notify(&target, &tag, 1_700_000_000))
        .await
        .expect_err("public answer for an http target");
    assert!(
        matches!(
            err,
            RuntimeError::Egress {
                reason: SkipReason::BlockedAddress,
                ..
            }
        ),
        "{err:?}"
    );
}
