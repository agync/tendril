//! Multi-node mTLS 1.3 HA mesh, quorum fencing, soft-state self-healing, graceful drain,
//! and O(1) IP limiter arena tests (`docs/adr/0009-relay-ha-and-sharding.md`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use tendril_core::crypto::{b64url_decode_array, b64url_encode};
use tendril_core::meeting::{MeetingRelayHost, mint_meeting_ticket};
use tendril_core::relay_auth::compute_relay_auth_hmac_b64;
use tendril_core::v2::{
    derive_epoch_mailbox, sign_v2_relay_accept, sign_v2_relay_dial, sign_v2_relay_register,
};
use tendril_relay::server::ClientWsStream;
use tendril_relay::{
    ClusterConfig, ClusterPeer, ClusterTlsConfig, ClusterTlsMaterial, HrwDomain, IpTokenLimiter,
    MeetingTicketConfig, RelayAuthProof, RelayAuthScope, RelayClientMsg, RelayConfig, RelayError,
    RelayHandle, RelayServer, RelayServerMsg, RelayV2ClientMsg, RelayV2ServerMsg, hrw_owner,
    sign_relay_accept, sign_relay_register,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use zeroize::Zeroizing;

const BOUND: Duration = Duration::from_secs(15);
const TEST_NOW: u64 = 1_800_000_000;

struct MeshPki {
    ca_pem: Vec<u8>,
    nodes: Vec<(String, ClusterTlsMaterial)>,
}

fn generate_mesh_pki(node_ids: &[&str]) -> MeshPki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Tendril Relay Mesh CA");
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed ca");
    let ca_pem = ca_cert.pem().into_bytes();
    let issuer = Issuer::new(ca_params, ca_key);

    let mut nodes = Vec::with_capacity(node_ids.len());
    for &id in node_ids {
        let mut params = CertificateParams::new(vec![id.to_owned()]).expect("node params");
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.distinguished_name.push(DnType::CommonName, id);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("node key");
        let cert = params.signed_by(&key, &issuer).expect("sign node cert");
        nodes.push((
            id.to_owned(),
            ClusterTlsMaterial {
                ca_cert_pem: ca_pem.clone(),
                cert_pem: cert.pem().into_bytes(),
                key_pem: Zeroizing::new(key.serialize_pem().into_bytes()),
            },
        ));
    }
    MeshPki { ca_pem, nodes }
}

static CLUSTER_BIND_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn reserve_loopback_listeners(count: usize) -> Vec<(Option<StdTcpListener>, SocketAddr)> {
    (0..count)
        .map(|_| {
            let listener = StdTcpListener::bind("127.0.0.1:0").expect("reserve ephemeral port");
            let addr = listener.local_addr().expect("local addr");
            (Some(listener), addr)
        })
        .collect()
}

async fn spawn_three_node_cluster(
    mut customize: impl FnMut(usize, &mut RelayConfig),
) -> Vec<RelayHandle> {
    let _bind_guard = CLUSTER_BIND_LOCK.lock().await;
    let node_ids = ["node-1", "node-2", "node-3"];
    let pki = generate_mesh_pki(&node_ids);
    let _ = &pki.ca_pem;

    for attempt in 0..16 {
        let mut reserved = reserve_loopback_listeners(3);
        let all_peers: Vec<ClusterPeer> = node_ids
            .iter()
            .zip(reserved.iter())
            .map(|(&id, &(_, addr))| ClusterPeer {
                node_id: id.to_owned(),
                addr,
            })
            .collect();

        let mut handles = Vec::with_capacity(3);
        let mut retry = false;
        for (idx, (node_id, tls_mat)) in pki.nodes.clone().into_iter().enumerate() {
            let cluster_addr = reserved[idx].1;
            let mut cluster_cfg = ClusterConfig::new(
                node_id,
                cluster_addr,
                all_peers.clone(),
                ClusterTlsConfig::InMemory(tls_mat),
            );
            cluster_cfg.heartbeat_interval = Duration::from_millis(100);
            cluster_cfg.dead_timeout = Duration::from_millis(1200);
            cluster_cfg.max_clock_skew = Duration::from_secs(5);

            let mut cfg = RelayConfig {
                cluster: Some(cluster_cfg),
                ..RelayConfig::default()
            };
            customize(idx, &mut cfg);
            drop(reserved[idx].0.take());
            match RelayServer::bind(cfg).await {
                Ok(server) => handles.push(server.spawn()),
                Err(RelayError::Io(ref err))
                    if err.kind() == std::io::ErrorKind::AddrInUse && attempt < 15 =>
                {
                    retry = true;
                    break;
                }
                Err(err) => panic!("bind cluster node: {err:?}"),
            }
        }
        if retry {
            for handle in handles {
                let _ = handle.stop().await;
            }
            continue;
        }
        return handles;
    }
    unreachable!("loop returns or panics on final attempt")
}

async fn wait_for_quorum(handles: &[&RelayHandle]) {
    let deadline = Instant::now() + BOUND;
    loop {
        if handles
            .iter()
            .all(|h| h.cluster_has_quorum() && h.cluster_active_member_count() >= handles.len())
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "cluster nodes failed to form quorum within {BOUND:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_exact_members(handles: &[&RelayHandle], expected: usize) {
    let deadline = Instant::now() + BOUND;
    loop {
        if handles
            .iter()
            .all(|h| h.cluster_has_quorum() && h.cluster_active_member_count() == expected)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "cluster nodes failed to converge to {expected} members within {BOUND:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn recv_v1(ws: &mut ClientWsStream) -> Option<RelayServerMsg> {
    let next = async {
        while let Some(item) = ws.next().await {
            match item {
                Ok(Message::Text(text)) => return serde_json::from_str(&text).ok(),
                Ok(Message::Ping(_) | Message::Pong(_)) => continue,
                _ => return None,
            }
        }
        None
    };
    timeout(BOUND, next)
        .await
        .expect("v1 control frame within bound")
}

async fn send_v1(ws: &mut ClientWsStream, msg: &RelayClientMsg) {
    let text = serde_json::to_string(msg).expect("serialize v1 msg");
    ws.send(Message::Text(text.into()))
        .await
        .expect("send v1 msg");
}

async fn recv_v2(ws: &mut ClientWsStream) -> Option<RelayV2ServerMsg> {
    let next = async {
        while let Some(item) = ws.next().await {
            match item {
                Ok(Message::Text(text)) => return serde_json::from_str(&text).ok(),
                Ok(Message::Ping(_) | Message::Pong(_)) => continue,
                _ => return None,
            }
        }
        None
    };
    timeout(BOUND, next)
        .await
        .expect("v2 control frame within bound")
}

async fn send_v2(ws: &mut ClientWsStream, msg: &RelayV2ClientMsg) {
    let text = serde_json::to_string(msg).expect("serialize v2 msg");
    ws.send(Message::Text(text.into()))
        .await
        .expect("send v2 msg");
}

async fn register_v1(
    url: &str,
    sk: &SigningKey,
    auth: Option<RelayAuthProof>,
    fast_open: Option<bool>,
) -> (ClientWsStream, Option<RelayServerMsg>) {
    let (mut ws, _) = connect_async(url).await.expect("connect v1 register");
    let Some(RelayServerMsg::Challenge { nonce, host, .. }) = recv_v1(&mut ws).await else {
        panic!("expected v1 challenge");
    };
    let nonce_bytes = b64url_decode_array::<32>(&nonce).expect("nonce");
    let (pub_key, sig) = sign_relay_register(sk, &host, &nonce_bytes);
    send_v1(
        &mut ws,
        &RelayClientMsg::Register {
            pub_key,
            sig,
            auth,
            fast_open,
        },
    )
    .await;
    let reply = recv_v1(&mut ws).await;
    (ws, reply)
}

async fn standby_v1(url: &str, sk: &SigningKey, auth: Option<RelayAuthProof>) -> ClientWsStream {
    let (mut ws, _) = connect_async(url).await.expect("connect v1 standby");
    let Some(RelayServerMsg::Challenge { nonce, host, .. }) = recv_v1(&mut ws).await else {
        panic!("expected v1 challenge");
    };
    let nonce_bytes = b64url_decode_array::<32>(&nonce).expect("nonce");
    let (pub_key, sig) = sign_relay_register(sk, &host, &nonce_bytes);
    send_v1(&mut ws, &RelayClientMsg::Standby { pub_key, sig, auth }).await;
    assert_eq!(recv_v1(&mut ws).await, Some(RelayServerMsg::StandbyReady));
    ws
}

async fn try_dial_v1(
    url: &str,
    target_pub: &str,
    conn_id: [u8; 16],
    auth: Option<RelayAuthProof>,
    init_frame: Option<String>,
) -> Option<ClientWsStream> {
    let Ok((mut ws, _)) = connect_async(url).await else {
        return None;
    };
    if !matches!(
        recv_v1(&mut ws).await,
        Some(RelayServerMsg::Challenge { .. })
    ) {
        return None;
    }
    send_v1(
        &mut ws,
        &RelayClientMsg::Dial {
            target_pub: target_pub.to_owned(),
            conn_id: b64url_encode(&conn_id),
            auth,
            init_frame,
        },
    )
    .await;
    Some(ws)
}

async fn dial_v1(
    url: &str,
    target_pub: &str,
    conn_id: [u8; 16],
    auth: Option<RelayAuthProof>,
    init_frame: Option<String>,
) -> ClientWsStream {
    try_dial_v1(url, target_pub, conn_id, auth, init_frame)
        .await
        .expect("connect v1 dial")
}

async fn accept_v1(
    url: &str,
    sk: &SigningKey,
    conn_id: [u8; 16],
    auth: Option<RelayAuthProof>,
) -> ClientWsStream {
    let (mut ws, _) = connect_async(url).await.expect("connect v1 accept");
    let Some(RelayServerMsg::Challenge { nonce, host, .. }) = recv_v1(&mut ws).await else {
        panic!("expected v1 challenge");
    };
    let nonce_bytes = b64url_decode_array::<32>(&nonce).expect("nonce");
    send_v1(
        &mut ws,
        &RelayClientMsg::Accept {
            pub_key: b64url_encode(&sk.verifying_key().to_bytes()),
            conn_id: b64url_encode(&conn_id),
            sig: sign_relay_accept(sk, &host, &nonce_bytes, &conn_id),
            auth,
        },
    )
    .await;
    ws
}

async fn assert_bridged(a: &mut ClientWsStream, b: &mut ClientWsStream, payload: &[u8]) {
    a.send(Message::Binary(payload.to_vec().into()))
        .await
        .expect("send bridged frame");
    let got = timeout(BOUND, b.next())
        .await
        .expect("recv bridged frame in time")
        .expect("stream open")
        .expect("valid ws frame");
    assert_eq!(got, Message::Binary(payload.to_vec().into()));
}

async fn assert_closes(ws: &mut ClientWsStream, what: &str) {
    loop {
        let next = timeout(BOUND, ws.next())
            .await
            .unwrap_or_else(|_| panic!("{what} stayed open"));
        match next {
            None | Some(Ok(Message::Close(_)) | Err(_)) => return,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(other)) => panic!("{what} must close, got {other:?}"),
        }
    }
}

async fn raw_healthz(addr: SocketAddr, method: &str) -> String {
    let mut tcp = TcpStream::connect(addr).await.expect("connect healthz");
    let req = format!("{method} /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tcp.write_all(req.as_bytes()).await.expect("write healthz");
    let mut buf = Vec::new();
    timeout(BOUND, tcp.read_to_end(&mut buf))
        .await
        .expect("healthz reply timeout")
        .expect("read healthz");
    String::from_utf8(buf).expect("utf8 healthz")
}

fn find_key_owned_by(domain: HrwDomain, target_node: &str) -> SigningKey {
    let members = vec![
        "node-1".to_owned(),
        "node-2".to_owned(),
        "node-3".to_owned(),
    ];
    for seed in 1u8..=255 {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk = sk.verifying_key().to_bytes();
        if hrw_owner(&members, domain, &pk) == Some(target_node) {
            return sk;
        }
    }
    panic!("failed to find key owned by {target_node}");
}

#[tokio::test]
async fn cross_node_v1_and_v2_standby_fast_open_and_classic_bridge() {
    let nodes = spawn_three_node_cluster(|_, _| {}).await;
    let refs: Vec<&RelayHandle> = nodes.iter().collect();
    wait_for_quorum(&refs).await;

    // 1. /v1/relay: register on N1 (fast_open=true), standby on N2, dial + init_frame on N3.
    let v1_key = SigningKey::from_bytes(&[0x11; 32]);
    let v1_pub = b64url_encode(&v1_key.verifying_key().to_bytes());
    let (mut ctl1, reg_reply) = register_v1(&nodes[0].ws_url(), &v1_key, None, Some(true)).await;
    assert_eq!(
        reg_reply,
        Some(RelayServerMsg::Registered {
            pub_key: v1_pub.clone()
        })
    );

    let mut sb_ws = standby_v1(&nodes[1].ws_url(), &v1_key, None).await;
    let init_b64 = b64url_encode(b"v1-0rtt-init");
    let cid_sb = [0x21; 16];
    let mut dial_sb = dial_v1(
        &nodes[2].ws_url(),
        &v1_pub,
        cid_sb,
        None,
        Some(init_b64.clone()),
    )
    .await;

    assert_eq!(
        recv_v1(&mut sb_ws).await,
        Some(RelayServerMsg::Incoming {
            conn_id: b64url_encode(&cid_sb),
            init_frame: Some(init_b64),
        })
    );
    assert_eq!(
        recv_v1(&mut dial_sb).await,
        Some(RelayServerMsg::Ready {
            conn_id: b64url_encode(&cid_sb),
        })
    );
    assert_bridged(&mut dial_sb, &mut sb_ws, b"dialer-to-standby-v1").await;
    assert_bridged(&mut sb_ws, &mut dial_sb, b"standby-to-dialer-v1").await;

    // 2. /v1/relay classic fallback across N1 (reg), N3 (dial), N2 (accept).
    let cid_cl = [0x22; 16];
    let mut dial_cl = dial_v1(&nodes[2].ws_url(), &v1_pub, cid_cl, None, None).await;
    assert_eq!(
        recv_v1(&mut ctl1).await,
        Some(RelayServerMsg::Incoming {
            conn_id: b64url_encode(&cid_cl),
            init_frame: None,
        })
    );
    let mut acc_cl = accept_v1(&nodes[1].ws_url(), &v1_key, cid_cl, None).await;
    assert_eq!(
        recv_v1(&mut acc_cl).await,
        Some(RelayServerMsg::Ready {
            conn_id: b64url_encode(&cid_cl),
        })
    );
    assert_eq!(
        recv_v1(&mut dial_cl).await,
        Some(RelayServerMsg::Ready {
            conn_id: b64url_encode(&cid_cl),
        })
    );
    assert_bridged(&mut dial_cl, &mut acc_cl, b"classic-v1-a-to-b").await;
    assert_bridged(&mut acc_cl, &mut dial_cl, b"classic-v1-b-to-a").await;

    // 3. /v2/relay: register on N1 (fast_open=true), standby on N2, dial on N3, then classic.
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 3600;
    let mb = derive_epoch_mailbox(&[0x33; 32], now_epoch);

    let (mut v2_ctl, _) = connect_async(&nodes[0].ws_v2_url())
        .await
        .expect("connect v2 reg");
    let Some(RelayV2ServerMsg::Challenge { nonce, host, .. }) = recv_v2(&mut v2_ctl).await else {
        panic!("expected v2 challenge");
    };
    let n_bytes = b64url_decode_array::<32>(&nonce).unwrap();
    let reg_sig = sign_v2_relay_register(&mb, &host, &n_bytes).unwrap();
    send_v2(
        &mut v2_ctl,
        &RelayV2ClientMsg::Register {
            mailbox_id: mb.mailbox_id_b64url(),
            epoch: mb.epoch,
            sig: b64url_encode(&reg_sig),
            auth: None,
            fast_open: Some(true),
        },
    )
    .await;
    assert_eq!(
        recv_v2(&mut v2_ctl).await,
        Some(RelayV2ServerMsg::Registered {
            mailbox_id: mb.mailbox_id_b64url(),
            epoch: mb.epoch,
        })
    );

    let (mut v2_sb, _) = connect_async(&nodes[1].ws_v2_url())
        .await
        .expect("connect v2 standby");
    let Some(RelayV2ServerMsg::Challenge { nonce, host, .. }) = recv_v2(&mut v2_sb).await else {
        panic!("expected v2 sb challenge");
    };
    let sb_n = b64url_decode_array::<32>(&nonce).unwrap();
    let sb_sig = sign_v2_relay_register(&mb, &host, &sb_n).unwrap();
    send_v2(
        &mut v2_sb,
        &RelayV2ClientMsg::Standby {
            mailbox_id: mb.mailbox_id_b64url(),
            epoch: mb.epoch,
            sig: b64url_encode(&sb_sig),
            auth: None,
        },
    )
    .await;
    assert_eq!(
        recv_v2(&mut v2_sb).await,
        Some(RelayV2ServerMsg::StandbyReady {
            mailbox_id: mb.mailbox_id_b64url(),
            epoch: mb.epoch,
        })
    );

    let (mut v2_dial, _) = connect_async(&nodes[2].ws_v2_url())
        .await
        .expect("connect v2 dial");
    let Some(RelayV2ServerMsg::Challenge { nonce, host, .. }) = recv_v2(&mut v2_dial).await else {
        panic!("expected v2 dial challenge");
    };
    let d_n = b64url_decode_array::<32>(&nonce).unwrap();
    let v2_cid = [0x44; 16];
    let tok = sign_v2_relay_dial(&mb, &host, &d_n, &v2_cid).unwrap();
    let v2_init = b64url_encode(b"v2-0rtt-init");
    send_v2(
        &mut v2_dial,
        &RelayV2ClientMsg::Dial {
            target_mailbox_id: mb.mailbox_id_b64url(),
            epoch: mb.epoch,
            conn_id: b64url_encode(&v2_cid),
            dial_token: b64url_encode(&tok),
            auth: None,
            init_frame: Some(v2_init.clone()),
        },
    )
    .await;
    assert!(matches!(
        recv_v2(&mut v2_sb).await,
        Some(RelayV2ServerMsg::Incoming { init_frame: Some(ref f), .. }) if f == &v2_init
    ));
    assert_eq!(
        recv_v2(&mut v2_dial).await,
        Some(RelayV2ServerMsg::Ready {
            conn_id: b64url_encode(&v2_cid),
        })
    );
    assert_bridged(&mut v2_dial, &mut v2_sb, b"v2-cross-node-sb-a").await;
    assert_bridged(&mut v2_sb, &mut v2_dial, b"v2-cross-node-sb-b").await;

    // Classic v2 across N1 (reg), N3 (dial), N2 (accept).
    let (mut v2_dial2, _) = connect_async(&nodes[2].ws_v2_url()).await.unwrap();
    let Some(RelayV2ServerMsg::Challenge { nonce, host, .. }) = recv_v2(&mut v2_dial2).await else {
        panic!("v2 dial2 challenge");
    };
    let d2_n = b64url_decode_array::<32>(&nonce).unwrap();
    let v2_cid2 = [0x45; 16];
    let tok2 = sign_v2_relay_dial(&mb, &host, &d2_n, &v2_cid2).unwrap();
    send_v2(
        &mut v2_dial2,
        &RelayV2ClientMsg::Dial {
            target_mailbox_id: mb.mailbox_id_b64url(),
            epoch: mb.epoch,
            conn_id: b64url_encode(&v2_cid2),
            dial_token: b64url_encode(&tok2),
            auth: None,
            init_frame: None,
        },
    )
    .await;
    assert!(matches!(
        recv_v2(&mut v2_ctl).await,
        Some(RelayV2ServerMsg::Incoming { .. })
    ));

    let (mut v2_acc2, _) = connect_async(&nodes[1].ws_v2_url()).await.unwrap();
    let Some(RelayV2ServerMsg::Challenge { nonce, host, .. }) = recv_v2(&mut v2_acc2).await else {
        panic!("v2 acc2 challenge");
    };
    let a2_n = b64url_decode_array::<32>(&nonce).unwrap();
    let a2_sig = sign_v2_relay_accept(&mb, &host, &a2_n, &v2_cid2).unwrap();
    send_v2(
        &mut v2_acc2,
        &RelayV2ClientMsg::Accept {
            mailbox_id: mb.mailbox_id_b64url(),
            epoch: mb.epoch,
            conn_id: b64url_encode(&v2_cid2),
            sig: b64url_encode(&a2_sig),
            auth: None,
        },
    )
    .await;
    assert_eq!(
        recv_v2(&mut v2_acc2).await,
        Some(RelayV2ServerMsg::Ready {
            conn_id: b64url_encode(&v2_cid2),
        })
    );
    assert_eq!(
        recv_v2(&mut v2_dial2).await,
        Some(RelayV2ServerMsg::Ready {
            conn_id: b64url_encode(&v2_cid2),
        })
    );
    assert_bridged(&mut v2_dial2, &mut v2_acc2, b"v2-classic-cross-a").await;
    assert_bridged(&mut v2_acc2, &mut v2_dial2, b"v2-classic-cross-b").await;

    for h in nodes {
        h.stop().await.expect("stop");
    }
}

#[tokio::test]
async fn cross_node_replaced_displacement_emits_replaced() {
    let nodes = spawn_three_node_cluster(|_, _| {}).await;
    let refs: Vec<&RelayHandle> = nodes.iter().collect();
    wait_for_quorum(&refs).await;

    let sk = SigningKey::from_bytes(&[0x51; 32]);
    let (mut old_ctl, reply1) = register_v1(&nodes[0].ws_url(), &sk, None, None).await;
    assert!(matches!(reply1, Some(RelayServerMsg::Registered { .. })));

    let (_new_ctl, reply2) = register_v1(&nodes[2].ws_url(), &sk, None, None).await;
    assert!(matches!(reply2, Some(RelayServerMsg::Registered { .. })));

    assert_eq!(
        recv_v1(&mut old_ctl).await,
        Some(RelayServerMsg::Error {
            code: "replaced".to_owned(),
        })
    );
    assert_closes(&mut old_ctl, "displaced control socket").await;

    for h in nodes {
        h.stop().await.expect("stop");
    }
}

#[tokio::test]
async fn cross_node_hijack_defense_and_eager_conn_id_deletion() {
    let nodes = spawn_three_node_cluster(|_, _| {}).await;
    let refs: Vec<&RelayHandle> = nodes.iter().collect();
    wait_for_quorum(&refs).await;

    let key_a = SigningKey::from_bytes(&[0x61; 32]);
    let key_attacker = SigningKey::from_bytes(&[0x62; 32]);
    let pub_a = b64url_encode(&key_a.verifying_key().to_bytes());

    let (mut ctl, r) = register_v1(&nodes[1].ws_url(), &key_a, None, None).await;
    assert!(matches!(r, Some(RelayServerMsg::Registered { .. })));

    // Pending dial on N1 for key_a; attacker attempts accept on N3 -> "unauthorized".
    let cid = [0x63; 16];
    let mut dialer = dial_v1(&nodes[0].ws_url(), &pub_a, cid, None, None).await;
    assert!(matches!(
        recv_v1(&mut ctl).await,
        Some(RelayServerMsg::Incoming { .. })
    ));

    let mut attacker_ws = accept_v1(&nodes[2].ws_url(), &key_attacker, cid, None).await;
    assert_eq!(
        recv_v1(&mut attacker_ws).await,
        Some(RelayServerMsg::Error {
            code: "unauthorized".to_owned(),
        })
    );

    // Pending dial was NOT disturbed; legitimate key_a accepts on N2 and bridges.
    let mut legit_acc = accept_v1(&nodes[1].ws_url(), &key_a, cid, None).await;
    assert_eq!(
        recv_v1(&mut legit_acc).await,
        Some(RelayServerMsg::Ready {
            conn_id: b64url_encode(&cid),
        })
    );
    assert_eq!(
        recv_v1(&mut dialer).await,
        Some(RelayServerMsg::Ready {
            conn_id: b64url_encode(&cid),
        })
    );
    assert_bridged(&mut dialer, &mut legit_acc, b"after-hijack-defended").await;

    // Post-withdrawal accept must return "invalid_request" (eager Owner(conn_id) deletion).
    let cid_withdrawn = [0x64; 16];
    let dialer_w = dial_v1(&nodes[0].ws_url(), &pub_a, cid_withdrawn, None, None).await;
    assert!(matches!(
        recv_v1(&mut ctl).await,
        Some(RelayServerMsg::Incoming { .. })
    ));
    drop(dialer_w);

    let deadline = Instant::now() + BOUND;
    let mut got_invalid = false;
    while Instant::now() < deadline {
        let mut probe = accept_v1(&nodes[2].ws_url(), &key_attacker, cid_withdrawn, None).await;
        if let Some(RelayServerMsg::Error { code }) = recv_v1(&mut probe).await
            && code == "invalid_request"
        {
            got_invalid = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        got_invalid,
        "withdrawn conn_id must be eagerly deleted and answer invalid_request"
    );

    for h in nodes {
        h.stop().await.expect("stop");
    }
}

#[tokio::test]
async fn cross_node_option_1a_auth_scope_all_zero_presence_leak() {
    let secret = b"cluster-shared-hmac-secret".to_vec();
    let secret_c = secret.clone();
    let nodes = spawn_three_node_cluster(move |_, cfg| {
        cfg.auth_secret = Some(Zeroizing::new(secret_c.clone()));
        cfg.auth_scope = RelayAuthScope::All;
    })
    .await;
    let refs: Vec<&RelayHandle> = nodes.iter().collect();
    wait_for_quorum(&refs).await;

    let online_key = SigningKey::from_bytes(&[0x71; 32]);
    let offline_key = SigningKey::from_bytes(&[0x72; 32]);
    let online_pub = online_key.verifying_key().to_bytes();
    let online_pub_b64 = b64url_encode(&online_pub);
    let offline_pub_b64 = b64url_encode(&offline_key.verifying_key().to_bytes());

    // Register online_key on N1 with valid HMAC proof.
    let (mut reg_ws, _) = connect_async(&nodes[0].ws_url()).await.unwrap();
    let Some(RelayServerMsg::Challenge { nonce, host, .. }) = recv_v1(&mut reg_ws).await else {
        panic!("challenge");
    };
    let n_bytes = b64url_decode_array::<32>(&nonce).unwrap();
    let mac = compute_relay_auth_hmac_b64(&secret, "register", &host, &n_bytes, &online_pub)
        .expect("hmac");
    let (pub_key, sig) = sign_relay_register(&online_key, &host, &n_bytes);
    send_v1(
        &mut reg_ws,
        &RelayClientMsg::Register {
            pub_key,
            sig,
            auth: Some(RelayAuthProof::Hmac { mac }),
            fast_open: None,
        },
    )
    .await;
    assert!(matches!(
        recv_v1(&mut reg_ws).await,
        Some(RelayServerMsg::Registered { .. })
    ));

    // Unauthenticated dials from N3 to BOTH online and offline targets must return "unauthorized".
    for target in [&online_pub_b64, &offline_pub_b64] {
        let mut d = dial_v1(&nodes[2].ws_url(), target, [0x73; 16], None, None).await;
        assert_eq!(
            recv_v1(&mut d).await,
            Some(RelayServerMsg::Error {
                code: "unauthorized".to_owned(),
            })
        );
    }

    for h in nodes {
        h.stop().await.expect("stop");
    }
}

#[tokio::test]
async fn cross_node_delegated_meeting_quotas_backup_failover_and_byte_cap() {
    let issuer = find_key_owned_by(HrwDomain::IssuerV1, "node-2");
    let issuer_pub = issuer.verifying_key().to_bytes();
    let clock = Arc::new(AtomicU64::new(TEST_NOW));

    let nodes = spawn_three_node_cluster(|_, cfg| {
        let c = Arc::clone(&clock);
        cfg.allowed_mailboxes = vec![issuer_pub];
        cfg.auth_scope = RelayAuthScope::RegisterOnly;
        cfg.meeting = Some(MeetingTicketConfig {
            issuer_live_quota: 2,
            issuer_window_admits: 3,
            ..MeetingTicketConfig::default()
        });
        cfg.clock = Some(Arc::new(move || c.load(Ordering::Acquire)));
    })
    .await;
    let refs: Vec<&RelayHandle> = nodes.iter().collect();
    wait_for_quorum(&refs).await;

    let mhost = MeetingRelayHost::new("localhost").unwrap();
    let make_proof = |target: &SigningKey| {
        let t = mint_meeting_ticket(
            &issuer,
            &mhost,
            &target.verifying_key().to_bytes(),
            TEST_NOW - 60,
            TEST_NOW + 600,
        )
        .unwrap();
        Some(RelayAuthProof::Ticket { ticket: t })
    };

    let (k1, k2, k3, k4) = (
        SigningKey::from_bytes(&[0x81; 32]),
        SigningKey::from_bytes(&[0x82; 32]),
        SigningKey::from_bytes(&[0x83; 32]),
        SigningKey::from_bytes(&[0x84; 32]),
    );

    // Admit k1 on N1 and k2 on N3 -> fills issuer_live_quota = 2 across cluster.
    let (mut c1, r1) = register_v1(&nodes[0].ws_url(), &k1, make_proof(&k1), None).await;
    assert!(matches!(r1, Some(RelayServerMsg::Registered { .. })));
    let (c2, r2) = register_v1(&nodes[2].ws_url(), &k2, make_proof(&k2), None).await;
    assert!(matches!(r2, Some(RelayServerMsg::Registered { .. })));

    // 3rd live registration on N2 hits issuer_live_quota = 2.
    let (_c3_fail, r3_fail) = register_v1(&nodes[1].ws_url(), &k3, make_proof(&k3), None).await;
    assert_eq!(
        r3_fail,
        Some(RelayServerMsg::Error {
            code: "rate_limited".to_owned(),
        })
    );

    // Close k2 so live drops to 1 (window remains 2), then stop Owner(issuer) = N2!
    drop(c2);
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut nodes_iter = nodes.into_iter();
    let n1 = nodes_iter.next().unwrap();
    let n2 = nodes_iter.next().unwrap();
    let n3 = nodes_iter.next().unwrap();
    n2.stop().await.expect("stop Owner(issuer) N2");
    wait_for_exact_members(&[&n1, &n3], 2).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(n1.cluster_has_quorum());
    assert!(n3.cluster_has_quorum());

    // k3 succeeds on N1 (admits window reaches 3, using Backup(issuer) replicated state).
    let (c3, r3) = register_v1(&n1.ws_url(), &k3, make_proof(&k3), None).await;
    assert!(matches!(r3, Some(RelayServerMsg::Registered { .. })));
    drop(c3);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // k4 on N3 MUST still hit issuer_window_admits = 3 even though Owner(issuer) N2 stopped!
    let (_c4_fail, r4_fail) = register_v1(&n3.ws_url(), &k4, make_proof(&k4), None).await;
    assert_eq!(
        r4_fail,
        Some(RelayServerMsg::Error {
            code: "rate_limited".to_owned(),
        })
    );

    // Cross-node 262,144 B bidirectional stream cut: dial k1 on N3, accept on N1.
    let cid = [0x88; 16];
    let mut dialer = dial_v1(
        &n3.ws_url(),
        &b64url_encode(&k1.verifying_key().to_bytes()),
        cid,
        None,
        None,
    )
    .await;
    assert!(matches!(
        recv_v1(&mut c1).await,
        Some(RelayServerMsg::Incoming { .. })
    ));
    let mut acceptor = accept_v1(&n1.ws_url(), &k1, cid, make_proof(&k1)).await;
    assert!(matches!(
        recv_v1(&mut acceptor).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert!(matches!(
        recv_v1(&mut dialer).await,
        Some(RelayServerMsg::Ready { .. })
    ));

    let max_frame = vec![0xAB; 65_521];
    for _ in 0..4 {
        assert_bridged(&mut dialer, &mut acceptor, &max_frame).await;
    }
    assert_bridged(&mut acceptor, &mut dialer, &[0xCD; 60]).await;
    dialer
        .send(Message::Binary(vec![0xEF].into()))
        .await
        .expect("send exceeding byte");
    assert_closes(&mut acceptor, "acceptor at cross-node byte cap").await;
    assert_closes(&mut dialer, "dialer at cross-node byte cap").await;

    n1.stop().await.expect("stop n1");
    n3.stop().await.expect("stop n3");
}

#[tokio::test]
async fn soft_state_self_healing_reconciles_after_owner_stop_without_dropping_listener() {
    let nodes = spawn_three_node_cluster(|_, _| {}).await;
    let refs: Vec<&RelayHandle> = nodes.iter().collect();
    wait_for_quorum(&refs).await;

    let key = find_key_owned_by(HrwDomain::MailboxV1, "node-2");
    let pub_b64 = b64url_encode(&key.verifying_key().to_bytes());

    let mut nodes_iter = nodes.into_iter();
    let n1 = nodes_iter.next().unwrap();
    let n2 = nodes_iter.next().unwrap();
    let n3 = nodes_iter.next().unwrap();

    // Register on N1 while Owner(K) is N2.
    let (mut ctl, reg_reply) = register_v1(&n1.ws_url(), &key, None, None).await;
    assert_eq!(
        reg_reply,
        Some(RelayServerMsg::Registered {
            pub_key: pub_b64.clone()
        })
    );

    // Stop Owner(K) = N2; N1's control socket must stay alive and reconcile to NewOwner(K).
    n2.stop().await.expect("stop Owner(K) N2");
    let heal_deadline = Instant::now() + BOUND;
    let mut healed_dial: Option<(ClientWsStream, [u8; 16])> = None;
    let mut attempt = 0u8;
    while Instant::now() < heal_deadline {
        attempt = attempt.wrapping_add(1);
        let cid = [0x90 + (attempt % 100); 16];
        let expected_cid = b64url_encode(&cid);
        let Some(mut d) = try_dial_v1(&n3.ws_url(), &pub_b64, cid, None, None).await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if let Ok(Some(Ok(Message::Text(txt)))) =
            timeout(Duration::from_millis(250), ctl.next()).await
            && let Ok(RelayServerMsg::Incoming { conn_id, .. }) = serde_json::from_str(&txt)
            && conn_id == expected_cid
        {
            healed_dial = Some((d, cid));
            break;
        }
        let _ = d.close(None).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let (mut dialer, cid) = healed_dial.expect("N3 dial must reach N1 listener after N2 stops");
    let mut acceptor = accept_v1(&n1.ws_url(), &key, cid, None).await;
    assert!(matches!(
        recv_v1(&mut acceptor).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert!(matches!(
        recv_v1(&mut dialer).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert_bridged(&mut dialer, &mut acceptor, b"healed-after-owner-loss").await;
    assert_bridged(&mut acceptor, &mut dialer, b"healed-reply").await;

    n1.stop().await.expect("stop n1");
    n3.stop().await.expect("stop n3");
}

#[tokio::test]
async fn clock_skew_guard_fences_skewed_node_while_coherent_majority_serves() {
    let nodes = spawn_three_node_cluster(|idx, cfg| {
        let secs = if idx == 2 { TEST_NOW + 10 } else { TEST_NOW };
        cfg.clock = Some(Arc::new(move || secs));
    })
    .await;

    // Wait for N1 and N2 to form skew-coherent majority quorum while N3 stays fenced.
    wait_for_quorum(&[&nodes[0], &nodes[1]]).await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(nodes[0].cluster_has_quorum());
    assert!(nodes[1].cluster_has_quorum());
    assert!(
        !nodes[2].cluster_has_quorum(),
        "10s-skewed node must self-fence outside quorum"
    );

    let h1 = raw_healthz(nodes[0].local_addr(), "GET").await;
    assert!(h1.starts_with("HTTP/1.1 200 OK") && h1.ends_with("\r\n\r\nok"));
    let h3 = raw_healthz(nodes[2].local_addr(), "GET").await;
    assert!(
        h3.starts_with("HTTP/1.1 503 Service Unavailable") && h3.ends_with("\r\n\r\ndraining"),
        "fenced skewed node /healthz must return 503 draining, got {h3:?}"
    );

    // Coherent majority (N1 <-> N2) continues serving relays normally.
    let sk = SigningKey::from_bytes(&[0xA5; 32]);
    let pub_b64 = b64url_encode(&sk.verifying_key().to_bytes());
    let (mut ctl, reg_reply) = register_v1(&nodes[0].ws_url(), &sk, None, None).await;
    assert!(matches!(reg_reply, Some(RelayServerMsg::Registered { .. })));

    let cid = [0xA6; 16];
    let mut dialer = dial_v1(&nodes[1].ws_url(), &pub_b64, cid, None, None).await;
    assert!(matches!(
        recv_v1(&mut ctl).await,
        Some(RelayServerMsg::Incoming { .. })
    ));
    let mut acceptor = accept_v1(&nodes[0].ws_url(), &sk, cid, None).await;
    assert!(matches!(
        recv_v1(&mut acceptor).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert!(matches!(
        recv_v1(&mut dialer).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert_bridged(&mut dialer, &mut acceptor, b"majority-serves-skew-fenced").await;

    for h in nodes {
        h.stop().await.expect("stop");
    }
}

#[tokio::test]
async fn graceful_drain_flips_healthz_refuses_upgrades_and_closes_parked_with_1012() {
    let server = RelayServer::bind(RelayConfig::default())
        .await
        .expect("bind relay");
    let handle = server.spawn();
    let url = handle.ws_url();

    let ok_resp = raw_healthz(handle.local_addr(), "GET").await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK") && ok_resp.ends_with("\r\n\r\nok"));

    let sk = SigningKey::from_bytes(&[0xB1; 32]);
    let (mut parked, reg_reply) = register_v1(&url, &sk, None, None).await;
    assert!(matches!(reg_reply, Some(RelayServerMsg::Registered { .. })));

    handle.start_drain();
    assert!(handle.is_draining());

    let drain_get = raw_healthz(handle.local_addr(), "GET").await;
    assert!(
        drain_get.starts_with("HTTP/1.1 503 Service Unavailable")
            && drain_get.ends_with("\r\n\r\ndraining"),
        "expected 503 draining on GET /healthz, got {drain_get:?}"
    );
    let drain_head = raw_healthz(handle.local_addr(), "HEAD").await;
    assert!(
        drain_head.starts_with("HTTP/1.1 503 Service Unavailable")
            && drain_head.ends_with("\r\n\r\n"),
        "expected 503 empty body on HEAD /healthz, got {drain_head:?}"
    );

    // New WebSocket upgrades must be refused with HTTP 503 before upgrade.
    let err = connect_async(&url)
        .await
        .expect_err("upgrade must fail while draining");
    match err {
        WsError::Http(resp) => assert_eq!(resp.status().as_u16(), 503),
        other => panic!("expected HTTP 503 error response, got {other:?}"),
    }

    // Parked listener receives WebSocket 1012 (Service Restart) close frame.
    let close_code = loop {
        let item = timeout(BOUND, parked.next())
            .await
            .expect("parked socket closes within bound");
        match item {
            Some(Ok(Message::Close(Some(frame)))) => break frame.code,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            other => panic!("expected Close(1012), got {other:?}"),
        }
    };
    assert_eq!(close_code, CloseCode::Restart);

    handle.stop().await.expect("stop");
}

#[test]
fn ip_token_limiter_o1_arena_handles_10000_distinct_ips_with_bounded_overflow() {
    let now = Instant::now();
    let max_entries = 256usize;
    let burst = 2u32;
    let mut limiter = IpTokenLimiter::new(max_entries, burst, 1);

    let mut allowed = 0usize;
    for i in 0u32..10_000 {
        let ip = IpAddr::V4(Ipv4Addr::new(
            10,
            ((i >> 16) & 0xff) as u8,
            ((i >> 8) & 0xff) as u8,
            (i & 0xff) as u8,
        ));
        if limiter.allow(ip, now) {
            allowed += 1;
        }
    }
    // 256 initial slots + 2 overflow-bucket evictions = 258 allowed at t=0.
    assert_eq!(allowed, max_entries + burst as usize);

    // After 1s, overflow refills 1 token; inserted IP starts with 0 tokens (no fresh burst).
    let later = now + Duration::from_secs(1);
    let probe = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    assert!(limiter.allow(probe, later));
    assert!(!limiter.allow(probe, later));
}

#[tokio::test]
async fn delegated_stream_used_survives_owner_failover() {
    let issuer = SigningKey::from_bytes(&[0xC1; 32]);
    let issuer_pub = issuer.verifying_key().to_bytes();
    let meeting_key = find_key_owned_by(HrwDomain::MailboxV1, "node-2");
    let meeting_pub_b64 = b64url_encode(&meeting_key.verifying_key().to_bytes());
    let clock = Arc::new(AtomicU64::new(TEST_NOW));

    let nodes = spawn_three_node_cluster(|_, cfg| {
        let c = Arc::clone(&clock);
        cfg.allowed_mailboxes = vec![issuer_pub];
        cfg.auth_scope = RelayAuthScope::RegisterOnly;
        cfg.meeting = Some(MeetingTicketConfig::default());
        cfg.clock = Some(Arc::new(move || c.load(Ordering::Acquire)));
    })
    .await;
    let refs: Vec<&RelayHandle> = nodes.iter().collect();
    wait_for_quorum(&refs).await;

    let mhost = MeetingRelayHost::new("localhost").unwrap();
    let ticket = mint_meeting_ticket(
        &issuer,
        &mhost,
        &meeting_key.verifying_key().to_bytes(),
        TEST_NOW - 60,
        TEST_NOW + 600,
    )
    .unwrap();
    let proof = Some(RelayAuthProof::Ticket { ticket });

    let mut nodes_iter = nodes.into_iter();
    let n1 = nodes_iter.next().unwrap();
    let n2 = nodes_iter.next().unwrap();
    let n3 = nodes_iter.next().unwrap();

    // Register delegated meeting_key on N1 while Owner(K) is N2, then consume its single stream.
    let (mut ctl, r) = register_v1(&n1.ws_url(), &meeting_key, proof.clone(), None).await;
    assert!(matches!(r, Some(RelayServerMsg::Registered { .. })));

    let cid1 = [0xC2; 16];
    let mut dialer1 = dial_v1(&n3.ws_url(), &meeting_pub_b64, cid1, None, None).await;
    assert!(matches!(
        recv_v1(&mut ctl).await,
        Some(RelayServerMsg::Incoming { .. })
    ));
    let mut acc1 = accept_v1(&n1.ws_url(), &meeting_key, cid1, proof).await;
    assert!(matches!(
        recv_v1(&mut acc1).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert!(matches!(
        recv_v1(&mut dialer1).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert_bridged(&mut dialer1, &mut acc1, b"meeting-one-stream").await;
    drop(dialer1);
    drop(acc1);

    // Stop Owner(K) = N2; N1 reconciles its live control socket to NewOwner(K) with stream_used=true.
    n2.stop().await.expect("stop Owner(K) N2");
    wait_for_exact_members(&[&n1, &n3], 2).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(n1.cluster_has_quorum());
    assert!(n3.cluster_has_quorum());

    // A second dial to the same delegated registration must STILL be rejected as "offline".
    let cid2 = [0xC3; 16];
    let mut dialer2 = dial_v1(&n3.ws_url(), &meeting_pub_b64, cid2, None, None).await;
    assert_eq!(
        recv_v1(&mut dialer2).await,
        Some(RelayServerMsg::Error {
            code: "offline".to_owned(),
        })
    );

    drop(ctl);
    n1.stop().await.expect("stop n1");
    n3.stop().await.expect("stop n3");
}

#[tokio::test]
async fn partial_partition_forms_single_winning_clique_and_fences_minority() {
    let _bind_guard = CLUSTER_BIND_LOCK.lock().await;
    let node_ids = ["node-1", "node-2", "node-3"];
    let pki = generate_mesh_pki(&node_ids);
    let mut reserved = reserve_loopback_listeners(3);
    let addrs = [reserved[0].1, reserved[1].1, reserved[2].1];

    // Sever node-2 <-> node-3 symmetrically while node-1 sees both.
    let peers_for = |idx: usize| -> Vec<ClusterPeer> {
        match idx {
            0 => vec![
                ClusterPeer {
                    node_id: "node-2".to_owned(),
                    addr: addrs[1],
                },
                ClusterPeer {
                    node_id: "node-3".to_owned(),
                    addr: addrs[2],
                },
            ],
            1 => vec![ClusterPeer {
                node_id: "node-1".to_owned(),
                addr: addrs[0],
            }],
            _ => vec![ClusterPeer {
                node_id: "node-1".to_owned(),
                addr: addrs[0],
            }],
        }
    };

    let mut handles = Vec::with_capacity(3);
    for (idx, (node_id, tls_mat)) in pki.nodes.into_iter().enumerate() {
        let mut ccfg = ClusterConfig::new(
            node_id,
            addrs[idx],
            peers_for(idx),
            ClusterTlsConfig::InMemory(tls_mat),
        );
        ccfg.heartbeat_interval = Duration::from_millis(80);
        ccfg.dead_timeout = Duration::from_millis(1000);
        let cfg = RelayConfig {
            cluster: Some(ccfg),
            ..RelayConfig::default()
        };
        drop(reserved[idx].0.take());
        handles.push(RelayServer::bind(cfg).await.expect("bind").spawn());
    }
    drop(_bind_guard);

    let deadline = Instant::now() + BOUND;
    while Instant::now() < deadline {
        if handles[0].cluster_has_quorum()
            && handles[1].cluster_has_quorum()
            && !handles[2].cluster_has_quorum()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        handles[0].cluster_has_quorum() && handles[1].cluster_has_quorum(),
        "winning lexicographically smallest clique [node-1, node-2] must hold quorum"
    );
    assert!(
        !handles[2].cluster_has_quorum(),
        "node-3 outside winning clique must self-fence"
    );

    // Cross-node register on node-1 and dial on node-2 must succeed without blackholing on node-3.
    let key = SigningKey::from_bytes(&[0x77; 32]);
    let pub_b64 = b64url_encode(key.verifying_key().as_bytes());
    let (mut reg_ws, reg_reply) = register_v1(&handles[0].ws_url(), &key, None, Some(false)).await;
    assert_eq!(
        reg_reply,
        Some(RelayServerMsg::Registered {
            pub_key: pub_b64.clone(),
        })
    );
    let cid = [0x91; 16];
    let mut dial_ws = dial_v1(&handles[1].ws_url(), &pub_b64, cid, None, None).await;
    assert!(matches!(
        recv_v1(&mut reg_ws).await,
        Some(RelayServerMsg::Incoming { .. })
    ));
    let mut acc_ws = accept_v1(&handles[1].ws_url(), &key, cid, None).await;
    assert!(matches!(
        recv_v1(&mut acc_ws).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert!(matches!(
        recv_v1(&mut dial_ws).await,
        Some(RelayServerMsg::Ready { .. })
    ));
    assert_bridged(&mut dial_ws, &mut acc_ws, b"clique-ok").await;

    for h in handles {
        let _ = h.stop().await;
    }
}

#[tokio::test]
async fn register_binding_unauthorized_beats_local_capacity_exceeded() {
    let issuer = SigningKey::from_bytes(&[0x33; 32]);
    let issuer_pub = issuer.verifying_key().to_bytes();
    let meeting_key = SigningKey::from_bytes(&[0x34; 32]);
    let filler_key = SigningKey::from_bytes(&[0x35; 32]);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let handles = spawn_three_node_cluster(|_, cfg| {
        cfg.allowed_mailboxes = vec![issuer_pub, filler_key.verifying_key().to_bytes()];
        cfg.auth_scope = RelayAuthScope::RegisterOnly;
        cfg.max_mailboxes = 1;
        cfg.meeting = Some(MeetingTicketConfig {
            max_ttl: Duration::from_secs(1200),
            issuer_live_quota: 4,
            issuer_window_admits: 8,
        });
    })
    .await;
    let refs: Vec<&RelayHandle> = handles.iter().collect();
    wait_for_quorum(&refs).await;

    // Register a delegated meeting key on node-1.
    let ticket = mint_meeting_ticket(
        &issuer,
        &MeetingRelayHost::new("localhost").unwrap(),
        &meeting_key.verifying_key().to_bytes(),
        now_unix - 10,
        now_unix + 600,
    )
    .unwrap();
    let (ctl, ctl_reply) = register_v1(
        &handles[0].ws_url(),
        &meeting_key,
        Some(RelayAuthProof::Ticket { ticket }),
        Some(false),
    )
    .await;
    assert!(matches!(ctl_reply, Some(RelayServerMsg::Registered { .. })));
    drop(ctl);

    // Fill node-2's local max_mailboxes=1 slot with filler_key.
    let (filler, filler_reply) =
        register_v1(&handles[1].ws_url(), &filler_key, None, Some(false)).await;
    assert!(matches!(
        filler_reply,
        Some(RelayServerMsg::Registered { .. })
    ));

    // Registering bound meeting_key as non-delegated on full node-2 must return unauthorized,
    // not capacity_exceeded (spec/relay-v1.md Section 2.5.1).
    let (_hijack, hijack_reply) =
        register_v1(&handles[1].ws_url(), &meeting_key, None, Some(false)).await;
    assert_eq!(
        hijack_reply,
        Some(RelayServerMsg::Error {
            code: "unauthorized".to_owned(),
        })
    );

    drop(filler);
    for h in handles {
        let _ = h.stop().await;
    }
}
