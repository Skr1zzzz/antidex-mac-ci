use super::*;
use base64::Engine;
use tokio::io::duplex;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub(crate) fn tls(host: &str) -> (TlsAcceptor, TlsConnector, reqwest::Certificate) {
    let identity = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let cert = identity.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
    let b64 = base64::engine::general_purpose::STANDARD.encode(cert.as_ref());
    let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
    (
        TlsAcceptor::from(Arc::new(config)),
        connector(pem.as_bytes()).unwrap(),
        reqwest::Certificate::from_der(&cert).unwrap(),
    )
}

fn ticket() -> Pass {
    Pass {
        id: "device1".into(),
        pass: "synthetic-ticket".into(),
    }
}

fn target(port: u16) -> Caddy {
    Caddy::new(port, std::process::id(), || true)
}

pub(crate) async fn header(io: &mut (impl AsyncRead + Unpin)) -> String {
    let mut result = Vec::new();
    while !result.ends_with(b"\r\n\r\n") {
        assert!(result.len() < 8192);
        result.push(io.read_u8().await.unwrap());
    }
    String::from_utf8(result).unwrap()
}

async fn accept_connect(listener: &TcpListener) -> TcpStream {
    let (socket, peer) = listener.accept().await.unwrap();
    assert!(peer.ip().is_loopback());
    answer_connect(socket).await
}

async fn answer_connect(mut socket: TcpStream) -> TcpStream {
    assert_eq!(
        header(&mut socket).await,
        format!("CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n")
    );
    socket
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .unwrap();
    socket
}

#[tokio::test]
async fn frames_use_signed_network_lengths_and_reject_bad_input_before_allocating() {
    let mut bytes = vec![];
    send(&mut bytes, None, b'r', &json!({})).await.unwrap();
    assert_eq!(&bytes, b"r\0\0\0\0\0\0\0\x02{}");
    send(&mut bytes, None, b'2', &json!({"msg":"тест"})).await.unwrap();
    let mut input = bytes.as_slice();
    assert_eq!(receive(&mut input, None).await.unwrap(), (b'r', json!({})));
    assert_eq!(receive(&mut input, None).await.unwrap(), (b'2', json!({"msg":"тест"})));
    assert!(input.is_empty());
    for length in [-1, 0, MAX_FRAME as i64 + 1, i64::MAX] {
        let header = [vec![b'o'], length.to_be_bytes().to_vec()].concat();
        assert_eq!(
            receive(&mut header.as_slice(), None).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    let mut out = vec![];
    assert!(send(&mut out, None, b'p', &json!({"x": "a".repeat(MAX_FRAME)}))
        .await
        .is_err());
    assert!(out.is_empty());
    for body in [
        json!({"error":"private error details"}),
        json!({"error":1}),
        json!(false),
    ] {
        let mut bytes = vec![];
        send(&mut bytes, None, b'1', &body).await.unwrap();
        let err = receive(&mut bytes.as_slice(), None).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!err.to_string().contains("private"));
    }
}

#[test]
fn v1_cipher_matches_independent_cfb128_vector_across_frame_boundaries() {
    // OpenSSL AES-128-CFB, PBKDF2-HMAC-SHA1("", "frp", 64), two consecutive frames.
    let iv = std::array::from_fn(|i| i as u8);
    let mut bytes = hex::decode("7200000000000000027b7d3400000000000000027b7d").unwrap();
    let plain = bytes.clone();
    let mut enc = ControlCipher::new(iv);
    for chunk in bytes.chunks_mut(11) {
        enc.apply(chunk, true);
    }
    assert_eq!(hex::encode(&bytes), "8b30610abcb682c55565100804400c67e6314b54130f");
    let mut dec = ControlCipher::new(iv);
    for chunk in bytes.chunks_mut(3) {
        dec.apply(chunk, false);
    }
    assert_eq!(bytes, plain);
}

#[tokio::test]
async fn relay_refusal_or_invalid_certificate_stops_before_login() {
    assert!(connector(b"not a CA").is_err());
    let pinned = connector(CA).unwrap();
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = relay.local_addr().unwrap().port();
    timeout(Duration::from_secs(5), async {
        let refuse = async {
            let (mut s, _) = relay.accept().await.unwrap();
            let _ = header(&mut s).await;
            s.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await.unwrap();
            assert_eq!(s.read_u8().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        };
        let (result, ()) = tokio::join!(connect(port, &pinned), refuse);
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused));
        for wrong_name in [true, false] {
            let (acceptor, client, _) = tls(if wrong_name { "other.test" } else { HOST });
            let config = if wrong_name { &client } else { &pinned };
            let server = async { acceptor.accept(accept_connect(&relay).await).await };
            let (result, accepted) = tokio::join!(connect(port, config), server);
            assert!(result.is_err() && accepted.is_err());
        }
    })
    .await
    .unwrap();
}

// The fixture reads and writes raw yamux headers. It does not call the production
// multiplexer or FRP frame codec, so a shared byte-order or framing bug fails here.
struct Peer<S> {
    io: S,
    pending: Vec<u8>,
    enc: ControlCipher,
    dec: Option<ControlCipher>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Peer<S> {
    fn new(io: S) -> Self {
        Self {
            io,
            pending: vec![],
            enc: ControlCipher::new([42; 16]),
            dec: None,
        }
    }

    async fn packet(&mut self, kind: u8, flags: u16, id: u32, len: u32, bytes: &[u8]) {
        self.io.write_all(&[0, kind]).await.unwrap();
        self.io.write_u16(flags).await.unwrap();
        self.io.write_u32(id).await.unwrap();
        self.io.write_u32(len).await.unwrap();
        self.io.write_all(bytes).await.unwrap();
        self.io.flush().await.unwrap();
    }

    async fn data(&mut self, id: u32, bytes: &[u8]) {
        self.packet(0, 0, id, bytes.len() as u32, bytes).await;
    }

    async fn next_header(&mut self) -> (u8, u16, u32, u32) {
        assert_eq!(self.io.read_u8().await.unwrap(), 0);
        (
            self.io.read_u8().await.unwrap(),
            self.io.read_u16().await.unwrap(),
            self.io.read_u32().await.unwrap(),
            self.io.read_u32().await.unwrap(),
        )
    }

    async fn accept_stream(&mut self, id: u32) {
        assert_eq!(self.next_header().await, (1, 1, id, 0));
        self.packet(1, 2, id, 0, &[]).await;
    }

    async fn bytes(&mut self, id: u32, count: usize) -> Vec<u8> {
        while self.pending.len() < count {
            let (kind, flags, stream, len) = self.next_header().await;
            assert_eq!((kind, flags, stream), (0, 0, id));
            assert!(len <= 262144);
            let mut chunk = vec![0; len as usize];
            self.io.read_exact(&mut chunk).await.unwrap();
            self.pending.extend(chunk);
        }
        self.pending.drain(..count).collect()
    }

    async fn message(&mut self, id: u32, expected: u8) -> Value {
        let mut header = self.bytes(id, 9).await;
        if id == 1 {
            if let Some(dec) = &mut self.dec {
                dec.apply(&mut header, false);
            }
        }
        assert_eq!(header[0], expected);
        let len = i64::from_be_bytes(header[1..].try_into().unwrap());
        assert!((1..=1048576).contains(&len));
        let mut body = self.bytes(id, len as usize).await;
        if id == 1 {
            if let Some(dec) = &mut self.dec {
                dec.apply(&mut body, false);
            }
        }
        serde_json::from_slice(&body).unwrap()
    }

    fn encrypted(&mut self, kind: u8, body: Value) -> Vec<u8> {
        let mut frame = frame(kind, body);
        self.enc.apply(&mut frame, true);
        frame
    }

    async fn control_msg(&mut self, kind: u8, body: Value) {
        let bytes = self.encrypted(kind, body);
        self.data(1, &bytes).await;
    }

    async fn login(&mut self) {
        self.login_as("device1", "synthetic-ticket").await;
    }

    async fn login_as(&mut self, id: &str, pass: &str) {
        self.accept_stream(1).await;
        let msg = self.message(1, b'o').await;
        assert_eq!(msg["version"], "0.72.0");
        assert_eq!(msg["user"], id);
        assert_eq!(msg["metas"]["token"], pass);
        assert_eq!(msg["pool_count"], 1);
        assert_eq!(
            msg["privilege_key"],
            hex::encode(Md5::digest(msg["timestamp"].to_string()))
        );
        self.data(1, &frame(b'1', json!({"run_id":"run-test"}))).await;
        let iv = self.bytes(1, 16).await;
        self.dec = Some(ControlCipher::new(iv.try_into().unwrap()));
        assert_eq!(
            self.message(1, b'p').await,
            json!({
                "proxy_name":format!("{id}.phone"), "proxy_type":"https", "use_encryption":false,
                "use_compression":false, "custom_domains":[format!("{id}.phone.vamosvpnn.ru")]
            })
        );
        self.data(1, &[42; 16]).await;
    }

    async fn register(&mut self) {
        self.control_msg(b'2', json!({"proxy_name":"device1.phone","error":""})).await;
    }

    async fn request_work(&mut self, id: u32) {
        self.control_msg(b'r', json!({})).await;
        self.accept_stream(id).await;
        let msg = self.message(id, b'w').await;
        assert_eq!(msg["run_id"], "run-test");
        assert!(msg["timestamp"].is_u64());
        assert_eq!(msg["privilege_key"], "");
    }
}

fn frame(kind: u8, body: Value) -> Vec<u8> {
    let json = serde_json::to_vec(&body).unwrap();
    [vec![kind], (json.len() as i64).to_be_bytes().to_vec(), json].concat()
}

// Keep the other end of the registered tunnel alive during phone status checks.
pub(crate) async fn registered_tunnel() -> (Tunnel, impl AsyncRead) {
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (acceptor, client, _) = tls(HOST);
    let tunnel = Tunnel::spawn(
        relay.local_addr().unwrap().port(), target(0), ticket(), client, CancellationToken::new(),
        || async { Err("offline".into()) },
    );
    let mut peer = Peer::new(acceptor.accept(accept_connect(&relay).await).await.unwrap());
    peer.login().await;
    peer.register().await;
    peer.control_msg(b'h', json!({})).await;
    peer.message(1, b'4').await;
    assert!(tunnel.is_connected());
    (tunnel, peer.io)
}

#[tokio::test]
async fn relay_tls_yamux_to_caddy_and_cancel_closes_both_sockets() {
    timeout(Duration::from_secs(10), async {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let caddy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (acceptor, client, _) = tls(HOST);
        let tunnel = Tunnel::spawn(
            relay.local_addr().unwrap().port(),
            target(caddy.local_addr().unwrap().port()),
            ticket(),
            client,
            CancellationToken::new(),
            || async { Ok(ticket()) },
        );
        let proxy = async {
            let mut socket = accept_connect(&relay).await;
            let mut server = TcpStream::connect(upstream.local_addr().unwrap()).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut socket, &mut server).await;
        };
        let server = async {
            let (raw, _) = upstream.accept().await.unwrap();
            let socket = acceptor.accept(raw).await.unwrap();
            assert_eq!(socket.get_ref().1.server_name(), Some(HOST));
            let mut peer = Peer::new(socket);
            peer.login().await;
            assert!(!tunnel.is_connected());
            peer.register().await;
            peer.request_work(3).await;
            assert!(tunnel.is_connected());
            peer.packet(2, 1, 0, 77, &[]).await;
            assert_eq!(peer.next_header().await, (2, 2, 0, 77));
            // The first user bytes can follow StartWorkConn in the same packet.
            let mut start = frame(b's', json!({"proxy_name":"device1.phone","dst_port":1}));
            start.extend_from_slice(b"from phone");
            peer.data(3, &start).await;
            let (mut echo, addr) = caddy.accept().await.unwrap();
            assert!(addr.ip().is_loopback());
            let mut received = [0; 10];
            echo.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"from phone");
            echo.write_all(&received).await.unwrap();
            assert_eq!(&peer.bytes(3, 10).await, b"from phone");
            echo.write_all(b"push").await.unwrap();
            assert_eq!(&peer.bytes(3, 4).await, b"push");
            // An unrecognized route is reset without dialing anything. It must
            // not take down the active stream or the control connection.
            peer.request_work(5).await;
            peer.data(5, &frame(b's', json!({"proxy_name":"device2.phone"}))).await;
            assert_eq!(peer.next_header().await, (1, 8, 5, 0));
            assert!(tunnel.is_connected());
            // A third stream waits in the pool during cancellation.
            peer.request_work(7).await;
            let state = tunnel.connected.clone();
            tunnel.shutdown().await;
            assert_eq!(state.load(Ordering::Acquire), 0);
            assert!(matches!(echo.read(&mut received).await, Ok(0) | Err(_)));
            assert!(matches!(peer.io.read(&mut received).await, Ok(0) | Err(_)));
        };
        tokio::join!(proxy, server);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn yamux_respects_both_windows_and_distinguishes_fin_from_reset() {
    const HALF: usize = 128 * 1024;
    let (client, server) = duplex(4096);
    let (mux, driver) = yamux::client(client);
    let send = vec![0x31; HALF * 2 + 23];
    let app = async {
        let mut first = mux.open().unwrap();
        first.write_all(&send).await.unwrap();
        let mut body = Vec::new();
        first.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, vec![0x7f; HALF * 3]);
        first.write_all(b"bye").await.unwrap();
        first.shutdown().await.unwrap();
        drop(first);
        let mut second = mux.open().unwrap();
        assert_eq!(
            second.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    };
    let server = async {
        let mut peer = Peer::new(server);
        peer.accept_stream(1).await;
        assert_eq!(peer.bytes(1, HALF * 2).await, &send[..HALF * 2]);
        // The extra 23 bytes must wait for more send credit.
        assert!(timeout(Duration::from_millis(25), peer.next_header()).await.is_err());
        peer.packet(1, 0, 1, 26, &[]).await;
        assert_eq!(peer.bytes(1, 23).await, &send[HALF * 2..]);
        for _ in 0..3 {
            peer.data(1, &vec![0x7f; HALF]).await;
            assert_eq!(peer.next_header().await, (1, 0, 1, HALF as u32));
        }
        peer.packet(1, 4, 1, 0, &[]).await;
        assert_eq!(peer.bytes(1, 3).await, b"bye");
        assert_eq!(peer.next_header().await, (1, 4, 1, 0));
        peer.accept_stream(3).await;
        peer.packet(1, 8, 3, 0, &[]).await;
        peer
    };
    timeout(Duration::from_secs(5), async {
        tokio::select! {
            result = driver => panic!("driver ended early: {result:?}"),
            _ = async { tokio::join!(app, server) } => {}
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn pooled_work_before_registration_fragmented_pong_and_timeout() {
    let (client, server) = duplex(8192);
    let state = AtomicU64::new(0);
    let (mux, driver) = yamux::client(client);
    let token = ticket();
    let caddy = target(0);
    let run = async {
        let mut registered = false;
        tokio::select! {
            result = driver => result,
            result = control(&mux, &token, &caddy, &state, &mut registered) => result,
        }
    };
    let server = async {
        let mut peer = Peer::new(server);
        peer.login().await;
        peer.request_work(3).await;
        assert_eq!(state.load(Ordering::Acquire), 0);
        peer.register().await;
        peer.control_msg(b'h', json!({})).await;
        peer.message(1, b'4').await;
        assert_ne!(state.load(Ordering::Acquire), 0);
        let pong = peer.encrypted(b'4', json!({}));
        peer.data(1, &pong[..4]).await;
        assert!(peer.message(1, b'h').await["timestamp"].is_u64());
        peer.data(1, &pong[4..]).await;
        // A second incoming ping proves the partially read frame was preserved.
        peer.control_msg(b'h', json!({})).await;
        peer.message(1, b'4').await;
        let start = Instant::now();
        peer.message(1, b'h').await;
        peer.message(1, b'h').await;
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(start.elapsed() >= PONG_TIMEOUT);
        peer // Keep the socket open until the client's timer, independently of polling order.
    };
    let (result, _peer) = tokio::join!(run, server);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn two_accounts_register_independent_names_and_caddy_exit_stops_only_its_tunnel() {
    use std::sync::atomic::AtomicBool;
    timeout(Duration::from_secs(8), async {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        let (acceptor, client, _) = tls(HOST);
        let alive = Arc::new(AtomicBool::new(true));
        let probe = alive.clone();
        let first = Tunnel::spawn(
            port, Caddy::new(0, std::process::id(), move || probe.load(Ordering::Acquire)),
            ticket(), client.clone(), CancellationToken::new(), || async { Ok(ticket()) },
        );
        let mut a = Peer::new(acceptor.accept(accept_connect(&relay).await).await.unwrap());
        a.login().await;
        a.register().await;
        a.request_work(3).await;
        let logout = CancellationToken::new();
        let second = Tunnel::spawn(
            port, target(0), Pass { id: "device2".into(), pass: "second-ticket".into() },
            client, logout.child_token(), || async { Err("offline".into()) },
        );
        let mut b = Peer::new(acceptor.accept(accept_connect(&relay).await).await.unwrap());
        b.login_as("device2", "second-ticket").await;
        b.control_msg(b'2', json!({"proxy_name":"device2.phone"})).await;
        b.request_work(3).await;
        assert!(first.is_connected() && second.is_connected());
        // No UI status poll and no incoming work during the crash.
        alive.store(false, Ordering::Release);
        let mut buf = [0; 1];
        assert!(matches!(a.io.read(&mut buf).await, Ok(0) | Err(_)));
        assert!(first.stopped());
        b.control_msg(b'h', json!({})).await;
        b.message(1, b'4').await;
        assert!(second.is_connected());
        logout.cancel();
        assert!(matches!(b.io.read(&mut buf).await, Ok(0) | Err(_)));
        assert!(second.stopped());
        tokio::join!(first.shutdown(), second.shutdown());
    }).await.unwrap();
}

#[tokio::test]
#[cfg(windows)]
async fn backend_survives_aborted_accept_but_rejects_a_replacement_owner() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let caddy = target(0);
        let mut errors = [io::ErrorKind::ConnectionReset, io::ErrorKind::ConnectionAborted].into_iter();
        let accept = || {
            let error = errors.next();
            let listener = &listener;
            async move {
                if let Some(kind) = error { return Err(kind.into()); }
                listener.accept().await
            }
        };
        let exchange = async {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let (mut server, _) = backend.accept().await.unwrap();
            let mut buf = [0; 4];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            server.write_all(b"pong").await.unwrap();
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
            assert!(!caddy.dead.is_cancelled());

            // A trusted executable with a different PID must still fail closed.
            caddy.owner.store(u32::MAX, Ordering::Release);
            let mut other = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            other.write_all(b"deny").await.unwrap();
            let (mut refused, _) = backend.accept().await.unwrap();
            caddy.watch().await;
            assert!(matches!(refused.read(&mut buf).await, Ok(0) | Err(_)));
        };
        tokio::select! {
            _ = caddy.serve_backend_with(accept, port, |pid| pid == std::process::id()) => panic!("backend stopped on accept"),
            _ = exchange => {}
        }
    }).await.unwrap();
}

#[tokio::test]
async fn work_refuses_a_dead_child_before_dialing_or_a_foreign_peer_before_writing() {
    let reused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = reused.local_addr().unwrap().port();
    let dead = Caddy::new(port, std::process::id(), || false);
    assert!(dead.connect().await.is_err());
    assert!(dead.dead.is_cancelled());
    assert!(timeout(Duration::from_millis(50), reused.accept()).await.is_err());
    #[cfg(windows)]
    timeout(Duration::from_secs(3), async {
        let foreign = Caddy::new(port, u32::MAX, || true);
        let (result, socket) = tokio::join!(foreign.connect(), reused.accept());
        assert!(result.is_err() && foreign.dead.is_cancelled());
        let mut buf = [0; 1];
        assert!(matches!(socket.unwrap().0.read(&mut buf).await, Ok(0) | Err(_)));
    }).await.unwrap();
}

#[tokio::test]
async fn excess_work_is_ignored_and_a_released_slot_can_be_reused() {
    let (client, server) = duplex(8192);
    let (mux, driver) = yamux::client(client);
    let state = AtomicU64::new(0);
    let token = ticket();
    let caddy = target(0);
    let server = async {
        let mut peer = Peer::new(server);
        peer.login().await;
        peer.register().await;
        for i in 0..64 {
            peer.request_work(3 + 2 * i).await;
        }
        peer.control_msg(b'r', json!({})).await;
        peer.control_msg(b'h', json!({})).await;
        peer.message(1, b'4').await;
        assert_ne!(state.load(Ordering::Acquire), 0);
        peer.packet(1, 8, 3, 0, &[]).await;
        peer.request_work(131).await;
        assert_ne!(state.load(Ordering::Acquire), 0);
    };
    timeout(Duration::from_secs(5), async {
        let mut registered = false;
        tokio::select! {
            result = driver => panic!("driver ended early: {result:?}"),
            result = control(&mux, &token, &caddy, &state, &mut registered) => panic!("control ended early: {result:?}"),
            _ = server => {}
        }
    }).await.unwrap();
}

#[tokio::test]
async fn normal_go_away_drains_live_work_and_closes_the_idle_pool() {
    timeout(Duration::from_secs(8), async {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let caddy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (acceptor, client, _) = tls(HOST);
        let tunnel = Tunnel::spawn(
            relay.local_addr().unwrap().port(), target(caddy.local_addr().unwrap().port()),
            ticket(), client, CancellationToken::new(), || async { Err("offline".into()) },
        );
        let mut peer = Peer::new(acceptor.accept(accept_connect(&relay).await).await.unwrap());
        peer.login().await;
        peer.register().await;
        peer.request_work(3).await;
        peer.data(3, &frame(b's', json!({"proxy_name":"device1.phone"}))).await;
        let (mut live, _) = caddy.accept().await.unwrap();
        live.write_all(b"ready").await.unwrap();
        assert_eq!(peer.bytes(3, 5).await, b"ready");
        peer.request_work(5).await;
        peer.packet(3, 0, 0, 0, &[]).await;
        assert_eq!(peer.next_header().await, (1, 8, 5, 0));
        assert!(!tunnel.is_connected());
        peer.control_msg(b'r', json!({})).await;
        peer.data(3, b"still live").await;
        let mut buf = [0; 10];
        live.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"still live");
        live.write_all(b"final").await.unwrap();
        assert_eq!(peer.bytes(3, 5).await, b"final");
        peer.packet(1, 4, 3, 0, &[]).await;
        live.shutdown().await.unwrap();
        assert_eq!(peer.next_header().await, (1, 4, 3, 0));
        assert_eq!(peer.next_header().await, (1, 8, 1, 0));
        assert!(matches!(peer.io.read(&mut buf).await, Ok(0) | Err(_)));
        tunnel.shutdown().await;
    }).await.unwrap();
}

#[tokio::test]
async fn failed_renewal_never_replays_a_pass_or_accepts_a_different_account() {
    timeout(Duration::from_secs(10), async {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (acceptor, client, _) = tls(HOST);
        let attempts = Arc::new(AtomicU64::new(0));
        let renewals = attempts.clone();
        let tunnel = Tunnel::spawn(
            relay.local_addr().unwrap().port(), target(0), ticket(), client, CancellationToken::new(),
            move || {
                let attempt = renewals.fetch_add(1, Ordering::Relaxed);
                async move {
                    if attempt == 0 {
                        Err("offline".into())
                    } else {
                        Ok(Pass { id: "device2".into(), pass: "other-ticket".into() })
                    }
                }
            },
        );
        let mut peer = Peer::new(acceptor.accept(accept_connect(&relay).await).await.unwrap());
        peer.login().await;
        peer.register().await;
        peer.request_work(3).await;
        assert!(tunnel.is_connected());
        drop(peer);
        while tunnel.is_connected() {
            tokio::task::yield_now().await;
        }
        // Only backoff timers remain. Neither renewal should dial the relay.
        tokio::time::pause();
        tokio::select! {
            biased;
            _ = relay.accept() => panic!("reused an old pass or switched accounts"),
            _ = tunnel.cancel.cancelled() => {}
        }
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        tunnel.shutdown().await;
    }).await.unwrap();
}

#[tokio::test]
async fn only_registration_resets_backoff_even_after_repeated_go_away() {
    timeout(Duration::from_secs(30), async {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (acceptor, client, _) = tls(HOST);
        let tunnel = Tunnel::spawn(
            relay.local_addr().unwrap().port(), target(0), ticket(), client, CancellationToken::new(),
            || async {
                // Fast-forward only the backoff, never real TCP or TLS I/O.
                tokio::time::resume();
                Ok(ticket())
            },
        );
        let (mut socket, _) = relay.accept().await.unwrap();
        for (register, expected) in [(false, RETRY), (false, RETRY * 2), (true, RETRY), (true, RETRY), (true, RETRY)] {
            let mut peer = Peer::new(acceptor.accept(answer_connect(socket).await).await.unwrap());
            peer.login().await;
            if register {
                peer.register().await;
                peer.control_msg(b'h', json!({})).await;
                peer.message(1, b'4').await;
                assert!(tunnel.is_connected());
                peer.packet(3, 0, 0, 0, &[]).await;
                assert_eq!(peer.next_header().await, (1, 8, 1, 0));
            } else {
                peer.control_msg(b'2', json!({"error":"rejected","proxy_name":"device1.phone"})).await;
            }
            assert!(matches!(peer.io.read(&mut [0; 1]).await, Ok(0) | Err(_)));
            assert!(!tunnel.is_connected());
            tokio::time::pause();
            let end = Instant::now();
            (socket, _) = relay.accept().await.unwrap();
            let delay = end.elapsed();
            assert!(delay.abs_diff(expected) < Duration::from_millis(500), "expected {expected:?}, got {delay:?}");
        }
        tunnel.shutdown().await;
    }).await.unwrap();
}

#[tokio::test]
async fn reconnect_gets_a_new_generation_even_with_the_same_server_run_id() {
    timeout(Duration::from_secs(10), async {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (acceptor, client, _) = tls(HOST);
        let tunnel = Tunnel::spawn(
            relay.local_addr().unwrap().port(), target(0), ticket(), client, CancellationToken::new(),
            || async { Ok(ticket()) },
        );
        let mut previous = 0;
        for _ in 0..2 {
            let mut peer = Peer::new(acceptor.accept(accept_connect(&relay).await).await.unwrap());
            peer.login().await;
            assert_eq!(tunnel.session_id(), None);
            peer.register().await;
            peer.request_work(3).await;
            let session = tunnel.session_id().unwrap();
            assert!(session > previous);
            previous = session;
            drop(peer);
            while tunnel.is_connected() {
                tokio::task::yield_now().await;
            }
            assert_eq!(tunnel.session_id(), None);
        }
        tunnel.shutdown().await;
    }).await.unwrap();
}

#[tokio::test]
async fn proxy_denial_reconnects_with_a_fresh_login_and_stop_interrupts_backoff() {
    timeout(Duration::from_secs(9), async {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (acceptor, client, _) = tls(HOST);
        let tunnel = Tunnel::spawn(
            relay.local_addr().unwrap().port(), target(0), ticket(), client, CancellationToken::new(),
            || async { Ok(Pass { pass: "renewed-ticket".into(), ..ticket() }) },
        );
        let mut first = Peer::new(acceptor.accept(accept_connect(&relay).await).await.unwrap());
        first.login().await;
        first
            .control_msg(b'2', json!({"error":"rejected","proxy_name":"device1.phone"}))
            .await;
        let mut buf = [0; 8];
        assert!(matches!(first.io.read(&mut buf).await, Ok(0) | Err(_)));
        assert!(!tunnel.is_connected());
        let start = Instant::now();
        let (socket, _) = relay.accept().await.unwrap();
        assert!(start.elapsed().abs_diff(RETRY) < Duration::from_millis(500));
        let mut second = Peer::new(acceptor.accept(answer_connect(socket).await).await.unwrap());
        second.login_as("device1", "renewed-ticket").await;
        second.register().await;
        second.control_msg(b'h', json!({})).await;
        second.message(1, b'4').await;
        assert!(tunnel.is_connected());
        drop(second);
        while tunnel.is_connected() {
            tokio::task::yield_now().await;
        }
        timeout(Duration::from_millis(500), tunnel.shutdown()).await.unwrap();
    })
    .await
    .unwrap();
}
