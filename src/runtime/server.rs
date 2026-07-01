use crate::crypto::{
    secret_key_from_keyfile_or_inline, secret_key_to_pkcs8_pem, seed_to_secret_key,
};
use crate::env::{chisel_env_duration, chisel_env_int};
use crate::net::ipv4::{connect_tcp_ipv4, resolve_ipv4_addrs};
use crate::net::ws_stream::{WebSocketIo, websocket_config_from_env};
use crate::protocol::{
    BUILD_VERSION, CONFIG_REQUEST, KEEPALIVE_REPLY, SSH_CHANNEL_TYPE, SSH_SERVER_VERSION,
    channel_extra_for_destination,
};
use crate::runtime::pipe::pipe_bidirectional;
use crate::settings::Config as ChiselConfig;
use crate::settings::{User, UserIndex, parse_auth};
use crate::udp_gob::{AsyncUdpPacketDecoder, AsyncUdpPacketEncoder};
use anyhow::Context;
use futures_util::StreamExt;
use http::header::SEC_WEBSOCKET_PROTOCOL;
use russh::keys::{Algorithm, PrivateKey, decode_secret_key};
use russh::server::{Auth, Handler, Session};
use russh::{Channel, Limits, SshId};
use rustls_acme::{
    AcmeConfig,
    caches::{DirCache, NoCache},
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::{self, error::ProtocolError};

#[derive(Clone)]
struct ReverseSocksAuth {
    user: String,
    pass: String,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: String,
    pub key_file: Option<String>,
    pub key_seed: Option<String>,
    pub auth: Option<String>,
    pub auth_file: Option<String>,
    pub proxy: Option<String>,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub tls_domains: Vec<String>,
    pub tls_ca: Option<String>,
    pub keepalive: Duration,
    pub reverse: bool,
    pub socks5: bool,
}

impl ServerConfig {
    pub fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Clone)]
struct ChiselServer {
    allow_reverse: bool,
    allow_socks5: bool,
    users: Arc<RwLock<UserIndex>>,
    session_shutdown: broadcast::Sender<()>,
    authenticated_user: Option<User>,
    received_config: Arc<Mutex<Option<ChiselConfig>>>,
}

impl ChiselServer {
    fn new(
        allow_reverse: bool,
        allow_socks5: bool,
        users: Arc<RwLock<UserIndex>>,
        session_shutdown: broadcast::Sender<()>,
    ) -> Self {
        Self {
            allow_reverse,
            allow_socks5,
            users,
            session_shutdown,
            authenticated_user: None,
            received_config: Arc::new(Mutex::new(None)),
        }
    }

    fn can_access(&self, destination: &str) -> bool {
        self.authenticated_user
            .as_ref()
            .map(|user| user.has_access(destination))
            .unwrap_or(true)
    }
}

impl Handler for ChiselServer {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        let users = self.users.read().expect("users lock poisoned");
        if users.is_empty() {
            let _ = user;
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let users = self.users.read().expect("users lock poisoned");
        if users.is_empty() {
            return Ok(Auth::Accept);
        }
        if let Some(found) = users.get(user).filter(|u| u.pass == password) {
            self.authenticated_user = Some(found.clone());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn global_request_unknown(
        &mut self,
        request_type: &str,
        payload: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match request_type {
            CONFIG_REQUEST => {
                match ChiselConfig::decode(payload) {
                    Ok(config) => {
                        if config.remotes.0.iter().any(|r| r.reverse) && !self.allow_reverse {
                            session.request_failure();
                            return Ok(());
                        }
                        if config.remotes.0.iter().any(|r| r.socks && !r.reverse)
                            && !self.allow_socks5
                        {
                            session.request_failure();
                            return Ok(());
                        }
                        if self.authenticated_user.is_some()
                            && config
                                .remotes
                                .0
                                .iter()
                                .any(|r| !self.can_access(&r.user_addr()))
                        {
                            session.request_failure();
                            return Ok(());
                        }
                        let reverse_remotes = config.remotes.reversed(true).0;
                        if reverse_remotes.iter().any(|r| !r.can_listen()) {
                            session.request_failure();
                            return Ok(());
                        }
                        *self.received_config.lock().expect("config mutex poisoned") = Some(config);
                        session.request_success();
                        if !reverse_remotes.is_empty() {
                            let handle = session.handle();
                            let shutdown = self.session_shutdown.clone();
                            let socks_auth =
                                self.authenticated_user
                                    .as_ref()
                                    .map(|user| ReverseSocksAuth {
                                        user: user.name.clone(),
                                        pass: user.pass.clone(),
                                    });
                            tokio::spawn(async move {
                                for remote in reverse_remotes {
                                    let handle = handle.clone();
                                    let shutdown = shutdown.subscribe();
                                    let socks_auth = socks_auth.clone();
                                    tokio::spawn(async move {
                                        if let Err(err) = bind_reverse_tcp_remote(
                                            handle, remote, shutdown, socks_auth,
                                        )
                                        .await
                                        {
                                            eprintln!("reverse tcp listener failed: {err:#}");
                                        }
                                    });
                                }
                            });
                        }
                    }
                    Err(err) => {
                        session.request_failure();
                        eprintln!("invalid config request: {err}");
                    }
                }
                Ok(())
            }
            "ping" => {
                session.request_success_raw(KEEPALIVE_REPLY);
                Ok(())
            }
            _ => {
                session.request_failure();
                Ok(())
            }
        }
    }

    async fn channel_open_unknown(
        &mut self,
        channel: Channel<russh::server::Msg>,
        channel_type: &str,
        extra_data: &[u8],
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if channel_type != SSH_CHANNEL_TYPE {
            return Ok(false);
        }
        let destination = match String::from_utf8(extra_data.to_vec()) {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };
        if destination == "socks" && !self.allow_socks5 {
            return Ok(false);
        }
        if !self.can_access(&destination) {
            return Ok(false);
        }
        tokio::spawn(async move {
            if destination.ends_with("/udp") {
                if let Err(err) = handle_udp_channel(channel, destination).await {
                    eprintln!("udp channel failed: {err}");
                }
            } else if let Err(err) = handle_tcp_channel(channel, destination).await {
                eprintln!("tcp channel failed: {err}");
            }
        });
        Ok(true)
    }
}

async fn handle_tcp_channel(
    channel: Channel<russh::server::Msg>,
    destination: String,
) -> anyhow::Result<()> {
    if destination == "socks" {
        return handle_socks_channel(channel).await;
    }
    let mut target = connect_tcp_ipv4(&destination, "connect target").await?;
    configure_tcp_stream(&target);
    let mut stream = channel.into_stream();
    let _ = pipe_bidirectional(&mut stream, &mut target).await?;
    Ok(())
}

async fn handle_socks_channel(channel: Channel<russh::server::Msg>) -> anyhow::Result<()> {
    let mut stream = channel.into_stream();
    let destination = crate::runtime::socks::accept_connect(&mut stream).await?;
    let mut target = connect_tcp_ipv4(&destination, "connect socks target").await?;
    configure_tcp_stream(&target);
    let _ = pipe_bidirectional(&mut stream, &mut target).await?;
    Ok(())
}

async fn handle_udp_channel(
    channel: Channel<russh::server::Msg>,
    destination: String,
) -> anyhow::Result<()> {
    let destination = destination
        .strip_suffix("/udp")
        .ok_or_else(|| anyhow::anyhow!("missing udp suffix"))?
        .to_string();
    let target = Arc::new(destination);
    let (mut read_half, write_half) = channel.split();
    let (reply_tx, mut reply_rx) =
        tokio::sync::mpsc::unbounded_channel::<crate::udp_gob::UdpPacket>();
    let writer_task = tokio::spawn(async move {
        let mut writer = write_half.make_writer();
        let mut encoder = AsyncUdpPacketEncoder::new();
        while let Some(packet) = reply_rx.recv().await {
            if let Err(err) = encoder.write_packet(&mut writer, &packet).await {
                eprintln!("udp gob reply encode failed: {err}");
                break;
            }
        }
    });
    let mut reader = read_half.make_reader();
    let mut decoder = AsyncUdpPacketDecoder::new();
    let mut flows: HashMap<String, UdpExitFlow> = HashMap::new();
    while let Some(packet) = decoder.read_packet(&mut reader).await? {
        evict_idle_udp_exit_flows(&mut flows, udp_deadline());
        if !flows.contains_key(&packet.src) {
            let socket = Arc::new(connect_udp_target(target.as_str(), "connect udp target").await?);
            let reader_socket = socket.clone();
            let reply_src = packet.src.clone();
            let replies = reply_tx.clone();
            let reader_task = tokio::spawn(async move {
                read_udp_exit_replies(reader_socket, reply_src, replies).await;
            });
            flows.insert(
                packet.src.clone(),
                UdpExitFlow {
                    socket,
                    reader_task,
                    last_used: Instant::now(),
                },
            );
        }
        let flow = flows.get_mut(&packet.src).expect("flow inserted above");
        flow.last_used = Instant::now();
        flow.socket.send(&packet.payload).await?;
    }
    abort_udp_exit_flows(flows);
    writer_task.abort();
    Ok(())
}

struct UdpExitFlow {
    socket: Arc<UdpSocket>,
    reader_task: tokio::task::JoinHandle<()>,
    last_used: Instant,
}

async fn read_udp_exit_replies(
    socket: Arc<UdpSocket>,
    src: String,
    replies: tokio::sync::mpsc::UnboundedSender<crate::udp_gob::UdpPacket>,
) {
    let mut buf = vec![0u8; udp_max_size()];
    loop {
        match tokio::time::timeout(udp_deadline(), socket.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                if replies
                    .send(crate::udp_gob::UdpPacket {
                        src: src.clone(),
                        payload: buf[..n].to_vec(),
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok(Err(err)) => {
                eprintln!("udp target recv failed: {err}");
                break;
            }
            Err(_) => break,
        }
    }
}

fn evict_idle_udp_exit_flows(flows: &mut HashMap<String, UdpExitFlow>, idle_timeout: Duration) {
    let now = Instant::now();
    flows.retain(|_, flow| {
        let keep = now.duration_since(flow.last_used) <= idle_timeout;
        if !keep {
            flow.reader_task.abort();
        }
        keep
    });
}

fn abort_udp_exit_flows(flows: HashMap<String, UdpExitFlow>) {
    for flow in flows.into_values() {
        flow.reader_task.abort();
    }
}

async fn connect_udp_target(target: &str, action: &str) -> anyhow::Result<UdpSocket> {
    let addrs = resolve_ipv4_addrs(target)
        .await
        .with_context(|| format!("resolve udp target {target}"))?;

    let mut last_err = None;
    for addr in addrs {
        match UdpSocket::bind("0.0.0.0:0").await {
            Ok(socket) => match socket.connect(addr).await {
                Ok(()) => return Ok(socket),
                Err(err) => last_err = Some(anyhow::Error::new(err)),
            },
            Err(err) => last_err = Some(anyhow::Error::new(err)),
        }
    }

    Err(last_err
        .unwrap_or_else(|| anyhow::anyhow!("resolve udp target {target}: no usable addresses"))
        .context(format!("{action} {target}")))
}

async fn bind_reverse_tcp_remote(
    handle: russh::server::Handle,
    remote: crate::settings::Remote,
    mut shutdown: broadcast::Receiver<()>,
    socks_auth: Option<ReverseSocksAuth>,
) -> anyhow::Result<()> {
    if remote.local_proto == "udp" {
        return bind_reverse_udp_remote(handle, remote, shutdown).await;
    }
    if remote.local_proto != "tcp" {
        anyhow::bail!("reverse remote local proto is not implemented: {remote}");
    }
    let listener = TcpListener::bind(remote.local())
        .await
        .with_context(|| format!("listen reverse {}", remote.local()))?;
    loop {
        let (mut socket, _) = tokio::select! {
            accepted = listener.accept() => accepted?,
            _ = shutdown.recv() => return Ok(()),
        };
        configure_tcp_stream(&socket);
        let handle = handle.clone();
        let destination = if remote.socks {
            None
        } else {
            Some(remote.remote())
        };
        let socks_auth = socks_auth.clone();
        tokio::spawn(async move {
            if let Err(err) =
                handle_reverse_inbound_tcp(handle, &mut socket, destination, socks_auth).await
                && !is_probe_disconnect(&err)
            {
                eprintln!("reverse tcp forward failed: {err}");
            }
        });
    }
}

fn is_probe_disconnect(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(is_benign_io_disconnect)
            || cause
                .downcast_ref::<tungstenite::Error>()
                .is_some_and(is_benign_websocket_disconnect)
    })
}

fn is_benign_io_disconnect(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
    )
}

fn is_benign_websocket_disconnect(err: &tungstenite::Error) -> bool {
    match err {
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => true,
        tungstenite::Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) => true,
        tungstenite::Error::Io(err) => is_benign_io_disconnect(err),
        _ => false,
    }
}

async fn handle_reverse_inbound_tcp(
    handle: russh::server::Handle,
    socket: &mut TcpStream,
    destination: Option<String>,
    socks_auth: Option<ReverseSocksAuth>,
) -> anyhow::Result<()> {
    let destination = match destination {
        Some(destination) => destination,
        None => match crate::runtime::socks::accept_request_with_auth(
            socket,
            socks_auth
                .as_ref()
                .map(|auth| (auth.user.as_str(), auth.pass.as_str())),
        )
        .await?
        {
            crate::runtime::socks::SocksRequest::Connect(destination) => {
                crate::runtime::socks::write_connect_reply(socket).await?;
                destination
            }
            crate::runtime::socks::SocksRequest::UdpAssociate => {
                return handle_reverse_socks_udp_associate(handle, socket).await;
            }
        },
    };
    let channel = handle
        .channel_open_unknown_raw(
            SSH_CHANNEL_TYPE,
            channel_extra_for_destination(&destination),
        )
        .await
        .with_context(|| format!("open reverse chisel channel {destination}"))?;
    let mut channel_stream = channel.into_stream();
    let _ = pipe_bidirectional(socket, &mut channel_stream).await?;
    Ok(())
}

async fn handle_reverse_socks_udp_associate(
    handle: russh::server::Handle,
    control: &mut TcpStream,
) -> anyhow::Result<()> {
    let local_ip = control.local_addr()?.ip();
    let relay = Arc::new(UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?);
    crate::runtime::socks::write_udp_associate_reply(control, relay.local_addr()?).await?;
    let relay_task = tokio::spawn(bind_reverse_socks_udp_relay(handle, relay));
    let mut buf = [0u8; 1];
    let _ = control.read(&mut buf).await;
    relay_task.abort();
    Ok(())
}

struct ReverseUdpFlow {
    writer: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    encoder: AsyncUdpPacketEncoder,
    last_used: Instant,
}

struct ReverseSocksUdpFlow {
    writer: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    encoder: AsyncUdpPacketEncoder,
    last_used: Instant,
}

fn udp_deadline() -> Duration {
    chisel_env_duration("UDP_DEADLINE", Duration::from_secs(15))
}

fn udp_max_size() -> usize {
    chisel_env_int("UDP_MAX_SIZE", 9012)
}

async fn bind_reverse_udp_remote(
    handle: russh::server::Handle,
    remote: crate::settings::Remote,
    mut shutdown: broadcast::Receiver<()>,
) -> anyhow::Result<()> {
    let socket = Arc::new(
        UdpSocket::bind(remote.local())
            .await
            .with_context(|| format!("listen reverse udp {}", remote.local()))?,
    );
    let mut flows: std::collections::HashMap<SocketAddr, ReverseUdpFlow> =
        std::collections::HashMap::new();
    let mut buf = vec![0u8; udp_max_size()];
    loop {
        let (n, src) = tokio::select! {
            received = socket.recv_from(&mut buf) => received?,
            _ = shutdown.recv() => return Ok(()),
        };
        evict_idle_reverse_udp_flows(&mut flows, udp_deadline());
        if let std::collections::hash_map::Entry::Vacant(entry) = flows.entry(src) {
            let destination = format!("{}/udp", remote.remote());
            let channel = handle
                .channel_open_unknown_raw(
                    SSH_CHANNEL_TYPE,
                    channel_extra_for_destination(&destination),
                )
                .await
                .with_context(|| format!("open reverse udp chisel channel {destination}"))?;
            let (mut read_half, write_half) = channel.split();
            let reply_socket = socket.clone();
            tokio::spawn(async move {
                let mut reader = read_half.make_reader();
                let mut decoder = AsyncUdpPacketDecoder::new();
                loop {
                    match decoder.read_packet(&mut reader).await {
                        Ok(Some(packet)) => {
                            if let Err(err) = reply_socket.send_to(&packet.payload, src).await {
                                eprintln!("reverse udp reply send failed: {err}");
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            eprintln!("reverse udp reply decode failed: {err}");
                            break;
                        }
                    }
                }
            });
            entry.insert(ReverseUdpFlow {
                writer: Box::new(write_half.make_writer()),
                encoder: AsyncUdpPacketEncoder::new(),
                last_used: Instant::now(),
            });
        }
        let flow = flows.get_mut(&src).expect("flow inserted above");
        flow.last_used = Instant::now();
        if let Err(err) = flow
            .encoder
            .write_packet(
                &mut flow.writer,
                &crate::udp_gob::UdpPacket {
                    src: src.to_string(),
                    payload: buf[..n].to_vec(),
                },
            )
            .await
        {
            flows.remove(&src);
            eprintln!("reverse udp channel write failed, flow reset: {err}");
        }
    }
}

fn evict_idle_reverse_udp_flows(
    flows: &mut std::collections::HashMap<SocketAddr, ReverseUdpFlow>,
    idle_timeout: Duration,
) {
    let now = Instant::now();
    flows.retain(|_, flow| now.duration_since(flow.last_used) <= idle_timeout);
}

async fn bind_reverse_socks_udp_relay(
    handle: russh::server::Handle,
    relay: Arc<UdpSocket>,
) -> anyhow::Result<()> {
    let mut flows: std::collections::HashMap<SocketAddr, ReverseSocksUdpFlow> =
        std::collections::HashMap::new();
    let mut buf = vec![0u8; udp_max_size()];
    loop {
        let (n, client_addr) = relay.recv_from(&mut buf).await?;
        evict_idle_reverse_socks_udp_flows(&mut flows, udp_deadline());
        let datagram = crate::runtime::socks::decode_udp_datagram(&buf[..n])?;
        if let std::collections::hash_map::Entry::Vacant(entry) = flows.entry(client_addr) {
            let destination = "socks/udp";
            let channel = handle
                .channel_open_unknown_raw(
                    SSH_CHANNEL_TYPE,
                    channel_extra_for_destination(&destination),
                )
                .await
                .with_context(|| format!("open reverse socks udp chisel channel {destination}"))?;
            let (mut read_half, write_half) = channel.split();
            let reply_socket = relay.clone();
            tokio::spawn(async move {
                let mut reader = read_half.make_reader();
                let mut decoder = AsyncUdpPacketDecoder::new();
                loop {
                    match decoder.read_packet(&mut reader).await {
                        Ok(Some(packet)) => {
                            match crate::runtime::socks::encode_udp_datagram(
                                &packet.src,
                                &packet.payload,
                            ) {
                                Ok(reply) => {
                                    if let Err(err) =
                                        reply_socket.send_to(&reply, client_addr).await
                                    {
                                        eprintln!("reverse socks udp reply send failed: {err}");
                                        break;
                                    }
                                }
                                Err(err) => {
                                    eprintln!("reverse socks udp reply encode failed: {err}");
                                    break;
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            eprintln!("reverse socks udp reply decode failed: {err}");
                            break;
                        }
                    }
                }
            });
            entry.insert(ReverseSocksUdpFlow {
                writer: Box::new(write_half.make_writer()),
                encoder: AsyncUdpPacketEncoder::new(),
                last_used: Instant::now(),
            });
        }
        let flow = flows.get_mut(&client_addr).expect("flow inserted above");
        flow.last_used = Instant::now();
        if let Err(err) = flow
            .encoder
            .write_packet(
                &mut flow.writer,
                &crate::udp_gob::UdpPacket {
                    src: datagram.destination,
                    payload: datagram.payload,
                },
            )
            .await
        {
            flows.remove(&client_addr);
            eprintln!("reverse socks udp channel write failed, flow reset: {err}");
        }
    }
}

fn evict_idle_reverse_socks_udp_flows(
    flows: &mut std::collections::HashMap<SocketAddr, ReverseSocksUdpFlow>,
    idle_timeout: Duration,
) {
    let now = Instant::now();
    flows.retain(|_, flow| now.duration_since(flow.last_used) <= idle_timeout);
}

pub async fn run_server(config: ServerConfig) -> anyhow::Result<()> {
    let listener = TcpListener::bind(config.addr()).await?;
    let key = server_private_key(&config)?;
    let users = Arc::new(RwLock::new(server_users(&config)?));
    if let Some(path) = config.auth_file.clone() {
        watch_auth_file(path, users.clone());
    }
    let tls_mode = server_tls_mode(&config)?;
    let ssh_config = russh::server::Config {
        server_id: SshId::Standard(Cow::Borrowed(SSH_SERVER_VERSION)),
        keys: vec![key],
        limits: ssh_limits(),
        window_size: ssh_window_size(),
        maximum_packet_size: ssh_max_packet_size(),
        channel_buffer_size: ssh_channel_buffer_size(),
        event_buffer_size: ssh_event_buffer_size(),
        preferred: chisel_preferred(),
        keepalive_interval: (!config.keepalive.is_zero()).then_some(config.keepalive),
        nodelay: tcp_nodelay_enabled(),
        ..Default::default()
    };
    let ssh_config = Arc::new(ssh_config);
    let (shutdown_tx, _) = broadcast::channel(1);
    let _shutdown_guard = ServerShutdownOnDrop::new(shutdown_tx.clone());
    let (error_tx, error_rx) = mpsc::unbounded_channel();
    let state = ServerLoopState {
        ssh_config,
        config,
        users,
        shutdown_tx,
        error_tx,
    };

    match tls_mode {
        ServerTlsMode::Acme(acme) => run_acme_server_loop(listener, acme, state, error_rx).await,
        tls_mode => run_plain_or_static_tls_server_loop(listener, tls_mode, state, error_rx).await,
    }
}

struct ServerLoopState {
    ssh_config: Arc<russh::server::Config>,
    config: ServerConfig,
    users: Arc<RwLock<UserIndex>>,
    shutdown_tx: broadcast::Sender<String>,
    error_tx: mpsc::UnboundedSender<anyhow::Error>,
}

async fn run_plain_or_static_tls_server_loop(
    listener: TcpListener,
    tls_mode: ServerTlsMode,
    state: ServerLoopState,
    mut error_rx: mpsc::UnboundedReceiver<anyhow::Error>,
) -> anyhow::Result<()> {
    let tls_acceptor = match tls_mode {
        ServerTlsMode::Plain => None,
        ServerTlsMode::Static(acceptor) => Some(acceptor),
        ServerTlsMode::Acme(_) => unreachable!("ACME mode is handled separately"),
    };
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, addr) = accepted?;
                let ssh_config = state.ssh_config.clone();
                let server_config = state.config.clone();
                let users = state.users.clone();
                let tls_acceptor = tls_acceptor.clone();
                let mut shutdown_rx = state.shutdown_tx.subscribe();
                let error_tx = state.error_tx.clone();
                tokio::spawn(async move {
                    if let Err(err) =
                        accept_chisel_ws(stream, addr, ssh_config, server_config, users, tls_acceptor, &mut shutdown_rx).await
                    {
                        let _ = error_tx.send(err);
                    }
                });
            }
            Some(err) = error_rx.recv() => {
                if !is_probe_disconnect(&err) {
                    eprintln!("connection failed: {err}");
                }
            }
        }
    }
}

async fn run_acme_server_loop(
    listener: TcpListener,
    acme: AcmeServerConfig,
    state: ServerLoopState,
    mut error_rx: mpsc::UnboundedReceiver<anyhow::Error>,
) -> anyhow::Result<()> {
    let incoming_tcp = ListenerStream { listener };
    let mut incoming_tls = acme.config.tokio_incoming(
        incoming_tcp,
        vec![crate::protocol::PROTOCOL_VERSION.as_bytes().to_vec()],
    );
    loop {
        tokio::select! {
            accepted = incoming_tls.next() => {
                let Some(stream) = accepted else {
                    return Ok(());
                };
                let stream = stream.map_err(|err| anyhow::anyhow!("accept ACME TLS connection: {err:?}"))?;
                let ssh_config = state.ssh_config.clone();
                let server_config = state.config.clone();
                let users = state.users.clone();
                let mut shutdown_rx = state.shutdown_tx.subscribe();
                let error_tx = state.error_tx.clone();
                tokio::spawn(async move {
                    if let Err(err) =
                        accept_chisel_ws_stream(stream, ssh_config, server_config, users, &mut shutdown_rx).await
                    {
                        let _ = error_tx.send(err);
                    }
                });
            }
            Some(err) = error_rx.recv() => {
                if !is_probe_disconnect(&err) {
                    eprintln!("connection failed: {err}");
                }
            }
        }
    }
}

struct ListenerStream {
    listener: TcpListener,
}

impl futures_util::Stream for ListenerStream {
    type Item = std::io::Result<TcpStream>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        match self.listener.poll_accept(cx) {
            Poll::Ready(Ok((stream, _))) => Poll::Ready(Some(Ok(stream))),
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Pending => Poll::Pending,
        }
    }
}

struct ServerShutdownOnDrop {
    shutdown: broadcast::Sender<String>,
}

impl ServerShutdownOnDrop {
    fn new(shutdown: broadcast::Sender<String>) -> Self {
        Self { shutdown }
    }
}

impl Drop for ServerShutdownOnDrop {
    fn drop(&mut self) {
        let _ = self.shutdown.send("server stopped".to_string());
    }
}

fn server_private_key(config: &ServerConfig) -> anyhow::Result<PrivateKey> {
    if let Some(key_file) = &config.key_file {
        let secret = secret_key_from_keyfile_or_inline(key_file)?;
        let pem = secret_key_to_pkcs8_pem(&secret)?;
        return decode_secret_key(&pem, None)
            .map_err(|err| anyhow::anyhow!("decode server keyfile: {err}"));
    }
    if let Some(seed) = &config.key_seed {
        let secret = seed_to_secret_key(seed)?;
        let pem = secret_key_to_pkcs8_pem(&secret)?;
        return decode_secret_key(&pem, None)
            .map_err(|err| anyhow::anyhow!("decode deterministic server key: {err}"));
    }
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map_err(|err| anyhow::anyhow!("generate ssh host key: {err}"))
}

enum ServerTlsMode {
    Plain,
    Static(TlsAcceptor),
    Acme(AcmeServerConfig),
}

struct AcmeServerConfig {
    config: rustls_acme::AcmeConfig<Box<dyn std::fmt::Debug>>,
}

fn server_tls_mode(config: &ServerConfig) -> anyhow::Result<ServerTlsMode> {
    if !config.tls_domains.is_empty() {
        if config.tls_cert.is_some() || config.tls_key.is_some() {
            anyhow::bail!("--tls-domain cannot be combined with --tls-cert/--tls-key");
        }
        if config.tls_ca.is_some() {
            anyhow::bail!(
                "--tls-domain cannot be combined with --tls-ca client certificate authentication"
            );
        }
        return Ok(ServerTlsMode::Acme(acme_server_config(config)?));
    }
    match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => {
            let certs = load_certs(cert)?;
            let key = load_private_key(key)?;
            let builder = rustls::ServerConfig::builder_with_provider(
                rustls::crypto::ring::default_provider().into(),
            )
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)?;
            let tls_config = if let Some(ca) = &config.tls_ca {
                let roots = load_root_store(ca)?;
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    rustls::crypto::ring::default_provider().into(),
                )
                .build()
                .context("build client certificate verifier")?;
                builder
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(certs, key)?
            } else {
                builder.with_no_client_auth().with_single_cert(certs, key)?
            };
            Ok(ServerTlsMode::Static(TlsAcceptor::from(Arc::new(
                tls_config,
            ))))
        }
        (None, None) => Ok(ServerTlsMode::Plain),
        _ => anyhow::bail!("Please specify server BOTH tls-cert and tls-key"),
    }
}

fn acme_server_config(config: &ServerConfig) -> anyhow::Result<AcmeServerConfig> {
    let production = std::env::var("CHISEL_ACME_STAGING")
        .map(|value| !is_truthy_env(&value))
        .unwrap_or(true);
    let acme = AcmeConfig::new(config.tls_domains.clone()).directory_lets_encrypt(production);
    let mut acme = match acme_cache_dir() {
        Some(cache_dir) => acme.cache_with_boxed_err(DirCache::new(cache_dir)),
        None => acme
            .cache_with_boxed_err(
                NoCache::<std::convert::Infallible, std::convert::Infallible>::default(),
            ),
    };
    let contact = acme_contact();
    if !contact.is_empty() {
        acme = acme.contact(contact);
    }
    Ok(AcmeServerConfig { config: acme })
}

fn acme_cache_dir() -> Option<String> {
    let configured = std::env::var("CHISEL_LE_CACHE")
        .ok()
        .or_else(|| std::env::var("CHISEL_ACME_CACHE").ok());
    match configured.as_deref() {
        Some("-") => None,
        Some(path) if !path.trim().is_empty() => Some(path.to_string()),
        _ => default_acme_cache_dir(),
    }
}

fn default_acme_cache_dir() -> Option<String> {
    let home = std::env::var("HOME")
        .ok()
        .or_else(|| std::env::var("USERPROFILE").ok())?;
    Some(
        std::path::Path::new(&home)
            .join(".cache")
            .join("chisel")
            .display()
            .to_string(),
    )
}

fn acme_contact() -> Vec<String> {
    if let Ok(email) = std::env::var("CHISEL_LE_EMAIL") {
        let email = email.trim();
        if !email.is_empty() {
            return vec![format!("mailto:{email}")];
        }
    }
    std::env::var("CHISEL_ACME_CONTACT")
        .map(|contact| {
            contact
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn is_truthy_env(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "y" | "on"
    )
}

fn load_certs(path: &str) -> anyhow::Result<Vec<rustls_pki_types::CertificateDer<'static>>> {
    let bytes = std::fs::read(path).with_context(|| format!("read TLS cert {path}"))?;
    rustls_pemfile::certs(&mut &bytes[..])
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parse TLS cert {path}"))
}

fn load_root_store(path: &str) -> anyhow::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    add_root_store_path(&mut roots, path)?;
    if roots.is_empty() {
        anyhow::bail!("no valid CA certificates in {path}");
    }
    Ok(roots)
}

fn add_root_store_path(roots: &mut rustls::RootCertStore, path: &str) -> anyhow::Result<()> {
    let metadata = std::fs::metadata(path).with_context(|| format!("read CA path {path}"))?;
    if metadata.is_dir() {
        for entry in std::fs::read_dir(path).with_context(|| format!("read CA directory {path}"))? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                let cert_path = entry.path();
                let cert_path = cert_path
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("CA path is not valid UTF-8"))?;
                add_root_certs(roots, cert_path, load_certs(cert_path)?)?;
            }
        }
        Ok(())
    } else {
        add_root_certs(roots, path, load_certs(path)?)
    }
}

fn add_root_certs(
    roots: &mut rustls::RootCertStore,
    path: &str,
    certs: Vec<rustls_pki_types::CertificateDer<'static>>,
) -> anyhow::Result<()> {
    let (valid, invalid) = roots.add_parsable_certificates(certs);
    if valid == 0 {
        anyhow::bail!("no valid CA certificates in {path}");
    }
    if invalid > 0 {
        eprintln!("ignored {invalid} invalid CA certificates in {path}");
    }
    Ok(())
}

fn load_private_key(path: &str) -> anyhow::Result<rustls_pki_types::PrivateKeyDer<'static>> {
    let bytes = std::fs::read(path).with_context(|| format!("read TLS key {path}"))?;
    rustls_pemfile::private_key(&mut &bytes[..])
        .with_context(|| format!("parse TLS key {path}"))?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {path}"))
}

fn server_users(config: &ServerConfig) -> anyhow::Result<UserIndex> {
    let mut users = if let Some(auth_file) = &config.auth_file {
        UserIndex::load(auth_file)?
    } else {
        UserIndex::default()
    };
    if let Some(auth) = &config.auth {
        add_inline_auth(&mut users, auth)?;
    }
    Ok(users)
}

fn add_inline_auth(users: &mut UserIndex, auth: &str) -> anyhow::Result<()> {
    let (name, pass) = parse_auth(auth);
    if name.is_empty() {
        anyhow::bail!("Invalid auth value, expected user:pass");
    }
    users.add(User {
        name,
        pass,
        addrs: vec![regex::Regex::new("").expect("valid allow-all regex")],
    });
    Ok(())
}

fn watch_auth_file(path: String, users: Arc<RwLock<UserIndex>>) {
    tokio::spawn(async move {
        let mut last_seen = auth_file_modified_at(&path);
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        loop {
            ticker.tick().await;
            let modified = auth_file_modified_at(&path);
            if modified.is_some() && modified != last_seen {
                match UserIndex::load(&path) {
                    Ok(reloaded) => {
                        *users.write().expect("users lock poisoned") = reloaded;
                        last_seen = modified;
                    }
                    Err(err) => {
                        eprintln!("Failed to reload the users configuration: {err}");
                    }
                }
            }
        }
    });
}

fn auth_file_modified_at(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

async fn accept_chisel_ws(
    mut stream: TcpStream,
    _addr: SocketAddr,
    ssh_config: Arc<russh::server::Config>,
    server_config: ServerConfig,
    users: Arc<RwLock<UserIndex>>,
    tls_acceptor: Option<TlsAcceptor>,
    shutdown: &mut broadcast::Receiver<String>,
) -> anyhow::Result<()> {
    configure_tcp_stream(&stream);
    if let Some(tls_acceptor) = tls_acceptor {
        let stream = tls_acceptor.accept(stream).await?;
        return accept_chisel_ws_stream(stream, ssh_config, server_config, users, shutdown).await;
    }
    if let Some(response) =
        http_fallback_response(&mut stream, server_config.proxy.as_deref()).await?
    {
        stream.write_all(&response).await?;
        return Ok(());
    }
    accept_chisel_ws_stream(stream, ssh_config, server_config, users, shutdown).await
}

async fn accept_chisel_ws_stream<S>(
    stream: S,
    ssh_config: Arc<russh::server::Config>,
    server_config: ServerConfig,
    users: Arc<RwLock<UserIndex>>,
    shutdown: &mut broadcast::Receiver<String>,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ws = accept_hdr_async_with_config(
        stream,
        #[allow(clippy::result_large_err)]
        |req: &Request, mut response: Response| {
            if let Some(protocol) = req.headers().get(SEC_WEBSOCKET_PROTOCOL)
                && protocol.as_bytes() == crate::protocol::PROTOCOL_VERSION.as_bytes()
            {
                response.headers_mut().insert(
                    SEC_WEBSOCKET_PROTOCOL,
                    crate::protocol::PROTOCOL_VERSION
                        .parse()
                        .expect("valid protocol"),
                );
            }
            Ok(response)
        },
        Some(websocket_config_from_env()),
    )
    .await?;
    let io = WebSocketIo::new(ws);
    let (session_shutdown_tx, _) = broadcast::channel(1);
    let running = russh::server::run_stream(
        ssh_config,
        io,
        ChiselServer::new(
            server_config.reverse,
            server_config.socks5,
            users,
            session_shutdown_tx.clone(),
        ),
    )
    .await?;
    let handle = running.handle();
    tokio::select! {
        result = running => {
            let _ = session_shutdown_tx.send(());
            if let Err(err) = result {
                return Err(err.into());
            }
        }
        reason = shutdown.recv() => {
            let _ = session_shutdown_tx.send(());
            let reason = reason.unwrap_or_else(|_| "server stopped".to_string());
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, reason, String::new())
                .await;
        }
    }
    Ok(())
}

async fn http_fallback_response(
    stream: &mut TcpStream,
    backend: Option<&str>,
) -> anyhow::Result<Option<Vec<u8>>> {
    let mut buf = [0u8; 2048];
    let n = stream.peek(&mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    let request = String::from_utf8_lossy(&buf[..n]);
    if request_is_chisel_websocket_upgrade(&request) {
        return Ok(None);
    }
    if let Some(backend) = backend {
        return proxy_http_request(stream, backend).await.map(Some);
    }
    let Some(path) = request_path(&request) else {
        drain_http_request(stream).await?;
        return Ok(Some(http_response(400, "Bad Request", "Bad request\n")));
    };
    drain_http_request(stream).await?;
    let response = match path {
        "/health" => http_response(200, "OK", "OK\n"),
        "/version" => http_response(200, "OK", BUILD_VERSION),
        _ => http_response(404, "Not Found", "Not found"),
    };
    Ok(Some(response))
}

async fn proxy_http_request(stream: &mut TcpStream, backend: &str) -> anyhow::Result<Vec<u8>> {
    let mut request = read_http_request(stream).await?;
    rewrite_proxy_request(&mut request, backend)?;
    let backend_url = url::Url::parse(backend)?;
    let target = backend_target(&backend_url)?;
    let backend_stream = connect_tcp_ipv4(&target, "connect backend").await?;
    let mut response = Vec::new();
    match backend_url.scheme() {
        "http" => {
            let mut backend_stream = backend_stream;
            backend_stream.write_all(&request).await?;
            backend_stream.read_to_end(&mut response).await?;
        }
        "https" => {
            let mut backend_stream = backend_tls_connector()?
                .connect(backend_server_name(&backend_url)?, backend_stream)
                .await?;
            backend_stream.write_all(&request).await?;
            backend_stream.read_to_end(&mut response).await?;
        }
        scheme => anyhow::bail!("unsupported backend proxy scheme: {scheme}"),
    }
    Ok(response)
}

async fn read_http_request(stream: &mut TcpStream) -> anyhow::Result<Vec<u8>> {
    let mut seen = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(seen);
        }
        seen.extend_from_slice(&buf[..n]);
        if seen.windows(4).any(|w| w == b"\r\n\r\n") || seen.len() > 16 * 1024 {
            return Ok(seen);
        }
    }
}

fn rewrite_proxy_request(request: &mut Vec<u8>, backend: &str) -> anyhow::Result<()> {
    let url = url::Url::parse(backend)?;
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("backend missing host"))?;
    let host = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let text = String::from_utf8(request.clone())
        .map_err(|err| anyhow::anyhow!("invalid HTTP request utf-8: {err}"))?;
    let mut lines = text.split("\r\n");
    let first = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty HTTP request"))?;
    let mut rewritten = String::new();
    rewritten.push_str(first);
    rewritten.push_str("\r\n");
    let mut wrote_host = false;
    for line in lines {
        if line.is_empty() {
            if !wrote_host {
                rewritten.push_str(&format!("Host: {host}\r\n"));
            }
            rewritten.push_str("\r\n");
            break;
        }
        if line.to_ascii_lowercase().starts_with("host:") {
            rewritten.push_str(&format!("Host: {host}\r\n"));
            wrote_host = true;
        } else {
            rewritten.push_str(line);
            rewritten.push_str("\r\n");
        }
    }
    *request = rewritten.into_bytes();
    Ok(())
}

fn backend_target(url: &url::Url) -> anyhow::Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("backend missing host"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("backend missing port"))?;
    Ok(format!("{host}:{port}"))
}

fn backend_tls_connector() -> anyhow::Result<TlsConnector> {
    let roots = backend_root_store()?;
    Ok(TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )))
}

fn backend_root_store() -> anyhow::Result<rustls::RootCertStore> {
    if let Ok(path) = std::env::var("CHISEL_BACKEND_TLS_CA")
        .or_else(|_| std::env::var("CHISEL_TEST_BACKEND_TLS_CA"))
    {
        return load_root_store(&path);
    }

    Ok(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    })
}

fn backend_server_name(url: &url::Url) -> anyhow::Result<rustls_pki_types::ServerName<'static>> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("backend missing host"))?
        .to_string();
    rustls_pki_types::ServerName::try_from(host)
        .map_err(|err| anyhow::anyhow!("invalid backend TLS server name: {err}"))
}

async fn drain_http_request(stream: &mut TcpStream) -> anyhow::Result<()> {
    let mut seen = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        seen.extend_from_slice(&buf[..n]);
        if seen.windows(4).any(|w| w == b"\r\n\r\n") || seen.len() > 16 * 1024 {
            return Ok(());
        }
    }
}

fn request_is_chisel_websocket_upgrade(request: &str) -> bool {
    let is_websocket = request_header(request, "upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    let has_protocol = request_header(request, "sec-websocket-protocol")
        .is_some_and(|value| value == crate::protocol::PROTOCOL_VERSION);
    is_websocket && has_protocol
}

fn request_header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request.lines().skip(1).find_map(|line| {
        let (header_name, value) = line.split_once(':')?;
        header_name
            .eq_ignore_ascii_case(name)
            .then_some(value.trim())
    })
}

fn request_path(request: &str) -> Option<&str> {
    let first = request.lines().next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    if method == "GET" { Some(path) } else { None }
}

fn http_response(status: u16, reason: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn ssh_window_size() -> u32 {
    chisel_env_int("SSH_WINDOW_SIZE", 8 * 1024 * 1024).min(u32::MAX as usize) as u32
}

fn ssh_limits() -> Limits {
    Limits::new(
        chisel_env_int("SSH_REKEY_WRITE_LIMIT", 1 << 30).min(1 << 30),
        chisel_env_int("SSH_REKEY_READ_LIMIT", 1 << 30).min(1 << 30),
        chisel_env_duration("SSH_REKEY_TIME_LIMIT", Duration::from_secs(3600)),
    )
}

fn chisel_preferred() -> russh::Preferred {
    let mut preferred = russh::Preferred::default();
    preferred.kex = Cow::Owned(vec![
        russh::kex::CURVE25519,
        russh::kex::CURVE25519_PRE_RFC_8731,
        russh::kex::MLKEM768X25519_SHA256,
        russh::kex::DH_GEX_SHA256,
        russh::kex::DH_G18_SHA512,
        russh::kex::DH_G17_SHA512,
        russh::kex::DH_G16_SHA512,
        russh::kex::DH_G15_SHA512,
        russh::kex::DH_G14_SHA256,
        russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
        russh::kex::EXTENSION_SUPPORT_AS_SERVER,
        russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
    ]);
    preferred
}

fn ssh_max_packet_size() -> u32 {
    chisel_env_int("SSH_MAX_PACKET_SIZE", 65_535).min(65_535) as u32
}

fn ssh_channel_buffer_size() -> usize {
    chisel_env_int("SSH_CHANNEL_BUFFER_SIZE", 512)
}

fn ssh_event_buffer_size() -> usize {
    chisel_env_int("SSH_EVENT_BUFFER_SIZE", 64)
}

fn tcp_nodelay_enabled() -> bool {
    chisel_env_int("TCP_NODELAY", 1) != 0
}

fn configure_tcp_stream(stream: &TcpStream) {
    if tcp_nodelay_enabled() {
        let _ = stream.set_nodelay(true);
    }
}
