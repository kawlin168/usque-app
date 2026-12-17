//! Provider-owned `NEPacketTunnelProvider` runtime tuned for iOS's 50 MB memory budget.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use usque_core::{
    ExitInfo, Profile, UtcTimestamp, WarpIdentity,
    chain_exit::{ChainProfileSummary, ImportSecrets, ValidatedProfile},
    proton_vpn::{LeasePersistence, Record, StoreError as ProtonStoreError, TunnelCredentials},
    vpngate::{PreparedProfile, ServerSummary},
};
use usque_geo::{CountryCode, GeoIpSet, geoip_cache_path};
use usque_transport::{
    ChainExitStart, DataPlaneRuntime, EndpointPinRefresher, GeoDirectClassifier, GeoDirectPolicy,
    InternalNetwork, MasqueTlsIdentity, PhysicalNetworkAvailability, PhysicalNetworkSnapshot,
    SocketHandle, SocketProtector, TunPacketIo,
};
use zeroize::Zeroizing;

use crate::profile_codec::decode_warp_identity;
use crate::snapshot::{RateTracker, disconnected_snapshot_json, runtime_snapshot_json};
use crate::vault::CallbackLifetime;

pub type TunnelPlatformCallback =
    unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u8, usize, *mut usize) -> i32;
pub type OutboundPacketsCallback = unsafe extern "C" fn(*mut c_void, *const u8, usize);

const INBOUND_QUEUE_CAPACITY: usize = 128;
const OUTBOUND_BATCH_LIMIT: usize = 32;
const OUTBOUND_SLAB_MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub struct TunnelSessionPayload {
    pub profile: Profile,
    pub warp_secret: Zeroizing<String>,
    #[serde(default)]
    pub proxy_password: Option<Zeroizing<String>>,
    #[serde(default)]
    pub chain: Option<SerializedChain>,
    #[serde(default)]
    pub geo_cache_dir: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SerializedChain {
    VpnGate {
        server: ServerSummary,
        configuration: Zeroizing<String>,
    },
    Imported {
        server: Box<ServerSummary>,
        summary: ChainProfileSummary,
        secrets: ImportSecrets,
        proton: Option<Box<SerializedProton>>,
        proton_server_id: Option<String>,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SerializedProton {
    pub record: Record,
    pub certificate_chain: Zeroizing<String>,
    pub private_key_pkcs8: Zeroizing<Vec<u8>>,
    pub server_name: String,
    pub expires_at: i64,
    pub label: Option<String>,
}

struct MemoryProtonPersistence {
    record: Mutex<Record>,
}

impl LeasePersistence for MemoryProtonPersistence {
    fn load(&self) -> Result<Record, ProtonStoreError> {
        self.record
            .lock()
            .map(|g| g.clone())
            .map_err(|_| ProtonStoreError::Storage)
    }

    fn save(&self, record: &Record) -> Result<(), ProtonStoreError> {
        let mut guard = self.record.lock().map_err(|_| ProtonStoreError::Storage)?;
        *guard = record.clone();
        Ok(())
    }
}

impl SerializedChain {
    pub fn from_prepared(
        server: &ServerSummary,
        prepared: &PreparedProfile,
    ) -> Result<Self, String> {
        match (&prepared.custom, &prepared.summary) {
            (Some(_), Some(summary)) => {
                let proton = match (&prepared.proton, &prepared.proton_persistence) {
                    (Some(val), Some(persistence)) => Some(Box::new(SerializedProton {
                        record: persistence
                            .load()
                            .map_err(|_| "PROTON_VAULT_UNAVAILABLE".to_owned())?,
                        certificate_chain: val.certificate_chain.clone(),
                        private_key_pkcs8: val.private_key_pkcs8.clone(),
                        server_name: val.server_name.clone(),
                        expires_at: val.expires_at,
                        label: val.label.clone(),
                    })),
                    (None, None) => None,
                    _ => return Err("INCOMPLETE_PROTON_HANDOFF".to_owned()),
                };
                Ok(Self::Imported {
                    server: Box::new(server.clone()),
                    summary: *summary.clone(),
                    secrets: *prepared.credentials.clone(),
                    proton,
                    proton_server_id: prepared.proton_server_id.clone(),
                })
            }
            (None, None) => Ok(Self::VpnGate {
                server: server.clone(),
                configuration: Zeroizing::new(prepared.content().to_owned()),
            }),
            _ => Err("INCOMPLETE_CHAIN_HANDOFF".to_owned()),
        }
    }

    pub fn into_prepared(self) -> Result<(ServerSummary, PreparedProfile), String> {
        match self {
            Self::VpnGate {
                server,
                configuration,
            } => {
                let prepared = usque_core::vpngate::prepare_profile(&configuration, server.ip)
                    .map_err(|_| "INVALID_VPN_GATE_PROFILE".to_owned())?;
                Ok((server, prepared))
            }
            Self::Imported {
                server,
                summary,
                secrets,
                proton,
                proton_server_id,
            } => {
                let mut parsed = ValidatedProfile::parse(summary.source, &secrets)
                    .map_err(|_| "INVALID_CHAIN_PROFILE".to_owned())?;
                if summary.source == usque_core::chain_exit::ChainSource::WarpWireguard
                    && let ValidatedProfile::WireGuard(cfg) = &mut parsed
                    && cfg.endpoint != summary.endpoint
                {
                    let ep = usque_core::chain_exit::Endpoint::parse(
                        &summary.endpoint.host,
                        &summary.endpoint.port.to_string(),
                        0,
                    )
                    .map_err(|_| "INVALID_WARP_ENDPOINT_OVERRIDE".to_owned())?;
                    if ep.address().is_none() {
                        return Err("INVALID_WARP_ENDPOINT_OVERRIDE".to_owned());
                    }
                    cfg.endpoint = ep;
                }
                let mut prepared = PreparedProfile::imported(summary.clone(), parsed, secrets);
                prepared.proton_server_id = proton_server_id;
                if summary.source == usque_core::chain_exit::ChainSource::ProtonVpn {
                    let p = proton.ok_or_else(|| "MISSING_PROTON_CREDENTIALS".to_owned())?;
                    p.record
                        .validate()
                        .map_err(|_| "INVALID_PROTON_RECORD".to_owned())?;
                    prepared.proton_persistence = Some(Arc::new(MemoryProtonPersistence {
                        record: Mutex::new(p.record),
                    }));
                    prepared.proton = Some(Arc::new(TunnelCredentials {
                        certificate_chain: p.certificate_chain,
                        private_key_pkcs8: p.private_key_pkcs8,
                        server_name: p.server_name,
                        expires_at: p.expires_at,
                        label: p.label,
                    }));
                }
                Ok((*server, prepared))
            }
        }
    }
}

struct TunnelCallbacks {
    platform_cb: TunnelPlatformCallback,
    outbound_cb: OutboundPacketsCallback,
    context: usize,
    lifetime: Arc<CallbackLifetime>,
}

// SAFETY: `context` points to the live `NEPacketTunnelProvider` instance until
// `usque_ios_tunnel_destroy` deactivates `lifetime` under its mutex.
unsafe impl Send for TunnelCallbacks {}
// SAFETY: Same synchronization guarantee as `Send`.
unsafe impl Sync for TunnelCallbacks {}

impl TunnelCallbacks {
    fn platform_call(
        &self,
        request: &Value,
        expect_output: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        let encoded =
            serde_json::to_vec(request).map_err(|_| "PLATFORM_JSON_INVALID".to_owned())?;
        if !self.lifetime.is_active() {
            return Err("TUNNEL_CLOSED".to_owned());
        }
        if expect_output {
            let mut out = vec![0u8; 8192];
            let mut out_len = 0usize;
            // SAFETY: `platform_cb` and `context` remain valid until destroy;
            // buffers are stack/heap owned for the duration of this synchronous call.
            let rc = unsafe {
                (self.platform_cb)(
                    self.context as *mut c_void,
                    encoded.as_ptr(),
                    encoded.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut out_len,
                )
            };
            if rc != 0 || out_len > out.len() {
                return Err("PLATFORM_CALL_FAILED".to_owned());
            }
            out.truncate(out_len);
            Ok(Some(out))
        } else {
            // SAFETY: Same lifetime contract; output buffers unused.
            let rc = unsafe {
                (self.platform_cb)(
                    self.context as *mut c_void,
                    encoded.as_ptr(),
                    encoded.len(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                )
            };
            if rc == 0 {
                Ok(None)
            } else {
                Err("PLATFORM_CALL_FAILED".to_owned())
            }
        }
    }

    fn push_outbound_slab(&self, slab: &[u8]) {
        if slab.is_empty() || !self.lifetime.is_active() {
            return;
        }
        // SAFETY: `outbound_cb` and `context` remain valid while `lifetime` is active.
        unsafe {
            (self.outbound_cb)(self.context as *mut c_void, slab.as_ptr(), slab.len());
        }
    }
}

struct IosTunnelSocketProtector {
    callbacks: Arc<TunnelCallbacks>,
    generation: AtomicU64,
    network_tx: watch::Sender<PhysicalNetworkSnapshot>,
}

impl IosTunnelSocketProtector {
    fn new(callbacks: Arc<TunnelCallbacks>) -> Self {
        let initial = PhysicalNetworkSnapshot {
            generation: 1,
            availability: PhysicalNetworkAvailability::Online {
                ipv4: true,
                ipv6: true,
            },
        };
        let (network_tx, _) = watch::channel(initial);
        Self {
            callbacks,
            generation: AtomicU64::new(1),
            network_tx,
        }
    }

    fn update_generation(&self, generation: u64) {
        let next = generation.max(1);
        self.generation.store(next, Ordering::Release);
        let _ = self.network_tx.send(PhysicalNetworkSnapshot {
            generation: next,
            availability: PhysicalNetworkAvailability::Online {
                ipv4: true,
                ipv6: true,
            },
        });
    }

    fn bind_fd(&self, socket: SocketHandle, ipv6: bool) -> Result<(), String> {
        let req = json!({
            "type": "protect_socket",
            "fd": socket.value(),
            "ipv6": ipv6,
        });
        self.callbacks.platform_call(&req, false).map(|_| ())
    }
}

#[async_trait]
impl SocketProtector for IosTunnelSocketProtector {
    fn protect(&self, socket: SocketHandle) -> Result<(), String> {
        // Attempt IPv4 interface binding first, falling back to IPv6 for AF_INET6 descriptors.
        if self.bind_fd(socket, false).is_ok() {
            return Ok(());
        }
        self.bind_fd(socket, true)
    }

    async fn protect_for_target(
        &self,
        socket: SocketHandle,
        remote: SocketAddr,
        _protocol: usque_transport::DirectProtocol,
    ) -> Result<usque_transport::DirectEgressLease, String> {
        self.bind_fd(socket, remote.is_ipv6())?;
        Ok(usque_transport::DirectEgressLease::default())
    }

    fn subscribe_physical_network(&self) -> Option<watch::Receiver<PhysicalNetworkSnapshot>> {
        Some(self.network_tx.subscribe())
    }

    fn tun_direct_available(&self) -> bool {
        true
    }

    fn network_generation(&self) -> Option<u64> {
        Some(self.generation.load(Ordering::Acquire))
    }

    fn physical_dns_servers(&self) -> Vec<SocketAddr> {
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                53,
            ),
        ]
    }

    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let req = json!({
            "type": "resolve_host",
            "host": host,
            "port": port,
        });
        if let Ok(Some(bytes)) = self.callbacks.platform_call(&req, true)
            && let Ok(strings) = serde_json::from_slice::<Vec<String>>(&bytes)
        {
            let parsed: Vec<SocketAddr> = strings
                .iter()
                .filter_map(|s| s.parse::<SocketAddr>().ok())
                .filter(|a| !a.ip().is_unspecified() && !a.ip().is_multicast())
                .collect();
            if !parsed.is_empty() {
                return Ok(parsed);
            }
        }
        Err(format!("resolve {host}: physical DNS resolution failed"))
    }
}

struct IosPinRefresher {
    identity: tokio::sync::Mutex<WarpIdentity>,
    protector: Arc<dyn SocketProtector>,
}

#[async_trait]
impl EndpointPinRefresher for IosPinRefresher {
    async fn refresh_identity(
        &self,
        failed: &MasqueTlsIdentity,
    ) -> Result<Option<MasqueTlsIdentity>, String> {
        let mut guard = self.identity.lock().await;
        if guard.endpoint_pin.spki_der() == failed.expected_endpoint_spki_der.as_slice() {
            if let Ok(refreshed) = usque_transport::refresh_endpoint_pin_over_protected_socket(
                &guard,
                None,
                Arc::clone(&self.protector),
            )
            .await
            {
                let updated = WarpIdentity::from_secure_records(
                    guard.key_pair.clone(),
                    refreshed.endpoint_pin,
                    guard.device_id().to_owned(),
                    guard.access_token().to_owned(),
                    guard.license().map(ToOwned::to_owned),
                    guard.provider().clone(),
                    guard.entitlement(),
                    refreshed.assigned_ipv4,
                    refreshed.assigned_ipv6,
                )
                .map_err(|_| "PIN_REFRESH_INVALID".to_owned())?;
                let tls = MasqueTlsIdentity::from_warp_identity(&updated)
                    .map_err(|_| "PIN_REFRESH_INVALID".to_owned())?;
                *guard = updated;
                return Ok(Some(tls));
            }
            return Ok(None);
        }
        MasqueTlsIdentity::from_warp_identity(&guard)
            .map(Some)
            .map_err(|_| "PIN_REFRESH_INVALID".to_owned())
    }
}

/// Compact GeoIP-only classifier for `NEPacketTunnelProvider` so we never
/// unpack the multi-megabyte global `dlc.dat` inside iOS's 50 MB memory ceiling.
struct CompactGeoIpClassifier {
    sets: HashMap<CountryCode, GeoIpSet>,
}

impl GeoDirectClassifier for CompactGeoIpClassifier {
    fn host_matches(&self, _host: &str, _country: &CountryCode) -> bool {
        false
    }

    fn ip_matches(&self, ip: IpAddr, country: &CountryCode) -> bool {
        self.sets.get(country).is_some_and(|set| set.contains(ip))
    }
}

pub fn build_compact_geo_policy(
    profile: &Profile,
    cache_dir: Option<&Path>,
) -> Result<Arc<GeoDirectPolicy>, String> {
    let mut countries = Vec::new();
    let mut sets = HashMap::new();
    if let Some(dir) = cache_dir {
        for raw in &profile.geo_direct_countries {
            if let Ok(code) = CountryCode::parse(raw) {
                let path = geoip_cache_path(dir, &code);
                if let Ok(bytes) = std::fs::read(&path)
                    && let Ok(set) = GeoIpSet::from_v2ray_dat(&bytes, &code)
                {
                    sets.insert(code.clone(), set);
                    countries.push(code);
                }
            }
        }
    }
    let base = if sets.is_empty() {
        GeoDirectPolicy::disabled()
    } else {
        GeoDirectPolicy::with_classifier(Arc::new(CompactGeoIpClassifier { sets }), countries)
    };
    let configured = base.with_custom_rules(profile).map_err(|e| e.to_string())?;
    Ok(Arc::new(configured))
}

struct ActiveTunnelSession {
    runtime: DataPlaneRuntime,
    profile: Profile,
    protector: Arc<IosTunnelSocketProtector>,
    inbound_tx: mpsc::Sender<Vec<Bytes>>,
    pump_task: JoinHandle<()>,
    probe_task: JoinHandle<()>,
    cancel: CancellationToken,
    connected_at: UtcTimestamp,
    rates: RateTracker,
    exit_info: Arc<Mutex<Option<ExitInfo>>>,
}

pub struct TunnelController {
    tokio_rt: tokio::runtime::Runtime,
    callbacks: Arc<TunnelCallbacks>,
    lifetime: Arc<CallbackLifetime>,
    session: Mutex<Option<ActiveTunnelSession>>,
}

impl Drop for TunnelController {
    fn drop(&mut self) {
        self.stop();
        self.lifetime.deactivate();
    }
}

impl TunnelController {
    pub fn new(
        platform_cb: TunnelPlatformCallback,
        outbound_cb: OutboundPacketsCallback,
        context: *mut c_void,
    ) -> Option<Self> {
        let tokio_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(512 * 1024)
            .enable_all()
            .build()
            .ok()?;
        let lifetime = CallbackLifetime::new();
        let callbacks = Arc::new(TunnelCallbacks {
            platform_cb,
            outbound_cb,
            context: context as usize,
            lifetime: Arc::clone(&lifetime),
        });
        Some(Self {
            tokio_rt,
            callbacks,
            lifetime,
            session: Mutex::new(None),
        })
    }

    pub fn start(&self, session_json: &[u8]) -> Result<(), String> {
        let payload: TunnelSessionPayload =
            serde_json::from_slice(session_json).map_err(|_| "INVALID_SESSION_JSON".to_owned())?;
        self.stop();

        let mut profile = payload.profile;
        // Keep local proxy listeners off inside the 50 MB extension unless explicitly requested.
        profile.frontends.tunnel = true;
        profile.proxy.system_proxy = false;
        if let Some(pw) = payload.proxy_password
            && !pw.is_empty()
        {
            profile.proxy.auth_password = Some(pw);
        }
        profile.canonicalize_mode();

        let identity = decode_warp_identity(payload.warp_secret.as_bytes())?;
        let tls = MasqueTlsIdentity::from_warp_identity(&identity)
            .map_err(|_| "INVALID_WARP_IDENTITY".to_owned())?;
        let selected = payload
            .chain
            .map(SerializedChain::into_prepared)
            .transpose()?;
        let cache_path = payload.geo_cache_dir.map(PathBuf::from);
        let geo_policy = build_compact_geo_policy(&profile, cache_path.as_deref())?;

        let protector = Arc::new(IosTunnelSocketProtector::new(Arc::clone(&self.callbacks)));
        let protector_dyn: Arc<dyn SocketProtector> = Arc::clone(&protector) as _;
        let refresher: Arc<dyn EndpointPinRefresher> = Arc::new(IosPinRefresher {
            identity: tokio::sync::Mutex::new(identity),
            protector: Arc::clone(&protector_dyn),
        });
        let cancel = CancellationToken::new();

        let callbacks = Arc::clone(&self.callbacks);
        let started = self.tokio_rt.block_on(async {
            let mut runtime = DataPlaneRuntime::start_with_vpngate(
                &profile,
                tls,
                protector_dyn,
                Some(refresher),
                geo_policy,
                ChainExitStart {
                    continuous: true,
                    selected,
                    cancellation: cancel.clone(),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| format!("DATA_PLANE_START_FAILED: {e}"))?;

            let final_net = runtime.network_parameters();
            let dns_list: Vec<String> = final_net
                .dns_servers
                .iter()
                .map(ToString::to_string)
                .collect();
            let net_req = json!({
                "type": "configure_network",
                "remote_address": profile.endpoint.ipv4.to_string(),
                "assigned_ipv4": final_net.ipv4.map(|ip| ip.to_string()),
                "assigned_ipv6": final_net.ipv6.map(|ip| ip.to_string()),
                "dns_servers": dns_list,
                "mtu": final_net.mtu,
                "allow_lan": profile.allow_lan,
            });

            if let Err(err) = tokio::task::spawn_blocking({
                let cb = Arc::clone(&callbacks);
                move || cb.platform_call(&net_req, false)
            })
            .await
            .map_err(|_| "PLATFORM_WORKER_FAILED".to_owned())?
            {
                runtime.shutdown().await;
                return Err(err);
            }

            let tun_io = match runtime.attach_tun() {
                Ok(io) => io,
                Err(_) => {
                    runtime.shutdown().await;
                    return Err("TUN_ATTACH_FAILED".to_owned());
                }
            };

            if runtime.activate_final().await.is_err() {
                runtime.shutdown().await;
                return Err("FINAL_ACTIVATION_FAILED".to_owned());
            }

            let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<Bytes>>(INBOUND_QUEUE_CAPACITY);
            let pump_cancel = cancel.child_token();
            let pump_callbacks = Arc::clone(&callbacks);
            let pump_task = tokio::spawn(run_packet_pump(
                tun_io,
                inbound_rx,
                pump_callbacks,
                pump_cancel,
            ));

            let exit_info = Arc::new(Mutex::new(None));
            let probe_task = tokio::spawn(spawn_exit_probe(
                runtime.internal_network(),
                Arc::clone(&exit_info),
                cancel.child_token(),
            ));

            Ok(ActiveTunnelSession {
                runtime,
                profile,
                protector,
                inbound_tx,
                pump_task,
                probe_task,
                cancel,
                connected_at: UtcTimestamp::now(),
                rates: RateTracker::default(),
                exit_info,
            })
        })?;

        let mut guard = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(started);
        Ok(())
    }

    pub fn send_packet_slab(&self, slab: &[u8]) -> i32 {
        let mut batch = Vec::with_capacity(16);
        let mut offset = 0usize;
        while offset + 2 <= slab.len() {
            let pkt_len = usize::from(u16::from_le_bytes([slab[offset], slab[offset + 1]]));
            offset += 2;
            if pkt_len == 0 || offset + pkt_len > slab.len() {
                break;
            }
            let version = slab[offset] >> 4;
            if version == 4 || version == 6 {
                batch.push(Bytes::copy_from_slice(&slab[offset..offset + pkt_len]));
            }
            offset += pkt_len;
        }
        if batch.is_empty() {
            return 0;
        }
        let guard = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(active) = guard.as_ref() else {
            return -3;
        };
        match active.inbound_tx.try_send(batch) {
            Ok(()) => 0,
            Err(mpsc::error::TrySendError::Full(_)) => -2,
            Err(mpsc::error::TrySendError::Closed(_)) => -3,
        }
    }

    pub fn notify_network_changed(&self, generation: u64) {
        let guard = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = guard.as_ref() {
            active.protector.update_generation(generation);
            active.runtime.request_recovery();
        }
    }

    pub fn reconfigure(&self, profile_json: &[u8]) -> Result<Value, String> {
        let raw = std::str::from_utf8(profile_json).map_err(|_| "INVALID_UTF8".to_owned())?;
        let next_profile = crate::profile_codec::parse_mobile_profile(raw)?;
        let mut guard = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(active) = guard.as_mut() else {
            return Ok(json!({ "status": "not_running" }));
        };
        self.tokio_rt
            .block_on(active.runtime.reconfigure_frontends(&next_profile))
            .map_err(|e| e.to_string())?;
        active.profile = next_profile;
        Ok(json!({ "status": "applied" }))
    }

    pub fn snapshot_json(&self) -> Value {
        let guard = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(active) = guard.as_ref() else {
            return disconnected_snapshot_json();
        };
        let exit = active
            .exit_info
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        runtime_snapshot_json(
            &active.runtime,
            &active.profile,
            true,
            Some(&active.connected_at),
            &active.rates,
            exit.as_ref(),
        )
    }

    pub fn stop(&self) {
        let taken = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut active) = taken {
            active.cancel.cancel();
            active.rates.reset();
            self.tokio_rt.block_on(async {
                active.pump_task.abort();
                active.probe_task.abort();
                active.runtime.shutdown().await;
            });
        }
    }
}

async fn run_packet_pump(
    mut tun_io: TunPacketIo,
    mut inbound_rx: mpsc::Receiver<Vec<Bytes>>,
    callbacks: Arc<TunnelCallbacks>,
    cancel: CancellationToken,
) {
    let mut slab = Vec::with_capacity(OUTBOUND_SLAB_MAX_BYTES);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            first = tun_io.receive_packet() => {
                let Ok(pkt) = first else { break; };
                slab.clear();
                append_packet_to_slab(&mut slab, &pkt);
                for _ in 1..OUTBOUND_BATCH_LIMIT {
                    if slab.len() >= OUTBOUND_SLAB_MAX_BYTES {
                        break;
                    }
                    match tun_io.try_receive_packet() {
                        Ok(Some(more)) => append_packet_to_slab(&mut slab, &more),
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
                callbacks.push_outbound_slab(&slab);
            }
            maybe_batch = inbound_rx.recv() => {
                let Some(batch) = maybe_batch else { break; };
                if tun_io.start_send_owned_batch(batch).await.is_err() {
                    break;
                }
            }
        }
    }
}

fn append_packet_to_slab(slab: &mut Vec<u8>, pkt: &[u8]) {
    if pkt.is_empty() || pkt.len() > usize::from(u16::MAX) {
        return;
    }
    let len_bytes = (pkt.len() as u16).to_le_bytes();
    slab.extend_from_slice(&len_bytes);
    slab.extend_from_slice(pkt);
}

pub async fn spawn_exit_probe(
    internal_net: InternalNetwork,
    slot: Arc<Mutex<Option<ExitInfo>>>,
    cancel: CancellationToken,
) {
    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = tokio::time::sleep(Duration::from_millis(600)) => {
            if internal_net.wait_until_ready().await.is_ok() {
                tokio::select! {
                    _ = cancel.cancelled() => {}
                    Ok(info) = internal_net.probe_exit() => {
                        *slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(info);
                    }
                }
            }
        }
    }
}
