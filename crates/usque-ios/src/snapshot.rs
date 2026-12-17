//! Live `DataPlaneRuntime` snapshot serializer matching Flutter `EngineSnapshot.fromMap`.

use std::sync::Mutex;
use std::time::Instant;

use serde_json::{Value, json};
use usque_core::{
    AddressFamily, CongestionControlAlgorithm, DataPlaneMode, ExitInfo, Profile, Transport,
    UtcTimestamp,
};
use usque_transport::{DataPlaneRuntime, RuntimeHealth};

pub struct RateTracker {
    state: Mutex<Option<(Instant, u64, u64)>>,
}

impl Default for RateTracker {
    fn default() -> Self {
        Self {
            state: Mutex::new(None),
        }
    }
}

impl RateTracker {
    pub fn sample(&self, bytes_received: u64, bytes_sent: u64) -> (u64, u64) {
        let now = Instant::now();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rates = if let Some((prev_time, prev_rx, prev_tx)) = *guard {
            let elapsed = now.saturating_duration_since(prev_time).as_secs_f64();
            if elapsed >= 0.15 {
                let rx_rate = ((bytes_received.saturating_sub(prev_rx)) as f64 / elapsed) as u64;
                let tx_rate = ((bytes_sent.saturating_sub(prev_tx)) as f64 / elapsed) as u64;
                *guard = Some((now, bytes_received, bytes_sent));
                (rx_rate, tx_rate)
            } else {
                (0, 0)
            }
        } else {
            *guard = Some((now, bytes_received, bytes_sent));
            (0, 0)
        };
        rates
    }

    pub fn reset(&self) {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

pub fn disconnected_snapshot_json() -> Value {
    json!({
        "phase": "disconnected",
        "tun_interface_present": false,
        "downloaded_bytes": 0,
        "uploaded_bytes": 0,
        "download_bytes_per_second": 0,
        "upload_bytes_per_second": 0,
        "reconnect_count": 0,
        "active_listeners": [],
        "frontends": [
            { "kind": "tunnel", "phase": "disabled" },
            { "kind": "socks5", "phase": "disabled" },
            { "kind": "http", "phase": "disabled" },
        ],
    })
}

pub fn runtime_snapshot_json(
    runtime: &DataPlaneRuntime,
    profile: &Profile,
    tunnel_attached: bool,
    connected_at: Option<&UtcTimestamp>,
    rates: &RateTracker,
    exit_info: Option<&ExitInfo>,
) -> Value {
    let health = runtime.health();
    let stats = runtime.statistics();
    let (dl_bps, ul_bps) = rates.sample(stats.bytes_received, stats.bytes_sent);

    let (phase_str, frontend_phase, warning, error_code, error_retryable) = match &health {
        RuntimeHealth::Connecting { requested, .. } => {
            let connecting_phase = match requested.transport {
                Transport::Http3 => "connectingH3",
                Transport::Http2 => "connectingH2",
            };
            (connecting_phase, "preparing", None, None, None)
        }
        RuntimeHealth::Connected { .. } => ("connected", "active", None, None, None),
        RuntimeHealth::Reconnecting {
            reason, failure, ..
        } => (
            "reconnecting",
            "reconnecting",
            Some(reason.clone()),
            Some(failure.code.to_string()),
            Some(failure.retryable),
        ),
        RuntimeHealth::Failed {
            message, failure, ..
        } => (
            "error",
            "error",
            Some(message.clone()),
            Some(failure.code.to_string()),
            Some(failure.retryable),
        ),
    };

    let active_path = health.active_path();
    let transport_str = active_path.map(|p| match p.transport {
        Transport::Http3 => "http3",
        Transport::Http2 => "http2",
    });
    let family_str = active_path.map(|p| match p.endpoint_family {
        AddressFamily::Ipv4 => "ipv4",
        AddressFamily::Ipv6 => "ipv6",
    });

    let socks_listeners: Vec<String> = runtime
        .socks5_listeners()
        .iter()
        .map(ToString::to_string)
        .collect();
    let http_listeners: Vec<String> = runtime
        .http_listeners()
        .iter()
        .map(ToString::to_string)
        .collect();
    let all_listeners: Vec<String> = runtime
        .listeners()
        .iter()
        .map(ToString::to_string)
        .collect();

    let frontends = vec![
        json!({
            "kind": "tunnel",
            "phase": if tunnel_attached && profile.frontends.tunnel { frontend_phase } else { "disabled" },
            "listeners": [],
        }),
        json!({
            "kind": "socks5",
            "phase": if profile.frontends.socks5 && !socks_listeners.is_empty() { frontend_phase } else { "disabled" },
            "listeners": socks_listeners,
        }),
        json!({
            "kind": "http",
            "phase": if profile.frontends.http && !http_listeners.is_empty() { frontend_phase } else { "disabled" },
            "listeners": http_listeners,
        }),
    ];

    let cc_name = match profile.congestion_control {
        CongestionControlAlgorithm::Cubic => "cubic",
        CongestionControlAlgorithm::Reno => "reno",
        CongestionControlAlgorithm::Bbr => "bbr",
        CongestionControlAlgorithm::Bbr3 => "bbr3",
    };

    let data_plane_wire = match runtime.mode() {
        DataPlaneMode::ConnectIp => "connect_ip",
        DataPlaneMode::L4Proxy => "l4_proxy",
    };

    let gate = runtime.gate_status();
    let primary_loc = exit_info.and_then(ExitInfo::primary_location);

    json!({
        "phase": phase_str,
        "data_plane": data_plane_wire,
        "l4": runtime.l4_snapshot(),
        "session_congestion_control": cc_name,
        "transport": transport_str,
        "address_family": family_str,
        "connected_at": connected_at.map(ToString::to_string),
        "download_bytes_per_second": dl_bps,
        "upload_bytes_per_second": ul_bps,
        "downloaded_bytes": stats.bytes_received,
        "uploaded_bytes": stats.bytes_sent,
        "reconnect_count": health.reconnect_count(),
        "active_listeners": all_listeners,
        "tun_interface_present": tunnel_attached,
        "tun_fd_valid": tunnel_attached,
        "kill_switch_state": if tunnel_attached && profile.kill_switch { "active" } else { "inactive" },
        "chain_exit": gate,
        "vpn_gate": gate,
        "exit_ipv4": exit_info.and_then(|e| e.ipv4).map(|ip| ip.to_string()),
        "exit_ipv6": exit_info.and_then(|e| e.ipv6).map(|ip| ip.to_string()),
        "exit_city": primary_loc.and_then(|l| l.city.clone()),
        "exit_country": primary_loc.and_then(|l| l.country.clone()),
        "exit_country_code": primary_loc.and_then(|l| l.country_code.clone()),
        "warning": warning,
        "error_code": error_code,
        "error_retryable": error_retryable,
        "frontends": frontends,
    })
}
