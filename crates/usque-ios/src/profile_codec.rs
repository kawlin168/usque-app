//! Bidirectional conversion between Flutter `UsqueProfile` JSON maps and `usque_core::Profile`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::Deserialize;
use serde_json::{Value, json};
use usque_core::{
    Account, AppConfig, CongestionControlAlgorithm, ConsumerEntitlement, DataPlaneMode,
    DirectDnsMode, DirectDnsSettings, DnsMode, EndpointPresetRegion, EndpointSelection,
    EndpointSettings, FrontendSettings, IdentityProvider, IpPolicy, OperatingMode, Profile,
    ProxyDnsMode, ProxySettings, RoutingSettings, TlsFingerprint, TransportPolicy, WarpDnsMode,
    WarpDnsSettings, WarpIdentity, parse_manual_warp_secret,
};
use uuid::Uuid;

use crate::vault::{RECORD_WARP_SECRET, SecretStore};

const MAX_PROFILE_JSON_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Deserialize)]
pub struct MobileProfileInput {
    #[serde(default)]
    pub chain_exit: Option<usque_core::chain_exit::ChainExitSettings>,
    #[serde(default)]
    pub disable_quic: bool,
    #[serde(default)]
    pub vpn_gate: usque_core::vpngate::VpnGateSettings,
    #[serde(default)]
    pub data_plane: DataPlaneMode,
    pub id: String,
    pub name: String,
    #[serde(default = "default_mode_str")]
    pub mode: String,
    #[serde(default)]
    pub frontends: Option<MobileFrontends>,
    #[serde(default = "default_transport_str")]
    pub transport: String,
    #[serde(default)]
    pub congestion_control: CongestionControlAlgorithm,
    #[serde(default)]
    pub tls_fingerprint: TlsFingerprint,
    #[serde(default = "usque_core::config::default_masque_connections")]
    pub masque_connections: u8,
    #[serde(default = "default_ip_policy_str")]
    pub ip_policy: String,
    pub endpoint_v4: String,
    pub endpoint_v6: String,
    #[serde(default)]
    pub endpoint_selection: EndpointSelection,
    #[serde(default)]
    pub endpoint_preset_region: Option<EndpointPresetRegion>,
    #[serde(default)]
    pub endpoint_subscription_id: Option<Uuid>,
    pub endpoint_port: u16,
    pub sni: String,
    pub mtu: u16,
    pub dns_v4: String,
    pub dns_v6: String,
    #[serde(default = "default_dns_mode_str")]
    pub dns_mode: String,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub bypass_cidrs: Vec<String>,
    #[serde(default)]
    pub geo_direct_countries: Vec<String>,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
    #[serde(default)]
    pub routing: Option<RoutingSettings>,
    #[serde(default)]
    pub direct_dns: MobileDirectDns,
    #[serde(default)]
    pub warp_dns: MobileWarpDns,
    pub proxy: MobileProxy,
}

fn default_mode_str() -> String {
    "vpn".to_owned()
}
fn default_transport_str() -> String {
    "automatic".to_owned()
}
fn default_ip_policy_str() -> String {
    "automatic".to_owned()
}
fn default_dns_mode_str() -> String {
    "tunnel".to_owned()
}

#[derive(Debug, Default, Deserialize)]
pub struct MobileDirectDns {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub doh_path: String,
    #[serde(default)]
    pub bootstrap_ips: Vec<String>,
    #[serde(default)]
    pub port: u16,
}

#[derive(Debug, Default, Deserialize)]
pub struct MobileWarpDns {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub doh_path: String,
    #[serde(default)]
    pub bootstrap_ips: Vec<String>,
    #[serde(default)]
    pub port: u32,
}

#[derive(Debug, Deserialize)]
pub struct MobileFrontends {
    pub tunnel: bool,
    pub socks5: bool,
    pub http: bool,
}

#[derive(Debug, Deserialize)]
pub struct MobileProxy {
    #[serde(default)]
    pub socks5_listeners: Option<Vec<SocketAddr>>,
    #[serde(default)]
    pub http_listeners: Option<Vec<SocketAddr>>,
    #[serde(default = "default_loopback_v4")]
    pub socks_ipv4: String,
    #[serde(default = "default_loopback_v6")]
    pub socks_ipv6: String,
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,
    #[serde(default = "default_loopback_v4")]
    pub http_ipv4: String,
    #[serde(default = "default_loopback_v6")]
    pub http_ipv6: String,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default = "default_proxy_dns_mode")]
    pub dns_mode: String,
    #[serde(default = "default_proxy_dns_v4")]
    pub dns_v4: String,
    #[serde(default = "default_proxy_dns_v6")]
    pub dns_v6: String,
    #[serde(default)]
    pub auth_username: Option<String>,
}

fn default_loopback_v4() -> String {
    "127.0.0.1".to_owned()
}
fn default_loopback_v6() -> String {
    "::1".to_owned()
}
fn default_socks_port() -> u16 {
    1080
}
fn default_http_port() -> u16 {
    8080
}
fn default_proxy_dns_mode() -> String {
    "remote".to_owned()
}
fn default_proxy_dns_v4() -> String {
    usque_core::config::DEFAULT_DNS_V4.to_string()
}
fn default_proxy_dns_v6() -> String {
    usque_core::config::DEFAULT_DNS_V6.to_string()
}

fn parse_field<T: FromStr>(raw: &str, label: &str) -> Result<T, String> {
    raw.parse::<T>()
        .map_err(|_| format!("invalid {label}: {raw}"))
}

pub fn parse_mobile_profile_value(value: &Value) -> Result<Profile, String> {
    let encoded = serde_json::to_string(value).map_err(|e| format!("invalid profile JSON: {e}"))?;
    parse_mobile_profile(&encoded)
}

pub fn parse_mobile_profile(json_str: &str) -> Result<Profile, String> {
    if json_str.len() > MAX_PROFILE_JSON_BYTES {
        return Err("CONFIGURATION_INVALID".to_owned());
    }
    let source: MobileProfileInput =
        serde_json::from_str(json_str).map_err(|e| format!("invalid profile: {e}"))?;
    mobile_profile_to_core(source)
}

pub fn mobile_profile_to_core(source: MobileProfileInput) -> Result<Profile, String> {
    let mode = match source.mode.as_str() {
        "vpn" => OperatingMode::Vpn,
        "socks5" => OperatingMode::Socks5,
        "httpProxy" => OperatingMode::HttpProxy,
        _ => return Err("CONFIGURATION_INVALID".to_owned()),
    };
    let transport = match source.transport.as_str() {
        "automatic" => TransportPolicy::Auto,
        "http3" => TransportPolicy::Http3,
        "http2" => TransportPolicy::Http2,
        _ => return Err("CONFIGURATION_INVALID".to_owned()),
    };
    let ip_policy = match source.ip_policy.as_str() {
        "automatic" => IpPolicy::Auto,
        "preferIpv4" => IpPolicy::PreferIpv4,
        "preferIpv6" => IpPolicy::PreferIpv6,
        "ipv4Only" => IpPolicy::Ipv4Only,
        "ipv6Only" => IpPolicy::Ipv6Only,
        _ => return Err("CONFIGURATION_INVALID".to_owned()),
    };
    let dns_mode = match source.dns_mode.as_str() {
        "tunnel" => DnsMode::Tunnel,
        "localConfigured" => DnsMode::LocalConfigured,
        "system" => DnsMode::System,
        _ => return Err("CONFIGURATION_INVALID".to_owned()),
    };
    let proxy_dns_mode = match source.proxy.dns_mode.as_str() {
        "remote" => ProxyDnsMode::Remote,
        "localConfigured" => ProxyDnsMode::LocalConfigured,
        "system" => ProxyDnsMode::System,
        "edgeResolved" => ProxyDnsMode::EdgeResolved,
        _ => return Err("CONFIGURATION_INVALID".to_owned()),
    };
    let direct_dns_mode = match source.direct_dns.mode.as_str() {
        "" | "physicalSystem" => DirectDnsMode::PhysicalSystem,
        "doh" => DirectDnsMode::Doh,
        "dot" => DirectDnsMode::Dot,
        _ => return Err("CONFIGURATION_INVALID".to_owned()),
    };
    let mut direct_dns = DirectDnsSettings {
        mode: direct_dns_mode,
        server_name: source.direct_dns.server_name,
        doh_path: source.direct_dns.doh_path,
        bootstrap_ips: source
            .direct_dns
            .bootstrap_ips
            .iter()
            .map(|ip| parse_field(ip, "direct DNS bootstrap IP"))
            .collect::<Result<Vec<_>, _>>()?,
        port: source.direct_dns.port,
    };
    direct_dns.canonicalize();

    let mut warp_dns = WarpDnsSettings {
        mode: match source.warp_dns.mode.as_str() {
            "" | "plain" => WarpDnsMode::Plain,
            "doh" => WarpDnsMode::Doh,
            "dot" => WarpDnsMode::Dot,
            _ => return Err("WARP_DNS_MODE_INVALID".to_owned()),
        },
        server_name: source.warp_dns.server_name,
        doh_path: source.warp_dns.doh_path,
        bootstrap_ips: source
            .warp_dns
            .bootstrap_ips
            .iter()
            .map(|ip| {
                ip.parse::<IpAddr>()
                    .map_err(|_| "WARP_DNS_BOOTSTRAP_INVALID".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?,
        port: u16::try_from(source.warp_dns.port)
            .map_err(|_| "WARP_DNS_PORT_INVALID".to_owned())?,
    };
    warp_dns.canonicalize();

    let frontends = source
        .frontends
        .map(|f| FrontendSettings {
            tunnel: f.tunnel,
            socks5: f.socks5,
            http: f.http,
        })
        .unwrap_or_else(|| match mode {
            OperatingMode::Vpn => FrontendSettings::android_default(),
            OperatingMode::Socks5 => FrontendSettings {
                tunnel: false,
                socks5: true,
                http: true,
            },
            OperatingMode::HttpProxy => FrontendSettings {
                tunnel: false,
                socks5: false,
                http: true,
            },
        });

    let socks_ipv4: IpAddr = parse_field(&source.proxy.socks_ipv4, "SOCKS5 IPv4")?;
    let socks_ipv6: IpAddr = parse_field(&source.proxy.socks_ipv6, "SOCKS5 IPv6")?;
    let http_ipv4: IpAddr = parse_field(&source.proxy.http_ipv4, "HTTP IPv4")?;
    let http_ipv6: IpAddr = parse_field(&source.proxy.http_ipv6, "HTTP IPv6")?;
    let proxy_dns_v4: IpAddr = parse_field(&source.proxy.dns_v4, "proxy DNS IPv4")?;
    let proxy_dns_v6: IpAddr = parse_field(&source.proxy.dns_v6, "proxy DNS IPv6")?;
    let auth_username = source
        .proxy
        .auth_username
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty());

    let mut profile = Profile {
        chain_exit: source.chain_exit,
        vpn_gate: source.vpn_gate,
        id: parse_field(&source.id, "profile ID")?,
        data_plane: source.data_plane,
        name: source.name,
        mode,
        frontends,
        transport,
        congestion_control: source.congestion_control,
        tls_fingerprint: source.tls_fingerprint,
        masque_connections: source.masque_connections,
        endpoint: EndpointSettings {
            ipv4: parse_field(&source.endpoint_v4, "endpoint IPv4")?,
            ipv6: parse_field(&source.endpoint_v6, "endpoint IPv6")?,
            port: source.endpoint_port,
            sni: source.sni,
            selection: source.endpoint_selection,
            preset_region: source.endpoint_preset_region,
            subscription_id: source.endpoint_subscription_id,
        },
        ip_policy,
        mtu: source.mtu,
        dns_mode,
        dns_servers: vec![
            parse_field(&source.dns_v4, "DNS IPv4")?,
            parse_field(&source.dns_v6, "DNS IPv6")?,
        ],
        allow_lan: source.allow_lan,
        disable_quic: source.disable_quic,
        split_exclusions: source
            .bypass_cidrs
            .iter()
            .map(|c| parse_field(c, "bypass CIDR"))
            .collect::<Result<Vec<_>, _>>()?,
        kill_switch: source.kill_switch,
        auto_connect: source.auto_connect,
        geo_direct_countries: source.geo_direct_countries,
        bypass_domains: source.bypass_domains,
        routing: source.routing.unwrap_or_default(),
        direct_dns,
        warp_dns,
        subscription_endpoint: None,
        proxy: ProxySettings {
            socks5_listeners: source.proxy.socks5_listeners.unwrap_or_else(|| {
                vec![
                    SocketAddr::new(socks_ipv4, source.proxy.socks_port),
                    SocketAddr::new(socks_ipv6, source.proxy.socks_port),
                ]
            }),
            http_listeners: source.proxy.http_listeners.unwrap_or_else(|| {
                vec![
                    SocketAddr::new(http_ipv4, source.proxy.http_port),
                    SocketAddr::new(http_ipv6, source.proxy.http_port),
                ]
            }),
            system_proxy: false,
            udp_idle_timeout_seconds: usque_core::config::DEFAULT_PROXY_UDP_IDLE_TIMEOUT_SECONDS,
            dns_mode: proxy_dns_mode,
            dns_servers: vec![proxy_dns_v4, proxy_dns_v6],
            auth_username,
            auth_password: None,
        },
    };
    profile.canonicalize_mode();
    profile
        .canonicalize_geo_direct()
        .map_err(|e| e.to_string())?;
    profile.canonicalize_direct_dns();
    profile.canonicalize_warp_dns();
    Ok(profile)
}

fn listener_for_family(listeners: &[SocketAddr], ipv4: bool, default_port: u16) -> SocketAddr {
    if let Some(found) = listeners.iter().find(|addr| addr.is_ipv4() == ipv4) {
        return *found;
    }
    if ipv4 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), default_port)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), default_port)
    }
}

pub fn profile_to_mobile_value(
    profile: &Profile,
    binding: Option<&IdentityProvider>,
    managed_endpoint_ips_present: bool,
) -> Value {
    let dns_ipv4 = profile
        .dns_servers
        .iter()
        .find(|addr| addr.is_ipv4())
        .copied()
        .unwrap_or_else(|| usque_core::config::DEFAULT_DNS_V4.into());
    let dns_ipv6 = profile
        .dns_servers
        .iter()
        .find(|addr| addr.is_ipv6())
        .copied()
        .unwrap_or_else(|| usque_core::config::DEFAULT_DNS_V6.into());
    let socks_ipv4 = listener_for_family(&profile.proxy.socks5_listeners, true, 1080);
    let socks_ipv6 = listener_for_family(&profile.proxy.socks5_listeners, false, 1080);
    let http_ipv4 = listener_for_family(&profile.proxy.http_listeners, true, 8080);
    let http_ipv6 = listener_for_family(&profile.proxy.http_listeners, false, 8080);

    json!({
        "id": profile.id.to_string(),
        "vpn_gate": profile.vpn_gate,
        "chain_exit": profile.chain_exit,
        "name": profile.name,
        "mode": match profile.mode {
            OperatingMode::Vpn => "vpn",
            OperatingMode::Socks5 => "socks5",
            OperatingMode::HttpProxy => "httpProxy",
        },
        "frontends": {
            "tunnel": profile.frontends.tunnel,
            "socks5": profile.frontends.socks5,
            "http": profile.frontends.http,
        },
        "transport": match profile.transport {
            TransportPolicy::Auto => "automatic",
            TransportPolicy::Http3 => "http3",
            TransportPolicy::Http2 => "http2",
        },
        "congestion_control": profile.congestion_control,
        "tls_fingerprint": profile.tls_fingerprint,
        "masque_connections": profile.masque_connections,
        "data_plane": profile.data_plane,
        "disable_quic": profile.disable_quic,
        "ip_policy": match profile.ip_policy {
            IpPolicy::Auto => "automatic",
            IpPolicy::PreferIpv4 => "preferIpv4",
            IpPolicy::PreferIpv6 => "preferIpv6",
            IpPolicy::Ipv4Only => "ipv4Only",
            IpPolicy::Ipv6Only => "ipv6Only",
        },
        "endpoint_v4": profile.endpoint.ipv4.to_string(),
        "endpoint_v6": profile.endpoint.ipv6.to_string(),
        "endpoint_selection": profile.endpoint.selection,
        "endpoint_preset_region": profile.endpoint.preset_region,
        "endpoint_subscription_id": profile.endpoint.subscription_id.map(|id| id.to_string()),
        "endpoint_port": profile.endpoint.port,
        "sni": profile.endpoint.sni,
        "identity_provider": match binding {
            Some(IdentityProvider::Consumer) => "consumer",
            Some(IdentityProvider::ZeroTrust { .. }) => "zero_trust",
            None => "",
        },
        "identity_organization": binding
            .and_then(IdentityProvider::organization)
            .unwrap_or_default(),
        "zero_trust_endpoint_ready": !matches!(binding, Some(IdentityProvider::ZeroTrust { .. }))
            || managed_endpoint_ips_present,
        "mtu": profile.mtu,
        "dns_v4": dns_ipv4.to_string(),
        "dns_v6": dns_ipv6.to_string(),
        "dns_mode": match profile.dns_mode {
            DnsMode::Tunnel => "tunnel",
            DnsMode::LocalConfigured => "localConfigured",
            DnsMode::System => "system",
        },
        "kill_switch": profile.kill_switch,
        "allow_lan": profile.allow_lan,
        "auto_connect": profile.auto_connect,
        "bypass_cidrs": profile
            .split_exclusions
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "geo_direct_countries": profile.geo_direct_countries,
        "bypass_domains": profile.bypass_domains,
        "routing": profile.routing,
        "warp_dns": {
            "mode": match profile.warp_dns.mode {
                WarpDnsMode::Plain => "plain",
                WarpDnsMode::Doh => "doh",
                WarpDnsMode::Dot => "dot",
            },
            "server_name": profile.warp_dns.server_name,
            "doh_path": profile.warp_dns.doh_path,
            "bootstrap_ips": profile.warp_dns.bootstrap_ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "port": profile.warp_dns.port,
        },
        "direct_dns": {
            "mode": match profile.direct_dns.mode {
                DirectDnsMode::PhysicalSystem => "physicalSystem",
                DirectDnsMode::Doh => "doh",
                DirectDnsMode::Dot => "dot",
            },
            "server_name": profile.direct_dns.server_name,
            "doh_path": profile.direct_dns.doh_path,
            "bootstrap_ips": profile
                .direct_dns
                .bootstrap_ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            "port": profile.direct_dns.port,
        },
        "proxy": {
            "socks_ipv4": socks_ipv4.ip().to_string(),
            "socks5_listeners": profile.proxy.socks5_listeners.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "http_listeners": profile.proxy.http_listeners.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "socks_ipv6": socks_ipv6.ip().to_string(),
            "socks_port": socks_ipv4.port(),
            "http_ipv4": http_ipv4.ip().to_string(),
            "http_ipv6": http_ipv6.ip().to_string(),
            "http_port": http_ipv4.port(),
            "dns_mode": match profile.proxy.dns_mode {
                ProxyDnsMode::Remote => "remote",
                ProxyDnsMode::LocalConfigured => "localConfigured",
                ProxyDnsMode::System => "system",
                ProxyDnsMode::EdgeResolved => "edgeResolved",
            },
            "dns_v4": profile
                .proxy
                .dns_servers
                .iter()
                .find(|s| s.is_ipv4())
                .copied()
                .unwrap_or_else(|| usque_core::config::DEFAULT_DNS_V4.into())
                .to_string(),
            "dns_v6": profile
                .proxy
                .dns_servers
                .iter()
                .find(|s| s.is_ipv6())
                .copied()
                .unwrap_or_else(|| usque_core::config::DEFAULT_DNS_V6.into())
                .to_string(),
            "system_proxy": false,
            "auth_username": profile
                .proxy
                .listener_auth_username()
                .unwrap_or_default(),
        }
    })
}

pub fn decode_warp_identity(secret: &[u8]) -> Result<WarpIdentity, String> {
    let text = std::str::from_utf8(secret).map_err(|_| "INVALID_WARP_SECRET".to_owned())?;
    parse_manual_warp_secret(text).map_err(|_| "INVALID_WARP_SECRET".to_owned())
}

pub fn build_profile_catalog_json(config: &AppConfig, vault: &dyn SecretStore) -> Value {
    let active_id = config
        .active_profile_id
        .or_else(|| config.profiles.first().map(|a| a.id))
        .unwrap_or(usque_core::DEFAULT_PROFILE_ID);

    let profiles_json: Vec<Value> = config
        .runtime_profiles()
        .iter()
        .map(|profile| {
            let binding = config.identity_bindings.get(&profile.id);
            let has_managed_ips = config
                .account(profile.id)
                .and_then(|a| a.managed_endpoint_ips.as_ref())
                .is_some();
            profile_to_mobile_value(profile, binding, has_managed_ips)
        })
        .collect();

    let shared_profile = config.network.hydrate(&Account::default_account());
    let shared_json = profile_to_mobile_value(&shared_profile, None, false);

    let mut identity_statuses = Vec::with_capacity(config.profiles.len());
    for account in &config.profiles {
        let binding = config.identity_bindings.get(&account.id);
        let registered_v4 = account
            .managed_endpoint_ips
            .as_ref()
            .map(|ips| ips.ipv4.to_string())
            .unwrap_or_default();
        let registered_v6 = account
            .managed_endpoint_ips
            .as_ref()
            .map(|ips| ips.ipv6.to_string())
            .unwrap_or_default();

        let (state, parsed_identity) = match vault.get_secret(account.id, RECORD_WARP_SECRET) {
            Ok(Some(secret)) => match decode_warp_identity(&secret) {
                Ok(id) => ("ready", Some(id)),
                Err(_) => ("invalid", None),
            },
            Ok(None) => ("missing", None),
            Err(_) => ("locked", None),
        };

        let effective_provider = parsed_identity
            .as_ref()
            .map(WarpIdentity::provider)
            .or(binding);

        let (provider_name, org_name, license_state, account_type) = match effective_provider {
            Some(IdentityProvider::ZeroTrust { organization }) => (
                "zeroTrust",
                organization.as_str(),
                "notApplicable",
                "Zero Trust",
            ),
            _ => {
                let entitlement = config
                    .consumer_entitlements
                    .get(&account.id)
                    .copied()
                    .or_else(|| parsed_identity.as_ref().and_then(WarpIdentity::entitlement));
                let has_license = parsed_identity
                    .as_ref()
                    .and_then(WarpIdentity::license)
                    .is_some_and(|k| !k.trim().is_empty());
                let (lic, acc_type) = match entitlement {
                    Some(ConsumerEntitlement::WarpPlus) => ("warpPlus", "WARP+"),
                    Some(ConsumerEntitlement::Free) if !has_license => ("free", "Free"),
                    _ if has_license => ("warpPlus", "WARP+"),
                    _ if state == "ready" => ("free", "Free"),
                    _ => ("unknown", ""),
                };
                ("consumer", "", lic, acc_type)
            }
        };

        identity_statuses.push(json!({
            "profile_id": account.id.to_string(),
            "state": state,
            "license_state": license_state,
            "account_type": account_type,
            "cleanup_pending": false,
            "provider": provider_name,
            "organization": org_name,
            "registered_endpoint_ipv4": registered_v4,
            "registered_endpoint_ipv6": registered_v6,
        }));
    }

    json!({
        "profiles": profiles_json,
        "active_profile_id": active_id.to_string(),
        "shared_network_profile": shared_json,
        "identity_statuses": identity_statuses,
    })
}
