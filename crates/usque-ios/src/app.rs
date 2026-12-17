//! Main iOS Flutter Runner application controller and command router.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use usque_core::{
    Account, AppConfig, CREDENTIAL_CHECK_TIMEOUT, CongestionControlAlgorithm, ConsumerEntitlement,
    ConsumerRegistrationClient, CredentialCheck, DiagnosticCategory, DiagnosticCheckStatus,
    DiagnosticFinding, DiagnosticMode, DiagnosticSession, DiagnosticSessionState, ExitInfo,
    IdentityProvider, ManagedEndpointIps, Profile, RegistrationOptions, TlsFingerprint,
    UpstreamConfigImport, UpstreamEndpoints, UtcTimestamp, WarpIdentity,
    chain_exit::{ChainProfileRequest, prepare_selection, profile_command},
    endpoint_subscriptions::{
        EndpointSubscription, EndpointSubscriptionCommand, EndpointSubscriptionStore,
        MAX_SUBSCRIPTION_BODY_BYTES, SubscriptionError, catalog_revision,
        fetch_subscription_direct, parse_subscription_body, validate_subscription_name,
        validate_subscription_url,
    },
    geo_rules::{
        GeoProgress, download_geo_rules, global_geosite_status, list_geo_rules, update_ads_rules,
        update_all_geo_rules,
    },
    network_settings::{ApplyStatus, NetworkSettingsPatch, NetworkSettingsState, merge_patch},
    scenarios::{self, ScenarioCommand, ScenarioContext},
    storage::{ConfigStore, StoreError},
    update::{UpdateChecker, UpdateInfo},
    validate_proxy_password, validate_proxy_username,
    vpngate::{
        CatalogueHttp, CatalogueStore, DirectCatalogueHttp, DirectoryDownloader, DirectoryError,
        DownloadStage, ListQuery, NodeAction, NodeRequest, WarpCatalogueSource,
    },
};
use usque_geo::{AdsRules, GeoDownloader, ReqwestFetch, UpdateStatus};
use usque_transport::{
    ChainExitStart, DataPlaneRuntime, MasqueTlsIdentity, NoopSocketProtector, SocketProtector,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::profile_codec::{
    build_profile_catalog_json, decode_warp_identity, parse_mobile_profile_value,
    profile_to_mobile_value,
};
use crate::snapshot::{RateTracker, disconnected_snapshot_json, runtime_snapshot_json};
use crate::tunnel::{
    SerializedChain, TunnelSessionPayload, build_compact_geo_policy, spawn_exit_probe,
};
use crate::vault::{
    CallbackLifetime, RECORD_PROXY_PASSWORD, RECORD_WARP_SECRET, SecretStore, SharedProfileCipher,
};

pub type EventCallback = unsafe extern "C" fn(*mut c_void, *const u8, usize);

#[derive(Debug)]
pub struct AppError {
    pub code: String,
    pub message: String,
}

impl AppError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

struct EventEmitter {
    callback: Option<EventCallback>,
    context: usize,
    lifetime: Arc<CallbackLifetime>,
}

// SAFETY: `context` outlives `EventEmitter` until `lifetime.deactivate()`.
unsafe impl Send for EventEmitter {}
// SAFETY: Same synchronization guarantee as `Send`.
unsafe impl Sync for EventEmitter {}

impl EventEmitter {
    fn emit(&self, payload: &Value) {
        let Some(cb) = self.callback else { return };
        if !self.lifetime.is_active() {
            return;
        }
        if let Ok(bytes) = serde_json::to_vec(payload)
            && !bytes.is_empty()
        {
            // SAFETY: `cb` and `context` remain valid while `lifetime` is active.
            unsafe {
                cb(self.context as *mut c_void, bytes.as_ptr(), bytes.len());
            }
        }
    }
}

struct LocalProxySession {
    runtime: DataPlaneRuntime,
    profile: Profile,
    probe_task: JoinHandle<()>,
    cancel: CancellationToken,
    connected_at: UtcTimestamp,
    rates: RateTracker,
    exit_info: Arc<Mutex<Option<ExitInfo>>>,
}

struct DisconnectedWarpCatalogue;

#[async_trait]
impl WarpCatalogueSource for DisconnectedWarpCatalogue {
    async fn open(
        &self,
        _cancel: &CancellationToken,
    ) -> Result<Arc<dyn CatalogueHttp>, DirectoryError> {
        Err(DirectoryError::Unavailable)
    }
}

pub struct AppController {
    config_dir: PathBuf,
    store: ConfigStore,
    vault: Arc<dyn SecretStore>,
    emitter: Arc<EventEmitter>,
    lifetime: Arc<CallbackLifetime>,
    tokio_rt: tokio::runtime::Runtime,
    settings_state: Mutex<NetworkSettingsState>,
    diagnostics: Mutex<Option<DiagnosticSession>>,
    local_proxy: Mutex<Option<LocalProxySession>>,
    vpngate_downloader: Arc<DirectoryDownloader>,
    #[cfg(feature = "wireguard")]
    warp_wg_manager: Arc<usque_transport::warp_wireguard::Manager>,
    #[cfg(feature = "wireguard")]
    proton_manager: Arc<usque_transport::proton_vpn::Manager>,
}

impl Drop for AppController {
    fn drop(&mut self) {
        self.stop_local_proxy();
        self.lifetime.deactivate();
    }
}

impl AppController {
    pub fn new(
        config_dir: PathBuf,
        vault: Arc<dyn SecretStore>,
        event_cb: Option<EventCallback>,
        context: *mut c_void,
        lifetime: Arc<CallbackLifetime>,
    ) -> Option<Self> {
        let _ = std::fs::create_dir_all(&config_dir);
        let tokio_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .ok()?;
        let config_path = config_dir.join("profiles-v2.json");
        let store = ConfigStore::new(&config_path).with_cache_directory(config_dir.clone());
        let emitter = Arc::new(EventEmitter {
            callback: event_cb,
            context: context as usize,
            lifetime: Arc::clone(&lifetime),
        });
        let vpngate_downloader =
            Arc::new(DirectoryDownloader::new(CatalogueStore::new(&config_dir)));
        #[cfg(feature = "wireguard")]
        let cipher: Arc<dyn usque_core::chain_exit::store::ProfileCipher> =
            Arc::new(SharedProfileCipher(Arc::clone(&vault)));
        #[cfg(feature = "wireguard")]
        let warp_wg_manager = Arc::new(usque_transport::warp_wireguard::Manager::new(
            config_path.clone(),
            Arc::clone(&cipher),
        ));
        #[cfg(feature = "wireguard")]
        let proton_manager = Arc::new(usque_transport::proton_vpn::Manager::new(
            config_path,
            cipher,
        ));

        Some(Self {
            config_dir,
            store,
            vault,
            emitter,
            lifetime,
            tokio_rt,
            settings_state: Mutex::new(NetworkSettingsState::default()),
            diagnostics: Mutex::new(None),
            local_proxy: Mutex::new(None),
            vpngate_downloader,
            #[cfg(feature = "wireguard")]
            warp_wg_manager,
            #[cfg(feature = "wireguard")]
            proton_manager,
        })
    }

    pub fn invoke(&self, method: &str, args: Value) -> Result<Value, AppError> {
        match method {
            "getCapabilities" => Ok(self.capabilities_json()),
            "importLegacyProfiles" => self.import_legacy_profiles(&args),
            "upsertProfile" => self.upsert_profile(&args),
            "renameProfile" => self.rename_profile(&args),
            "deleteProfile" => self.delete_profile(&args),
            "setActiveProfile" => self.set_active_profile(&args),
            "reconfigureActiveProfile" => self.reconfigure_active_profile(&args),
            "activeProfileMap" => self.active_profile_map(),
            "getInitialIdentityState" => self.get_initial_identity_state(&args),
            "initializeIdentity" => self.initialize_identity(&args),
            "provisionIdentity" => self.provision_identity(&args),
            "createProfileWithIdentity" => self.create_profile_with_identity(&args),
            "getLicenseKey" => self.get_license_key(&args),
            "updateLicenseKey" => self.update_license_key(&args),
            "unbindLicenseKey" => self.unbind_license_key(&args),
            "updateProxyAuth" => self.update_proxy_auth(&args),
            "exportWarpSecretJson" => self.export_warp_secret_json(&args),
            "getNetworkSettingsState" => self.get_network_settings_state(),
            "saveNetworkSettings" => self.save_network_settings(&args),
            "scenarioCommand" => self.scenario_command(&args),
            "endpointSubscriptionCommand" => self.endpoint_subscription_command(&args),
            "chainProfile" => self.chain_profile_command(&args),
            "warpWireguard" => self.warp_wireguard_command(&args),
            "listVpnGate" => self.list_vpn_gate(&args),
            "refreshVpnGate" => self.refresh_vpn_gate(&args),
            "vpnGateNode" => self.vpn_gate_node(&args),
            "protonVpn" => self.proton_vpn_command(&args),
            "listGeoRules" => self.list_geo_rules_cmd(),
            "downloadGeoRules" => self.download_geo_rules_cmd(&args),
            "updateAllGeoRules" => self.update_all_geo_rules_cmd(),
            "updateAdsRules" => self.update_ads_rules_cmd(),
            "startDiagnostics" => self.start_diagnostics(&args),
            "cancelDiagnostics" => self.cancel_diagnostics(&args),
            "getDiagnostics" => self.get_diagnostics(),
            "getConnectionTimeline" => Ok(json!({})),
            "buildDiagnosticBundle" => self.build_diagnostic_bundle(&args),
            "checkForUpdates" => self.check_for_updates(),
            "prepareConnect" => self.prepare_connect(&args),
            "disconnect" => {
                self.stop_local_proxy();
                Ok(disconnected_snapshot_json())
            }
            "snapshot" => Ok(self.local_snapshot_json()),
            "clearAllData" => self.clear_all_data(&args),
            _ => Err(AppError::new(
                "UNSUPPORTED_METHOD",
                format!("Unsupported iOS engine method: {method}"),
            )),
        }
    }

    fn capabilities_json(&self) -> Value {
        json!({
            "vpn": true,
            "system_proxy": false,
            "network_settings_application": true,
            "connection_scenarios": true,
            "account_metadata_mutations": true,
            "shared_proxy_auth_application": true,
            "l4_tcp": true,
            "l4_tun_tcp": true,
            "l4_dns_conversion": true,
            "vpn_gate_tcp": true,
            "vpn_gate_pool_favorites": true,
            "vpn_gate_epoch_requests": true,
            "chain_profile_import": true,
            "warp_config_import": true,
            "chain_openvpn_udp": true,
            "chain_wireguard": cfg!(feature = "wireguard"),
            "chain_warp_wireguard": cfg!(feature = "wireguard"),
            "proton_account_warp_fallback": cfg!(feature = "wireguard"),
            "proton_server_switching": cfg!(feature = "wireguard"),
            "chain_proton_vpn": cfg!(feature = "wireguard"),
            "continuous_connection": true,
            "chain_http_proxy": true,
            "chain_socks5_proxy": true,
            "chain_proxy_encrypted_dns": true,
            "custom_bypass": true,
            "automatic_endpoints": true,
            "endpoint_presets": true,
            "zero_trust_endpoint_editing": true,
            "endpoint_subscriptions": true,
            "endpoint_subscription_domain_endpoints": true,
            "endpoint_subscription_probe": false,
            "endpoint_subscription_connected_tun_probe": false,
            "routing_rules": true,
            "live_ads_rules": true,
            "chain_openvpn_multi_endpoint": true,
            "application_quic_blocking": true,
            "network_quality": false,
            "encrypted_direct_dns": usque_transport::ENCRYPTED_DIRECT_DNS_ENABLED,
            "encrypted_warp_dns": usque_transport::ENCRYPTED_DIRECT_DNS_ENABLED,
            "quic_migration": usque_transport::PRODUCTION_NETWORK_FEATURES.quic_migration,
            "automatic_pmtu": usque_transport::PRODUCTION_NETWORK_FEATURES.automatic_pmtu,
            "h3_congestion_control_algorithms": CongestionControlAlgorithm::ALL.to_vec(),
            "tls_fingerprints": TlsFingerprint::ALL.to_vec(),
            "max_masque_connections": usque_core::MAX_MASQUE_CONNECTIONS,
            "max_routing_rules_per_kind": usque_core::config::MAX_ROUTING_RULES_PER_KIND,
            "max_routing_target_bytes": usque_core::config::MAX_ROUTING_TARGET_BYTES,
            "l4_masque_connections": true,
        })
    }

    fn load_config(&self) -> Result<AppConfig, AppError> {
        self.store.load_or_default().map_err(|e| {
            AppError::new(
                "CONFIGURATION_INVALID",
                format!("Failed to load configuration: {e}"),
            )
        })
    }

    fn import_legacy_profiles(&self, args: &Value) -> Result<Value, AppError> {
        let incoming = args
            .get("profiles")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let requested_active = args
            .get("active_profile_id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok());

        let (config, ()) = self
            .store
            .update(|cfg| -> Result<(), StoreError> {
                if cfg.profiles.is_empty() {
                    for item in &incoming {
                        if let Ok(profile) = parse_mobile_profile_value(item) {
                            let _ = cfg.upsert_runtime_profile(profile);
                        }
                    }
                    if cfg.profiles.is_empty() {
                        cfg.profiles.push(Account::default_account());
                    }
                    if let Some(active) = requested_active
                        && cfg.account(active).is_some()
                    {
                        cfg.active_profile_id = Some(active);
                    } else if cfg.active_profile_id.is_none() {
                        cfg.active_profile_id = cfg.profiles.first().map(|a| a.id);
                    }
                }
                Ok(())
            })
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e.to_string()))?;

        self.sync_settings_state_with_config(&config);
        Ok(build_profile_catalog_json(&config, self.vault.as_ref()))
    }

    fn upsert_profile(&self, args: &Value) -> Result<Value, AppError> {
        let profile = parse_mobile_profile_value(args)
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e))?;
        let (config, ()) = self
            .store
            .update(|cfg| -> Result<(), StoreError> {
                cfg.upsert_runtime_profile(profile)?;
                Ok(())
            })
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e.to_string()))?;
        self.sync_settings_state_with_config(&config);
        Ok(Value::Null)
    }

    fn rename_profile(&self, args: &Value) -> Result<Value, AppError> {
        let id = parse_uuid_field(args, "profile_id")?;
        let name = args
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::new("INVALID_ARGUMENT", "Missing account name."))?
            .to_owned();
        let (config, ()) = self
            .store
            .update(|cfg| -> Result<(), StoreError> {
                cfg.rename_account(id, name)?;
                Ok(())
            })
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e.to_string()))?;
        self.sync_settings_state_with_config(&config);
        Ok(Value::Null)
    }

    fn delete_profile(&self, args: &Value) -> Result<Value, AppError> {
        let id = parse_uuid_field(args, "profile_id")?;
        let (config, ()) = self
            .store
            .update(|cfg| -> Result<(), StoreError> {
                if cfg.profiles.len() <= 1 {
                    return Err(StoreError::Config(usque_core::ConfigError::NoProfiles));
                }
                cfg.profiles.retain(|a| a.id != id);
                cfg.identity_bindings.remove(&id);
                cfg.consumer_entitlements.remove(&id);
                if cfg.active_profile_id == Some(id) {
                    cfg.active_profile_id = cfg.profiles.first().map(|a| a.id);
                }
                Ok(())
            })
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e.to_string()))?;
        let _ = self.vault.delete_profile_secrets(id);
        self.sync_settings_state_with_config(&config);
        Ok(Value::Null)
    }

    fn set_active_profile(&self, args: &Value) -> Result<Value, AppError> {
        let id = parse_uuid_field(args, "profile_id")?;
        let (config, ()) = self
            .store
            .update(|cfg| -> Result<(), StoreError> {
                if cfg.account(id).is_none() {
                    return Err(StoreError::Config(
                        usque_core::ConfigError::MissingActiveProfile(id),
                    ));
                }
                cfg.active_profile_id = Some(id);
                Ok(())
            })
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e.to_string()))?;
        self.sync_settings_state_with_config(&config);
        Ok(Value::Null)
    }

    fn reconfigure_active_profile(&self, args: &Value) -> Result<Value, AppError> {
        let profile = parse_mobile_profile_value(args)
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e))?;
        let (config, ()) = self
            .store
            .update(|cfg| -> Result<(), StoreError> {
                cfg.active_profile_id = Some(profile.id);
                cfg.upsert_runtime_profile(profile.clone())?;
                Ok(())
            })
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e.to_string()))?;
        self.reconfigure_local_proxy_if_active(&profile);
        self.sync_settings_state_with_config(&config);
        Ok(Value::Null)
    }

    fn active_profile_map(&self) -> Result<Value, AppError> {
        let config = self.load_config()?;
        let profile = config
            .active_profile()
            .ok_or_else(|| AppError::new("CONFIGURATION_INVALID", "No active profile."))?;
        let binding = config.identity_bindings.get(&profile.id);
        let has_ips = config
            .account(profile.id)
            .and_then(|a| a.managed_endpoint_ips.as_ref())
            .is_some();
        Ok(profile_to_mobile_value(&profile, binding, has_ips))
    }

    fn get_initial_identity_state(&self, args: &Value) -> Result<Value, AppError> {
        let id = parse_uuid_field(args, "profile_id")?;
        let has_secret = self
            .vault
            .get_secret(id, RECORD_WARP_SECRET)
            .ok()
            .flatten()
            .is_some_and(|bytes| decode_warp_identity(&bytes).is_ok());
        Ok(json!({
            "profile_id": id.to_string(),
            "operation_id": "",
            "phase": if has_secret { "completed" } else { "idle" },
            "error_code": "",
            "reused": has_secret,
        }))
    }

    fn initialize_identity(&self, args: &Value) -> Result<Value, AppError> {
        let profile_id = parse_uuid_field(args, "profile_id")?;
        let operation_id = args
            .get("operation_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let resume_only = args
            .get("resume_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if let Ok(Some(existing)) = self.vault.get_secret(profile_id, RECORD_WARP_SECRET)
            && decode_warp_identity(&existing).is_ok()
        {
            return Ok(json!({
                "profile_id": profile_id.to_string(),
                "operation_id": operation_id,
                "phase": "completed",
                "error_code": "",
                "reused": true,
            }));
        }
        if resume_only {
            return Ok(json!({
                "profile_id": profile_id.to_string(),
                "operation_id": operation_id,
                "phase": "idle",
                "error_code": "",
                "reused": false,
            }));
        }

        match self.obtain_and_commit_identity(profile_id, None, args) {
            Ok(_) => Ok(json!({
                "profile_id": profile_id.to_string(),
                "operation_id": operation_id,
                "phase": "completed",
                "error_code": "",
                "reused": false,
            })),
            Err(err) => Ok(json!({
                "profile_id": profile_id.to_string(),
                "operation_id": operation_id,
                "phase": "failed",
                "error_code": err.code,
                "reused": false,
            })),
        }
    }

    fn provision_identity(&self, args: &Value) -> Result<Value, AppError> {
        let profile_id = parse_uuid_field(args, "profile_id")?;
        self.obtain_and_commit_identity(profile_id, None, args)?;
        Ok(Value::Null)
    }

    fn create_profile_with_identity(&self, args: &Value) -> Result<Value, AppError> {
        let profile_val = args
            .get("profile")
            .ok_or_else(|| AppError::new("INVALID_ARGUMENT", "Missing profile."))?;
        let incoming = parse_mobile_profile_value(profile_val)
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e))?;
        let config = self.obtain_and_commit_identity(incoming.id, Some(incoming), args)?;
        Ok(build_profile_catalog_json(&config, self.vault.as_ref()))
    }

    fn obtain_and_commit_identity(
        &self,
        profile_id: Uuid,
        new_profile: Option<Profile>,
        args: &Value,
    ) -> Result<AppConfig, AppError> {
        let method = args
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("register");
        let locale = args
            .get("locale")
            .and_then(Value::as_str)
            .unwrap_or("en-US")
            .to_owned();

        let (identity, managed_ips) = match method {
            "register" => {
                let id = self.register_consumer(&locale, None)?;
                (id, None)
            }
            "registerWithLicense" => {
                let key = args
                    .get("license_key")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| AppError::new("LICENSE_KEY_INVALID", "Missing license key."))?;
                let id = self.register_consumer(&locale, Some(key))?;
                (id, None)
            }
            "zeroTrust" => {
                let team = args
                    .get("team_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        AppError::new("ZERO_TRUST_TEAM_INVALID", "Missing team name.")
                    })?;
                let callback = args
                    .get("callback_uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        AppError::new("ZERO_TRUST_CALLBACK_INVALID", "Missing callback URI.")
                    })?;
                let res = self.register_zero_trust(&locale, team, callback)?;
                let ips = ManagedEndpointIps {
                    ipv4: res.endpoint.ipv4,
                    ipv6: res.endpoint.ipv6,
                };
                (res.identity, Some(ips))
            }
            "importConfig" => {
                let raw_b64 = args
                    .get("configuration_b64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        AppError::new("IMPORT_CONFIG_INVALID", "Missing configuration bytes.")
                    })?;
                let raw = Zeroizing::new(
                    BASE64
                        .decode(raw_b64)
                        .map_err(|_| AppError::new("IMPORT_CONFIG_INVALID", "Invalid base64."))?,
                );
                let requested_team = args
                    .get("team_name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let current_cfg = self.load_config()?;
                let bound = current_cfg.identity_bindings.get(&profile_id);
                self.import_config_bytes(&raw, requested_team, bound)?
            }
            _ => {
                return Err(AppError::new(
                    "INITIAL_IDENTITY_UNSUPPORTED",
                    "Unsupported identity provisioning method.",
                ));
            }
        };

        let secret_json = identity.to_portable_secret_json().map_err(|_| {
            AppError::new("IDENTITY_SERIALIZATION_FAILED", "Could not encode secret.")
        })?;
        self.vault
            .put_secret(profile_id, RECORD_WARP_SECRET, secret_json.as_bytes())
            .map_err(|e| AppError::new("KEYCHAIN_WRITE_FAILED", e))?;

        let provider = identity.provider().clone();
        let entitlement = identity.entitlement();

        let (config, ()) = self
            .store
            .update(|cfg| -> Result<(), StoreError> {
                if let Some(mut incoming) = new_profile {
                    if let Some(ips) = &managed_ips {
                        incoming.endpoint.ipv4 = ips.ipv4;
                        incoming.endpoint.ipv6 = ips.ipv6;
                    }
                    if cfg.account(profile_id).is_none() {
                        cfg.insert_account(profile_id, incoming.name.clone(), managed_ips.clone())?;
                    }
                    cfg.upsert_runtime_profile(incoming)?;
                    cfg.active_profile_id = Some(profile_id);
                } else if cfg.account(profile_id).is_none() {
                    cfg.insert_account(profile_id, "Account 1".to_owned(), managed_ips.clone())?;
                }
                if let Some(ips) = managed_ips {
                    let _ = cfg.set_managed_endpoint_ips(profile_id, ips);
                }
                cfg.identity_bindings.insert(profile_id, provider);
                if let Some(ent) = entitlement {
                    cfg.set_consumer_entitlement(profile_id, Some(ent));
                }
                Ok(())
            })
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e.to_string()))?;

        self.sync_settings_state_with_config(&config);
        Ok(config)
    }

    fn register_consumer(
        &self,
        locale: &str,
        license_key: Option<&str>,
    ) -> Result<WarpIdentity, AppError> {
        let client = ConsumerRegistrationClient::new()
            .map_err(|_| AppError::new("REGISTRATION_UNAVAILABLE", "HTTP client unavailable."))?;
        let options = RegistrationOptions {
            terms_accepted: true,
            model: "iOS".to_owned(),
            device_name: None,
            locale: locale.to_owned(),
        };
        self.tokio_rt
            .block_on(async {
                match license_key {
                    Some(key) => client.register_with_license(&options, key).await,
                    None => client.register(&options).await,
                }
            })
            .map_err(|e| AppError::new("REGISTRATION_FAILED", e.to_string()))
    }

    fn register_zero_trust(
        &self,
        locale: &str,
        team: &str,
        callback_uri: &str,
    ) -> Result<usque_core::ZeroTrustRegistrationResult, AppError> {
        let client = ConsumerRegistrationClient::new()
            .map_err(|_| AppError::new("REGISTRATION_UNAVAILABLE", "HTTP client unavailable."))?;
        let options = RegistrationOptions {
            terms_accepted: true,
            model: "iOS".to_owned(),
            device_name: None,
            locale: locale.to_owned(),
        };
        self.tokio_rt
            .block_on(client.register_zero_trust(&options, team, callback_uri))
            .map_err(|e| AppError::new("ZERO_TRUST_REGISTRATION_FAILED", e.to_string()))
    }

    fn import_config_bytes(
        &self,
        raw: &[u8],
        requested_team: &str,
        bound: Option<&IdentityProvider>,
    ) -> Result<(WarpIdentity, Option<ManagedEndpointIps>), AppError> {
        let imported = UpstreamConfigImport::parse(raw)
            .map_err(|e| AppError::new(e.code(), "Invalid upstream config.json."))?;
        let norm_team = if requested_team.trim().is_empty() {
            None
        } else {
            Some(
                usque_core::normalize_zero_trust_team(requested_team).map_err(|_| {
                    AppError::new(
                        "ZERO_TRUST_TEAM_INVALID",
                        "Invalid Zero Trust organization.",
                    )
                })?,
            )
        };
        let provider = imported
            .resolve_provider(norm_team.as_deref(), bound)
            .map_err(|e| AppError::new(e.code(), "Could not determine identity provider."))?;
        match provider {
            IdentityProvider::Consumer => {
                let identity = imported
                    .into_identity(IdentityProvider::Consumer, None)
                    .map_err(|e| AppError::new(e.code(), "Invalid WARP identity."))?;
                let check = if let Ok(client) = ConsumerRegistrationClient::new() {
                    self.tokio_rt
                        .block_on(client.check_credentials(&identity, CREDENTIAL_CHECK_TIMEOUT))
                } else {
                    CredentialCheck::Unverified
                };
                match check {
                    CredentialCheck::Rejected => Err(AppError::new(
                        "IMPORT_CREDENTIALS_REJECTED",
                        "Cloudflare rejected the imported credentials.",
                    )),
                    CredentialCheck::Verified(ent) => {
                        Ok((identity.with_entitlement(Some(ent)), None))
                    }
                    CredentialCheck::Unverified => Ok((identity, None)),
                }
            }
            zt @ IdentityProvider::ZeroTrust { .. } => {
                let pair = imported
                    .zero_trust_endpoints()
                    .map_err(|e| AppError::new(e.code(), "Missing Zero Trust endpoints."))?;
                let identity = imported
                    .into_identity(zt, None)
                    .map_err(|e| AppError::new(e.code(), "Invalid Zero Trust identity."))?;
                Ok((identity, Some(pair)))
            }
        }
    }

    fn get_license_key(&self, args: &Value) -> Result<Value, AppError> {
        let id = parse_uuid_field(args, "profile_id")?;
        let secret = self
            .vault
            .get_secret(id, RECORD_WARP_SECRET)
            .map_err(|e| AppError::new("KEYCHAIN_READ_FAILED", e))?
            .ok_or_else(|| AppError::new("IDENTITY_MISSING", "No stored identity."))?;
        let identity = decode_warp_identity(&secret)
            .map_err(|e| AppError::new("INVALID_STORED_IDENTITY", e))?;
        Ok(json!({
            "license_key": identity.license().unwrap_or_default(),
        }))
    }

    fn update_license_key(&self, args: &Value) -> Result<Value, AppError> {
        let id = parse_uuid_field(args, "profile_id")?;
        let key = args
            .get("license_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::new("LICENSE_KEY_INVALID", "Missing license key."))?;
        let secret = self
            .vault
            .get_secret(id, RECORD_WARP_SECRET)
            .map_err(|e| AppError::new("KEYCHAIN_READ_FAILED", e))?
            .ok_or_else(|| AppError::new("IDENTITY_MISSING", "No stored identity."))?;
        let identity = decode_warp_identity(&secret)
            .map_err(|e| AppError::new("INVALID_STORED_IDENTITY", e))?;

        let client = ConsumerRegistrationClient::new()
            .map_err(|_| AppError::new("REGISTRATION_UNAVAILABLE", "HTTP client unavailable."))?;
        let updated = self
            .tokio_rt
            .block_on(async {
                client.bind_license(&identity, key).await?;
                let refreshed = client.refresh_endpoint_pin(&identity, None).await?;
                let status = client.account_status(&identity).await.ok();
                let ent = status
                    .map(|s| s.entitlement)
                    .unwrap_or(ConsumerEntitlement::WarpPlus);
                let device_id = identity.device_id().to_owned();
                let access_token = identity.access_token().to_owned();
                WarpIdentity::from_secure_records(
                    identity.key_pair,
                    refreshed.endpoint_pin,
                    device_id,
                    access_token,
                    Some(key.to_owned()),
                    IdentityProvider::Consumer,
                    Some(ent),
                    refreshed.assigned_ipv4,
                    refreshed.assigned_ipv6,
                )
                .map_err(usque_core::RegistrationError::Identity)
            })
            .map_err(|e| AppError::new("LICENSE_UPDATE_FAILED", e.to_string()))?;

        let encoded = updated
            .to_portable_secret_json()
            .map_err(|_| AppError::new("IDENTITY_SERIALIZATION_FAILED", "Encoding failed."))?;
        self.vault
            .put_secret(id, RECORD_WARP_SECRET, encoded.as_bytes())
            .map_err(|e| AppError::new("KEYCHAIN_WRITE_FAILED", e))?;
        let ent = updated.entitlement();
        let _ = self.store.update(|cfg| -> Result<(), StoreError> {
            cfg.set_consumer_entitlement(id, ent);
            Ok(())
        });
        Ok(Value::Null)
    }

    fn unbind_license_key(&self, args: &Value) -> Result<Value, AppError> {
        let id = parse_uuid_field(args, "profile_id")?;
        let secret = self
            .vault
            .get_secret(id, RECORD_WARP_SECRET)
            .map_err(|e| AppError::new("KEYCHAIN_READ_FAILED", e))?
            .ok_or_else(|| AppError::new("IDENTITY_MISSING", "No stored identity."))?;
        let identity = decode_warp_identity(&secret)
            .map_err(|e| AppError::new("INVALID_STORED_IDENTITY", e))?;

        let client = ConsumerRegistrationClient::new()
            .map_err(|_| AppError::new("REGISTRATION_UNAVAILABLE", "HTTP client unavailable."))?;
        let updated = self
            .tokio_rt
            .block_on(async {
                client.unbind_license(&identity).await?;
                let refreshed = client.refresh_endpoint_pin(&identity, None).await?;
                let device_id = identity.device_id().to_owned();
                let access_token = identity.access_token().to_owned();
                WarpIdentity::from_secure_records(
                    identity.key_pair,
                    refreshed.endpoint_pin,
                    device_id,
                    access_token,
                    None,
                    IdentityProvider::Consumer,
                    Some(ConsumerEntitlement::Free),
                    refreshed.assigned_ipv4,
                    refreshed.assigned_ipv6,
                )
                .map_err(usque_core::RegistrationError::Identity)
            })
            .map_err(|e| AppError::new("LICENSE_UNBIND_FAILED", e.to_string()))?;

        let encoded = updated
            .to_portable_secret_json()
            .map_err(|_| AppError::new("IDENTITY_SERIALIZATION_FAILED", "Encoding failed."))?;
        self.vault
            .put_secret(id, RECORD_WARP_SECRET, encoded.as_bytes())
            .map_err(|e| AppError::new("KEYCHAIN_WRITE_FAILED", e))?;
        let _ = self.store.update(|cfg| -> Result<(), StoreError> {
            cfg.set_consumer_entitlement(id, Some(ConsumerEntitlement::Free));
            Ok(())
        });
        Ok(Value::Null)
    }

    fn update_proxy_auth(&self, args: &Value) -> Result<Value, AppError> {
        let username = args
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let password = args
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default();

        if username.is_empty() && password.is_empty() {
            let _ = self.store.update(|cfg| -> Result<(), StoreError> {
                cfg.network.proxy.auth_username = None;
                Ok(())
            });
            let _ = self
                .vault
                .delete_secret(usque_core::SHARED_NETWORK_SECRET_ID, RECORD_PROXY_PASSWORD);
            return Ok(Value::Null);
        }

        validate_proxy_username(username)
            .map_err(|e| AppError::new("PROXY_AUTH_INVALID", e.to_string()))?;
        validate_proxy_password(password.as_bytes())
            .map_err(|e| AppError::new("PROXY_AUTH_INVALID", e.to_string()))?;

        self.vault
            .put_secret(
                usque_core::SHARED_NETWORK_SECRET_ID,
                RECORD_PROXY_PASSWORD,
                password.as_bytes(),
            )
            .map_err(|e| AppError::new("KEYCHAIN_WRITE_FAILED", e))?;
        let owned_user = username.to_owned();
        let _ = self
            .store
            .update(|cfg| -> Result<(), StoreError> {
                cfg.network.proxy.auth_username = Some(owned_user);
                Ok(())
            })
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e.to_string()))?;
        Ok(Value::Null)
    }

    fn export_warp_secret_json(&self, args: &Value) -> Result<Value, AppError> {
        let id = parse_uuid_field(args, "profile_id")?;
        let config = self.load_config()?;
        let secret = self
            .vault
            .get_secret(id, RECORD_WARP_SECRET)
            .map_err(|e| AppError::new("KEYCHAIN_READ_FAILED", e))?
            .ok_or_else(|| AppError::new("IDENTITY_MISSING", "No stored identity."))?;
        let identity = decode_warp_identity(&secret)
            .map_err(|e| AppError::new("INVALID_STORED_IDENTITY", e))?;
        let endpoints = UpstreamEndpoints::for_account(&config, id, identity.provider())
            .map_err(|_| AppError::new("EXPORT_FAILED", "Could not resolve account endpoints."))?;
        let upstream = identity
            .to_upstream_config_json(&endpoints)
            .map_err(|_| AppError::new("EXPORT_FAILED", "Could not serialize config.json."))?;
        Ok(json!({
            "config_json": upstream.as_str(),
        }))
    }

    fn sync_settings_state_with_config(&self, config: &AppConfig) {
        let mut state = self
            .settings_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.stored_profile = config.active_profile();
        state.shared_network_profile = Some(config.network.hydrate(&Account::default_account()));
        state.advance();
    }

    fn encode_settings_state(&self, state: &NetworkSettingsState, config: &AppConfig) -> Value {
        let map_profile = |p: &Option<Profile>| -> Value {
            match p {
                Some(prof) => {
                    let binding = config.identity_bindings.get(&prof.id);
                    let has_ips = config
                        .account(prof.id)
                        .and_then(|a| a.managed_endpoint_ips.as_ref())
                        .is_some();
                    profile_to_mobile_value(prof, binding, has_ips)
                }
                None => Value::Null,
            }
        };
        let ops: Vec<String> = state
            .persisted_operation_ids
            .iter()
            .map(ToString::to_string)
            .collect();
        json!({
            "source_epoch": state.source_epoch.to_string(),
            "sequence": state.sequence,
            "runtime_observed": true,
            "operation_id": state.operation_id.map(|u| u.to_string()),
            "session_id": state.session_id,
            "stored_profile": map_profile(&state.stored_profile),
            "shared_network_profile": map_profile(&state.shared_network_profile),
            "applied_profile": map_profile(&state.applied_profile),
            "apply_status": state.apply_status,
            "deferred_fields": state.deferred_fields,
            "error_code": state.error_code,
            "persisted": state.persisted,
            "persisted_operation_ids": ops,
        })
    }

    fn get_network_settings_state(&self) -> Result<Value, AppError> {
        let config = self.load_config()?;
        let mut state = self
            .settings_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stored_profile.is_none() {
            state.stored_profile = config.active_profile();
            state.shared_network_profile =
                Some(config.network.hydrate(&Account::default_account()));
        }
        Ok(self.encode_settings_state(&state, &config))
    }

    fn save_network_settings(&self, args: &Value) -> Result<Value, AppError> {
        let operation_id = parse_uuid_field(args, "operation_id")?;
        let account_id = parse_uuid_field(args, "account_id")?;
        let values_obj = args
            .get("values")
            .ok_or_else(|| AppError::new("INVALID_ARGUMENT", "Missing settings values."))?;
        let values = parse_mobile_profile_value(values_obj)
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e))?;
        let changed_fields: Vec<String> = args
            .get("changed_fields")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let patch = NetworkSettingsPatch {
            operation_id,
            account_id,
            values,
            changed_fields,
        };

        let (config, merged) = self
            .store
            .update(|cfg| -> Result<Profile, StoreError> {
                let merged = merge_patch(cfg, &patch)
                    .map_err(|e| StoreError::NetworkSettings(e.to_string()))?;
                cfg.upsert_runtime_profile(merged.clone())?;
                Ok(merged)
            })
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e.to_string()))?;

        self.reconfigure_local_proxy_if_active(&merged);

        let mut state = self
            .settings_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.operation_id = Some(operation_id);
        state.persisted = Some(true);
        state.record_persisted_operation(operation_id);
        state.stored_profile = Some(merged.clone());
        state.shared_network_profile = Some(config.network.hydrate(&Account::default_account()));
        state.apply_status = ApplyStatus::Applied;
        state.error_code = None;
        state.advance();

        let encoded = self.encode_settings_state(&state, &config);
        self.emitter
            .emit(&json!({ "network_settings": encoded.clone() }));
        Ok(encoded)
    }

    fn scenario_command(&self, args: &Value) -> Result<Value, AppError> {
        let raw = serde_json::to_string(args)
            .map_err(|_| AppError::new("SCENARIO_INVALID_REQUEST", "Invalid JSON."))?;
        let cmd = ScenarioCommand::parse(&raw)
            .map_err(|e| AppError::new("SCENARIO_INVALID_REQUEST", e.to_string()))?;
        let op_id = match &cmd {
            ScenarioCommand::Activate { operation_id, .. }
            | ScenarioCommand::Restore { operation_id, .. }
            | ScenarioCommand::Reset { operation_id, .. } => Some(*operation_id),
            _ => None,
        };

        let source_epoch = self
            .settings_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .source_epoch;

        let context = ScenarioContext {
            source_epoch,
            session_id: None,
            applied_profile: None,
            current_subscription_endpoint: None,
            apply_status: ApplyStatus::Deferred,
            dependency_fingerprint: String::new(),
        };

        let _guard = self
            .store
            .lock_exclusive()
            .map_err(|_| AppError::new("SCENARIO_STORAGE_UNAVAILABLE", "Lock failed."))?;
        let mut config = self.load_config()?;
        let mut res = scenarios::command(&mut config, cmd, &context)
            .map_err(|e| AppError::new("SCENARIO_COMMAND_FAILED", e.to_string()))?;

        if res.changed {
            self.store
                .save(&config)
                .map_err(|_| AppError::new("SCENARIO_SAVE_FAILED", "Save failed."))?;
            res.response["persisted"] = json!(true);
        }

        if let Some(id) = op_id {
            if scenarios::acknowledge_operation(&mut config, id) {
                let _ = self.store.save(&config);
            }
            let mut state = self
                .settings_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.operation_id = Some(id);
            state.persisted = Some(true);
            state.record_persisted_operation(id);
            state.stored_profile = config.active_profile();
            state.shared_network_profile =
                Some(config.network.hydrate(&Account::default_account()));
            state.apply_status = ApplyStatus::Deferred;
            state.advance();
            res.response = scenarios::catalogue(&config, &context);
            res.response["persisted"] = json!(true);
            res.response["network_settings"] = self.encode_settings_state(&state, &config);
        }

        res.response["target"] = Value::Null;
        res.response["preview_target"] = res
            .preview_target
            .as_ref()
            .map(|p| profile_to_mobile_value(p, None, false))
            .unwrap_or(Value::Null);
        Ok(res.response)
    }

    fn endpoint_subscription_command(&self, args: &Value) -> Result<Value, AppError> {
        let sub_store = EndpointSubscriptionStore::in_directory(&self.config_dir);
        let raw = serde_json::to_string(args)
            .map_err(|_| AppError::new("SUBSCRIPTION_INVALID_REQUEST", "Invalid JSON."))?;
        let cmd = EndpointSubscriptionCommand::parse(&raw)
            .map_err(|e| AppError::new(e.code(), e.to_string()))?;
        let mut known_rev = None;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        match cmd {
            EndpointSubscriptionCommand::List { known_revision } => {
                known_rev = known_revision;
            }
            EndpointSubscriptionCommand::ListPage { offset, .. } => {
                let catalog = sub_store.load_or_default().map_err(|_| {
                    AppError::new("SUBSCRIPTION_STORAGE_UNAVAILABLE", "Read failed.")
                })?;
                let slice: Vec<_> = catalog.subscriptions.iter().skip(offset).take(8).collect();
                return Ok(json!({
                    "catalog_revision": catalog_revision(&catalog),
                    "offset": offset,
                    "subscriptions": slice,
                    "has_more": offset.saturating_add(slice.len()) < catalog.subscriptions.len(),
                }));
            }
            EndpointSubscriptionCommand::Add {
                name,
                url,
                account_tier,
                auto_refresh,
            } => {
                let clean_name = validate_subscription_name(&name)
                    .map_err(|e| AppError::new(e.code(), e.to_string()))?;
                let clean_url = validate_subscription_url(&url)
                    .map_err(|e| AppError::new(e.code(), e.to_string()))?;
                let cancel = CancellationToken::new();
                let body = self
                    .tokio_rt
                    .block_on(fetch_subscription_direct(
                        clean_url.as_str(),
                        MAX_SUBSCRIPTION_BODY_BYTES,
                        3,
                        std::time::Duration::from_secs(15),
                        &cancel,
                    ))
                    .map_err(|e| {
                        let se = e.to_subscription_error();
                        AppError::new(se.code(), se.to_string())
                    })?;
                let parsed = parse_subscription_body(&body)
                    .map_err(|e| AppError::new(e.code(), e.to_string()))?;
                let mut sub = EndpointSubscription {
                    id: Uuid::new_v4(),
                    revision: Uuid::new_v4(),
                    name: clean_name,
                    url: clean_url.to_string(),
                    account_tier,
                    auto_refresh,
                    last_refreshed_at_unix_ms: None,
                    next_refresh_at_unix_ms: None,
                    last_refresh_error: None,
                    skipped_line_count: 0,
                    endpoints: Vec::new(),
                    selected_endpoint_id: None,
                    retained_missing_endpoint: None,
                };
                sub.reconcile_endpoints(parsed, now_ms);
                sub_store
                    .update(|cat| -> Result<(), StoreError> {
                        if cat.subscriptions.len()
                            >= usque_core::endpoint_subscriptions::MAX_ENDPOINT_SUBSCRIPTIONS
                        {
                            return Err(StoreError::NetworkSettings(
                                SubscriptionError::Limit.code().to_owned(),
                            ));
                        }
                        cat.subscriptions.push(sub);
                        Ok(())
                    })
                    .map_err(|e| {
                        AppError::new("SUBSCRIPTION_STORAGE_UNAVAILABLE", e.to_string())
                    })?;
            }
            EndpointSubscriptionCommand::Update {
                id,
                name,
                url,
                account_tier,
                auto_refresh,
                expected_revision,
            } => {
                let clean_name = validate_subscription_name(&name)
                    .map_err(|e| AppError::new(e.code(), e.to_string()))?;
                let clean_url = validate_subscription_url(&url)
                    .map_err(|e| AppError::new(e.code(), e.to_string()))?;
                sub_store
                    .update_with_bindings(
                        &self.store,
                        id,
                        Some(account_tier),
                        |cat| -> Result<(), StoreError> {
                            let sub = cat
                                .subscriptions
                                .iter_mut()
                                .find(|s| s.id == id)
                                .ok_or_else(|| {
                                    StoreError::NetworkSettings(
                                        SubscriptionError::NotFound.code().to_owned(),
                                    )
                                })?;
                            if sub.revision != expected_revision {
                                return Err(StoreError::NetworkSettings(
                                    SubscriptionError::StaleRevision.code().to_owned(),
                                ));
                            }
                            sub.name = clean_name;
                            sub.url = clean_url.to_string();
                            sub.account_tier = account_tier;
                            sub.auto_refresh = auto_refresh;
                            sub.revision = Uuid::new_v4();
                            Ok(())
                        },
                    )
                    .map_err(|e| AppError::new("SUBSCRIPTION_UPDATE_FAILED", e.to_string()))?;
            }
            EndpointSubscriptionCommand::Delete {
                id,
                expected_revision,
            } => {
                sub_store
                    .update_with_bindings(&self.store, id, None, |cat| -> Result<(), StoreError> {
                        let idx = cat
                            .subscriptions
                            .iter()
                            .position(|s| s.id == id)
                            .ok_or_else(|| {
                                StoreError::NetworkSettings(
                                    SubscriptionError::NotFound.code().to_owned(),
                                )
                            })?;
                        if cat.subscriptions[idx].revision != expected_revision {
                            return Err(StoreError::NetworkSettings(
                                SubscriptionError::StaleRevision.code().to_owned(),
                            ));
                        }
                        cat.subscriptions.remove(idx);
                        Ok(())
                    })
                    .map_err(|e| AppError::new("SUBSCRIPTION_DELETE_FAILED", e.to_string()))?;
            }
            EndpointSubscriptionCommand::Refresh { id } => {
                let current = sub_store.load_or_default().map_err(|_| {
                    AppError::new("SUBSCRIPTION_STORAGE_UNAVAILABLE", "Read failed.")
                })?;
                let url = current
                    .subscriptions
                    .iter()
                    .find(|s| s.id == id)
                    .map(|s| s.url.clone())
                    .ok_or_else(|| {
                        AppError::new("SUBSCRIPTION_NOT_FOUND", "Subscription not found.")
                    })?;
                let cancel = CancellationToken::new();
                let fetched = self
                    .tokio_rt
                    .block_on(fetch_subscription_direct(
                        &url,
                        MAX_SUBSCRIPTION_BODY_BYTES,
                        3,
                        std::time::Duration::from_secs(15),
                        &cancel,
                    ))
                    .map_err(|e| e.to_subscription_error())
                    .and_then(|bytes| parse_subscription_body(&bytes));
                let _ = sub_store.update(|cat| -> Result<(), StoreError> {
                    if let Some(sub) = cat.subscriptions.iter_mut().find(|s| s.id == id) {
                        let _ = sub.apply_refresh_result(&url, false, now_ms, fetched);
                    }
                    Ok(())
                });
            }
            EndpointSubscriptionCommand::SelectEndpoint {
                subscription_id,
                endpoint_id,
                zero_trust_risk_acknowledged,
                ..
            } => {
                sub_store
                    .update(|cat| -> Result<(), StoreError> {
                        let sub = cat
                            .subscriptions
                            .iter_mut()
                            .find(|s| s.id == subscription_id)
                            .ok_or_else(|| {
                                StoreError::NetworkSettings(
                                    SubscriptionError::NotFound.code().to_owned(),
                                )
                            })?;
                        let exists = sub.endpoints.iter().any(|e| e.id == endpoint_id)
                            || sub
                                .retained_missing_endpoint
                                .as_ref()
                                .is_some_and(|e| e.id == endpoint_id);
                        if !exists {
                            return Err(StoreError::NetworkSettings(
                                SubscriptionError::EndpointNotFound.code().to_owned(),
                            ));
                        }
                        sub.selected_endpoint_id = Some(endpoint_id);
                        sub.revision = Uuid::new_v4();
                        Ok(())
                    })
                    .map_err(|e| AppError::new("SUBSCRIPTION_SELECT_FAILED", e.to_string()))?;

                let catalog = sub_store.load_or_default().map_err(|_| {
                    AppError::new("SUBSCRIPTION_STORAGE_UNAVAILABLE", "Read failed.")
                })?;
                let cfg_now = self.load_config()?;
                let active_acc = cfg_now
                    .active_profile_id
                    .unwrap_or(usque_core::DEFAULT_PROFILE_ID);
                let tier = cfg_now.account_tier(active_acc);
                let resolved = catalog
                    .resolve_target(subscription_id, tier)
                    .map_err(|e| AppError::new(e.code(), e.to_string()))?;
                if resolved.account_tier == usque_core::EndpointPresetTier::ZeroTrust
                    && !zero_trust_risk_acknowledged
                {
                    return Err(AppError::new(
                        "SUBSCRIPTION_ZT_RISK_REQUIRED",
                        "Zero Trust custom endpoint risk acknowledgement is required.",
                    ));
                }
                let _ = self.store.update(|cfg| -> Result<(), StoreError> {
                    match resolved.account_tier {
                        usque_core::EndpointPresetTier::Free
                        | usque_core::EndpointPresetTier::Plus => {
                            cfg.network
                                .consumer_tier_subscriptions
                                .set_for_tier(resolved.account_tier, Some(subscription_id));
                        }
                        usque_core::EndpointPresetTier::ZeroTrust => {
                            if let Some(acc) = cfg.account_mut(active_acc) {
                                acc.zero_trust_subscription_id = Some(subscription_id);
                            }
                        }
                    }
                    Ok(())
                });
            }
            EndpointSubscriptionCommand::Deactivate { .. } => {
                let _ = self.store.update(|cfg| -> Result<(), StoreError> {
                    if let Some(active_acc) = cfg.active_profile_id {
                        if cfg.is_zero_trust_account(active_acc) {
                            if let Some(acc) = cfg.account_mut(active_acc) {
                                acc.zero_trust_subscription_id = None;
                            }
                        } else if let Some(tier) = cfg.account_tier(active_acc) {
                            cfg.network
                                .consumer_tier_subscriptions
                                .set_for_tier(tier, None);
                        }
                    }
                    Ok(())
                });
            }
            EndpointSubscriptionCommand::SetPinned {
                subscription_id,
                endpoint_id,
                pinned,
            } => {
                let _ = sub_store.update(|cat| -> Result<(), StoreError> {
                    if let Some(sub) = cat
                        .subscriptions
                        .iter_mut()
                        .find(|s| s.id == subscription_id)
                        && let Some(ep) = sub.endpoints.iter_mut().find(|e| e.id == endpoint_id)
                    {
                        ep.pinned = pinned;
                        sub.revision = Uuid::new_v4();
                    }
                    Ok(())
                });
            }
            EndpointSubscriptionCommand::RefreshDue
            | EndpointSubscriptionCommand::CancelRefresh { .. }
            | EndpointSubscriptionCommand::StartProbe { .. }
            | EndpointSubscriptionCommand::CancelProbe { .. } => {}
        }

        let config = self.load_config()?;
        let catalog = sub_store
            .load_or_default()
            .map_err(|_| AppError::new("SUBSCRIPTION_STORAGE_UNAVAILABLE", "Read failed."))?;
        let active_id = config.active_profile_id;
        let active_tier = active_id.and_then(|id| config.account_tier(id));
        let active_sub_id = config
            .active_profile()
            .and_then(|p| p.endpoint.subscription_id);
        let active_ep_id = active_sub_id.and_then(|sid| {
            catalog
                .subscriptions
                .iter()
                .find(|s| s.id == sid)
                .and_then(|s| s.active_endpoint().map(|(ep, _)| ep.id.clone()))
        });
        let rev = catalog_revision(&catalog);
        let unchanged = known_rev.as_deref() == Some(rev.as_str());
        Ok(json!({
            "revision": rev,
            "unchanged": unchanged,
            "subscriptions": (!unchanged).then_some(&catalog.subscriptions),
            "active_account_id": active_id,
            "active_account_tier": active_tier,
            "active_subscription_id": active_sub_id,
            "active_endpoint_id": active_ep_id,
            "refreshing_subscription_ids": [],
            "active_probe": Value::Null,
        }))
    }

    fn chain_profile_command(&self, args: &Value) -> Result<Value, AppError> {
        let req: ChainProfileRequest = serde_json::from_value(args.clone())
            .map_err(|_| AppError::new("CHAIN_REQUEST_INVALID", "Malformed chain request."))?;
        let config = self.load_config()?;
        let mut retained = Vec::new();
        if let Some(id) = config
            .network
            .chain_exit
            .as_ref()
            .and_then(|c| c.profile_id)
        {
            retained.push(id);
        }
        for s in &config.scenarios {
            if let Some(id) = s.settings.chain_exit.as_ref().and_then(|c| c.profile_id) {
                retained.push(id);
            }
        }
        let resp = profile_command(&self.config_dir, self.vault.as_ref(), req, &retained);
        serde_json::to_value(resp)
            .map_err(|_| AppError::new("CHAIN_SERIALIZE_FAILED", "Serialization failed."))
    }

    fn warp_wireguard_command(&self, args: &Value) -> Result<Value, AppError> {
        #[cfg(feature = "wireguard")]
        {
            let raw = serde_json::to_string(args)
                .map_err(|_| AppError::new("WARP_GENERATION_INVALID", "Invalid JSON."))?;
            let req = usque_core::warp_wireguard::Request::parse(&raw)
                .map_err(|_| AppError::new("WARP_GENERATION_INVALID", "Invalid request."))?;
            let config = self.load_config()?;
            let profile = config.active_profile().ok_or_else(|| {
                AppError::new("WARP_GENERATION_UNAVAILABLE", "No active profile.")
            })?;
            let identity = self
                .vault
                .get_secret(profile.id, RECORD_WARP_SECRET)
                .ok()
                .flatten()
                .and_then(|b| decode_warp_identity(&b).ok());
            let ctx = usque_transport::warp_wireguard::Context {
                profile,
                existing: None,
                identity,
                protector: Arc::new(NoopSocketProtector),
                refresher: None,
                allow_physical: true,
                lifecycle_lease: None,
            };
            let resp = self
                .warp_wg_manager
                .command(req, Some(ctx))
                .map_err(|e| AppError::new("WARP_GENERATION_FAILED", e.to_string()))?;
            serde_json::to_value(resp)
                .map_err(|_| AppError::new("WARP_GENERATION_FAILED", "Serialization failed."))
        }
        #[cfg(not(feature = "wireguard"))]
        {
            let _ = args;
            Err(AppError::new(
                "WARP_GENERATION_UNAVAILABLE",
                "WireGuard feature disabled.",
            ))
        }
    }

    fn list_vpn_gate(&self, args: &Value) -> Result<Value, AppError> {
        let query: ListQuery = serde_json::from_value(args.clone()).unwrap_or_default();
        let store = CatalogueStore::new(&self.config_dir);
        let list = store
            .list(&query)
            .map_err(|_| AppError::new("VPN_GATE_CACHE_INVALID", "Cache invalid."))?;
        let progress = self.vpngate_downloader.progress();
        let mut value = serde_json::to_value(&list)
            .map_err(|_| AppError::new("VPN_GATE_CACHE_INVALID", "Serialization failed."))?;
        value["node_progress"] = json!(self.vpngate_downloader.node_progress());
        value["refresh_stage"] = json!(progress.stage);
        value["refresh_failures"] = json!(
            progress
                .failures
                .iter()
                .map(|f| {
                    format!(
                        "{:?}: {}: {}",
                        f.stage,
                        f.source_url.as_deref().unwrap_or("WARP"),
                        f.error,
                    )
                })
                .collect::<Vec<_>>()
        );
        value["cached"] = json!(
            list.fetched_at_unix_ms.is_some()
                && (progress.stage != DownloadStage::Complete
                    || progress.fetched_at_unix_ms != list.fetched_at_unix_ms)
        );
        Ok(value)
    }

    fn refresh_vpn_gate(&self, args: &Value) -> Result<Value, AppError> {
        let cancel = args.get("cancel").and_then(Value::as_bool).unwrap_or(false);
        if cancel {
            return Ok(Value::Null);
        }
        let downloader = Arc::clone(&self.vpngate_downloader);
        if let Ok(http) = DirectCatalogueHttp::new() {
            let primary: Arc<dyn usque_core::vpngate::CatalogueHttp> = Arc::new(http);
            std::thread::spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    let token = CancellationToken::new();
                    let source = DisconnectedWarpCatalogue;
                    let _ = rt.block_on(downloader.refresh(primary, &source, &token));
                }
            });
        }
        Ok(Value::Null)
    }

    fn vpn_gate_node(&self, args: &Value) -> Result<Value, AppError> {
        let req: NodeRequest = serde_json::from_value(args.clone())
            .map_err(|_| AppError::new("VPN_GATE_REQUEST_INVALID", "Invalid node request."))?;
        req.validate()
            .map_err(|_| AppError::new("VPN_GATE_REQUEST_INVALID", "Validation failed."))?;
        match req.action {
            NodeAction::Cancel => self.vpngate_downloader.cancel_node(&req.operation_id),
            NodeAction::Release => {
                CatalogueStore::new(&self.config_dir).release_prepared(&req.selection());
            }
            NodeAction::RemoveFavorite => {
                let config = self.load_config()?;
                let retained = scenarios::retained_vpn_gate_selections(&config);
                CatalogueStore::new(&self.config_dir)
                    .remove_favorite(&req, &retained)
                    .map_err(|e| AppError::new("VPN_GATE_FAILED", e.to_string()))?;
            }
            _ => {
                self.vpngate_downloader.begin_node(&req);
                let downloader = Arc::clone(&self.vpngate_downloader);
                if let Ok(http) = DirectCatalogueHttp::new() {
                    let primary: Arc<dyn usque_core::vpngate::CatalogueHttp> = Arc::new(http);
                    std::thread::spawn(move || {
                        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        {
                            let token = CancellationToken::new();
                            let source = DisconnectedWarpCatalogue;
                            let _ = rt.block_on(
                                downloader.node_operation(&req, primary, &source, &token),
                            );
                        }
                    });
                }
            }
        }
        Ok(Value::Null)
    }

    fn proton_vpn_command(&self, args: &Value) -> Result<Value, AppError> {
        #[cfg(feature = "wireguard")]
        {
            let cmd_json = args
                .get("command_json")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::new("PROTON_INVALID_REQUEST", "Missing command_json."))?;
            let req = usque_core::proton_vpn::Request::parse(cmd_json).map_err(|_| {
                AppError::new("PROTON_INVALID_REQUEST", "Malformed Proton request.")
            })?;
            let sensitive_bytes = match args.get("sensitive_input_b64").and_then(Value::as_str) {
                Some(b64) if !b64.is_empty() => Zeroizing::new(
                    BASE64
                        .decode(b64)
                        .map_err(|_| AppError::new("PROTON_INVALID_REQUEST", "Invalid base64."))?,
                ),
                _ => Zeroizing::new(Vec::new()),
            };
            let output = self
                .proton_manager
                .command(req, sensitive_bytes, None)
                .map_err(|e| AppError::new("PROTON_FAILED", e.to_string()))?;
            let metadata = serde_json::to_value(&output.metadata)
                .map_err(|_| AppError::new("PROTON_INVALID_RESPONSE", "Serialization failed."))?;
            let handoff_b64 = (!output.sensitive_handoff.is_empty())
                .then(|| BASE64.encode(output.sensitive_handoff.as_slice()));
            Ok(json!({
                "metadata": metadata,
                "sensitive_handoff_b64": handoff_b64,
            }))
        }
        #[cfg(not(feature = "wireguard"))]
        {
            let _ = args;
            Err(AppError::new("PROTON_UNAVAILABLE", "WireGuard disabled."))
        }
    }

    fn list_geo_rules_cmd(&self) -> Result<Value, AppError> {
        let (entries, last_updated) = list_geo_rules(&self.config_dir)
            .map_err(|e| AppError::new("GEO_LIST_FAILED", e.to_string()))?;
        let (has_global, global_mtime) = global_geosite_status(&self.config_dir);
        let (has_ads, ads_rev) = AdsRules::load(&self.config_dir)
            .ok()
            .map(|ads| (true, ads.revision().to_owned()))
            .unwrap_or((false, String::new()));

        let list_json: Vec<Value> = entries
            .into_iter()
            .map(|e| {
                json!({
                    "country_code": e.country_code,
                    "has_geoip": e.has_geoip,
                    "has_geosite": e.has_geosite,
                    "last_updated_unix_milliseconds": e.last_updated_unix_milliseconds,
                })
            })
            .collect();

        Ok(json!({
            "entries": list_json,
            "last_successful_update_unix_milliseconds": last_updated,
            "has_global_geosite": has_global,
            "has_ads": has_ads,
            "ads_revision": ads_rev,
            "global_geosite_updated_unix_milliseconds": global_mtime,
        }))
    }

    fn encode_geo_updates(updates: Vec<usque_core::GeoRulesUpdate>) -> Value {
        let items: Vec<Value> = updates
            .into_iter()
            .map(|u| {
                let (status, reason) = match u.status {
                    UpdateStatus::Updated => ("updated", String::new()),
                    UpdateStatus::UpToDate => ("up_to_date", String::new()),
                    UpdateStatus::Failed { reason } => ("failed", reason),
                };
                json!({
                    "country_code": u.country_code,
                    "artifact_kind": u.artifact_kind,
                    "artifact_scope": u.artifact_scope,
                    "status": status,
                    "reason": reason,
                })
            })
            .collect();
        json!({ "results": items })
    }

    fn emit_geo_progress(&self, p: GeoProgress) {
        self.emitter.emit(&json!({
            "geo_progress": {
                "current_file": p.current_file,
                "completed": p.completed,
                "total": p.total,
            }
        }));
    }

    fn download_geo_rules_cmd(&self, args: &Value) -> Result<Value, AppError> {
        let country = args
            .get("country_code")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::new("INVALID_ARGUMENT", "Missing country_code."))?;
        let fetcher =
            ReqwestFetch::new().map_err(|e| AppError::new("GEO_DOWNLOAD_FAILED", e.to_string()))?;
        let downloader = GeoDownloader::new(fetcher, &self.config_dir);
        let updates = self
            .tokio_rt
            .block_on(download_geo_rules(&downloader, country, |p| {
                self.emit_geo_progress(p);
            }))
            .map_err(|e| AppError::new("GEO_DOWNLOAD_FAILED", e.to_string()))?;
        Ok(Self::encode_geo_updates(updates))
    }

    fn update_all_geo_rules_cmd(&self) -> Result<Value, AppError> {
        let fetcher =
            ReqwestFetch::new().map_err(|e| AppError::new("GEO_DOWNLOAD_FAILED", e.to_string()))?;
        let downloader = GeoDownloader::new(fetcher, &self.config_dir);
        let updates = self
            .tokio_rt
            .block_on(update_all_geo_rules(&downloader, |p| {
                self.emit_geo_progress(p);
            }))
            .map_err(|e| AppError::new("GEO_DOWNLOAD_FAILED", e.to_string()))?;
        Ok(Self::encode_geo_updates(updates))
    }

    fn update_ads_rules_cmd(&self) -> Result<Value, AppError> {
        let fetcher =
            ReqwestFetch::new().map_err(|e| AppError::new("GEO_DOWNLOAD_FAILED", e.to_string()))?;
        let downloader = GeoDownloader::new(fetcher, &self.config_dir);
        let updates = self
            .tokio_rt
            .block_on(update_ads_rules(&downloader))
            .map_err(|e| AppError::new("GEO_DOWNLOAD_FAILED", e.to_string()))?;
        Ok(Self::encode_geo_updates(updates))
    }

    fn start_diagnostics(&self, args: &Value) -> Result<Value, AppError> {
        let mode_str = args
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("standard");
        let mode = if mode_str == "deep" {
            DiagnosticMode::Deep
        } else {
            DiagnosticMode::Standard
        };
        let config = self.load_config()?;
        let active_id = config
            .active_profile_id
            .unwrap_or(usque_core::DEFAULT_PROFILE_ID);
        let has_identity = self
            .vault
            .get_secret(active_id, RECORD_WARP_SECRET)
            .ok()
            .flatten()
            .is_some_and(|b| decode_warp_identity(&b).is_ok());

        let mut finding =
            DiagnosticFinding::pending("ios_identity_check", DiagnosticCategory::LocalComponent);
        finding.status = if has_identity {
            DiagnosticCheckStatus::Passed
        } else {
            DiagnosticCheckStatus::Failed
        };
        finding.summary_key = if has_identity {
            "diag_identity_ok".to_owned()
        } else {
            "diag_identity_missing".to_owned()
        };

        let mut session = DiagnosticSession::pending(mode, vec![finding]);
        session.state = DiagnosticSessionState::Completed;
        session.completed_at = Some(UtcTimestamp::now());
        session.recompute_summary();
        session.progress_percent = 100;

        let val = serde_json::to_value(&session)
            .map_err(|_| AppError::new("DIAGNOSTICS_FAILED", "Serialization failed."))?;
        *self
            .diagnostics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(session);
        self.emitter
            .emit(&json!({ "diagnostic_session": val.clone() }));
        Ok(val)
    }

    fn cancel_diagnostics(&self, _args: &Value) -> Result<Value, AppError> {
        let mut guard = self
            .diagnostics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(s) = guard.as_mut() {
            s.state = DiagnosticSessionState::Cancelled;
            return serde_json::to_value(&*s)
                .map_err(|_| AppError::new("DIAGNOSTICS_FAILED", "Serialization failed."));
        }
        Ok(json!({}))
    }

    fn get_diagnostics(&self) -> Result<Value, AppError> {
        let guard = self
            .diagnostics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some(s) => serde_json::to_value(s)
                .map_err(|_| AppError::new("DIAGNOSTICS_FAILED", "Serialization failed.")),
            None => Ok(Value::Null),
        }
    }

    fn build_diagnostic_bundle(&self, args: &Value) -> Result<Value, AppError> {
        let diag = self
            .diagnostics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let live_snapshot = args.get("live_snapshot").cloned().unwrap_or(Value::Null);
        let bundle = json!({
            "platform": "ios",
            "version": env!("CARGO_PKG_VERSION"),
            "generated_at": UtcTimestamp::now().to_string(),
            "snapshot": live_snapshot,
            "diagnostic_session": diag,
        });
        let text = serde_json::to_string_pretty(&bundle)
            .map_err(|_| AppError::new("DIAGNOSTICS_EXPORT_FAILED", "Serialization failed."))?;
        Ok(json!({ "bundle_json": text }))
    }

    fn check_for_updates(&self) -> Result<Value, AppError> {
        let checker = UpdateChecker::new()
            .map_err(|_| AppError::new("UPDATE_CHECK_FAILED", "HTTP client unavailable."))?;
        let info = self
            .tokio_rt
            .block_on(checker.check(env!("CARGO_PKG_VERSION")))
            .unwrap_or_else(|_| UpdateInfo::current());
        serde_json::to_value(info)
            .map_err(|_| AppError::new("UPDATE_CHECK_FAILED", "Serialization failed."))
    }

    fn prepare_connect(&self, args: &Value) -> Result<Value, AppError> {
        let mut profile = parse_mobile_profile_value(args)
            .map_err(|e| AppError::new("CONFIGURATION_INVALID", e))?;
        let config = self.load_config()?;

        // Hydrate any bound endpoint subscription.
        if let Some(sub_id) = profile.endpoint.subscription_id
            && let Ok(sub_cat) =
                EndpointSubscriptionStore::in_directory(&self.config_dir).load_or_default()
            && let Ok(resolved) = sub_cat.resolve_target(sub_id, config.account_tier(profile.id))
        {
            profile.subscription_endpoint = Some(resolved.endpoint);
        }

        // Attach optional proxy password from Keychain.
        let mut proxy_password = None;
        if profile.proxy.auth_username.is_some()
            && let Ok(Some(pw_bytes)) = self
                .vault
                .get_secret(usque_core::SHARED_NETWORK_SECRET_ID, RECORD_PROXY_PASSWORD)
            && let Ok(pw_str) = std::str::from_utf8(&pw_bytes)
            && !pw_str.is_empty()
        {
            profile.proxy.auth_password = Some(Zeroizing::new(pw_str.as_bytes().to_vec()));
            proxy_password = Some(Zeroizing::new(pw_str.to_owned()));
        }

        let secret_bytes = self
            .vault
            .get_secret(profile.id, RECORD_WARP_SECRET)
            .map_err(|e| AppError::new("KEYCHAIN_READ_FAILED", e))?
            .ok_or_else(|| {
                AppError::new(
                    "IDENTITY_MISSING",
                    "Account credentials are missing. Register or import an account first.",
                )
            })?;
        let identity = decode_warp_identity(&secret_bytes)
            .map_err(|e| AppError::new("INVALID_WARP_SECRET", e))?;
        let warp_secret = identity
            .to_portable_secret_json()
            .map_err(|_| AppError::new("INVALID_WARP_SECRET", "Could not serialize identity."))?;

        // Prepare optional chain exit.
        let mut prepared_chain = prepare_selection(&self.config_dir, &profile, self.vault.as_ref())
            .map_err(|e| AppError::new("CHAIN_PREPARE_FAILED", e.to_string()))?;
        #[cfg(feature = "wireguard")]
        if let Some((_, ref mut prep)) = prepared_chain
            && prep
                .summary
                .as_ref()
                .is_some_and(|s| s.source == usque_core::chain_exit::ChainSource::ProtonVpn)
        {
            let cipher: Arc<dyn usque_core::chain_exit::store::ProfileCipher> =
                Arc::new(SharedProfileCipher(Arc::clone(&self.vault)));
            usque_transport::proton_vpn::attach(&self.config_dir, cipher, prep)
                .map_err(|e| AppError::new("PROTON_PREPARE_FAILED", e.to_string()))?;
        }

        if !profile.frontends.tunnel {
            if !profile.frontends.any() {
                return Err(AppError::new(
                    "NO_OUTPUT_ENABLED",
                    "Enable VPN, SOCKS5, or HTTP proxy before connecting.",
                ));
            }
            let snap = self.start_local_proxy(profile, identity, prepared_chain)?;
            return Ok(json!({
                "mode": "local_proxy",
                "snapshot": snap,
            }));
        }

        self.stop_local_proxy();
        let serialized_chain = match prepared_chain {
            Some((ref srv, ref prep)) => Some(
                SerializedChain::from_prepared(srv, prep)
                    .map_err(|e| AppError::new("CHAIN_HANDOFF_FAILED", e))?,
            ),
            None => None,
        };

        let session_payload = TunnelSessionPayload {
            profile,
            warp_secret,
            proxy_password,
            chain: serialized_chain,
            geo_cache_dir: Some(self.config_dir.to_string_lossy().into_owned()),
        };
        let session_json =
            Zeroizing::new(serde_json::to_string(&session_payload).map_err(|_| {
                AppError::new("SESSION_ENCODE_FAILED", "Could not encode session.")
            })?);
        Ok(json!({
            "mode": "vpn",
            "session_json": session_json.as_str(),
        }))
    }

    fn start_local_proxy(
        &self,
        mut profile: Profile,
        identity: WarpIdentity,
        selected: Option<(
            usque_core::vpngate::ServerSummary,
            usque_core::vpngate::PreparedProfile,
        )>,
    ) -> Result<Value, AppError> {
        self.stop_local_proxy();
        profile.frontends.tunnel = false;
        profile.proxy.system_proxy = false;
        profile.canonicalize_mode();

        let tls = MasqueTlsIdentity::from_warp_identity(&identity)
            .map_err(|_| AppError::new("INVALID_WARP_SECRET", "Invalid TLS identity."))?;
        let geo_policy = build_compact_geo_policy(&profile, Some(&self.config_dir))
            .map_err(|e| AppError::new("GEO_POLICY_INVALID", e))?;
        let protector: Arc<dyn SocketProtector> = Arc::new(NoopSocketProtector);
        let cancel = CancellationToken::new();

        let session = self.tokio_rt.block_on(async {
            let mut runtime = DataPlaneRuntime::start_with_vpngate(
                &profile,
                tls,
                protector,
                None,
                geo_policy,
                ChainExitStart {
                    continuous: true,
                    selected,
                    cancellation: cancel.clone(),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| AppError::new("TRANSPORT_CONNECT_FAILED", e.to_string()))?;

            let _ = runtime.activate_final().await;
            let exit_info = Arc::new(Mutex::new(None));
            let probe_task = tokio::spawn(spawn_exit_probe(
                runtime.internal_network(),
                Arc::clone(&exit_info),
                cancel.child_token(),
            ));

            Ok::<LocalProxySession, AppError>(LocalProxySession {
                runtime,
                profile,
                probe_task,
                cancel,
                connected_at: UtcTimestamp::now(),
                rates: RateTracker::default(),
                exit_info,
            })
        })?;

        let snap = runtime_snapshot_json(
            &session.runtime,
            &session.profile,
            false,
            Some(&session.connected_at),
            &session.rates,
            None,
        );
        *self
            .local_proxy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(session);
        Ok(snap)
    }

    fn reconfigure_local_proxy_if_active(&self, next: &Profile) {
        let mut guard = self
            .local_proxy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = guard.as_mut() {
            let mut proxy_profile = next.clone();
            proxy_profile.frontends.tunnel = false;
            proxy_profile.proxy.system_proxy = false;
            proxy_profile.canonicalize_mode();
            if self
                .tokio_rt
                .block_on(active.runtime.reconfigure_frontends(&proxy_profile))
                .is_ok()
            {
                active.profile = proxy_profile;
            }
        }
    }

    fn stop_local_proxy(&self) {
        let taken = self
            .local_proxy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut active) = taken {
            active.cancel.cancel();
            active.rates.reset();
            self.tokio_rt.block_on(async {
                active.probe_task.abort();
                active.runtime.shutdown().await;
            });
        }
    }

    fn local_snapshot_json(&self) -> Value {
        let guard = self
            .local_proxy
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
            false,
            Some(&active.connected_at),
            &active.rates,
            exit.as_ref(),
        )
    }

    fn clear_all_data(&self, args: &Value) -> Result<Value, AppError> {
        let confirmed = args
            .get("confirmed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !confirmed {
            return Err(AppError::new(
                "CLEAR_DATA_UNCONFIRMED",
                "Confirmation is required.",
            ));
        }
        self.stop_local_proxy();
        let _ = self.vault.clear_all();
        remove_dir_contents(&self.config_dir);
        *self
            .settings_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = NetworkSettingsState::default();
        *self
            .diagnostics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        Ok(Value::Null)
    }
}

fn parse_uuid_field(args: &Value, key: &str) -> Result<Uuid, AppError> {
    let raw = args
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::new("INVALID_ARGUMENT", format!("Missing {key}.")))?;
    Uuid::parse_str(raw).map_err(|_| AppError::new("INVALID_ARGUMENT", format!("Invalid {key}.")))
}

fn remove_dir_contents(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let _ = std::fs::remove_dir_all(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}
