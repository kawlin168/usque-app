#![recursion_limit = "512"]

//! Native Rust engine & `NEPacketTunnelProvider` runtime for iOS.

pub mod app;
pub mod ffi;
pub mod profile_codec;
pub mod snapshot;
pub mod tunnel;
pub mod vault;

#[cfg(test)]
mod tests {
    use std::ptr;
    use std::sync::Arc;

    use serde_json::json;
    use usque_core::{Account, SharedNetworkSettings};

    use crate::app::AppController;
    use crate::profile_codec::{parse_mobile_profile_value, profile_to_mobile_value};
    use crate::vault::{CallbackLifetime, MemoryVault, RECORD_WARP_SECRET, SecretStore};

    #[test]
    fn mobile_profile_roundtrip_preserves_settings() {
        let default_profile = SharedNetworkSettings::default().hydrate(&Account::default_account());
        let encoded = profile_to_mobile_value(&default_profile, None, false);
        let decoded = parse_mobile_profile_value(&encoded).expect("valid mobile profile");
        assert_eq!(decoded.id, default_profile.id);
        assert_eq!(decoded.mtu, default_profile.mtu);
        assert_eq!(decoded.endpoint.port, default_profile.endpoint.port);
        assert_eq!(decoded.frontends.tunnel, default_profile.frontends.tunnel);
    }

    #[test]
    fn app_controller_capabilities_and_profile_catalog_work() {
        let temp = tempfile::tempdir().expect("tempdir");
        let vault = Arc::new(MemoryVault::default());
        let controller = AppController::new(
            temp.path().to_path_buf(),
            vault.clone(),
            None,
            ptr::null_mut(),
            CallbackLifetime::new(),
        )
        .expect("controller");

        let caps = controller
            .invoke("getCapabilities", json!({}))
            .expect("capabilities");
        assert_eq!(caps["vpn"], json!(true));
        assert_eq!(caps["warp_config_import"], json!(true));

        let default_profile = SharedNetworkSettings::default().hydrate(&Account::default_account());
        let profile_map = profile_to_mobile_value(&default_profile, None, false);
        let catalog = controller
            .invoke(
                "importLegacyProfiles",
                json!({
                    "profiles": [profile_map],
                    "active_profile_id": default_profile.id.to_string(),
                }),
            )
            .expect("catalog");
        assert_eq!(
            catalog["active_profile_id"],
            json!(default_profile.id.to_string())
        );
        assert_eq!(catalog["identity_statuses"][0]["state"], json!("missing"));

        let id = default_profile.id;
        vault
            .put_secret(id, RECORD_WARP_SECRET, b"not-valid-secret")
            .expect("put");
        let init_state = controller
            .invoke(
                "getInitialIdentityState",
                json!({ "profile_id": id.to_string() }),
            )
            .expect("initial identity state");
        assert_eq!(init_state["phase"], json!("idle"));
    }
}
