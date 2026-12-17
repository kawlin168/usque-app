//! Keychain-backed secret storage and AES-256-GCM chain profile cipher bridge.

use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use usque_core::chain_exit::{ImportError, store::ProfileCipher};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const RECORD_WARP_SECRET: i32 = 0;
pub const RECORD_PROXY_PASSWORD: i32 = 1;

const OP_GET: i32 = 0;
const OP_PUT: i32 = 1;
const OP_DELETE: i32 = 2;
const OP_CLEAR_ALL: i32 = 3;
const OP_ENCRYPT_CHAIN: i32 = 4;
const OP_DECRYPT_CHAIN: i32 = 5;

const MAX_SECRET_OUTPUT: usize = 256 * 1024;

pub type SecretCallback = unsafe extern "C" fn(
    *mut c_void,
    i32,
    *const u8,
    usize,
    i32,
    *const u8,
    usize,
    *mut u8,
    usize,
    *mut usize,
) -> i32;

pub trait SecretStore: ProfileCipher + Send + Sync {
    fn get_secret(
        &self,
        profile_id: Uuid,
        record_kind: i32,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String>;
    fn put_secret(&self, profile_id: Uuid, record_kind: i32, value: &[u8]) -> Result<(), String>;
    fn delete_secret(&self, profile_id: Uuid, record_kind: i32) -> Result<(), String>;
    fn delete_profile_secrets(&self, profile_id: Uuid) -> Result<(), String> {
        self.delete_secret(profile_id, RECORD_WARP_SECRET)?;
        self.delete_secret(profile_id, RECORD_PROXY_PASSWORD)?;
        Ok(())
    }
    fn clear_all(&self) -> Result<(), String>;
}

pub struct CallbackLifetime {
    active: AtomicBool,
    guard: Mutex<()>,
}

impl CallbackLifetime {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active: AtomicBool::new(true),
            guard: Mutex::new(()),
        })
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub fn deactivate(&self) {
        let _guard = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.active.store(false, Ordering::Release);
    }
}

pub struct FfiKeychainVault {
    callback: SecretCallback,
    context: usize,
    lifetime: Arc<CallbackLifetime>,
}

// SAFETY: `context` is an opaque native handle kept alive until `deactivate()`
// runs under `CallbackLifetime::guard`, and Swift's `IosKeychainStore`
// serializes Keychain calls with an internal `NSLock`.
unsafe impl Send for FfiKeychainVault {}
// SAFETY: Same synchronization contract as `Send`.
unsafe impl Sync for FfiKeychainVault {}

impl FfiKeychainVault {
    pub fn new(
        callback: SecretCallback,
        context: *mut c_void,
        lifetime: Arc<CallbackLifetime>,
    ) -> Self {
        Self {
            callback,
            context: context as usize,
            lifetime,
        }
    }

    fn invoke(
        &self,
        op: i32,
        key: &str,
        record_kind: i32,
        input: &[u8],
        expect_output: bool,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let _guard = self
            .lifetime
            .guard
            .lock()
            .map_err(|_| "KEYCHAIN_LOCK_POISONED".to_owned())?;
        if !self.lifetime.active.load(Ordering::Acquire) {
            return Err("KEYCHAIN_CLOSED".to_owned());
        }

        let key_bytes = key.as_bytes();
        let key_ptr = if key_bytes.is_empty() {
            ptr::null()
        } else {
            key_bytes.as_ptr()
        };
        let in_ptr = if input.is_empty() {
            ptr::null()
        } else {
            input.as_ptr()
        };

        if expect_output {
            let cap = (input.len() + 4096).clamp(16 * 1024, MAX_SECRET_OUTPUT);
            let mut out_buf = Zeroizing::new(vec![0u8; cap]);
            let mut out_len = 0usize;
            // SAFETY: `callback` and `context` remain valid while `active` is true
            // under `guard`; all input/output buffers outlive this synchronous call.
            let rc = unsafe {
                (self.callback)(
                    self.context as *mut c_void,
                    op,
                    key_ptr,
                    key_bytes.len(),
                    record_kind,
                    in_ptr,
                    input.len(),
                    out_buf.as_mut_ptr(),
                    cap,
                    &mut out_len,
                )
            };
            if rc == 1 {
                return Ok(None);
            }
            if rc != 0 || out_len > cap {
                return Err("KEYCHAIN_OPERATION_FAILED".to_owned());
            }
            out_buf.truncate(out_len);
            Ok(Some(out_buf))
        } else {
            // SAFETY: Same lifetime contract as above; output pointers are null/0.
            let rc = unsafe {
                (self.callback)(
                    self.context as *mut c_void,
                    op,
                    key_ptr,
                    key_bytes.len(),
                    record_kind,
                    in_ptr,
                    input.len(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                )
            };
            if rc == 0 {
                Ok(None)
            } else {
                Err("KEYCHAIN_OPERATION_FAILED".to_owned())
            }
        }
    }
}

fn storage_error() -> ImportError {
    ImportError::new(0, "vault", "keychain storage unavailable")
}

impl ProfileCipher for FfiKeychainVault {
    fn seal(&self, id: Uuid, value: &[u8]) -> Result<Vec<u8>, ImportError> {
        let id_str = id.to_string();
        let out = self
            .invoke(OP_ENCRYPT_CHAIN, &id_str, 0, value, true)
            .map_err(|_| storage_error())?
            .ok_or_else(storage_error)?;
        Ok(out.to_vec())
    }

    fn open(&self, id: Uuid, value: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportError> {
        let id_str = id.to_string();
        self.invoke(OP_DECRYPT_CHAIN, &id_str, 0, value, true)
            .map_err(|_| storage_error())?
            .ok_or_else(storage_error)
    }
}

impl SecretStore for FfiKeychainVault {
    fn get_secret(
        &self,
        profile_id: Uuid,
        record_kind: i32,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        self.invoke(OP_GET, &profile_id.to_string(), record_kind, &[], true)
    }

    fn put_secret(&self, profile_id: Uuid, record_kind: i32, value: &[u8]) -> Result<(), String> {
        self.invoke(OP_PUT, &profile_id.to_string(), record_kind, value, false)
            .map(|_| ())
    }

    fn delete_secret(&self, profile_id: Uuid, record_kind: i32) -> Result<(), String> {
        self.invoke(OP_DELETE, &profile_id.to_string(), record_kind, &[], false)
            .map(|_| ())
    }

    fn clear_all(&self) -> Result<(), String> {
        self.invoke(OP_CLEAR_ALL, "", 0, &[], false).map(|_| ())
    }
}

#[derive(Default)]
pub struct MemoryVault {
    entries: Mutex<HashMap<(Uuid, i32), Vec<u8>>>,
}

impl ProfileCipher for MemoryVault {
    fn seal(&self, id: Uuid, value: &[u8]) -> Result<Vec<u8>, ImportError> {
        let mut out = id.as_bytes().to_vec();
        out.extend_from_slice(value);
        Ok(out)
    }

    fn open(&self, id: Uuid, value: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportError> {
        let prefix = id.as_bytes();
        if value.len() < prefix.len() || &value[..prefix.len()] != prefix {
            return Err(storage_error());
        }
        Ok(Zeroizing::new(value[prefix.len()..].to_vec()))
    }
}

impl SecretStore for MemoryVault {
    fn get_secret(
        &self,
        profile_id: Uuid,
        record_kind: i32,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| "VAULT_POISONED".to_owned())?;
        Ok(guard
            .get(&(profile_id, record_kind))
            .map(|v| Zeroizing::new(v.clone())))
    }

    fn put_secret(&self, profile_id: Uuid, record_kind: i32, value: &[u8]) -> Result<(), String> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| "VAULT_POISONED".to_owned())?;
        guard.insert((profile_id, record_kind), value.to_vec());
        Ok(())
    }

    fn delete_secret(&self, profile_id: Uuid, record_kind: i32) -> Result<(), String> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| "VAULT_POISONED".to_owned())?;
        guard.remove(&(profile_id, record_kind));
        Ok(())
    }

    fn clear_all(&self) -> Result<(), String> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| "VAULT_POISONED".to_owned())?;
        guard.clear();
        Ok(())
    }
}

pub struct SharedProfileCipher(pub Arc<dyn SecretStore>);

impl ProfileCipher for SharedProfileCipher {
    fn seal(&self, id: Uuid, value: &[u8]) -> Result<Vec<u8>, ImportError> {
        self.0.seal(id, value)
    }

    fn open(&self, id: Uuid, value: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportError> {
        self.0.open(id, value)
    }
}
