//! Narrow C ABI exposed to the Swift iOS Runner and `NEPacketTunnelProvider`.

use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;

use serde::Serialize;
use serde_json::{Value, json};

use crate::app::{AppController, EventCallback};
use crate::tunnel::{OutboundPacketsCallback, TunnelController, TunnelPlatformCallback};
use crate::vault::{CallbackLifetime, FfiKeychainVault, SecretCallback};

const MAX_COMMAND_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_SLAB_BYTES: usize = 512 * 1024;

#[repr(C)]
pub struct UsqueIosBuffer {
    pub data: *mut u8,
    pub len: usize,
}

impl Default for UsqueIosBuffer {
    fn default() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
        }
    }
}

pub struct UsqueIosApp {
    controller: AppController,
}

pub struct UsqueIosTunnel {
    controller: TunnelController,
}

unsafe fn slice_from_raw<'a>(
    data: *const u8,
    len: usize,
    max_len: usize,
) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if data.is_null() || len > max_len {
        return None;
    }
    // SAFETY: Caller guarantees `data` points to `len` readable bytes.
    Some(unsafe { std::slice::from_raw_parts(data, len) })
}

unsafe fn write_buffer(out: *mut UsqueIosBuffer, bytes: Vec<u8>) -> i32 {
    if out.is_null() {
        return -1;
    }
    let mut boxed = bytes.into_boxed_slice();
    let buf = UsqueIosBuffer {
        data: boxed.as_mut_ptr(),
        len: boxed.len(),
    };
    std::mem::forget(boxed);
    // SAFETY: Caller provides a valid writable `UsqueIosBuffer` pointer.
    unsafe { ptr::write(out, buf) };
    0
}

unsafe fn write_json(out: *mut UsqueIosBuffer, value: &impl Serialize) -> i32 {
    match serde_json::to_vec(value) {
        // SAFETY: Forward writable output buffer contract from caller.
        Ok(bytes) => unsafe { write_buffer(out, bytes) },
        Err(_) => -1,
    }
}

/// Create the main iOS application controller handle.
///
/// # Safety
/// `config_dir` must point to `config_dir_len` valid UTF-8 bytes. `secret_cb`,
/// `event_cb`, and `context` must remain valid until `usque_ios_app_destroy` returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_app_create(
    config_dir: *const u8,
    config_dir_len: usize,
    secret_cb: Option<SecretCallback>,
    event_cb: Option<EventCallback>,
    context: *mut c_void,
) -> *mut UsqueIosApp {
    let Some(secret_cb) = secret_cb else {
        return ptr::null_mut();
    };
    // SAFETY: Borrow `config_dir` bytes synchronously during initialization.
    let Some(dir_bytes) = (unsafe { slice_from_raw(config_dir, config_dir_len, 4096) }) else {
        return ptr::null_mut();
    };
    let Ok(dir_str) = std::str::from_utf8(dir_bytes) else {
        return ptr::null_mut();
    };
    if dir_str.is_empty() {
        return ptr::null_mut();
    }

    let lifetime = CallbackLifetime::new();
    let vault = Arc::new(FfiKeychainVault::new(
        secret_cb,
        context,
        Arc::clone(&lifetime),
    ));
    let Some(controller) =
        AppController::new(PathBuf::from(dir_str), vault, event_cb, context, lifetime)
    else {
        return ptr::null_mut();
    };
    Box::into_raw(Box::new(UsqueIosApp { controller }))
}

/// Invoke a JSON command on the iOS application controller.
///
/// # Safety
/// `app` must be a live pointer from `usque_ios_app_create`. `method` and
/// `args_json` must span their respective lengths, and `out_result` must be a
/// valid writable pointer whose buffer will be released with `usque_ios_buffer_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_app_invoke(
    app: *mut UsqueIosApp,
    method: *const u8,
    method_len: usize,
    args_json: *const u8,
    args_json_len: usize,
    out_result: *mut UsqueIosBuffer,
) -> i32 {
    // SAFETY: Null check performed; caller guarantees `app` lifetime.
    let Some(app) = (unsafe { app.as_ref() }) else {
        return -1;
    };
    // SAFETY: Borrow `method` slice only for this synchronous call.
    let Some(method_bytes) = (unsafe { slice_from_raw(method, method_len, 256) }) else {
        return -1;
    };
    let Ok(method_str) = std::str::from_utf8(method_bytes) else {
        return -1;
    };
    // SAFETY: Borrow `args_json` slice only for this synchronous call.
    let Some(args_bytes) =
        (unsafe { slice_from_raw(args_json, args_json_len, MAX_COMMAND_JSON_BYTES) })
    else {
        return -1;
    };
    let parsed_args: Value = if args_bytes.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(args_bytes) {
            Ok(v) => v,
            Err(_) => {
                // SAFETY: Write error payload to caller's output struct.
                let _ = unsafe {
                    write_json(
                        out_result,
                        &json!({ "code": "INVALID_ARGUMENT", "message": "Malformed JSON arguments." }),
                    )
                };
                return -2;
            }
        }
    };

    match app.controller.invoke(method_str, parsed_args) {
        // SAFETY: Write JSON response to caller's output struct.
        Ok(reply) => unsafe { write_json(out_result, &reply) },
        Err(err) => {
            // SAFETY: Write structured error payload to caller's output struct.
            let rc = unsafe {
                write_json(
                    out_result,
                    &json!({ "code": err.code, "message": err.message }),
                )
            };
            if rc == 0 { -2 } else { rc }
        }
    }
}

/// Destroy an `UsqueIosApp` handle created by `usque_ios_app_create`.
///
/// # Safety
/// `app` must be either null or a live pointer returned by `usque_ios_app_create`
/// with no concurrent invocations in flight.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_app_destroy(app: *mut UsqueIosApp) {
    if !app.is_null() {
        // SAFETY: Reclaim unique ownership allocated by `Box::into_raw`.
        unsafe { drop(Box::from_raw(app)) };
    }
}

/// Create a `UsqueIosTunnel` handle for `NEPacketTunnelProvider`.
///
/// # Safety
/// `platform_cb`, `outbound_cb`, and `context` must remain valid until
/// `usque_ios_tunnel_destroy` returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_tunnel_create(
    platform_cb: Option<TunnelPlatformCallback>,
    outbound_cb: Option<OutboundPacketsCallback>,
    context: *mut c_void,
) -> *mut UsqueIosTunnel {
    let (Some(platform_cb), Some(outbound_cb)) = (platform_cb, outbound_cb) else {
        return ptr::null_mut();
    };
    let Some(controller) = TunnelController::new(platform_cb, outbound_cb, context) else {
        return ptr::null_mut();
    };
    Box::into_raw(Box::new(UsqueIosTunnel { controller }))
}

/// Start the MASQUE/chain data plane inside `NEPacketTunnelProvider`.
///
/// # Safety
/// `tunnel` must be a live pointer from `usque_ios_tunnel_create`.
/// `session_json` must point to `session_json_len` readable bytes, and
/// `out_error` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_tunnel_start(
    tunnel: *mut UsqueIosTunnel,
    session_json: *const u8,
    session_json_len: usize,
    out_error: *mut UsqueIosBuffer,
) -> i32 {
    // SAFETY: Caller guarantees live `tunnel` pointer.
    let Some(tunnel) = (unsafe { tunnel.as_ref() }) else {
        return -1;
    };
    // SAFETY: Borrow `session_json` bytes synchronously.
    let Some(bytes) =
        (unsafe { slice_from_raw(session_json, session_json_len, MAX_COMMAND_JSON_BYTES) })
    else {
        return -1;
    };
    match tunnel.controller.start(bytes) {
        Ok(()) => 0,
        Err(err) => {
            if !out_error.is_null() {
                // SAFETY: Write UTF-8 error code/reason into `out_error`.
                let _ = unsafe { write_buffer(out_error, err.into_bytes()) };
            }
            -2
        }
    }
}

/// Reconfigure live tunnel frontends/rules without tearing down the VPN session.
///
/// # Safety
/// `tunnel` must be live, `profile_json` readable for `profile_json_len` bytes,
/// and `out_result` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_tunnel_reconfigure(
    tunnel: *mut UsqueIosTunnel,
    profile_json: *const u8,
    profile_json_len: usize,
    out_result: *mut UsqueIosBuffer,
) -> i32 {
    // SAFETY: Caller guarantees live `tunnel` pointer.
    let Some(tunnel) = (unsafe { tunnel.as_ref() }) else {
        return -1;
    };
    // SAFETY: Borrow `profile_json` bytes synchronously.
    let Some(bytes) =
        (unsafe { slice_from_raw(profile_json, profile_json_len, MAX_COMMAND_JSON_BYTES) })
    else {
        return -1;
    };
    match tunnel.controller.reconfigure(bytes) {
        // SAFETY: Forward writable `out_result` contract.
        Ok(val) => unsafe { write_json(out_result, &val) },
        Err(code) => {
            // SAFETY: Forward writable `out_result` contract.
            let _ = unsafe { write_json(out_result, &json!({ "error": code })) };
            -2
        }
    }
}

/// Notify the tunnel runtime that the physical Wi-Fi/Cellular path changed.
///
/// # Safety
/// `tunnel` must be null or a live pointer from `usque_ios_tunnel_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_tunnel_network_changed(
    tunnel: *mut UsqueIosTunnel,
    generation: u64,
) {
    // SAFETY: Caller guarantees live `tunnel` pointer when non-null.
    if let Some(tunnel) = unsafe { tunnel.as_ref() } {
        tunnel.controller.notify_network_changed(generation);
    }
}

/// Enqueue a batch of raw IPv4/IPv6 packets formatted as `[u16_le len, bytes...]`.
/// Returns `0` on success, `-2` on bounded backpressure, `< 0` if closed.
///
/// # Safety
/// `tunnel` must be live and `slab_data` readable for `slab_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_tunnel_send_packets(
    tunnel: *mut UsqueIosTunnel,
    slab_data: *const u8,
    slab_len: usize,
) -> i32 {
    // SAFETY: Caller guarantees live `tunnel` pointer.
    let Some(tunnel) = (unsafe { tunnel.as_ref() }) else {
        return -1;
    };
    // SAFETY: Borrow `slab_data` synchronously during packet copy.
    let Some(slab) = (unsafe { slice_from_raw(slab_data, slab_len, MAX_SLAB_BYTES) }) else {
        return -1;
    };
    tunnel.controller.send_packet_slab(slab)
}

/// Capture the current live `EngineSnapshot` JSON from the tunnel runtime.
///
/// # Safety
/// `tunnel` must be live and `out_snapshot` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_tunnel_snapshot(
    tunnel: *mut UsqueIosTunnel,
    out_snapshot: *mut UsqueIosBuffer,
) -> i32 {
    // SAFETY: Caller guarantees live `tunnel` pointer.
    let Some(tunnel) = (unsafe { tunnel.as_ref() }) else {
        return -1;
    };
    let snap = tunnel.controller.snapshot_json();
    // SAFETY: Forward writable `out_snapshot` contract.
    unsafe { write_json(out_snapshot, &snap) }
}

/// Stop the active tunnel session while keeping the handle valid until destroy.
///
/// # Safety
/// `tunnel` must be null or a live pointer from `usque_ios_tunnel_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_tunnel_stop(tunnel: *mut UsqueIosTunnel) {
    // SAFETY: Caller guarantees live `tunnel` pointer when non-null.
    if let Some(tunnel) = unsafe { tunnel.as_ref() } {
        tunnel.controller.stop();
    }
}

/// Destroy a `UsqueIosTunnel` handle created by `usque_ios_tunnel_create`.
///
/// # Safety
/// `tunnel` must be null or a live pointer returned by `usque_ios_tunnel_create`
/// with no concurrent calls in flight.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_tunnel_destroy(tunnel: *mut UsqueIosTunnel) {
    if !tunnel.is_null() {
        // SAFETY: Reclaim unique ownership allocated by `Box::into_raw`.
        unsafe { drop(Box::from_raw(tunnel)) };
    }
}

/// Release a buffer returned by any `usque_ios_*` function.
///
/// # Safety
/// `buffer` must have been produced by `usque_ios_*` and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn usque_ios_buffer_free(buffer: UsqueIosBuffer) {
    if !buffer.data.is_null() {
        // SAFETY: Reconstruct boxed slice created by `write_buffer`.
        unsafe {
            let slice = ptr::slice_from_raw_parts_mut(buffer.data, buffer.len);
            drop(Box::from_raw(slice));
        }
    }
}
