#ifndef USQUE_IOS_H
#define USQUE_IOS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct UsqueIosApp UsqueIosApp;
typedef struct UsqueIosTunnel UsqueIosTunnel;

typedef struct {
    uint8_t *data;
    size_t len;
} UsqueIosBuffer;

/*
 * Secret / Keychain callback operations:
 *   op == 0: GET(profile_id, record_kind) -> write secret bytes to out_buf, set *out_len, return 0 (or 1 if not found, <0 on error)
 *   op == 1: PUT(profile_id, record_kind, data[0..data_len]) -> return 0 on success
 *   op == 2: DELETE(profile_id, record_kind) -> return 0 on success
 *   op == 3: CLEAR_ALL() -> return 0 on success
 *   op == 4: ENCRYPT_CHAIN(data[0..data_len]) -> write ciphertext to out_buf, set *out_len, return 0
 *   op == 5: DECRYPT_CHAIN(data[0..data_len]) -> write plaintext to out_buf, set *out_len, return 0
 */
typedef int32_t (*UsqueIosSecretCallback)(
    void *context,
    int32_t op,
    const uint8_t *profile_id,
    size_t profile_id_len,
    int32_t record_kind,
    const uint8_t *data,
    size_t data_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

typedef void (*UsqueIosEventCallback)(
    void *context,
    const uint8_t *json_data,
    size_t json_len
);

typedef int32_t (*UsqueIosTunnelPlatformCallback)(
    void *context,
    const uint8_t *json_data,
    size_t json_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

typedef void (*UsqueIosOutboundPacketsCallback)(
    void *context,
    const uint8_t *slab_data,
    size_t slab_len
);

UsqueIosApp *usque_ios_app_create(
    const uint8_t *config_dir,
    size_t config_dir_len,
    UsqueIosSecretCallback secret_cb,
    UsqueIosEventCallback event_cb,
    void *context
);

int32_t usque_ios_app_invoke(
    UsqueIosApp *app,
    const uint8_t *method,
    size_t method_len,
    const uint8_t *args_json,
    size_t args_json_len,
    UsqueIosBuffer *out_result
);

void usque_ios_app_destroy(UsqueIosApp *app);

UsqueIosTunnel *usque_ios_tunnel_create(
    UsqueIosTunnelPlatformCallback platform_cb,
    UsqueIosOutboundPacketsCallback outbound_cb,
    void *context
);

int32_t usque_ios_tunnel_start(
    UsqueIosTunnel *tunnel,
    const uint8_t *session_json,
    size_t session_json_len,
    UsqueIosBuffer *out_error
);

int32_t usque_ios_tunnel_reconfigure(
    UsqueIosTunnel *tunnel,
    const uint8_t *profile_json,
    size_t profile_json_len,
    UsqueIosBuffer *out_result
);

void usque_ios_tunnel_network_changed(
    UsqueIosTunnel *tunnel,
    uint64_t generation
);

int32_t usque_ios_tunnel_send_packets(
    UsqueIosTunnel *tunnel,
    const uint8_t *slab_data,
    size_t slab_len
);

int32_t usque_ios_tunnel_snapshot(
    UsqueIosTunnel *tunnel,
    UsqueIosBuffer *out_snapshot
);

void usque_ios_tunnel_stop(UsqueIosTunnel *tunnel);

void usque_ios_tunnel_destroy(UsqueIosTunnel *tunnel);

void usque_ios_buffer_free(UsqueIosBuffer buffer);

#ifdef __cplusplus
}
#endif

#endif /* USQUE_IOS_H */
