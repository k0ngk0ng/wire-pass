#ifndef WIRE_PASS_FFI_H
#define WIRE_PASS_FFI_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

char *wire_pass_kdbx_derive_composite(const char *password, const char *keyfile_path);
char *wire_pass_kdbx_list_entries(const char *db_path, const char *composite_key_b64);
char *wire_pass_kdbx_find_by_origin(const char *db_path, const char *composite_key_b64, const char *origin);
char *wire_pass_kdbx_get_entry(const char *db_path, const char *composite_key_b64, const char *entry_uuid);

char *wire_pass_session_create_db(const char *db_path, const char *db_name, const char *password, const char *keyfile_path, int fast_kdf);
char *wire_pass_session_open(const char *db_path, const char *password, const char *keyfile_path);
char *wire_pass_session_open_with_key(const char *db_path, const char *composite_key_b64);
char *wire_pass_session_list(void);
char *wire_pass_session_browse(const char *group_uuid);
char *wire_pass_session_search(const char *query);
char *wire_pass_session_create_group(const char *parent_uuid, const char *name);
char *wire_pass_session_get_entry(const char *entry_uuid);
char *wire_pass_session_totp(const char *entry_uuid);
char *wire_pass_session_find_by_origin(const char *origin);
char *wire_pass_session_save_entry(const char *entry_json);
char *wire_pass_session_delete_entry(const char *entry_uuid, int permanent);
char *wire_pass_session_get_attachment(const char *entry_uuid, const char *name);
char *wire_pass_session_put_attachment(const char *entry_uuid, const char *name, const char *data_b64);
char *wire_pass_session_delete_attachment(const char *entry_uuid, const char *name);
char *wire_pass_session_get_history_attachment(const char *entry_uuid, size_t history_index, const char *name);
char *wire_pass_session_restore_history(const char *entry_uuid, size_t history_index);
char *wire_pass_session_delete_history(const char *entry_uuid, size_t history_index);
char *wire_pass_session_sync(const char *target_json, const char *last_etag);
char *wire_pass_session_open_remote(const char *db_path, const char *target_json, const char *password, const char *keyfile_path);
char *wire_pass_sync_test(const char *target_json);
char *wire_pass_session_set_read_only(int read_only);
char *wire_pass_session_lock(void);
char *wire_pass_generate_password(int length, int include_symbols, int passphrase, int words);
char *wire_pass_ed25519_generate(void);
char *wire_pass_ed25519_sign(const char *seed_b64, const char *message);
void wire_pass_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif
