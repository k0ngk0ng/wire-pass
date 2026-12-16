#ifndef WIRE_PASS_FFI_H
#define WIRE_PASS_FFI_H

#ifdef __cplusplus
extern "C" {
#endif

char *wire_pass_kdbx_derive_composite(const char *password, const char *keyfile_path);
char *wire_pass_kdbx_list_entries(const char *db_path, const char *composite_key_b64);
char *wire_pass_kdbx_find_by_origin(const char *db_path, const char *composite_key_b64, const char *origin);
char *wire_pass_kdbx_get_entry(const char *db_path, const char *composite_key_b64, const char *entry_uuid);
void wire_pass_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif
