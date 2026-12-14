#ifndef WIRE_PASS_FFI_H
#define WIRE_PASS_FFI_H

#ifdef __cplusplus
extern "C" {
#endif

char *wire_pass_mobile_generate_enrollment(const char *label, const char *kind);
char *wire_pass_mobile_list_daily(const char *vault_dir, const char *device_id, const char *private_key_b64);
char *wire_pass_mobile_find_by_origin(const char *vault_dir, const char *device_id, const char *private_key_b64, const char *origin);
char *wire_pass_mobile_get_entry(const char *vault_dir, const char *device_id, const char *private_key_b64, const char *entry_id);
void wire_pass_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif
