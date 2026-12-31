#include <jni.h>
#include <stddef.h>
#include "wire_pass_ffi.h"

static jstring finish_json(JNIEnv *env, char *raw) {
    if (raw == NULL) {
        return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"null ffi result\"}");
    }
    jstring out = (*env)->NewStringUTF(env, raw);
    wire_pass_free_string(raw);
    return out;
}

static const char *borrow_utf(JNIEnv *env, jstring s) {
    if (s == NULL) {
        return NULL;
    }
    return (*env)->GetStringUTFChars(env, s, NULL);
}

static void release_utf(JNIEnv *env, jstring s, const char *p) {
    if (s != NULL && p != NULL) {
        (*env)->ReleaseStringUTFChars(env, s, p);
    }
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_deriveCompositeKey(
    JNIEnv *env, jobject thiz, jstring password, jstring keyfile_path) {
    (void)thiz;
    const char *pw = borrow_utf(env, password);
    const char *kf = borrow_utf(env, keyfile_path);
    char *res = wire_pass_kdbx_derive_composite(pw, kf);
    release_utf(env, keyfile_path, kf);
    release_utf(env, password, pw);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_listEntries(
    JNIEnv *env, jobject thiz, jstring db_path, jstring composite_key_b64) {
    (void)thiz;
    const char *db = borrow_utf(env, db_path);
    const char *key = borrow_utf(env, composite_key_b64);
    char *res = wire_pass_kdbx_list_entries(db, key);
    release_utf(env, composite_key_b64, key);
    release_utf(env, db_path, db);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_findByOrigin(
    JNIEnv *env, jobject thiz, jstring db_path, jstring composite_key_b64, jstring origin) {
    (void)thiz;
    const char *db = borrow_utf(env, db_path);
    const char *key = borrow_utf(env, composite_key_b64);
    const char *orig = borrow_utf(env, origin);
    char *res = wire_pass_kdbx_find_by_origin(db, key, orig);
    release_utf(env, origin, orig);
    release_utf(env, composite_key_b64, key);
    release_utf(env, db_path, db);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_getEntry(
    JNIEnv *env, jobject thiz, jstring db_path, jstring composite_key_b64, jstring entry_uuid) {
    (void)thiz;
    const char *db = borrow_utf(env, db_path);
    const char *key = borrow_utf(env, composite_key_b64);
    const char *id = borrow_utf(env, entry_uuid);
    char *res = wire_pass_kdbx_get_entry(db, key, id);
    release_utf(env, entry_uuid, id);
    release_utf(env, composite_key_b64, key);
    release_utf(env, db_path, db);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionCreateDb(
    JNIEnv *env, jobject thiz, jstring db_path, jstring db_name, jstring password, jstring keyfile_path) {
    (void)thiz;
    const char *db = borrow_utf(env, db_path);
    const char *name = borrow_utf(env, db_name);
    const char *pw = borrow_utf(env, password);
    const char *kf = borrow_utf(env, keyfile_path);
    char *res = wire_pass_session_create_db(db, name, pw, kf, 0);
    release_utf(env, keyfile_path, kf);
    release_utf(env, password, pw);
    release_utf(env, db_name, name);
    release_utf(env, db_path, db);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionOpen(
    JNIEnv *env, jobject thiz, jstring db_path, jstring password, jstring keyfile_path) {
    (void)thiz;
    const char *db = borrow_utf(env, db_path);
    const char *pw = borrow_utf(env, password);
    const char *kf = borrow_utf(env, keyfile_path);
    char *res = wire_pass_session_open(db, pw, kf);
    release_utf(env, keyfile_path, kf);
    release_utf(env, password, pw);
    release_utf(env, db_path, db);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionOpenWithKey(
    JNIEnv *env, jobject thiz, jstring db_path, jstring composite_key_b64) {
    (void)thiz;
    const char *db = borrow_utf(env, db_path);
    const char *key = borrow_utf(env, composite_key_b64);
    char *res = wire_pass_session_open_with_key(db, key);
    release_utf(env, composite_key_b64, key);
    release_utf(env, db_path, db);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionList(JNIEnv *env, jobject thiz) {
    (void)thiz;
    return finish_json(env, wire_pass_session_list());
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionBrowse(
    JNIEnv *env, jobject thiz, jstring group_uuid) {
    (void)thiz;
    const char *gid = borrow_utf(env, group_uuid);
    char *res = wire_pass_session_browse(gid);
    release_utf(env, group_uuid, gid);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionSearch(
    JNIEnv *env, jobject thiz, jstring query) {
    (void)thiz;
    const char *q = borrow_utf(env, query);
    char *res = wire_pass_session_search(q);
    release_utf(env, query, q);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionCreateGroup(
    JNIEnv *env, jobject thiz, jstring parent_uuid, jstring name) {
    (void)thiz;
    const char *pid = borrow_utf(env, parent_uuid);
    const char *nm = borrow_utf(env, name);
    char *res = wire_pass_session_create_group(pid, nm);
    release_utf(env, name, nm);
    release_utf(env, parent_uuid, pid);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionGetEntry(
    JNIEnv *env, jobject thiz, jstring entry_uuid) {
    (void)thiz;
    const char *id = borrow_utf(env, entry_uuid);
    char *res = wire_pass_session_get_entry(id);
    release_utf(env, entry_uuid, id);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionTotp(
    JNIEnv *env, jobject thiz, jstring entry_uuid) {
    (void)thiz;
    const char *id = borrow_utf(env, entry_uuid);
    char *res = wire_pass_session_totp(id);
    release_utf(env, entry_uuid, id);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionFindByOrigin(
    JNIEnv *env, jobject thiz, jstring origin) {
    (void)thiz;
    const char *orig = borrow_utf(env, origin);
    char *res = wire_pass_session_find_by_origin(orig);
    release_utf(env, origin, orig);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionSaveEntry(
    JNIEnv *env, jobject thiz, jstring entry_json) {
    (void)thiz;
    const char *raw = borrow_utf(env, entry_json);
    char *res = wire_pass_session_save_entry(raw);
    release_utf(env, entry_json, raw);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionDeleteEntry(
    JNIEnv *env, jobject thiz, jstring entry_uuid, jboolean permanent) {
    (void)thiz;
    const char *id = borrow_utf(env, entry_uuid);
    char *res = wire_pass_session_delete_entry(id, permanent == JNI_TRUE ? 1 : 0);
    release_utf(env, entry_uuid, id);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionGetAttachment(
    JNIEnv *env, jobject thiz, jstring entry_uuid, jstring name) {
    (void)thiz;
    const char *id = borrow_utf(env, entry_uuid);
    const char *nm = borrow_utf(env, name);
    char *res = wire_pass_session_get_attachment(id, nm);
    release_utf(env, name, nm);
    release_utf(env, entry_uuid, id);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionPutAttachment(
    JNIEnv *env, jobject thiz, jstring entry_uuid, jstring name, jstring data_b64) {
    (void)thiz;
    const char *id = borrow_utf(env, entry_uuid);
    const char *nm = borrow_utf(env, name);
    const char *b64 = borrow_utf(env, data_b64);
    char *res = wire_pass_session_put_attachment(id, nm, b64);
    release_utf(env, data_b64, b64);
    release_utf(env, name, nm);
    release_utf(env, entry_uuid, id);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionDeleteAttachment(
    JNIEnv *env, jobject thiz, jstring entry_uuid, jstring name) {
    (void)thiz;
    const char *id = borrow_utf(env, entry_uuid);
    const char *nm = borrow_utf(env, name);
    char *res = wire_pass_session_delete_attachment(id, nm);
    release_utf(env, name, nm);
    release_utf(env, entry_uuid, id);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionGetHistoryAttachment(
    JNIEnv *env, jobject thiz, jstring entry_uuid, jint history_index, jstring name) {
    (void)thiz;
    if (history_index < 0) {
        return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"invalid history index\"}");
    }
    size_t idx = (size_t)history_index;
    const char *id = borrow_utf(env, entry_uuid);
    const char *nm = borrow_utf(env, name);
    char *res = wire_pass_session_get_history_attachment(id, idx, nm);
    release_utf(env, name, nm);
    release_utf(env, entry_uuid, id);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionRestoreHistory(
    JNIEnv *env, jobject thiz, jstring entry_uuid, jint history_index) {
    (void)thiz;
    if (history_index < 0) {
        return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"invalid history index\"}");
    }
    size_t idx = (size_t)history_index;
    const char *id = borrow_utf(env, entry_uuid);
    char *res = wire_pass_session_restore_history(id, idx);
    release_utf(env, entry_uuid, id);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionDeleteHistory(
    JNIEnv *env, jobject thiz, jstring entry_uuid, jint history_index) {
    (void)thiz;
    if (history_index < 0) {
        return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"invalid history index\"}");
    }
    size_t idx = (size_t)history_index;
    const char *id = borrow_utf(env, entry_uuid);
    char *res = wire_pass_session_delete_history(id, idx);
    release_utf(env, entry_uuid, id);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionSync(
    JNIEnv *env, jobject thiz, jstring target_json, jstring last_etag) {
    (void)thiz;
    const char *tgt = borrow_utf(env, target_json);
    const char *etag = borrow_utf(env, last_etag);
    char *res = wire_pass_session_sync(tgt, etag);
    release_utf(env, last_etag, etag);
    release_utf(env, target_json, tgt);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionOpenRemote(
    JNIEnv *env, jobject thiz, jstring db_path, jstring target_json, jstring password, jstring keyfile_path) {
    (void)thiz;
    const char *db = borrow_utf(env, db_path);
    const char *tgt = borrow_utf(env, target_json);
    const char *pw = borrow_utf(env, password);
    const char *kf = borrow_utf(env, keyfile_path);
    char *res = wire_pass_session_open_remote(db, tgt, pw, kf);
    release_utf(env, keyfile_path, kf);
    release_utf(env, password, pw);
    release_utf(env, target_json, tgt);
    release_utf(env, db_path, db);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_syncTest(
    JNIEnv *env, jobject thiz, jstring target_json) {
    (void)thiz;
    const char *tgt = borrow_utf(env, target_json);
    char *res = wire_pass_sync_test(tgt);
    release_utf(env, target_json, tgt);
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionSetReadOnly(
    JNIEnv *env, jobject thiz, jboolean read_only) {
    (void)thiz;
    return finish_json(env, wire_pass_session_set_read_only(read_only == JNI_TRUE ? 1 : 0));
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_sessionLock(JNIEnv *env, jobject thiz) {
    (void)thiz;
    return finish_json(env, wire_pass_session_lock());
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_generatePassword(
    JNIEnv *env, jobject thiz, jint length, jboolean include_symbols, jboolean passphrase, jint words) {
    (void)thiz;
    char *res = wire_pass_generate_password(
        length,
        include_symbols == JNI_TRUE ? 1 : 0,
        passphrase == JNI_TRUE ? 1 : 0,
        words
    );
    return finish_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_ed25519Generate(JNIEnv *env, jobject thiz) {
    (void)thiz;
    return finish_json(env, wire_pass_ed25519_generate());
}

JNIEXPORT jstring JNICALL
Java_com_k0ngk0ng_wirepass_WirePassFfi_ed25519Sign(
    JNIEnv *env, jobject thiz, jstring seed_b64, jstring message) {
    (void)thiz;
    const char *s = borrow_utf(env, seed_b64);
    const char *m = borrow_utf(env, message);
    char *res = wire_pass_ed25519_sign(s, m);
    release_utf(env, seed_b64, s);
    release_utf(env, message, m);
    return finish_json(env, res);
}
