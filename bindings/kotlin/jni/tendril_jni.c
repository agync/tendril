#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tendril.h"

static void zeroize_cstr_free(char *p) {
  if (p == NULL) {
    return;
  }
  volatile unsigned char *vp = (volatile unsigned char *)p;
  while (*vp != 0) {
    *vp++ = 0;
  }
  free(p);
}

static void zeroize_bytes(void *p, size_t len) {
  if (p == NULL || len == 0) {
    return;
  }
  volatile unsigned char *vp = (volatile unsigned char *)p;
  for (size_t i = 0; i < len; i++) {
    vp[i] = 0;
  }
}

static void zeroize_bytes_free(void *p, size_t len) {
  if (p == NULL) {
    return;
  }
  zeroize_bytes(p, len);
  free(p);
}

static jstring utf8_to_jstring(JNIEnv *env, const char *s);

static void throw_ex(JNIEnv *env, const char *class_name, const char *msg) {
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  jclass cls = (*env)->FindClass(env, class_name);
  if (cls == NULL) {
    return;
  }
  jmethodID ctor = (*env)->GetMethodID(env, cls, "<init>", "(Ljava/lang/String;)V");
  jstring jmsg = ctor != NULL ? utf8_to_jstring(env, msg) : NULL;
  jthrowable ex = NULL;
  if (jmsg != NULL && !(*env)->ExceptionCheck(env)) {
    ex = (jthrowable)(*env)->NewObject(env, cls, ctor, jmsg);
  }
  if (jmsg != NULL) {
    (*env)->DeleteLocalRef(env, jmsg);
  }
  if (ex != NULL && !(*env)->ExceptionCheck(env)) {
    (*env)->Throw(env, ex);
    (*env)->DeleteLocalRef(env, ex);
  } else {
    if ((*env)->ExceptionCheck(env)) {
      (*env)->ExceptionClear(env);
    }
    (*env)->ThrowNew(env, cls, msg != NULL ? msg : "");
  }
  (*env)->DeleteLocalRef(env, cls);
}

static char *read_ffi_string(int32_t (*reader)(char *, size_t), char *stack, size_t stack_cap) {
  stack[0] = '\0';
  int32_t needed = reader(stack, stack_cap);
  if (needed > (int32_t)stack_cap) {
    char *dyn = (char *)malloc((size_t)needed);
    if (dyn != NULL) {
      dyn[0] = '\0';
      reader(dyn, (size_t)needed);
      return dyn;
    }
  }
  return NULL;
}

/* Throws dev.tendril.TendrilRefusedException(reason, closeCode, message). Returns 1 when it threw.
 * A missing class or constructor (a stripped or renamed class) is cleared and returns 0 so the
 * caller can throw IllegalStateException instead; out-of-memory and initialisation errors stay
 * pending. */
static int throw_refused(JNIEnv *env, const char *reason, int close_code, const char *msg) {
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  jclass cls = (*env)->FindClass(env, "dev/tendril/TendrilRefusedException");
  if (cls == NULL) {
    (*env)->ExceptionClear(env);
    return 0;
  }
  jmethodID ctor =
      (*env)->GetMethodID(env, cls, "<init>", "(Ljava/lang/String;ILjava/lang/String;)V");
  if (ctor == NULL) {
    (*env)->ExceptionClear(env);
    (*env)->DeleteLocalRef(env, cls);
    return 0;
  }
  int threw = 0;
  jstring jreason = utf8_to_jstring(env, reason);
  jstring jmsg = jreason != NULL && !(*env)->ExceptionCheck(env) ? utf8_to_jstring(env, msg) : NULL;
  if (jmsg != NULL && !(*env)->ExceptionCheck(env)) {
    jthrowable ex = (jthrowable)(*env)->NewObject(env, cls, ctor, jreason, (jint)close_code, jmsg);
    if (ex != NULL && !(*env)->ExceptionCheck(env)) {
      threw = (*env)->Throw(env, ex) == 0;
    }
    if (ex != NULL) {
      (*env)->DeleteLocalRef(env, ex);
    }
  }
  if (jreason != NULL) {
    (*env)->DeleteLocalRef(env, jreason);
  }
  if (jmsg != NULL) {
    (*env)->DeleteLocalRef(env, jmsg);
  }
  (*env)->DeleteLocalRef(env, cls);
  return threw;
}

/* Maps a stable last-error code to a refusal reason and close code. Returns 0 for no refusal. */
static int refusal_from_code(const char *code, const char **reason, int *close_code) {
  if (strcmp(code, "refused_revoked") == 0) {
    *reason = "revoked";
    *close_code = TENDRIL_CLOSE_PEER_REVOKED;
    return 1;
  }
  if (strcmp(code, "refused_pending") == 0) {
    *reason = "pending";
    *close_code = TENDRIL_CLOSE_PEER_PENDING;
    return 1;
  }
  if (strcmp(code, "refused") == 0) {
    *reason = "other";
    *close_code = 0;
    return 1;
  }
  return 0;
}

/* Throws class_desc(code, message) where class_desc is a JNI internal class name such as
 * "dev/tendril/TendrilMeetingException". Returns 1 when it threw. A missing class or constructor is
 * cleared and returns 0 so the caller can throw IllegalStateException instead; out-of-memory and
 * initialisation errors stay pending. */
static int throw_coded(JNIEnv *env, const char *class_desc, const char *code, const char *msg) {
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  jclass cls = (*env)->FindClass(env, class_desc);
  if (cls == NULL) {
    (*env)->ExceptionClear(env);
    return 0;
  }
  jmethodID ctor =
      (*env)->GetMethodID(env, cls, "<init>", "(Ljava/lang/String;Ljava/lang/String;)V");
  if (ctor == NULL) {
    (*env)->ExceptionClear(env);
    (*env)->DeleteLocalRef(env, cls);
    return 0;
  }
  int threw = 0;
  jstring jcode = utf8_to_jstring(env, code);
  jstring jmsg = jcode != NULL && !(*env)->ExceptionCheck(env) ? utf8_to_jstring(env, msg) : NULL;
  if (jmsg != NULL && !(*env)->ExceptionCheck(env)) {
    jthrowable ex = (jthrowable)(*env)->NewObject(env, cls, ctor, jcode, jmsg);
    if (ex != NULL && !(*env)->ExceptionCheck(env)) {
      threw = (*env)->Throw(env, ex) == 0;
    }
    if (ex != NULL) {
      (*env)->DeleteLocalRef(env, ex);
    }
  }
  if (jcode != NULL) {
    (*env)->DeleteLocalRef(env, jcode);
  }
  if (jmsg != NULL) {
    (*env)->DeleteLocalRef(env, jmsg);
  }
  (*env)->DeleteLocalRef(env, cls);
  return threw;
}

static int throw_meeting(JNIEnv *env, const char *code, const char *msg) {
  return throw_coded(env, "dev/tendril/TendrilMeetingException", code, msg);
}

static int throw_group_v2(JNIEnv *env, const char *code, const char *msg) {
  return throw_coded(env, "dev/tendril/TendrilGroupV2Exception", code, msg);
}

static int throw_pairing(JNIEnv *env, const char *code, const char *msg) {
  return throw_coded(env, "dev/tendril/TendrilPairingException", code, msg);
}

static int throw_grant(JNIEnv *env, const char *code, const char *msg) {
  return throw_coded(env, "dev/tendril/TendrilGrantException", code, msg);
}

/* Reads tendril_last_error and tendril_last_error_code back to back, first thing after the
 * failing call and on its thread: any other FFI entry point clears both. */
static void throw_ffi_error_kind(JNIEnv *env, int32_t rc, const char *fallback, int kind) {
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  char errbuf[512];
  char codebuf[64];
  char *dyn_err = read_ffi_string(tendril_last_error, errbuf, sizeof(errbuf));
  char *dyn_code = read_ffi_string(tendril_last_error_code, codebuf, sizeof(codebuf));
  const char *err_msg = dyn_err != NULL ? dyn_err : errbuf;
  const char *err_code = dyn_code != NULL ? dyn_code : codebuf;
  const char *reason = NULL;
  int close_code = 0;
  /* A stream call (kind 5) reports every coded failure, a refusal too, as an IOException. */
  int refused = kind != 5 && refusal_from_code(err_code, &reason, &close_code);
  const char *class_name = "java/lang/IllegalStateException";
  if (kind == 5) {
    class_name = rc == TENDRIL_ERR_INVALID_ARG ? "java/lang/IllegalArgumentException"
                                               : "java/io/IOException";
  }
  if (refused) {
    rc = TENDRIL_ERR_REFUSED;
  }
  char *full = NULL;
  if (err_msg[0] != '\0') {
    size_t full_cap = strlen(err_msg) + 48;
    full = (char *)malloc(full_cap);
    if (full != NULL) {
      snprintf(full, full_cap, "tendril ffi error (%d): %s", (int)rc, err_msg);
    }
  } else {
    size_t full_cap = strlen(fallback) + 32;
    full = (char *)malloc(full_cap);
    if (full != NULL) {
      snprintf(full, full_cap, "%s (code %d)", fallback, (int)rc);
    }
  }
  const char *text = full != NULL ? full : (err_msg[0] != '\0' ? err_msg : fallback);
  int threw = 0;
  if (refused) {
    threw = throw_refused(env, reason, close_code, text);
  } else if (kind == 1 && err_code[0] != '\0') {
    threw = throw_meeting(env, err_code, text);
  } else if (kind == 2 && err_code[0] != '\0') {
    threw = throw_group_v2(env, err_code, text);
  } else if (kind == 3 && err_code[0] != '\0') {
    threw = throw_pairing(env, err_code, text);
  } else if (kind == 4 && err_code[0] != '\0') {
    threw = throw_grant(env, err_code, text);
  } else if (kind == 5 && err_code[0] != '\0') {
    threw = throw_coded(env, "dev/tendril/TendrilStreamException", err_code, text);
  } else if (kind == 0 && strncmp(err_code, "stream_", 7) == 0) {
    threw = throw_coded(env, "dev/tendril/TendrilStreamStateException", err_code, text);
  } else if (kind == 0 && err_code[0] != '\0') {
    threw = throw_coded(env, "dev/tendril/TendrilCodedException", err_code, text);
  }
  if (!threw) {
    throw_ex(env, class_name, text);
  }
  free(full);
  free(dyn_err);
  free(dyn_code);
}

static void throw_ffi_error(JNIEnv *env, int32_t rc, const char *fallback) {
  throw_ffi_error_kind(env, rc, fallback, 0);
}

/* Like throw_ffi_error, but a failure that carries a stable core code throws
 * dev.tendril.TendrilMeetingException(code, message). */
static void throw_meeting_error(JNIEnv *env, int32_t rc, const char *fallback) {
  throw_ffi_error_kind(env, rc, fallback, 1);
}

/* Like throw_ffi_error, but a failure that carries a stable core code throws
 * dev.tendril.TendrilGroupV2Exception(code, message). */
static void throw_group_v2_error(JNIEnv *env, int32_t rc, const char *fallback) {
  throw_ffi_error_kind(env, rc, fallback, 2);
}

/* Like throw_ffi_error, but a failure that carries a stable core code throws
 * dev.tendril.TendrilPairingException(code, message). */
static void throw_pairing_error(JNIEnv *env, int32_t rc, const char *fallback) {
  throw_ffi_error_kind(env, rc, fallback, 3);
}

/* Like throw_ffi_error, but a failure that carries a stable core code throws
 * dev.tendril.TendrilGrantException(code, message). */
static void throw_grant_error(JNIEnv *env, int32_t rc, const char *fallback) {
  throw_ffi_error_kind(env, rc, fallback, 4);
}

static void throw_stream_error(JNIEnv *env, int32_t rc, const char *fallback) {
  throw_ffi_error_kind(env, rc, fallback, 5);
}

static int dup_opt_utf8(JNIEnv *env, jstring s, char **out_buf) {
  *out_buf = NULL;
  if (s == NULL) {
    return 1;
  }
  jsize len16 = (*env)->GetStringLength(env, s);
  if (len16 < 0) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid string length");
    return 0;
  }
  const jchar *u16 = len16 > 0 ? (*env)->GetStringChars(env, s, NULL) : NULL;
  if (len16 > 0 && u16 == NULL) {
    throw_ex(env, "java/lang/OutOfMemoryError", "GetStringChars failed");
    return 0;
  }

  size_t byte_len = 0;
  for (jsize i = 0; i < len16; i++) {
    uint16_t c = u16[i];
    if (c == 0) {
      if (u16 != NULL) (*env)->ReleaseStringChars(env, s, u16);
      throw_ex(env, "java/lang/IllegalArgumentException", "string contains interior NUL byte");
      return 0;
    } else if (c < 0x80) {
      byte_len += 1;
    } else if (c < 0x800) {
      byte_len += 2;
    } else if (c >= 0xD800 && c <= 0xDBFF) {
      if (i + 1 >= len16 || u16[i + 1] < 0xDC00 || u16[i + 1] > 0xDFFF) {
        if (u16 != NULL) (*env)->ReleaseStringChars(env, s, u16);
        throw_ex(env, "java/lang/IllegalArgumentException", "unpaired UTF-16 high surrogate");
        return 0;
      }
      i++;
      byte_len += 4;
    } else if (c >= 0xDC00 && c <= 0xDFFF) {
      if (u16 != NULL) (*env)->ReleaseStringChars(env, s, u16);
      throw_ex(env, "java/lang/IllegalArgumentException", "unpaired UTF-16 low surrogate");
      return 0;
    } else {
      byte_len += 3;
    }
  }

  char *utf8 = (char *)malloc(byte_len + 1);
  if (utf8 == NULL) {
    if (u16 != NULL) (*env)->ReleaseStringChars(env, s, u16);
    throw_ex(env, "java/lang/OutOfMemoryError", "malloc failed encoding UTF-8");
    return 0;
  }

  size_t w = 0;
  for (jsize i = 0; i < len16; i++) {
    uint32_t c = u16[i];
    if (c < 0x80) {
      utf8[w++] = (char)c;
    } else if (c < 0x800) {
      utf8[w++] = (char)(0xC0 | (c >> 6));
      utf8[w++] = (char)(0x80 | (c & 0x3F));
    } else if (c >= 0xD800 && c <= 0xDBFF) {
      uint32_t lo = u16[++i];
      uint32_t cp = 0x10000 + (((c - 0xD800) << 10) | (lo - 0xDC00));
      utf8[w++] = (char)(0xF0 | (cp >> 18));
      utf8[w++] = (char)(0x80 | ((cp >> 12) & 0x3F));
      utf8[w++] = (char)(0x80 | ((cp >> 6) & 0x3F));
      utf8[w++] = (char)(0x80 | (cp & 0x3F));
    } else {
      utf8[w++] = (char)(0xE0 | (c >> 12));
      utf8[w++] = (char)(0x80 | ((c >> 6) & 0x3F));
      utf8[w++] = (char)(0x80 | (c & 0x3F));
    }
  }
  utf8[w] = '\0';
  if (u16 != NULL) {
    (*env)->ReleaseStringChars(env, s, u16);
  }
  *out_buf = utf8;
  return 1;
}

static jstring utf8_to_jstring(JNIEnv *env, const char *s) {
  if (s == NULL) {
    jchar empty = 0;
    return (*env)->NewString(env, &empty, 0);
  }
  const uint8_t *p = (const uint8_t *)s;
  size_t len16 = 0;
  while (*p != 0) {
    uint8_t b0 = p[0];
    if (b0 < 0x80) {
      p += 1;
      len16 += 1;
    } else if ((b0 & 0xE0) == 0xC0 && (p[1] & 0xC0) == 0x80) {
      p += 2;
      len16 += 1;
    } else if ((b0 & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) {
      p += 3;
      len16 += 1;
    } else if ((b0 & 0xF8) == 0xF0 && (p[1] & 0xC0) == 0x80 &&
               (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
      p += 4;
      len16 += 2;
    } else {
      p += 1;
      len16 += 1;
    }
  }
  size_t u16_bytes = (len16 > 0 ? len16 : 1) * sizeof(jchar);
  jchar *u16 = (jchar *)malloc(u16_bytes);
  if (u16 == NULL) {
    throw_ex(env, "java/lang/OutOfMemoryError", "malloc failed decoding UTF-8");
    return NULL;
  }

  p = (const uint8_t *)s;
  size_t idx = 0;
  while (*p != 0 && idx < len16) {
    uint8_t b0 = p[0];
    if (b0 < 0x80) {
      u16[idx++] = (jchar)b0;
      p += 1;
    } else if ((b0 & 0xE0) == 0xC0 && (p[1] & 0xC0) == 0x80) {
      uint32_t cp = ((uint32_t)(b0 & 0x1F) << 6) | (uint32_t)(p[1] & 0x3F);
      u16[idx++] = (jchar)cp;
      p += 2;
    } else if ((b0 & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) {
      uint32_t cp = ((uint32_t)(b0 & 0x0F) << 12) | ((uint32_t)(p[1] & 0x3F) << 6) |
                    (uint32_t)(p[2] & 0x3F);
      u16[idx++] = (jchar)cp;
      p += 3;
    } else if ((b0 & 0xF8) == 0xF0 && (p[1] & 0xC0) == 0x80 &&
               (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
      uint32_t cp = ((uint32_t)(b0 & 0x07) << 18) | ((uint32_t)(p[1] & 0x3F) << 12) |
                    ((uint32_t)(p[2] & 0x3F) << 6) | (uint32_t)(p[3] & 0x3F);
      cp -= 0x10000;
      u16[idx++] = (jchar)(0xD800 + (cp >> 10));
      u16[idx++] = (jchar)(0xDC00 + (cp & 0x3FF));
      p += 4;
    } else {
      u16[idx++] = (jchar)0xFFFD;
      p += 1;
    }
  }
  jstring out = (*env)->NewString(env, u16, (jsize)idx);
  zeroize_bytes_free(u16, u16_bytes);
  return out;
}

static jstring take_out_string(JNIEnv *env, char *ptr) {
  if (ptr == NULL) {
    return utf8_to_jstring(env, "");
  }
  jstring out = utf8_to_jstring(env, ptr);
  tendril_string_free(ptr);
  return out;
}

static int read_bytes32(JNIEnv *env, jbyteArray arr, uint8_t out[32]) {
  if (arr == NULL || (*env)->GetArrayLength(env, arr) != 32) {
    throw_ex(env, "java/lang/IllegalArgumentException", "expected 32-byte array");
    return 0;
  }
  (*env)->GetByteArrayRegion(env, arr, 0, 32, (jbyte *)out);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  return 1;
}

static int read_hybrid_signing_pub(JNIEnv *env, jbyteArray arr, uint8_t out[TENDRIL_SIGNING_PUB_LEN]) {
  if (arr == NULL || (*env)->GetArrayLength(env, arr) != TENDRIL_SIGNING_PUB_LEN) {
    throw_ex(env, "java/lang/IllegalArgumentException", "expected 1984-byte hybrid signing key");
    return 0;
  }
  (*env)->GetByteArrayRegion(env, arr, 0, TENDRIL_SIGNING_PUB_LEN, (jbyte *)out);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  return 1;
}

static int read_signing_pin(JNIEnv *env, jbyteArray arr, uint8_t out[TENDRIL_SIGNING_PUB_LEN], size_t *out_len) {
  if (arr == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "expected 1984-byte or 32-byte signing pin");
    return 0;
  }
  jsize len = (*env)->GetArrayLength(env, arr);
  if (len != TENDRIL_SIGNING_PUB_LEN && len != TENDRIL_SIGNING_HASH_LEN) {
    throw_ex(env, "java/lang/IllegalArgumentException", "expected 1984-byte or 32-byte signing pin");
    return 0;
  }
  (*env)->GetByteArrayRegion(env, arr, 0, len, (jbyte *)out);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  *out_len = (size_t)len;
  return 1;
}

static int require_non_negative_jlong(JNIEnv *env, jlong val, const char *name) {
  if (val < 0) {
    char msg[128];
    snprintf(msg, sizeof(msg), "%s must be non-negative", name);
    throw_ex(env, "java/lang/IllegalArgumentException", msg);
    return 0;
  }
  return 1;
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_deviceId(
    JNIEnv *env, jclass cls, jbyteArray static_pub) {
  (void)cls;
  uint8_t key[32];
  if (!read_bytes32(env, static_pub, key)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_device_id(key, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_device_id failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_fingerprintHost(
    JNIEnv *env, jclass cls, jbyteArray static_pub) {
  (void)cls;
  uint8_t key[32];
  if (!read_bytes32(env, static_pub, key)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_fingerprint_host(key, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_fingerprint_host failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_fingerprintDevice(
    JNIEnv *env, jclass cls, jbyteArray static_pub) {
  (void)cls;
  uint8_t key[32];
  if (!read_bytes32(env, static_pub, key)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_fingerprint_device(key, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_fingerprint_device failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_pairingSas(
    JNIEnv *env, jclass cls, jbyteArray handshake_hash) {
  (void)cls;
  uint8_t hh[32];
  if (!read_bytes32(env, handshake_hash, hh)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_pairing_sas(hh, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_pairing_sas failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jbyteArray JNICALL Java_dev_tendril_TendrilNative_computeCodeMac(
    JNIEnv *env, jclass cls, jstring code, jbyteArray handshake_hash) {
  (void)cls;
  if (code == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "code must not be null");
    return NULL;
  }
  uint8_t hh[32];
  if (!read_bytes32(env, handshake_hash, hh)) {
    return NULL;
  }
  char *c_code = NULL;
  if (!dup_opt_utf8(env, code, &c_code)) {
    return NULL;
  }
  uint8_t mac[32];
  int32_t rc = tendril_compute_code_mac(c_code, hh, mac);
  zeroize_cstr_free(c_code);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_compute_code_mac failed");
    return NULL;
  }
  jbyteArray res = (*env)->NewByteArray(env, 32);
  if (res != NULL) {
    (*env)->SetByteArrayRegion(env, res, 0, 32, (const jbyte *)mac);
  }
  return res;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_verifyRotationChainJson(
    JNIEnv *env, jclass cls, jstring pinned_signing_b64, jstring pinned_static_b64,
    jlong pinned_seq, jstring chain_json, jstring cur_static_b64, jstring cur_signing_b64) {
  (void)cls;
  if (pinned_signing_b64 == NULL || pinned_static_b64 == NULL || chain_json == NULL ||
      cur_static_b64 == NULL || cur_signing_b64 == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "rotation inputs must not be null");
    return 0;
  }
  if (!require_non_negative_jlong(env, pinned_seq, "pinned_seq")) {
    return 0;
  }
  char *c_psig = NULL;
  char *c_pstat = NULL;
  char *c_chain = NULL;
  char *c_cstat = NULL;
  char *c_csig = NULL;
  uint64_t final_seq = 0;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, pinned_signing_b64, &c_psig) &&
      dup_opt_utf8(env, pinned_static_b64, &c_pstat) &&
      dup_opt_utf8(env, chain_json, &c_chain) &&
      dup_opt_utf8(env, cur_static_b64, &c_cstat) &&
      dup_opt_utf8(env, cur_signing_b64, &c_csig)) {
    rc = tendril_verify_rotation_chain_json(
        c_psig, c_pstat, (uint64_t)pinned_seq, c_chain, c_cstat, c_csig, &final_seq);
  }
  free(c_psig);
  free(c_pstat);
  free(c_chain);
  free(c_cstat);
  free(c_csig);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_verify_rotation_chain_json failed");
    return 0;
  }
  return (jlong)final_seq;
}

JNIEXPORT jboolean JNICALL Java_dev_tendril_TendrilNative_verifyGrantJson(
    JNIEnv *env, jclass cls, jstring grant_json, jstring issuer_keys_json,
    jstring expected_subject, jstring expected_root_issuer, jstring requested_cap,
    jlong now_unix, jstring crl_json) {
  (void)cls;
  if (grant_json == NULL || issuer_keys_json == NULL || expected_subject == NULL ||
      expected_root_issuer == NULL || requested_cap == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "required grant inputs must not be null");
    return JNI_FALSE;
  }
  if (!require_non_negative_jlong(env, now_unix, "now_unix")) {
    return JNI_FALSE;
  }
  char *c_grant = NULL;
  char *c_keys = NULL;
  char *c_subj = NULL;
  char *c_root = NULL;
  char *c_cap = NULL;
  char *c_crl = NULL;
  uint8_t allowed = 0;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, grant_json, &c_grant) &&
      dup_opt_utf8(env, issuer_keys_json, &c_keys) &&
      dup_opt_utf8(env, expected_subject, &c_subj) &&
      dup_opt_utf8(env, expected_root_issuer, &c_root) &&
      dup_opt_utf8(env, requested_cap, &c_cap) &&
      dup_opt_utf8(env, crl_json, &c_crl)) {
    rc = tendril_verify_grant_json(
        c_grant, c_keys, c_subj, c_root, c_cap, (uint64_t)now_unix, c_crl, &allowed);
  }
  zeroize_cstr_free(c_grant);
  free(c_keys);
  free(c_subj);
  free(c_root);
  free(c_cap);
  free(c_crl);
  if ((*env)->ExceptionCheck(env)) {
    return JNI_FALSE;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_verify_grant_json failed");
    return JNI_FALSE;
  }
  return allowed == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_endpointNew(
    JNIEnv *env, jclass cls, jstring state_dir, jstring host_id) {
  (void)cls;
  char *c_dir = NULL;
  char *c_host = NULL;
  TendrilEndpoint *ep = NULL;
  if (dup_opt_utf8(env, state_dir, &c_dir) && dup_opt_utf8(env, host_id, &c_host)) {
    ep = tendril_endpoint_new(c_dir, c_host);
  }
  free(c_dir);
  free(c_host);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (ep == NULL) {
    throw_ffi_error(env, TENDRIL_ERR_INTERNAL, "tendril_endpoint_new failed");
    return 0;
  }
  return (jlong)(uintptr_t)ep;
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointFree(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)env;
  (void)cls;
  if (ptr != 0) {
    tendril_endpoint_free((TendrilEndpoint *)(uintptr_t)ptr);
  }
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_endpointNewFromState(
    JNIEnv *env, jclass cls, jstring identity_json, jstring roster_json, jstring host_id) {
  (void)cls;
  char *c_id = NULL;
  char *c_roster = NULL;
  char *c_host = NULL;
  TendrilEndpoint *ep = NULL;
  if (dup_opt_utf8(env, identity_json, &c_id) &&
      dup_opt_utf8(env, roster_json, &c_roster) &&
      dup_opt_utf8(env, host_id, &c_host)) {
    ep = tendril_endpoint_new_from_state(c_id, c_roster, c_host);
  }
  zeroize_cstr_free(c_id);
  zeroize_cstr_free(c_roster);
  free(c_host);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (ep == NULL) {
    throw_ffi_error(env, TENDRIL_ERR_INTERNAL, "tendril_endpoint_new_from_state failed");
    return 0;
  }
  return (jlong)(uintptr_t)ep;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_endpointNewSealed(
    JNIEnv *env, jclass cls, jstring state_dir, jstring identity_json, jstring roster_json,
    jstring host_id) {
  (void)cls;
  char *c_dir = NULL;
  char *c_id = NULL;
  char *c_roster = NULL;
  char *c_host = NULL;
  TendrilEndpoint *ep = NULL;
  if (dup_opt_utf8(env, state_dir, &c_dir) &&
      dup_opt_utf8(env, identity_json, &c_id) &&
      dup_opt_utf8(env, roster_json, &c_roster) &&
      dup_opt_utf8(env, host_id, &c_host)) {
    ep = tendril_endpoint_new_sealed(c_dir, c_id, c_roster, c_host);
  }
  free(c_dir);
  zeroize_cstr_free(c_id);
  zeroize_cstr_free(c_roster);
  free(c_host);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (ep == NULL) {
    throw_ffi_error(env, TENDRIL_ERR_INTERNAL, "tendril_endpoint_new_sealed failed");
    return 0;
  }
  return (jlong)(uintptr_t)ep;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_endpointNewSealedWithOptions(
    JNIEnv *env, jclass cls, jstring state_dir, jstring identity_json, jstring roster_json,
    jstring host_id, jstring options_json) {
  (void)cls;
  char *c_dir = NULL;
  char *c_id = NULL;
  char *c_roster = NULL;
  char *c_host = NULL;
  char *c_opts = NULL;
  TendrilEndpoint *ep = NULL;
  if (dup_opt_utf8(env, state_dir, &c_dir) &&
      dup_opt_utf8(env, identity_json, &c_id) &&
      dup_opt_utf8(env, roster_json, &c_roster) &&
      dup_opt_utf8(env, host_id, &c_host) &&
      dup_opt_utf8(env, options_json, &c_opts)) {
    ep = tendril_endpoint_new_sealed_with_options(c_dir, c_id, c_roster, c_host, c_opts, NULL);
  }
  free(c_dir);
  zeroize_cstr_free(c_id);
  zeroize_cstr_free(c_roster);
  free(c_host);
  free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (ep == NULL) {
    throw_ffi_error(env, TENDRIL_ERR_INTERNAL, "tendril_endpoint_new_sealed_with_options failed");
    return 0;
  }
  return (jlong)(uintptr_t)ep;
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointClose(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)env;
  (void)cls;
  if (ptr != 0) {
    tendril_endpoint_close((TendrilEndpoint *)(uintptr_t)ptr);
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointExportIdentityJson(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_export_identity_json((TendrilEndpoint *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_export_identity_json failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointExportRosterJson(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_export_roster_json((TendrilEndpoint *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_export_roster_json failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointInfoJson(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_info_json((TendrilEndpoint *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_info_json failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointServeDirect(
    JNIEnv *env, jclass cls, jlong ptr, jstring listen_addr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *c_addr = NULL;
  if (!dup_opt_utf8(env, listen_addr, &c_addr)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_serve_direct((TendrilEndpoint *)(uintptr_t)ptr, c_addr, &out);
  free(c_addr);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_serve_direct failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointServeRelay(
    JNIEnv *env, jclass cls, jlong ptr, jstring relay_url, jstring expected_host) {
  (void)cls;
  if (ptr == 0 || relay_url == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid endpoint or relay_url");
    return NULL;
  }
  char *c_url = NULL;
  char *c_host = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, relay_url, &c_url) && dup_opt_utf8(env, expected_host, &c_host)) {
    rc = tendril_endpoint_serve_relay((TendrilEndpoint *)(uintptr_t)ptr, c_url, c_host, &out);
  }
  free(c_url);
  free(c_host);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_serve_relay failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointConfigureTransportsJson(
    JNIEnv *env, jclass cls, jlong ptr, jstring transport_config_json) {
  (void)cls;
  if (ptr == 0 || transport_config_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid endpoint or transport_config_json");
    return;
  }
  char *c_cfg = NULL;
  if (!dup_opt_utf8(env, transport_config_json, &c_cfg)) {
    return;
  }
  int32_t rc = tendril_endpoint_configure_transports_json(
      (TendrilEndpoint *)(uintptr_t)ptr, c_cfg);
  zeroize_cstr_free(c_cfg);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_configure_transports_json failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointMintRelayTicket(
    JNIEnv *env, jclass cls, jlong ptr, jstring relay_host, jstring role,
    jstring target_pub_or_wildcard, jlong ttl_secs) {
  (void)cls;
  if (ptr == 0 || relay_host == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid endpoint or relay_host");
    return NULL;
  }
  if (!require_non_negative_jlong(env, ttl_secs, "ttl_secs")) {
    return NULL;
  }
  char *c_host = NULL;
  char *c_role = NULL;
  char *c_target = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, relay_host, &c_host) &&
      dup_opt_utf8(env, role, &c_role) &&
      dup_opt_utf8(env, target_pub_or_wildcard, &c_target)) {
    rc = tendril_endpoint_mint_relay_ticket(
        (TendrilEndpoint *)(uintptr_t)ptr, c_host, c_role, c_target, (uint64_t)ttl_secs, &out);
  }
  free(c_host);
  free(c_role);
  free(c_target);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_mint_relay_ticket failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointServeRelayV2(
    JNIEnv *env, jclass cls, jlong ptr, jstring relay_url, jstring expected_host,
    jstring peer_id_opt) {
  (void)cls;
  if (ptr == 0 || relay_url == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid endpoint or relay_url");
    return NULL;
  }
  char *c_url = NULL;
  char *c_host = NULL;
  char *c_peer = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, relay_url, &c_url) &&
      dup_opt_utf8(env, expected_host, &c_host) &&
      dup_opt_utf8(env, peer_id_opt, &c_peer)) {
    rc = tendril_endpoint_serve_relay_v2(
        (TendrilEndpoint *)(uintptr_t)ptr, c_url, c_host, c_peer, &out);
  }
  free(c_url);
  free(c_host);
  free(c_peer);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_serve_relay_v2 failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointServeP2p(
    JNIEnv *env, jclass cls, jlong ptr, jstring relay_mode) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *c_mode = NULL;
  if (!dup_opt_utf8(env, relay_mode, &c_mode)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_serve_p2p((TendrilEndpoint *)(uintptr_t)ptr, c_mode, &out);
  free(c_mode);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_serve_p2p failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointServeP2pV2(
    JNIEnv *env, jclass cls, jlong ptr, jstring relay_mode, jstring peer_id_opt) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *c_mode = NULL;
  char *c_peer = NULL;
  if (!dup_opt_utf8(env, relay_mode, &c_mode)) {
    return NULL;
  }
  if (!dup_opt_utf8(env, peer_id_opt, &c_peer)) {
    free(c_mode);
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_serve_p2p_v2((TendrilEndpoint *)(uintptr_t)ptr, c_mode, c_peer, &out);
  free(c_mode);
  free(c_peer);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_serve_p2p_v2 failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointIssueCode(
    JNIEnv *env, jclass cls, jlong ptr, jstring kind) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *c_kind = NULL;
  if (!dup_opt_utf8(env, kind, &c_kind)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_issue_code((TendrilEndpoint *)(uintptr_t)ptr, c_kind, &out);
  free(c_kind);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_issue_code failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointPairInitiate(
    JNIEnv *env, jclass cls, jlong ptr, jstring endpoint, jstring relay_host,
    jstring code, jstring name, jstring kind) {
  (void)cls;
  if (ptr == 0 || endpoint == NULL || code == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid pair initiate arguments");
    return NULL;
  }
  char *c_ep = NULL;
  char *c_rh = NULL;
  char *c_code = NULL;
  char *c_name = NULL;
  char *c_kind = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, endpoint, &c_ep) &&
      dup_opt_utf8(env, relay_host, &c_rh) &&
      dup_opt_utf8(env, code, &c_code) &&
      dup_opt_utf8(env, name, &c_name) &&
      dup_opt_utf8(env, kind, &c_kind)) {
    rc = tendril_endpoint_pair_initiate(
        (TendrilEndpoint *)(uintptr_t)ptr, c_ep, c_rh, c_code, c_name, c_kind, &out);
  }
  free(c_ep);
  free(c_rh);
  zeroize_cstr_free(c_code);
  free(c_name);
  free(c_kind);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_pairing_error(env, rc, "tendril_endpoint_pair_initiate failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointPairAccept(
    JNIEnv *env, jclass cls, jlong ptr, jlong timeout_ms) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  if (!require_non_negative_jlong(env, timeout_ms, "timeout_ms")) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_pair_accept(
      (TendrilEndpoint *)(uintptr_t)ptr, (uint64_t)timeout_ms, &out);
  if (rc == TENDRIL_WOULD_BLOCK) {
    return utf8_to_jstring(env, "{\"status\":\"would_block\"}");
  }
  if (rc != TENDRIL_OK) {
    throw_pairing_error(env, rc, "tendril_endpoint_pair_accept failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointPairV2Initiate(
    JNIEnv *env, jclass cls, jlong ptr, jstring endpoint, jstring relay_host,
    jstring code, jstring name, jstring kind, jstring pinned_host_json) {
  (void)cls;
  if (ptr == 0 || endpoint == NULL || code == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid pair v2 initiate arguments");
    return NULL;
  }
  char *c_ep = NULL;
  char *c_rh = NULL;
  char *c_code = NULL;
  char *c_name = NULL;
  char *c_kind = NULL;
  char *c_pinned = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, endpoint, &c_ep) &&
      dup_opt_utf8(env, relay_host, &c_rh) &&
      dup_opt_utf8(env, code, &c_code) &&
      dup_opt_utf8(env, name, &c_name) &&
      dup_opt_utf8(env, kind, &c_kind) &&
      dup_opt_utf8(env, pinned_host_json, &c_pinned)) {
    rc = tendril_endpoint_pair_v2_initiate(
        (TendrilEndpoint *)(uintptr_t)ptr, c_ep, c_rh, c_code, c_name, c_kind, c_pinned, &out);
  }
  free(c_ep);
  free(c_rh);
  zeroize_cstr_free(c_code);
  free(c_name);
  free(c_kind);
  free(c_pinned);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_pairing_error(env, rc, "tendril_endpoint_pair_v2_initiate failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointPairV2Accept(
    JNIEnv *env, jclass cls, jlong ptr, jlong timeout_ms) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  if (!require_non_negative_jlong(env, timeout_ms, "timeout_ms")) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_pair_v2_accept(
      (TendrilEndpoint *)(uintptr_t)ptr, (uint64_t)timeout_ms, &out);
  if (rc == TENDRIL_WOULD_BLOCK) {
    return utf8_to_jstring(env, "{\"status\":\"would_block\"}");
  }
  if (rc != TENDRIL_OK) {
    throw_pairing_error(env, rc, "tendril_endpoint_pair_v2_accept failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointMeetingOpen(
    JNIEnv *env, jclass cls, jlong ptr, jstring relay_url, jstring options_json) {
  (void)cls;
  if (ptr == 0 || relay_url == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid meeting open arguments");
    return NULL;
  }
  char *c_url = NULL;
  char *c_opts = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, relay_url, &c_url) && dup_opt_utf8(env, options_json, &c_opts)) {
    rc = tendril_endpoint_meeting_open((TendrilEndpoint *)(uintptr_t)ptr, c_url, c_opts, &out);
  }
  free(c_url);
  zeroize_cstr_free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_meeting_error(env, rc, "tendril_endpoint_meeting_open failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointMeetingWait(
    JNIEnv *env, jclass cls, jlong ptr, jstring meeting_id, jlong timeout_ms) {
  (void)cls;
  if (ptr == 0 || meeting_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid meeting wait arguments");
    return NULL;
  }
  if (!require_non_negative_jlong(env, timeout_ms, "timeout_ms")) {
    return NULL;
  }
  char *c_id = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, meeting_id, &c_id)) {
    rc = tendril_endpoint_meeting_wait(
        (TendrilEndpoint *)(uintptr_t)ptr, c_id, (uint64_t)timeout_ms, &out);
  }
  free(c_id);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc == TENDRIL_WOULD_BLOCK) {
    return utf8_to_jstring(env, "{\"status\":\"would_block\"}");
  }
  if (rc != TENDRIL_OK) {
    throw_meeting_error(env, rc, "tendril_endpoint_meeting_wait failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointMeetingClose(
    JNIEnv *env, jclass cls, jlong ptr, jstring meeting_id) {
  (void)cls;
  if (ptr == 0 || meeting_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid meeting close arguments");
    return;
  }
  char *c_id = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, meeting_id, &c_id)) {
    rc = tendril_endpoint_meeting_close((TendrilEndpoint *)(uintptr_t)ptr, c_id);
  }
  free(c_id);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_meeting_error(env, rc, "tendril_endpoint_meeting_close failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointPairMeeting(
    JNIEnv *env, jclass cls, jlong ptr, jstring relay_url, jstring code, jstring options_json) {
  (void)cls;
  if (ptr == 0 || relay_url == NULL || code == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid pair meeting arguments");
    return NULL;
  }
  char *c_url = NULL;
  char *c_code = NULL;
  char *c_opts = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, relay_url, &c_url) && dup_opt_utf8(env, code, &c_code) &&
      dup_opt_utf8(env, options_json, &c_opts)) {
    rc = tendril_endpoint_pair_meeting(
        (TendrilEndpoint *)(uintptr_t)ptr, c_url, c_code, c_opts, &out);
  }
  free(c_url);
  zeroize_cstr_free(c_code);
  free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_meeting_error(env, rc, "tendril_endpoint_pair_meeting failed");
    return NULL;
  }
  return take_out_string(env, out);
}

static jbyteArray meeting_mailbox_pub(
    JNIEnv *env, jstring code, jstring relay, jlong epoch, int for_url) {
  if (code == NULL || relay == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "code and relay must not be null");
    return NULL;
  }
  if (!require_non_negative_jlong(env, epoch, "epoch")) {
    return NULL;
  }
  char *c_code = NULL;
  char *c_relay = NULL;
  uint8_t pub[32];
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, code, &c_code) && dup_opt_utf8(env, relay, &c_relay)) {
    rc = for_url ? tendril_meeting_mailbox_pub_for_url(c_code, c_relay, (uint64_t)epoch, pub)
                 : tendril_meeting_mailbox_pub(c_code, c_relay, (uint64_t)epoch, pub);
  }
  zeroize_cstr_free(c_code);
  free(c_relay);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_meeting_error(env, rc, "tendril_meeting_mailbox_pub failed");
    return NULL;
  }
  jbyteArray res = (*env)->NewByteArray(env, 32);
  if (res != NULL) {
    (*env)->SetByteArrayRegion(env, res, 0, 32, (const jbyte *)pub);
  }
  return res;
}

JNIEXPORT jbyteArray JNICALL Java_dev_tendril_TendrilNative_meetingMailboxPub(
    JNIEnv *env, jclass cls, jstring code, jstring relay_host, jlong epoch) {
  (void)cls;
  return meeting_mailbox_pub(env, code, relay_host, epoch, 0);
}

JNIEXPORT jbyteArray JNICALL Java_dev_tendril_TendrilNative_meetingMailboxPubForUrl(
    JNIEnv *env, jclass cls, jstring code, jstring relay_url, jlong epoch) {
  (void)cls;
  return meeting_mailbox_pub(env, code, relay_url, epoch, 1);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointConfirmPeer(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id, jstring sas) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid confirm arguments");
    return;
  }
  char *c_peer = NULL;
  char *c_sas = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, peer_id, &c_peer) && dup_opt_utf8(env, sas, &c_sas)) {
    rc = tendril_endpoint_confirm_peer((TendrilEndpoint *)(uintptr_t)ptr, c_peer, c_sas);
  }
  free(c_peer);
  zeroize_cstr_free(c_sas);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_pairing_error(env, rc, "tendril_endpoint_confirm_peer failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointPeers(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_peers((TendrilEndpoint *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_peers failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointMintGrant(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id, jstring caps_json, jlong ttl_secs) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL || caps_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid mint grant arguments");
    return NULL;
  }
  if (!require_non_negative_jlong(env, ttl_secs, "ttl_secs")) {
    return NULL;
  }
  char *c_peer = NULL;
  char *c_caps = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, peer_id, &c_peer) && dup_opt_utf8(env, caps_json, &c_caps)) {
    rc = tendril_endpoint_mint_grant(
        (TendrilEndpoint *)(uintptr_t)ptr, c_peer, c_caps, (uint64_t)ttl_secs, &out);
  }
  free(c_peer);
  zeroize_cstr_free(c_caps);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_mint_grant failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointRevokePeer(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid revoke arguments");
    return;
  }
  char *c_peer = NULL;
  if (!dup_opt_utf8(env, peer_id, &c_peer)) {
    return;
  }
  int32_t rc = tendril_endpoint_revoke_peer((TendrilEndpoint *)(uintptr_t)ptr, c_peer);
  free(c_peer);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_revoke_peer failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointRevokePeerWithOptions(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id, jstring options_json) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid revoke arguments");
    return;
  }
  char *c_peer = NULL;
  char *c_opts = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, peer_id, &c_peer) && dup_opt_utf8(env, options_json, &c_opts)) {
    rc = tendril_endpoint_revoke_peer_with_options(
        (TendrilEndpoint *)(uintptr_t)ptr, c_peer, c_opts);
  }
  free(c_peer);
  free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_revoke_peer_with_options failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointRevokePeerListing(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id, jstring options_json) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid revoke arguments");
    return NULL;
  }
  char *c_peer = NULL;
  char *c_opts = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, peer_id, &c_peer) && dup_opt_utf8(env, options_json, &c_opts)) {
    rc = tendril_endpoint_revoke_peer_listing(
        (TendrilEndpoint *)(uintptr_t)ptr, c_peer, c_opts, &out);
  }
  free(c_peer);
  free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_revoke_peer_listing failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointSetRefusalPolicyJson(
    JNIEnv *env, jclass cls, jlong ptr, jstring policy_json) {
  (void)cls;
  if (ptr == 0 || policy_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid refusal policy arguments");
    return;
  }
  char *c_policy = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, policy_json, &c_policy)) {
    rc = tendril_endpoint_set_refusal_policy_json((TendrilEndpoint *)(uintptr_t)ptr, c_policy);
  }
  free(c_policy);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_set_refusal_policy_json failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointClearRefusalNotice(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid clear refusal notice arguments");
    return;
  }
  char *c_peer = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, peer_id, &c_peer)) {
    rc = tendril_endpoint_clear_refusal_notice((TendrilEndpoint *)(uintptr_t)ptr, c_peer);
  }
  free(c_peer);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_clear_refusal_notice failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointForgetHost(
    JNIEnv *env, jclass cls, jlong ptr, jstring host_id, jstring options_json) {
  (void)cls;
  if (ptr == 0 || host_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid forget host arguments");
    return;
  }
  char *c_host = NULL;
  char *c_opts = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, host_id, &c_host) && dup_opt_utf8(env, options_json, &c_opts)) {
    rc = tendril_endpoint_forget_host((TendrilEndpoint *)(uintptr_t)ptr, c_host, c_opts);
  }
  free(c_host);
  free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_pairing_error(env, rc, "tendril_endpoint_forget_host failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointAddTrustAnchor(
    JNIEnv *env, jclass cls, jlong ptr, jstring anchor_id, jbyteArray signing_pub) {
  (void)cls;
  if (ptr == 0 || anchor_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid trust anchor arguments");
    return;
  }
  uint8_t key[TENDRIL_SIGNING_PUB_LEN];
  if (!read_hybrid_signing_pub(env, signing_pub, key)) {
    return;
  }
  char *c_anchor = NULL;
  if (!dup_opt_utf8(env, anchor_id, &c_anchor)) {
    return;
  }
  int32_t rc = tendril_endpoint_add_trust_anchor(
      (TendrilEndpoint *)(uintptr_t)ptr, c_anchor, key, (size_t)TENDRIL_SIGNING_PUB_LEN);
  free(c_anchor);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_add_trust_anchor failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointRevokeTrustAnchor(
    JNIEnv *env, jclass cls, jlong ptr, jstring anchor_id) {
  (void)cls;
  if (ptr == 0 || anchor_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid revoke trust anchor arguments");
    return;
  }
  char *c_anchor = NULL;
  if (!dup_opt_utf8(env, anchor_id, &c_anchor)) {
    return;
  }
  int32_t rc = tendril_endpoint_revoke_trust_anchor(
      (TendrilEndpoint *)(uintptr_t)ptr, c_anchor);
  free(c_anchor);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_revoke_trust_anchor failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointMintEnrollmentToken(
    JNIEnv *env, jclass cls, jlong ptr, jstring target_host_id, jstring subject, jlong ttl_secs) {
  (void)cls;
  if (ptr == 0 || target_host_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid mint enrollment token arguments");
    return NULL;
  }
  if (!require_non_negative_jlong(env, ttl_secs, "ttl_secs")) {
    return NULL;
  }
  char *c_target = NULL;
  char *c_subject = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, target_host_id, &c_target) &&
      dup_opt_utf8(env, subject, &c_subject)) {
    rc = tendril_endpoint_mint_enrollment_token(
        (TendrilEndpoint *)(uintptr_t)ptr, c_target, c_subject, (uint64_t)ttl_secs, &out);
  }
  free(c_target);
  free(c_subject);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_mint_enrollment_token failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointEnrollInitiate(
    JNIEnv *env, jclass cls, jlong ptr, jstring endpoint, jstring relay_host,
    jstring host_id, jbyteArray host_static_pub, jbyteArray host_signing_pub,
    jlong host_rotation_seq, jstring token_json, jstring name, jstring kind) {
  (void)cls;
  if (ptr == 0 || endpoint == NULL || host_id == NULL || token_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid enroll initiate arguments");
    return NULL;
  }
  if (!require_non_negative_jlong(env, host_rotation_seq, "host_rotation_seq")) {
    return NULL;
  }
  uint8_t static_pub[TENDRIL_KEY_LEN];
  uint8_t signing_pin[TENDRIL_SIGNING_PUB_LEN];
  size_t signing_pin_len = 0;
  if (!read_bytes32(env, host_static_pub, static_pub) ||
      !read_signing_pin(env, host_signing_pub, signing_pin, &signing_pin_len)) {
    return NULL;
  }
  char *c_ep = NULL;
  char *c_rh = NULL;
  char *c_host = NULL;
  char *c_token = NULL;
  char *c_name = NULL;
  char *c_kind = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, endpoint, &c_ep) &&
      dup_opt_utf8(env, relay_host, &c_rh) &&
      dup_opt_utf8(env, host_id, &c_host) &&
      dup_opt_utf8(env, token_json, &c_token) &&
      dup_opt_utf8(env, name, &c_name) &&
      dup_opt_utf8(env, kind, &c_kind)) {
    rc = tendril_endpoint_enroll_initiate(
        (TendrilEndpoint *)(uintptr_t)ptr,
        c_ep,
        c_rh,
        c_host,
        static_pub,
        signing_pin,
        signing_pin_len,
        (uint64_t)host_rotation_seq,
        c_token,
        c_name,
        c_kind,
        &out);
  }
  free(c_ep);
  free(c_rh);
  free(c_host);
  zeroize_cstr_free(c_token);
  free(c_name);
  free(c_kind);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_pairing_error(env, rc, "tendril_endpoint_enroll_initiate failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointIssuePairingUri(
    JNIEnv *env, jclass cls, jlong ptr, jstring options_json) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *c_opts = NULL;
  if (!dup_opt_utf8(env, options_json, &c_opts)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_issue_pairing_uri((TendrilEndpoint *)(uintptr_t)ptr, c_opts, &out);
  free(c_opts);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_issue_pairing_uri failed");
    return NULL;
  }
  return take_out_string(env, out);
}

typedef int32_t (*pair_uri_fn)(
    TendrilEndpoint *, const char *, const char *, const char *, const char *, char **);

static jstring pair_uri_common(
    JNIEnv *env, jlong ptr, jstring pairing_uri, jstring name, jstring kind, jstring options_json,
    pair_uri_fn fn, const char *what) {
  if (ptr == 0 || pairing_uri == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid pairing uri arguments");
    return NULL;
  }
  char *c_uri = NULL;
  char *c_name = NULL;
  char *c_kind = NULL;
  char *c_opts = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, pairing_uri, &c_uri) &&
      dup_opt_utf8(env, name, &c_name) &&
      dup_opt_utf8(env, kind, &c_kind) &&
      dup_opt_utf8(env, options_json, &c_opts)) {
    rc = fn((TendrilEndpoint *)(uintptr_t)ptr, c_uri, c_name, c_kind, c_opts, &out);
  }
  zeroize_cstr_free(c_uri);
  free(c_name);
  free(c_kind);
  zeroize_cstr_free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_pairing_error(env, rc, what);
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointPairUri(
    JNIEnv *env, jclass cls, jlong ptr, jstring pairing_uri, jstring name, jstring kind,
    jstring options_json) {
  (void)cls;
  return pair_uri_common(
      env, ptr, pairing_uri, name, kind, options_json, tendril_endpoint_pair_uri,
      "tendril_endpoint_pair_uri failed");
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointPairV2Uri(
    JNIEnv *env, jclass cls, jlong ptr, jstring pairing_uri, jstring name, jstring kind,
    jstring options_json) {
  (void)cls;
  return pair_uri_common(
      env, ptr, pairing_uri, name, kind, options_json, tendril_endpoint_pair_v2_uri,
      "tendril_endpoint_pair_v2_uri failed");
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointSetPeerRoutes(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id, jstring routes_json) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL || routes_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid setPeerRoutes arguments");
    return;
  }
  char *c_peer = NULL;
  char *c_routes = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, peer_id, &c_peer) && dup_opt_utf8(env, routes_json, &c_routes)) {
    rc = tendril_endpoint_set_peer_routes((TendrilEndpoint *)(uintptr_t)ptr, c_peer, c_routes);
  }
  free(c_peer);
  free(c_routes);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_set_peer_routes failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointPeerRoutes(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid peerRoutes arguments");
    return NULL;
  }
  char *c_peer = NULL;
  if (!dup_opt_utf8(env, peer_id, &c_peer)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_peer_routes((TendrilEndpoint *)(uintptr_t)ptr, c_peer, &out);
  free(c_peer);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_peer_routes failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointClearPeerRoutes(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id, jstring source) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid clearPeerRoutes arguments");
    return;
  }
  char *c_peer = NULL;
  char *c_source = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, peer_id, &c_peer) && dup_opt_utf8(env, source, &c_source)) {
    rc = tendril_endpoint_clear_peer_routes((TendrilEndpoint *)(uintptr_t)ptr, c_peer, c_source);
  }
  free(c_peer);
  free(c_source);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_clear_peer_routes failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointApplyRouteUri(
    JNIEnv *env, jclass cls, jlong ptr, jstring pairing_uri, jstring options_json) {
  (void)cls;
  if (ptr == 0 || pairing_uri == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid applyRouteUri arguments");
    return NULL;
  }
  char *c_uri = NULL;
  char *c_opts = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, pairing_uri, &c_uri) && dup_opt_utf8(env, options_json, &c_opts)) {
    rc = tendril_endpoint_apply_route_uri((TendrilEndpoint *)(uintptr_t)ptr, c_uri, c_opts, &out);
  }
  zeroize_cstr_free(c_uri);
  free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_apply_route_uri failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_endpointRefreshRoutes(
    JNIEnv *env, jclass cls, jlong ptr, jstring snapshot_json) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *c_snap = NULL;
  if (!dup_opt_utf8(env, snapshot_json, &c_snap)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_refresh_routes((TendrilEndpoint *)(uintptr_t)ptr, c_snap, &out);
  free(c_snap);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_refresh_routes failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_endpointSetExternalPathMonitor(
    JNIEnv *env, jclass cls, jlong ptr, jboolean active) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return;
  }
  int32_t rc = tendril_endpoint_set_external_path_monitor(
      (TendrilEndpoint *)(uintptr_t)ptr, active ? 1 : 0);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_set_external_path_monitor failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_parseShareUriJson(
    JNIEnv *env, jclass cls, jstring uri) {
  (void)cls;
  if (uri == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "uri must not be null");
    return NULL;
  }
  char *c_uri = NULL;
  if (!dup_opt_utf8(env, uri, &c_uri)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_parse_share_uri_json(c_uri, &out);
  zeroize_cstr_free(c_uri);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_parse_share_uri_json failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_issueShareUri(
    JNIEnv *env, jclass cls, jlong ptr, jstring options_json) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  if (options_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "optionsJson must not be null");
    return NULL;
  }
  char *c_opts = NULL;
  if (!dup_opt_utf8(env, options_json, &c_opts)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_issue_share_uri((TendrilEndpoint *)(uintptr_t)ptr, c_opts, &out);
  zeroize_cstr_free(c_opts);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_issue_share_uri failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_listSharesJson(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_endpoint_list_shares_json((TendrilEndpoint *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_list_shares_json failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_withdrawShare(
    JNIEnv *env, jclass cls, jlong ptr, jstring share_id) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return;
  }
  if (share_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "shareId must not be null");
    return;
  }
  char *c_sid = NULL;
  if (!dup_opt_utf8(env, share_id, &c_sid)) {
    return;
  }
  int32_t rc = tendril_endpoint_withdraw_share((TendrilEndpoint *)(uintptr_t)ptr, c_sid);
  free(c_sid);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_withdraw_share failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_kickShareDevice(
    JNIEnv *env, jclass cls, jlong ptr, jstring share_id, jstring device_id) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return;
  }
  if (share_id == NULL || device_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "shareId and deviceId must not be null");
    return;
  }
  char *c_sid = NULL;
  char *c_dev = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, share_id, &c_sid) && dup_opt_utf8(env, device_id, &c_dev)) {
    rc = tendril_endpoint_kick_share_device((TendrilEndpoint *)(uintptr_t)ptr, c_sid, c_dev);
  }
  free(c_sid);
  free(c_dev);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_endpoint_kick_share_device failed");
  }
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_connectShare(
    JNIEnv *env, jclass cls, jlong ptr, jstring share_uri, jstring options_json) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return 0;
  }
  if (share_uri == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "shareUri must not be null");
    return 0;
  }
  char *c_uri = NULL;
  char *c_opts = NULL;
  TendrilSession *sess = NULL;
  if (dup_opt_utf8(env, share_uri, &c_uri) && dup_opt_utf8(env, options_json, &c_opts)) {
    sess = tendril_session_connect_share((TendrilEndpoint *)(uintptr_t)ptr, c_uri, c_opts);
  }
  zeroize_cstr_free(c_uri);
  zeroize_cstr_free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (sess == NULL) {
    throw_ffi_error(env, TENDRIL_ERR_INTERNAL, "tendril_session_connect_share failed");
    return 0;
  }
  return (jlong)(uintptr_t)sess;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_sessionConnectWithOptions(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring target_host_id, jstring options_json) {
  (void)cls;
  if (ep_ptr == 0 || target_host_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid sessionConnectWithOptions arguments");
    return 0;
  }
  char *c_target = NULL;
  char *c_opts = NULL;
  TendrilSession *sess = NULL;
  if (dup_opt_utf8(env, target_host_id, &c_target) && dup_opt_utf8(env, options_json, &c_opts)) {
    sess = tendril_session_connect_with_options(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_target, c_opts);
  }
  free(c_target);
  zeroize_cstr_free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (sess == NULL) {
    throw_ffi_error(env, TENDRIL_ERR_INTERNAL, "tendril_session_connect_with_options failed");
    return 0;
  }
  return (jlong)(uintptr_t)sess;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_sessionAwaitHostConfirmation(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring target_host_id, jlong timeout_ms,
    jstring options_json) {
  (void)cls;
  if (ep_ptr == 0 || target_host_id == NULL || timeout_ms <= 0) {
    throw_ex(
        env,
        "java/lang/IllegalArgumentException",
        "invalid sessionAwaitHostConfirmation arguments");
    return 0;
  }
  char *c_target = NULL;
  char *c_opts = NULL;
  TendrilSession *sess = NULL;
  if (dup_opt_utf8(env, target_host_id, &c_target) && dup_opt_utf8(env, options_json, &c_opts)) {
    sess = tendril_session_await_host_confirmation(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_target, (uint64_t)timeout_ms, c_opts);
  }
  free(c_target);
  zeroize_cstr_free(c_opts);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (sess == NULL) {
    throw_ffi_error(
        env, TENDRIL_ERR_INTERNAL, "tendril_session_await_host_confirmation failed");
    return 0;
  }
  return (jlong)(uintptr_t)sess;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_sessionConnect(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring endpoint, jstring relay_host,
    jstring target_host_id, jstring grant_json) {
  (void)cls;
  if (ep_ptr == 0 || target_host_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid sessionConnect arguments");
    return 0;
  }
  char *c_ep = NULL;
  char *c_rh = NULL;
  char *c_target = NULL;
  char *c_grant = NULL;
  TendrilSession *sess = NULL;
  if (dup_opt_utf8(env, endpoint, &c_ep) &&
      dup_opt_utf8(env, relay_host, &c_rh) &&
      dup_opt_utf8(env, target_host_id, &c_target) &&
      dup_opt_utf8(env, grant_json, &c_grant)) {
    sess = tendril_session_connect(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_ep, c_rh, c_target, c_grant);
  }
  free(c_ep);
  free(c_rh);
  free(c_target);
  zeroize_cstr_free(c_grant);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (sess == NULL) {
    throw_ffi_error(env, TENDRIL_ERR_INTERNAL, "tendril_session_connect failed");
    return 0;
  }
  return (jlong)(uintptr_t)sess;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_sessionAccept(
    JNIEnv *env, jclass cls, jlong ep_ptr, jlong timeout_ms) {
  (void)cls;
  if (ep_ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return 0;
  }
  if (!require_non_negative_jlong(env, timeout_ms, "timeout_ms")) {
    return 0;
  }
  TendrilSession *sess = tendril_session_accept(
      (TendrilEndpoint *)(uintptr_t)ep_ptr, (uint64_t)timeout_ms);
  if (sess == NULL) {
    throw_ffi_error(env, TENDRIL_ERR_INTERNAL, "tendril_session_accept failed");
    return 0;
  }
  return (jlong)(uintptr_t)sess;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_sessionConnectV2(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring endpoint, jstring relay_host,
    jstring target_host_id, jstring grant_json) {
  (void)cls;
  if (ep_ptr == 0 || target_host_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid sessionConnectV2 arguments");
    return 0;
  }
  char *c_ep = NULL;
  char *c_rh = NULL;
  char *c_target = NULL;
  char *c_grant = NULL;
  TendrilSession *sess = NULL;
  if (dup_opt_utf8(env, endpoint, &c_ep) &&
      dup_opt_utf8(env, relay_host, &c_rh) &&
      dup_opt_utf8(env, target_host_id, &c_target) &&
      dup_opt_utf8(env, grant_json, &c_grant)) {
    sess = tendril_session_connect_v2(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_ep, c_rh, c_target, c_grant);
  }
  free(c_ep);
  free(c_rh);
  free(c_target);
  zeroize_cstr_free(c_grant);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (sess == NULL) {
    throw_ffi_error(env, TENDRIL_ERR_INTERNAL, "tendril_session_connect_v2 failed");
    return 0;
  }
  return (jlong)(uintptr_t)sess;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_sessionAcceptV2(
    JNIEnv *env, jclass cls, jlong ep_ptr, jlong timeout_ms) {
  (void)cls;
  if (ep_ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "endpoint closed");
    return 0;
  }
  if (!require_non_negative_jlong(env, timeout_ms, "timeout_ms")) {
    return 0;
  }
  TendrilSession *sess = tendril_session_accept_v2(
      (TendrilEndpoint *)(uintptr_t)ep_ptr, (uint64_t)timeout_ms);
  if (sess == NULL) {
    throw_ffi_error(env, TENDRIL_ERR_INTERNAL, "tendril_session_accept_v2 failed");
    return 0;
  }
  return (jlong)(uintptr_t)sess;
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_sessionShutdown(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)env;
  (void)cls;
  if (ptr != 0) {
    tendril_session_shutdown((TendrilSession *)(uintptr_t)ptr);
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_sessionExportRosterJson(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "session freed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_session_export_roster_json((TendrilSession *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_session_export_roster_json failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_sessionPeerId(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "session freed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_session_peer_id((const TendrilSession *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_session_peer_id failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_sessionPath(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "session freed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_session_path((const TendrilSession *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_session_path failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_sessionRouteJson(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "session freed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_session_route_json((const TendrilSession *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_session_route_json failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jboolean JNICALL Java_dev_tendril_TendrilNative_sessionAuthorizePath(
    JNIEnv *env, jclass cls, jlong ptr, jstring action, jstring path) {
  (void)cls;
  if (ptr == 0 || action == NULL || path == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid sessionAuthorizePath arguments");
    return JNI_FALSE;
  }
  char *c_action = NULL;
  char *c_path = NULL;
  uint8_t allowed = 0;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, action, &c_action) && dup_opt_utf8(env, path, &c_path)) {
    rc = tendril_session_authorize_path(
        (const TendrilSession *)(uintptr_t)ptr, c_action, c_path, &allowed);
  }
  free(c_action);
  free(c_path);
  if ((*env)->ExceptionCheck(env)) {
    return JNI_FALSE;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_session_authorize_path failed");
    return JNI_FALSE;
  }
  return allowed == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_sessionFree(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)env;
  (void)cls;
  if (ptr != 0) {
    tendril_session_free((TendrilSession *)(uintptr_t)ptr);
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_sessionSendData(
    JNIEnv *env, jclass cls, jlong ptr, jbyteArray data) {
  (void)cls;
  if (ptr == 0 || data == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid sessionSendData arguments");
    return;
  }
  jsize len = (*env)->GetArrayLength(env, data);
  if (len < 0) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid data length");
    return;
  }
  uint8_t stack_buf[4096];
  uint8_t *heap_buf = NULL;
  uint8_t *buf = stack_buf;
  if (len > (jsize)sizeof(stack_buf)) {
    heap_buf = (uint8_t *)malloc((size_t)len);
    if (heap_buf == NULL) {
      throw_ex(env, "java/lang/OutOfMemoryError", "malloc failed");
      return;
    }
    buf = heap_buf;
  }
  if (len > 0) {
    (*env)->GetByteArrayRegion(env, data, 0, len, (jbyte *)buf);
    if ((*env)->ExceptionCheck(env)) {
      zeroize_bytes(buf, (size_t)len);
      free(heap_buf);
      return;
    }
  }
  int32_t rc = tendril_session_send_data(
      (TendrilSession *)(uintptr_t)ptr, len > 0 ? buf : NULL, (size_t)len);
  if (len > 0) {
    zeroize_bytes(buf, (size_t)len);
  }
  free(heap_buf);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_session_send_data failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_sessionPollEvent(
    JNIEnv *env, jclass cls, jlong ptr, jlong timeout_ms) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "session freed");
    return NULL;
  }
  if (!require_non_negative_jlong(env, timeout_ms, "timeout_ms")) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_session_poll_event(
      (TendrilSession *)(uintptr_t)ptr, (uint64_t)timeout_ms, &out);
  if (rc == TENDRIL_WOULD_BLOCK) {
    return utf8_to_jstring(env, "{\"status\":\"would_block\"}");
  }
  if (rc == TENDRIL_EOF) {
    return utf8_to_jstring(env, "{\"status\":\"eof\"}");
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_session_poll_event failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jboolean JNICALL Java_dev_tendril_TendrilNative_sessionAuthorize(
    JNIEnv *env, jclass cls, jlong ptr, jstring cap) {
  (void)cls;
  if (ptr == 0 || cap == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid sessionAuthorize arguments");
    return JNI_FALSE;
  }
  char *c_cap = NULL;
  if (!dup_opt_utf8(env, cap, &c_cap)) {
    return JNI_FALSE;
  }
  uint8_t allowed = 0;
  int32_t rc = tendril_session_authorize((TendrilSession *)(uintptr_t)ptr, c_cap, &allowed);
  free(c_cap);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_session_authorize failed");
    return JNI_FALSE;
  }
  return allowed == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_sessionGrant(
    JNIEnv *env, jclass cls, jlong ptr, jstring caps_json, jlong ttl_secs) {
  (void)cls;
  if (ptr == 0 || caps_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid sessionGrant arguments");
    return NULL;
  }
  if (!require_non_negative_jlong(env, ttl_secs, "ttl_secs")) {
    return NULL;
  }
  char *c_caps = NULL;
  if (!dup_opt_utf8(env, caps_json, &c_caps)) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_session_grant(
      (TendrilSession *)(uintptr_t)ptr, c_caps, (uint64_t)ttl_secs, &out);
  zeroize_cstr_free(c_caps);
  if (rc != TENDRIL_OK) {
    throw_grant_error(env, rc, "tendril_session_grant failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_sessionRekey(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "session freed");
    return;
  }
  int32_t rc = tendril_session_rekey((TendrilSession *)(uintptr_t)ptr);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_session_rekey failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_sessionClose(
    JNIEnv *env, jclass cls, jlong ptr, jint code, jstring reason) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "session freed");
    return;
  }
  if (code < 0 || code > 65535) {
    throw_ex(env, "java/lang/IllegalArgumentException", "close code must be 0..=65535");
    return;
  }
  char *c_reason = NULL;
  if (!dup_opt_utf8(env, reason, &c_reason)) {
    return;
  }
  int32_t rc = tendril_session_close((TendrilSession *)(uintptr_t)ptr, (uint16_t)code, c_reason);
  free(c_reason);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_session_close failed");
  }
}

JNIEXPORT jboolean JNICALL Java_dev_tendril_TendrilNative_sessionIsStream(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "session freed");
    return JNI_FALSE;
  }
  int32_t rc = tendril_session_is_stream((const TendrilSession *)(uintptr_t)ptr);
  if (rc < 0) {
    throw_ffi_error(env, rc, "tendril_session_is_stream failed");
    return JNI_FALSE;
  }
  return rc == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_sessionOpenStream(
    JNIEnv *env, jclass cls, jlong ptr, jstring options_json, jlong timeout_ms) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "session freed");
    return 0;
  }
  if (!require_non_negative_jlong(env, timeout_ms, "timeout_ms")) {
    return 0;
  }
  char *c_opts = NULL;
  if (!dup_opt_utf8(env, options_json, &c_opts)) {
    return 0;
  }
  TendrilStream *out = NULL;
  int32_t rc = tendril_session_open_stream(
      (TendrilSession *)(uintptr_t)ptr, c_opts, (uint64_t)timeout_ms, &out);
  free(c_opts);
  if (rc != TENDRIL_OK) {
    throw_stream_error(env, rc, "tendril_session_open_stream failed");
    return 0;
  }
  return (jlong)(uintptr_t)out;
}

/* The most one stream call copies between the Java array and native memory. */
#define STREAM_CHUNK ((jint)65536)

/* The arguments of streamRead and streamWrite. Copies go through GetByteArrayRegion and
 * SetByteArrayRegion, so no array is pinned while the call blocks. */
static int check_stream_io(
    JNIEnv *env, jlong ptr, jbyteArray buf, jint off, jint len, jintArray count) {
  if (ptr == 0 || buf == NULL || count == NULL || off < 0 || len < 0 ||
      len > (*env)->GetArrayLength(env, buf) - off || (*env)->GetArrayLength(env, count) < 1) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid stream buffer");
    return 0;
  }
  return 1;
}

JNIEXPORT jint JNICALL Java_dev_tendril_TendrilNative_streamRead(
    JNIEnv *env, jclass cls, jlong ptr, jbyteArray buf, jint off, jint len, jlong timeout_ms,
    jintArray count) {
  (void)cls;
  if (!check_stream_io(env, ptr, buf, off, len, count)) {
    return TENDRIL_ERR_INVALID_ARG;
  }
  size_t cap = (size_t)(len < STREAM_CHUNK ? len : STREAM_CHUNK);
  uint8_t stack_buf[4096];
  uint8_t *tmp = cap > sizeof(stack_buf) ? (uint8_t *)malloc(cap) : stack_buf;
  if (tmp == NULL) {
    throw_ex(env, "java/lang/OutOfMemoryError", "malloc failed");
    return TENDRIL_ERR_INTERNAL;
  }
  size_t n = 0;
  /* -1 is UINT64_MAX: no time limit. */
  int32_t rc = tendril_stream_read(
      (TendrilStream *)(uintptr_t)ptr, tmp, cap, (uint64_t)timeout_ms, &n);
  if (n > 0) {
    (*env)->SetByteArrayRegion(env, buf, off, (jsize)n, (const jbyte *)tmp);
    zeroize_bytes(tmp, n);
  }
  if (tmp != stack_buf) {
    free(tmp);
  }
  jint accepted = (jint)n;
  (*env)->SetIntArrayRegion(env, count, 0, 1, &accepted);
  if (rc < 0) {
    throw_stream_error(env, rc, "tendril_stream_read failed");
  }
  return rc;
}

JNIEXPORT jint JNICALL Java_dev_tendril_TendrilNative_streamWrite(
    JNIEnv *env, jclass cls, jlong ptr, jbyteArray data, jint off, jint len, jlong timeout_ms,
    jintArray count) {
  (void)cls;
  if (!check_stream_io(env, ptr, data, off, len, count)) {
    return TENDRIL_ERR_INVALID_ARG;
  }
  size_t size = (size_t)(len < STREAM_CHUNK ? len : STREAM_CHUNK);
  uint8_t stack_buf[4096];
  uint8_t *tmp = size > sizeof(stack_buf) ? (uint8_t *)malloc(size) : stack_buf;
  if (tmp == NULL) {
    throw_ex(env, "java/lang/OutOfMemoryError", "malloc failed");
    return TENDRIL_ERR_INTERNAL;
  }
  (*env)->GetByteArrayRegion(env, data, off, (jsize)size, (jbyte *)tmp);
  size_t n = 0;
  int32_t rc = tendril_stream_write(
      (TendrilStream *)(uintptr_t)ptr, tmp, size, (uint64_t)timeout_ms, &n);
  zeroize_bytes(tmp, size);
  if (tmp != stack_buf) {
    free(tmp);
  }
  jint accepted = (jint)n;
  (*env)->SetIntArrayRegion(env, count, 0, 1, &accepted);
  if (rc < 0) {
    throw_stream_error(env, rc, "tendril_stream_write failed");
  }
  return rc;
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_streamShutdownWrite(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  int32_t rc = tendril_stream_shutdown_write((TendrilStream *)(uintptr_t)ptr);
  if (rc != TENDRIL_OK) {
    throw_stream_error(env, rc, "tendril_stream_shutdown_write failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_streamClose(
    JNIEnv *env, jclass cls, jlong ptr, jlong linger_ms) {
  (void)cls;
  if (!require_non_negative_jlong(env, linger_ms, "linger_ms")) {
    return;
  }
  int32_t rc = tendril_stream_close((TendrilStream *)(uintptr_t)ptr, (uint64_t)linger_ms);
  if (rc != TENDRIL_OK) {
    throw_stream_error(env, rc, "tendril_stream_close failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_streamAbort(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)env;
  (void)cls;
  if (ptr != 0) {
    tendril_stream_abort((TendrilStream *)(uintptr_t)ptr);
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_streamFree(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)env;
  (void)cls;
  tendril_stream_free((TendrilStream *)(uintptr_t)ptr);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupCreate(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring name, jint min_wire_version,
    jstring endpoints_json) {
  (void)cls;
  if (ep_ptr == 0 || name == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupCreate arguments");
    return NULL;
  }
  if (min_wire_version < 0 || min_wire_version > 255) {
    throw_ex(env, "java/lang/IllegalArgumentException", "min_wire_version must be 0..=255");
    return NULL;
  }
  char *c_name = NULL;
  char *c_endpoints = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, name, &c_name) && dup_opt_utf8(env, endpoints_json, &c_endpoints)) {
    rc = tendril_group_create(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_name, (uint8_t)min_wire_version, c_endpoints, &out);
  }
  free(c_name);
  free(c_endpoints);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_group_create failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupAddMember(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring group_id, jstring peer_id, jstring caps_json,
    jstring endpoints_json) {
  (void)cls;
  if (ep_ptr == 0 || group_id == NULL || peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupAddMember arguments");
    return NULL;
  }
  char *c_gid = NULL;
  char *c_peer = NULL;
  char *c_caps = NULL;
  char *c_endpoints = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, group_id, &c_gid) && dup_opt_utf8(env, peer_id, &c_peer) &&
      dup_opt_utf8(env, caps_json, &c_caps) && dup_opt_utf8(env, endpoints_json, &c_endpoints)) {
    rc = tendril_group_add_member(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_gid, c_peer, c_caps, c_endpoints, &out);
  }
  free(c_gid);
  free(c_peer);
  free(c_caps);
  free(c_endpoints);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_group_add_member failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupRemoveMember(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring group_id, jstring peer_id) {
  (void)cls;
  if (ep_ptr == 0 || group_id == NULL || peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupRemoveMember arguments");
    return NULL;
  }
  char *c_gid = NULL;
  char *c_peer = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, group_id, &c_gid) && dup_opt_utf8(env, peer_id, &c_peer)) {
    rc = tendril_group_remove_member((TendrilEndpoint *)(uintptr_t)ep_ptr, c_gid, c_peer, &out);
  }
  free(c_gid);
  free(c_peer);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_group_remove_member failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupIngestManifest(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring manifest_json, jstring sender_peer_id) {
  (void)cls;
  if (ep_ptr == 0 || manifest_json == NULL || sender_peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupIngestManifest arguments");
    return NULL;
  }
  char *c_manifest = NULL;
  char *c_sender = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, manifest_json, &c_manifest) &&
      dup_opt_utf8(env, sender_peer_id, &c_sender)) {
    rc = tendril_group_ingest_manifest(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_manifest, c_sender, &out);
  }
  free(c_manifest);
  free(c_sender);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_group_ingest_manifest failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_groupOpen(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring group_id, jstring listen_addr) {
  (void)cls;
  if (ep_ptr == 0 || group_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupOpen arguments");
    return 0;
  }
  char *c_gid = NULL;
  char *c_listen = NULL;
  TendrilGroup *group = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, group_id, &c_gid) && dup_opt_utf8(env, listen_addr, &c_listen)) {
    rc = tendril_group_open((TendrilEndpoint *)(uintptr_t)ep_ptr, c_gid, c_listen, &group);
  }
  free(c_gid);
  free(c_listen);
  if ((*env)->ExceptionCheck(env)) {
    if (group != NULL) {
      tendril_group_free(group);
    }
    return 0;
  }
  if (rc != TENDRIL_OK || group == NULL) {
    throw_ffi_error(env, rc, "tendril_group_open failed");
    return 0;
  }
  return (jlong)(uintptr_t)group;
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupLocalEndpoint(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "group closed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_group_local_endpoint((TendrilGroup *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_group_local_endpoint failed");
    return NULL;
  }
  if (out == NULL) {
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupSync(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "group closed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_group_sync((TendrilGroup *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_group_sync failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupBroadcast(
    JNIEnv *env, jclass cls, jlong ptr, jstring required_cap, jbyteArray data) {
  (void)cls;
  if (ptr == 0 || data == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupBroadcast arguments");
    return NULL;
  }
  jsize len = (*env)->GetArrayLength(env, data);
  if (len < 0) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid data length");
    return NULL;
  }
  char *c_cap = NULL;
  if (!dup_opt_utf8(env, required_cap, &c_cap)) {
    return NULL;
  }
  uint8_t stack_buf[4096];
  uint8_t *heap_buf = NULL;
  uint8_t *buf = stack_buf;
  if (len > (jsize)sizeof(stack_buf)) {
    heap_buf = (uint8_t *)malloc((size_t)len);
    if (heap_buf == NULL) {
      free(c_cap);
      throw_ex(env, "java/lang/OutOfMemoryError", "malloc failed");
      return NULL;
    }
    buf = heap_buf;
  }
  if (len > 0) {
    (*env)->GetByteArrayRegion(env, data, 0, len, (jbyte *)buf);
    if ((*env)->ExceptionCheck(env)) {
      zeroize_bytes(buf, (size_t)len);
      free(heap_buf);
      free(c_cap);
      return NULL;
    }
  }
  char *out = NULL;
  int32_t rc = tendril_group_broadcast(
      (TendrilGroup *)(uintptr_t)ptr, c_cap, len > 0 ? buf : NULL, (size_t)len, &out);
  if (len > 0) {
    zeroize_bytes(buf, (size_t)len);
  }
  free(heap_buf);
  free(c_cap);
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_group_broadcast failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupPollEvent(
    JNIEnv *env, jclass cls, jlong ptr, jlong timeout_ms) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "group closed");
    return NULL;
  }
  if (!require_non_negative_jlong(env, timeout_ms, "timeout_ms")) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_group_poll_event(
      (TendrilGroup *)(uintptr_t)ptr, (uint64_t)timeout_ms, &out);
  if (rc == TENDRIL_WOULD_BLOCK) {
    return NULL;
  }
  if (rc == TENDRIL_EOF) {
    throw_ex(env, "java/lang/IllegalStateException", "group pool closed");
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_group_poll_event failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_groupAuthorizePeer(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id, jstring cap) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL || cap == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupAuthorizePeer arguments");
    return;
  }
  char *c_peer = NULL;
  char *c_cap = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, peer_id, &c_peer) && dup_opt_utf8(env, cap, &c_cap)) {
    rc = tendril_group_authorize_peer((TendrilGroup *)(uintptr_t)ptr, c_peer, c_cap);
  }
  free(c_peer);
  free(c_cap);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_ffi_error(env, rc, "tendril_group_authorize_peer failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_groupClose(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)env;
  (void)cls;
  if (ptr != 0) {
    tendril_group_close((TendrilGroup *)(uintptr_t)ptr);
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_groupFree(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)env;
  (void)cls;
  if (ptr != 0) {
    tendril_group_free((TendrilGroup *)(uintptr_t)ptr);
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2DeriveGenesisJson(
    JNIEnv *env, jclass cls, jstring genesis_anchor_json) {
  (void)cls;
  if (genesis_anchor_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2DeriveGenesisJson arguments");
    return NULL;
  }
  char *c_anchor = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, genesis_anchor_json, &c_anchor)) {
    rc = tendril_group_v2_derive_genesis_json(c_anchor, &out);
  }
  free(c_anchor);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_derive_genesis_json failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2InitSingle(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring name, jint min_wire_version,
    jstring endpoints_json, jlong ttl_secs) {
  (void)cls;
  if (ep_ptr == 0 || name == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2InitSingle arguments");
    return NULL;
  }
  if (min_wire_version < 0 || min_wire_version > 255) {
    throw_ex(env, "java/lang/IllegalArgumentException", "min_wire_version must be 0..=255");
    return NULL;
  }
  if (!require_non_negative_jlong(env, ttl_secs, "ttl_secs")) {
    return NULL;
  }
  char *c_name = NULL;
  char *c_endpoints = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, name, &c_name) && dup_opt_utf8(env, endpoints_json, &c_endpoints)) {
    rc = tendril_group_v2_init_single(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_name, (uint8_t)min_wire_version, c_endpoints,
        (uint64_t)ttl_secs, &out);
  }
  free(c_name);
  free(c_endpoints);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_init_single failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2RemoveMember(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring group_id, jstring peer_id, jlong ttl_secs,
    jboolean supersede_signed) {
  (void)cls;
  if (ep_ptr == 0 || group_id == NULL || peer_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2RemoveMember arguments");
    return NULL;
  }
  if (!require_non_negative_jlong(env, ttl_secs, "ttl_secs")) {
    return NULL;
  }
  char *c_gid = NULL;
  char *c_peer = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, group_id, &c_gid) && dup_opt_utf8(env, peer_id, &c_peer)) {
    rc = tendril_group_v2_remove_member(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_gid, c_peer, (uint64_t)ttl_secs,
        supersede_signed == JNI_TRUE ? 1 : 0, &out);
  }
  free(c_gid);
  free(c_peer);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_remove_member failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2ValidateProposal(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring proposal_json, jstring pre_signed_shares_json) {
  (void)cls;
  if (ep_ptr == 0 || proposal_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2ValidateProposal arguments");
    return NULL;
  }
  char *c_prop = NULL;
  char *c_pre = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, proposal_json, &c_prop) &&
      dup_opt_utf8(env, pre_signed_shares_json, &c_pre)) {
    rc = tendril_group_v2_validate_proposal(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_prop, c_pre, &out);
  }
  free(c_prop);
  free(c_pre);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_validate_proposal failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2PrepareAndSignManifest(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring proposal_json, jstring pre_signed_shares_json) {
  (void)cls;
  if (ep_ptr == 0 || proposal_json == NULL) {
    throw_ex(
        env, "java/lang/IllegalArgumentException", "invalid groupV2PrepareAndSignManifest arguments");
    return NULL;
  }
  char *c_prop = NULL;
  char *c_pre = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, proposal_json, &c_prop) &&
      dup_opt_utf8(env, pre_signed_shares_json, &c_pre)) {
    rc = tendril_group_v2_prepare_and_sign_manifest(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_prop, c_pre, &out);
  }
  free(c_prop);
  free(c_pre);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_prepare_and_sign_manifest failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2AssembleManifest(
    JNIEnv *env, jclass cls, jstring proposal_json, jstring shares_json) {
  (void)cls;
  if (proposal_json == NULL || shares_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2AssembleManifest arguments");
    return NULL;
  }
  char *c_prop = NULL;
  char *c_shares = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, proposal_json, &c_prop) && dup_opt_utf8(env, shares_json, &c_shares)) {
    rc = tendril_group_v2_assemble_manifest(c_prop, c_shares, &out);
  }
  free(c_prop);
  free(c_shares);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_assemble_manifest failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2SignGrant(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring grant_unsigned_json) {
  (void)cls;
  if (ep_ptr == 0 || grant_unsigned_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2SignGrant arguments");
    return NULL;
  }
  char *c_grant = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, grant_unsigned_json, &c_grant)) {
    rc = tendril_group_v2_sign_grant((TendrilEndpoint *)(uintptr_t)ep_ptr, c_grant, &out);
  }
  free(c_grant);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_sign_grant failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2AssembleGrant(
    JNIEnv *env, jclass cls, jstring grant_unsigned_json, jstring shares_json) {
  (void)cls;
  if (grant_unsigned_json == NULL || shares_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2AssembleGrant arguments");
    return NULL;
  }
  char *c_grant = NULL;
  char *c_shares = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, grant_unsigned_json, &c_grant) && dup_opt_utf8(env, shares_json, &c_shares)) {
    rc = tendril_group_v2_assemble_grant(c_grant, c_shares, &out);
  }
  free(c_grant);
  free(c_shares);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_assemble_grant failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2SignCrl(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring crl_unsigned_json) {
  (void)cls;
  if (ep_ptr == 0 || crl_unsigned_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2SignCrl arguments");
    return NULL;
  }
  char *c_crl = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, crl_unsigned_json, &c_crl)) {
    rc = tendril_group_v2_sign_crl((TendrilEndpoint *)(uintptr_t)ep_ptr, c_crl, &out);
  }
  free(c_crl);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_sign_crl failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2AssembleCrl(
    JNIEnv *env, jclass cls, jstring crl_unsigned_json, jstring shares_json) {
  (void)cls;
  if (crl_unsigned_json == NULL || shares_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2AssembleCrl arguments");
    return NULL;
  }
  char *c_crl = NULL;
  char *c_shares = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, crl_unsigned_json, &c_crl) && dup_opt_utf8(env, shares_json, &c_shares)) {
    rc = tendril_group_v2_assemble_crl(c_crl, c_shares, &out);
  }
  free(c_crl);
  free(c_shares);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_assemble_crl failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2RegisterPinnedGenesis(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring genesis_hash_b64, jlong checkpoint_epoch,
    jstring checkpoint_hash_b64) {
  (void)cls;
  if (ep_ptr == 0 || genesis_hash_b64 == NULL) {
    throw_ex(
        env,
        "java/lang/IllegalArgumentException",
        "invalid groupV2RegisterPinnedGenesis arguments");
    return NULL;
  }
  if (!require_non_negative_jlong(env, checkpoint_epoch, "checkpoint_epoch")) {
    return NULL;
  }
  char *c_genesis = NULL;
  char *c_cp = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, genesis_hash_b64, &c_genesis) &&
      dup_opt_utf8(env, checkpoint_hash_b64, &c_cp)) {
    rc = tendril_group_v2_register_pinned_genesis(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_genesis, (uint64_t)checkpoint_epoch, c_cp, &out);
  }
  free(c_genesis);
  free(c_cp);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_register_pinned_genesis failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2IngestManifest(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring manifest_json, jstring bound_group_id,
    jstring paired_sender_id) {
  (void)cls;
  if (ep_ptr == 0 || manifest_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2IngestManifest arguments");
    return NULL;
  }
  char *c_manifest = NULL;
  char *c_bound = NULL;
  char *c_sender = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, manifest_json, &c_manifest) &&
      dup_opt_utf8(env, bound_group_id, &c_bound) &&
      dup_opt_utf8(env, paired_sender_id, &c_sender)) {
    rc = tendril_group_v2_ingest_manifest(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_manifest, c_bound, c_sender, &out);
  }
  free(c_manifest);
  free(c_bound);
  free(c_sender);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_ingest_manifest failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2IngestEpochBatch(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring batch_json, jstring bound_group_id,
    jstring paired_sender_id) {
  (void)cls;
  if (ep_ptr == 0 || batch_json == NULL) {
    throw_ex(
        env, "java/lang/IllegalArgumentException", "invalid groupV2IngestEpochBatch arguments");
    return NULL;
  }
  char *c_batch = NULL;
  char *c_bound = NULL;
  char *c_sender = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, batch_json, &c_batch) &&
      dup_opt_utf8(env, bound_group_id, &c_bound) &&
      dup_opt_utf8(env, paired_sender_id, &c_sender)) {
    rc = tendril_group_v2_ingest_epoch_batch(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_batch, c_bound, c_sender, &out);
  }
  free(c_batch);
  free(c_bound);
  free(c_sender);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_ingest_epoch_batch failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2IngestCrl(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring crl_json) {
  (void)cls;
  if (ep_ptr == 0 || crl_json == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2IngestCrl arguments");
    return NULL;
  }
  char *c_crl = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, crl_json, &c_crl)) {
    rc = tendril_group_v2_ingest_crl((TendrilEndpoint *)(uintptr_t)ep_ptr, c_crl, &out);
  }
  free(c_crl);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_ingest_crl failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2IngestLocalGrant(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring grant_json, jstring sender_peer_id,
    jint sender_kind) {
  (void)cls;
  if (ep_ptr == 0 || grant_json == NULL || sender_peer_id == NULL) {
    throw_ex(
        env, "java/lang/IllegalArgumentException", "invalid groupV2IngestLocalGrant arguments");
    return NULL;
  }
  if (sender_kind < 0 || sender_kind > 255) {
    throw_ex(env, "java/lang/IllegalArgumentException", "sender_kind must be 0..=255");
    return NULL;
  }
  char *c_grant = NULL;
  char *c_sender = NULL;
  char *out = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, grant_json, &c_grant) && dup_opt_utf8(env, sender_peer_id, &c_sender)) {
    rc = tendril_group_v2_ingest_local_grant(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_grant, c_sender, (uint8_t)sender_kind, &out);
  }
  free(c_grant);
  free(c_sender);
  if ((*env)->ExceptionCheck(env)) {
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_ingest_local_grant failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_groupV2Forget(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring group_id) {
  (void)cls;
  if (ep_ptr == 0 || group_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2Forget arguments");
    return;
  }
  char *c_gid = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, group_id, &c_gid)) {
    rc = tendril_group_v2_forget((TendrilEndpoint *)(uintptr_t)ep_ptr, c_gid);
  }
  free(c_gid);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_forget failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2ListJson(
    JNIEnv *env, jclass cls, jlong ep_ptr) {
  (void)cls;
  if (ep_ptr == 0) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2ListJson arguments");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_group_v2_list_json((TendrilEndpoint *)(uintptr_t)ep_ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_list_json failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jlong JNICALL Java_dev_tendril_TendrilNative_groupV2Open(
    JNIEnv *env, jclass cls, jlong ep_ptr, jstring group_id, jstring listen_addr,
    jboolean mesh_routes_edges) {
  (void)cls;
  if (ep_ptr == 0 || group_id == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2Open arguments");
    return 0;
  }
  char *c_gid = NULL;
  char *c_listen = NULL;
  TendrilGroupV2 *group = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, group_id, &c_gid) && dup_opt_utf8(env, listen_addr, &c_listen)) {
    rc = tendril_group_v2_open(
        (TendrilEndpoint *)(uintptr_t)ep_ptr, c_gid, c_listen,
        mesh_routes_edges == JNI_TRUE ? 1 : 0, &group);
  }
  free(c_gid);
  free(c_listen);
  if ((*env)->ExceptionCheck(env)) {
    if (group != NULL) {
      tendril_group_v2_free(group);
    }
    return 0;
  }
  if (rc != TENDRIL_OK || group == NULL) {
    throw_group_v2_error(env, rc, "tendril_group_v2_open failed");
    return 0;
  }
  return (jlong)(uintptr_t)group;
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2LocalEndpoint(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "group v2 closed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_group_v2_local_endpoint((TendrilGroupV2 *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_local_endpoint failed");
    return NULL;
  }
  if (out == NULL) {
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_groupV2SetMeshRoutesEdges(
    JNIEnv *env, jclass cls, jlong ptr, jboolean enabled) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "group v2 closed");
    return;
  }
  int32_t rc = tendril_group_v2_set_mesh_routes_edges(
      (TendrilGroupV2 *)(uintptr_t)ptr, enabled == JNI_TRUE ? 1 : 0);
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_set_mesh_routes_edges failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2VerifiedMemberPinsJson(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "group v2 closed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_group_v2_verified_member_pins_json((TendrilGroupV2 *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_verified_member_pins_json failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2Sync(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "group v2 closed");
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_group_v2_sync((TendrilGroupV2 *)(uintptr_t)ptr, &out);
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_sync failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_groupV2SendTo(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id, jstring required_cap, jbyteArray data) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL || data == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2SendTo arguments");
    return;
  }
  jsize len = (*env)->GetArrayLength(env, data);
  if (len < 0) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid data length");
    return;
  }
  char *c_peer = NULL;
  char *c_cap = NULL;
  if (!dup_opt_utf8(env, peer_id, &c_peer) || !dup_opt_utf8(env, required_cap, &c_cap)) {
    free(c_peer);
    free(c_cap);
    return;
  }
  uint8_t stack_buf[4096];
  uint8_t *heap_buf = NULL;
  uint8_t *buf = stack_buf;
  if (len > (jsize)sizeof(stack_buf)) {
    heap_buf = (uint8_t *)malloc((size_t)len);
    if (heap_buf == NULL) {
      free(c_peer);
      free(c_cap);
      throw_ex(env, "java/lang/OutOfMemoryError", "malloc failed");
      return;
    }
    buf = heap_buf;
  }
  if (len > 0) {
    (*env)->GetByteArrayRegion(env, data, 0, len, (jbyte *)buf);
    if ((*env)->ExceptionCheck(env)) {
      zeroize_bytes(buf, (size_t)len);
      free(heap_buf);
      free(c_peer);
      free(c_cap);
      return;
    }
  }
  int32_t rc = tendril_group_v2_send_to(
      (TendrilGroupV2 *)(uintptr_t)ptr, c_peer, c_cap, len > 0 ? buf : NULL, (size_t)len);
  if (len > 0) {
    zeroize_bytes(buf, (size_t)len);
  }
  free(heap_buf);
  free(c_peer);
  free(c_cap);
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_send_to failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2Broadcast(
    JNIEnv *env, jclass cls, jlong ptr, jstring required_cap, jbyteArray data) {
  (void)cls;
  if (ptr == 0 || data == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2Broadcast arguments");
    return NULL;
  }
  jsize len = (*env)->GetArrayLength(env, data);
  if (len < 0) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid data length");
    return NULL;
  }
  char *c_cap = NULL;
  if (!dup_opt_utf8(env, required_cap, &c_cap)) {
    return NULL;
  }
  uint8_t stack_buf[4096];
  uint8_t *heap_buf = NULL;
  uint8_t *buf = stack_buf;
  if (len > (jsize)sizeof(stack_buf)) {
    heap_buf = (uint8_t *)malloc((size_t)len);
    if (heap_buf == NULL) {
      free(c_cap);
      throw_ex(env, "java/lang/OutOfMemoryError", "malloc failed");
      return NULL;
    }
    buf = heap_buf;
  }
  if (len > 0) {
    (*env)->GetByteArrayRegion(env, data, 0, len, (jbyte *)buf);
    if ((*env)->ExceptionCheck(env)) {
      zeroize_bytes(buf, (size_t)len);
      free(heap_buf);
      free(c_cap);
      return NULL;
    }
  }
  char *out = NULL;
  int32_t rc = tendril_group_v2_broadcast(
      (TendrilGroupV2 *)(uintptr_t)ptr, c_cap, len > 0 ? buf : NULL, (size_t)len, &out);
  if (len > 0) {
    zeroize_bytes(buf, (size_t)len);
  }
  free(heap_buf);
  free(c_cap);
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_broadcast failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_groupV2PushQuorumGrant(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id, jstring grant_json) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL || grant_json == NULL) {
    throw_ex(
        env, "java/lang/IllegalArgumentException", "invalid groupV2PushQuorumGrant arguments");
    return;
  }
  char *c_peer = NULL;
  char *c_grant = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, peer_id, &c_peer) && dup_opt_utf8(env, grant_json, &c_grant)) {
    rc = tendril_group_v2_push_quorum_grant((TendrilGroupV2 *)(uintptr_t)ptr, c_peer, c_grant);
  }
  free(c_peer);
  free(c_grant);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_push_quorum_grant failed");
  }
}

JNIEXPORT jstring JNICALL Java_dev_tendril_TendrilNative_groupV2PollEvent(
    JNIEnv *env, jclass cls, jlong ptr, jlong timeout_ms) {
  (void)cls;
  if (ptr == 0) {
    throw_ex(env, "java/lang/IllegalStateException", "group v2 closed");
    return NULL;
  }
  if (!require_non_negative_jlong(env, timeout_ms, "timeout_ms")) {
    return NULL;
  }
  char *out = NULL;
  int32_t rc = tendril_group_v2_poll_event(
      (TendrilGroupV2 *)(uintptr_t)ptr, (uint64_t)timeout_ms, &out);
  if (rc == TENDRIL_WOULD_BLOCK) {
    return NULL;
  }
  if (rc == TENDRIL_EOF) {
    throw_ex(env, "java/lang/IllegalStateException", "group v2 pool closed");
    return NULL;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_poll_event failed");
    return NULL;
  }
  return take_out_string(env, out);
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_groupV2AuthorizePeer(
    JNIEnv *env, jclass cls, jlong ptr, jstring peer_id, jstring cap) {
  (void)cls;
  if (ptr == 0 || peer_id == NULL || cap == NULL) {
    throw_ex(env, "java/lang/IllegalArgumentException", "invalid groupV2AuthorizePeer arguments");
    return;
  }
  char *c_peer = NULL;
  char *c_cap = NULL;
  int32_t rc = TENDRIL_ERR_INTERNAL;
  if (dup_opt_utf8(env, peer_id, &c_peer) && dup_opt_utf8(env, cap, &c_cap)) {
    rc = tendril_group_v2_authorize_peer((TendrilGroupV2 *)(uintptr_t)ptr, c_peer, c_cap);
  }
  free(c_peer);
  free(c_cap);
  if ((*env)->ExceptionCheck(env)) {
    return;
  }
  if (rc != TENDRIL_OK) {
    throw_group_v2_error(env, rc, "tendril_group_v2_authorize_peer failed");
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_groupV2Close(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)env;
  (void)cls;
  if (ptr != 0) {
    tendril_group_v2_close((TendrilGroupV2 *)(uintptr_t)ptr);
  }
}

JNIEXPORT void JNICALL Java_dev_tendril_TendrilNative_groupV2Free(
    JNIEnv *env, jclass cls, jlong ptr) {
  (void)env;
  (void)cls;
  if (ptr != 0) {
    tendril_group_v2_free((TendrilGroupV2 *)(uintptr_t)ptr);
  }
}
