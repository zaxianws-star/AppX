#include <jni.h>
#include <stdint.h>
#include <stddef.h>

static uint32_t adler32_calc(const uint8_t *data, size_t len) {
    const uint32_t MOD_ADLER = 65521;
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < len; i++) {
        a = (a + data[i]) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    return (b << 16) | a;
}

JNIEXPORT jboolean JNICALL
Java_com_apkencryptor_engine_DevledBridge_nativeVerifyDexHeader(
        JNIEnv *env, jclass clazz, jbyteArray dexBytes) {
    (void)clazz;
    if (!dexBytes) return JNI_FALSE;
    jsize len = (*env)->GetArrayLength(env, dexBytes);
    if (len < 40) return JNI_FALSE;

    jbyte *buf = (*env)->GetByteArrayElements(env, dexBytes, NULL);
    if (!buf) return JNI_FALSE;

    const uint8_t *u = (const uint8_t *)buf;
    jboolean ok = JNI_FALSE;
    if (u[0] == 'd' && u[1] == 'e' && u[2] == 'x' && u[3] == '\n' && u[7] == 0) {
        uint32_t stored = (uint32_t)u[8]
                | ((uint32_t)u[9] << 8)
                | ((uint32_t)u[10] << 16)
                | ((uint32_t)u[11] << 24);
        uint32_t actual = adler32_calc(u + 12, (size_t)(len - 12));
        if (stored == actual) {
            ok = JNI_TRUE;
        }
    }

    (*env)->ReleaseByteArrayElements(env, dexBytes, buf, JNI_ABORT);
    return ok;
}

JNIEXPORT jboolean JNICALL
Java_com_apkencryptor_engine_DevledBridge_nativeVerifyElfHeader(
        JNIEnv *env, jclass clazz, jbyteArray elfBytes) {
    (void)clazz;
    if (!elfBytes) return JNI_FALSE;
    jsize len = (*env)->GetArrayLength(env, elfBytes);
    if (len < 16) return JNI_FALSE;

    jbyte *buf = (*env)->GetByteArrayElements(env, elfBytes, NULL);
    if (!buf) return JNI_FALSE;

    const uint8_t *u = (const uint8_t *)buf;
    jboolean ok = (u[0] == 0x7F && u[1] == 'E' && u[2] == 'L' && u[3] == 'F')
            ? JNI_TRUE : JNI_FALSE;

    (*env)->ReleaseByteArrayElements(env, elfBytes, buf, JNI_ABORT);
    return ok;
}
