# Security & Runtime Compatibility Policy

## ART Compatibility
Android Runtime (ART) requires valid `classes*.dex` bytecode and valid ELF `.so` libraries to install and execute an APK.
APK Encryptor **does not** claim that raw-encrypted DEX or `.so` files can execute directly on ART without a loader, and does not inject hidden payloads or corrupt DEX/ELF headers.

Instead, APK Encryptor applies:
1. **Structural & Integrity Verification**: SHA-256 digests for `classes*.dex` and `lib/**/*.so` embedded in `assets/apk_protection_manifest.json`.
2. **DEX & ELF Header Validation**: Adler32 checksum verification for DEX and ELF magic/debug-symbol inspection for `.so`.
3. **Manifest Security Audit**: Detects `debuggable=true`, `allowBackup=true`, and `usesCleartextTraffic=true`.
4. **R8 Full Mode**: Enabled for the APK Encryptor build itself (`android.enableR8.fullMode=true`).
5. **v1 + v2 + v3 APK Signing**: Official Google `apksig` signing with owner-managed or local device-generated PKCS12 keystores (never committed to Git).
