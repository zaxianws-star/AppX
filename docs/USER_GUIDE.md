# APK Encryptor User & Build Guide

## Build from Source
```bash
gradle testDebugUnitTest assembleDebug assembleRelease
```

## GitHub Actions Signing Secrets
Configure these optional GitHub Repository Secrets for release signing:
- `RELEASE_KEYSTORE_BASE64`: Base64-encoded `.jks` / `.p12` keystore
- `RELEASE_KEYSTORE_PASSWORD`: Keystore password
- `RELEASE_KEY_ALIAS`: Key alias
- `RELEASE_KEY_PASSWORD`: Key password
