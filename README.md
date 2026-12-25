# APK Encryptor — Advanced APK Protection Tool

A Material 3 dark-glass Android application and protection pipeline for analyzing, auditing, repackaging, verifying integrity, and signing Android APK files (`com.apkencryptor`, Android 7.0–16).

## Features
- **Dashboard**: Processed APK counter, active protection status, latest build summary, tool version.
- **Import APK**: Real Android file picker (`OpenDocument`) + `ApkAnalyzer` (Package, Version, Min/Target SDK, Size, `apksig` Signatures, DEX/Multidex headers, Native `.so` ABIs & ELF inspection).
- **Protection Settings**: 9 configurable protection toggles with descriptions and live status.
- **9-Stage Protection Pipeline**: Cancellable background worker with Material 3 progress indicator, stage list, and live logs.
- **Build Output & History**: Export APK (`CreateDocument`), Share APK (`FileProvider`), View JSON Report, and persistent Build History.
- **GitHub Actions CI**: Automated unit tests, Debug & Release APK builds, output validation, and artifact uploads (`.github/workflows/build.yml`).

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Security Policy](docs/SECURITY.md)
- [User & Build Guide](docs/USER_GUIDE.md)
