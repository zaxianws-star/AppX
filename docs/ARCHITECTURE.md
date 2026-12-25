# APK Encryptor Architecture

## Modules (`com.apkencryptor`)
- `ui/` — Material 3 Dark Glass fragments (`DashboardFragment`, `ImportFragment`, `ProtectionSettingsFragment`, `ProcessFragment`, `OutputFragment`, `HistoryFragment`, `SettingsFragment`)
- `adapter/` — RecyclerView adapters (`ProtectionOptionAdapter`, `ProcessStageAdapter`, `BuildHistoryAdapter`)
- `model/` — Data models (`ApkInfo`, `ProtectionConfig`, `ProtectionOption`, `BuildRecord`, `ProcessStage`)
- `engine/` — Core analysis & protection engines:
  - `ApkAnalyzer` — Parses ZIP structure, `PackageManager` archive info, DEX headers, ELF `.so` headers, and `apksig` signatures.
  - `DexProtectionEngine` — Validates `classes*.dex` / multidex headers and Adler32 checksums, records SHA-256 digests.
  - `NativeProtectionEngine` — Identifies ABIs, validates ELF headers, checks `.debug_*` symbols, records SHA-256 digests.
  - `ResourceProtectionEngine` — Audits `AndroidManifest.xml` flags (`debuggable`, `allowBackup`, `usesCleartextTraffic`) and resource entries.
  - `IntegrityEngine` — Generates `assets/apk_protection_manifest.json` and repackages APK entries cleanly.
  - `SigningEngine` — Signs repackaged APKs with v1+v2+v3 schemes via Google `apksig` and verifies output.
- `security/` — `KeystoreHelper` (local PKCS12 generation/loading via BouncyCastle) and `BuildHistoryStore`.
- `worker/` — `ProtectionPipelineWorker` (9-stage cancellable background pipeline).
