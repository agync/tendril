---
type: Reference
title: Upgrading to 0.6
description: Breaking changes between 0.5 and 0.6 and what callers need to change.
status: stable
tags: [reference, upgrade, breaking-changes, release]
---

# Upgrading to 0.6

Each item below changes behaviour or a default that a 0.5 caller may depend on.

## Android

- **Android: an app that set no backup attributes now backs up its Tendril state, with no build error. Act before you ship.** State restored from a backup cannot be opened, because the Android Keystore key does not come with it, and `TendrilEndpoint.create` then throws on every launch. That happens on a new or reset phone, and also after uninstall and reinstall on the same phone. The library manifest used to set `android:allowBackup="false"`, `android:fullBackupContent` and `android:dataExtractionRules` on `<application>`, which broke the manifest merge of an app that set any of them. The app now owns its backup policy.

  **Changing only the `stateDir` path creates a new device**, with a new identity and none of its pairings or groups, and leaves the old state behind, now backed up. Do one of these:

  - Move the existing directory before the first `create`, while no endpoint is open:

    ```kotlin
    val old = File(context.filesDir, "tendril") // where your 0.5 build kept it
    val stateDir = File(context.noBackupFilesDir, "tendril")
    if (old.exists() && !stateDir.exists()) {
      Files.move(old.toPath(), stateDir.toPath(), StandardCopyOption.ATOMIC_MOVE)
    }
    val endpoint = TendrilEndpoint.create(stateDir.path)
    ```

  - Or leave the directory where it is and exclude it with backup rules, as described in [Keep state out of backups](web-and-mobile.md#keep-state-out-of-backups).

  To turn backup off for the whole app, set that policy in the app manifest.
- **The Android backup rule resources exclude less.** `@xml/tendril_backup_rules` and `@xml/tendril_data_extraction_rules` excluded all files, shared preferences and databases. They now exclude `filesDir/tendril` only. An app that references them and keeps state elsewhere must write its own rules.
- **The Android library no longer declares `TendrilForegroundService`.** An app that binds or starts it adds the service and the `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE` and `FOREGROUND_SERVICE_DATA_SYNC` permissions to its own manifest ([snippet](web-and-mobile.md#foreground-service-opt-in)). Without the declaration a bind returns `false` and a start finds no service. An app that used one of those permissions for its own code must declare it too.

## Percent escapes in path capabilities

A `%` in a path is now checked strictly, in grants and in checks alike. The rule is in `spec/grants-v1.md`.

- A grant already issued with lowercase escapes (`%c3%a9`), `%2F`, `%2A` or a bare `%` in a path stops matching after the upgrade and must be minted again. Its other capabilities and the session keep working.
- `mint_grant` refuses such a capability and names the escape.
- What URL path encoders usually write still passes (`%20`, `%C3%A9`, `%25`). Make the grant and the check with the same encoder.
