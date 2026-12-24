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

## Pairing accept calls

`tendril_endpoint_pair_accept` and `tendril_endpoint_pair_v2_accept` (Go: `PairAccept`, `PairV2Accept`) no longer return on a rejected attempt. The call logs it, keeps waiting and takes a later good one.

- **Make one long accept call. An application that starts one call per expected attempt must change:** with several at once, any of them may take the result.
- A rejected attempt is no longer the call's error. The call returns `TENDRIL_WOULD_BLOCK` when its time is used up, or, over Wire v1, `pairing_code_burned` once wrong guesses have left no live code (with M2M enrollment off).
- A storage failure ends the call with `TENDRIL_ERR_INTERNAL`.

## Pairing and peer errors

| Change | What to do |
|---|---|
| A malformed typed code fails with `TENDRIL_ERR_INVALID_ARG` (`pairing_code_invalid`) and nothing is dialed | Treat it as bad input, not as a refused pairing |
| A pairing that the code check, the protocol or the roster refuses now fills `tendril_last_error_code` | Match on the code, not on the message. Other failures may leave it empty |
| Two new `CoreError` variants, `PairingSasRequired` and `PairingSasMismatch`, replace the `ProtocolViolation` of a refused confirmation | Add them to an exhaustive `match` |
| Confirming an already `active` peer without a SAS succeeds | Do not rely on that call failing |
| Minting a grant and changing routes refuse a peer revoked as a sibling, a trust anchor or by a revocation list, with `peer_revoked` | Expect the refusal; pair the device again if it should work |
| `CoreError::pair_error_code()`, the reason a refused client is told, is `unauthorized` for an expired or burned code | Do not tell these apart from a wrong code |
