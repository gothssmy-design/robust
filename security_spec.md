# RoGuard Firestore Security Specification

## 1. Data Invariants

1. **User Profile Isolation (`/users/{userId}`)**:
   - Users can only read and write their own profile document (`userId == request.auth.uid`) with verified email (`request.auth.token.email_verified == true`).
   - `uid` and `createdAt` are immutable after creation.
   - Public listing of `/users` is strictly denied (`allow list: if false`).
2. **Scanned Assets (`/scanned_assets/{scanId}`)**:
   - Contains zero PII (only technical scan verdicts, scores, asset/file metadata, and public summary).
   - `list` and `get` are permitted only when `resource.data.isPublic == true` or `resource.data.ownerUid == request.auth.uid`.
   - `create` and `update` require verified auth, `ownerUid == request.auth.uid`, valid enum values (`riskLevel` in `['Safe', 'Suspicious', 'Malicious']`, `sourceType` in `['file', 'asset']`), bounded `trustScore` (`0 <= trustScore <= 100`), server timestamp (`lastScannedAt == request.time`), and strict key allowlists (`hasAll` + `hasOnly`).
3. **Asset Watchers (`/asset_watchers/{watcherId}`)**:
   - Contains sensitive notification targets (`discordWebhookUrl`, `alertEmail`).
   - Strictly isolated to `resource.data.ownerUid == request.auth.uid` for both `get` and `list` (never publicly readable).
   - `create` requires `ownerUid == request.auth.uid`, `createdAt == request.time`, numeric `assetId`, and valid channel-specific payload (`discord` requires HTTPS Discord webhook URL; `email` requires email string).

## 2. The "Dirty Dozen" Adversarial Payloads

1. **Identity Spoofing on Scan**: Creating `/scanned_assets/scan_1` with `ownerUid: "victim_uid"` while signed in as `"attacker_uid"` -> `PERMISSION_DENIED`.
2. **Identity Spoofing on Watcher**: Creating `/asset_watchers/w_1` with `ownerUid: "victim_uid"` -> `PERMISSION_DENIED`.
3. **PII Leak via Watcher List**: Unauthenticated or non-owner `list` query on `/asset_watchers` without `where('ownerUid', '==', uid)` -> `PERMISSION_DENIED`.
4. **PII Leak via User Profile Get**: Reading `/users/other_uid` as `"attacker_uid"` -> `PERMISSION_DENIED`.
5. **Shadow Update / Ghost Field**: Updating `/scanned_assets/scan_1` with an extra field `{ isAdmin: true }` -> `PERMISSION_DENIED` (`hasOnly` blocks unknown fields).
6. **Value Poisoning**: Creating `/scanned_assets/scan_1` with `trustScore: 9999` or `summary` > 2000 chars -> `PERMISSION_DENIED`.
7. **ID Poisoning**: Creating `/scanned_assets/../../etc/passwd` or a 500-char document ID -> `PERMISSION_DENIED` (`isValidId` rejects non-alphanumeric/oversized IDs).
8. **Timestamp Forgery**: Creating `/asset_watchers/w_1` with backdated `createdAt` instead of `request.time` -> `PERMISSION_DENIED`.
9. **Unverified Email Write**: Writing to `/scanned_assets` or `/asset_watchers` with `email_verified: false` -> `PERMISSION_DENIED`.
10. **Immutable Field Mutation**: Updating `ownerUid` or `assetId` on an existing `/asset_watchers/w_1` -> `PERMISSION_DENIED`.
11. **Invalid Channel / SSRF Webhook**: Creating `/asset_watchers/w_1` with `channel: "discord"` and `discordWebhookUrl: "http://169.254.169.254/latest/meta-data"` -> `PERMISSION_DENIED`.
12. **Private Scan Scraping**: Querying `/scanned_assets` where `isPublic == false` owned by another user -> `PERMISSION_DENIED`.
