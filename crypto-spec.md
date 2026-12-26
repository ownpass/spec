# OwnPass cryptography specification, version 1

Status: draft 2. This document is the contract between every OwnPass client (web app, browser extensions, Android
app) and must be implemented identically by all of them. The server never implements any of it, except for verifying
the authentication key (section 5.4).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Goals and non-goals

Goals:

- **Zero-knowledge.** The server stores only ciphertext and a verifier it cannot use to decrypt anything. A stolen
  database, backup or a malicious administrator does not reveal items.
- **Private metadata.** Item names, URLs, field values and which type each item uses are encrypted too. A server
  must not learn that a user has, for example, a bank account or a crypto exchange login. The one deliberate
  exception is the item type definitions, which are shared by every account on a server (7.7).
- **One format everywhere.** Every client can be written with primitives that exist in WebCrypto, the JDK and
  libsodium (section 3).
- **Cheap password changes.** Changing the password does not re-encrypt items.
- **Sharing without trust in the server.** An owner can share an item with other accounts (view or edit), and the
  server cannot read it, forge a share from someone, or silently add itself as a recipient (7.8).
- **Room to grow.** Attachments and algorithm changes must not need a data migration.

Non-goals for v1: attachments, re-sharing by recipients, shared vaults, hardware keys (WebAuthn PRF), a secret key as a second
factor in the KDF, and cryptographic rollback protection beyond what section 7.5 describes. See section 13.

## 2. Notation

- `||` is byte concatenation. All keys are 32 random bytes unless stated otherwise.
- `b64url` is base64url (RFC 4648 section 5) without padding.
- `UTF8(s)` is the UTF-8 encoding of a string. `NFKC(s)` is Unicode normalisation form NFKC.
- `random(n)` is `n` bytes from the platform CSPRNG (`crypto.getRandomValues`, `SecureRandom`, `random_bytes`). A
  client MUST NOT use any other source.
- IDs (account, item) are UUIDs in lowercase canonical text form. Clients create item IDs as UUIDv7.

## 3. Primitives

| Purpose | Primitive | Availability |
|---|---|---|
| Password hashing | Argon2id v1.3 (RFC 9106) | libsodium (web via WASM, Android via a libsodium binding, PHP `ext-sodium`) |
| Key derivation | HKDF-SHA256 (RFC 5869) | WebCrypto, JDK, PHP `hash_hkdf` |
| Encryption | AES-256-GCM, 96-bit nonce, 128-bit tag | WebCrypto, JDK, PHP `openssl` |
| Randomness | Platform CSPRNG | everywhere |

AES-GCM is used instead of XChaCha20-Poly1305 because it is native in WebCrypto and the JDK, which keeps the
extension and the Android app free of extra crypto code on the hot path. The nonce risk of a 96-bit random nonce is
handled by the key hierarchy in section 4 and the rules in 6.4.

Argon2id is the only primitive that comes from a library (libsodium). Clients MUST NOT implement any primitive
themselves.

## 4. Key hierarchy

```
master password
      |  Argon2id(salt, params)
      v
   rootKey (32)
      |-- HKDF "ownpass/v1/auth" --> authKey (32)   sent to the server as the login secret
      '-- HKDF "ownpass/v1/kek"  --> kek (32)       never leaves the device
                                        |
                                        |  wraps
                                        v
                                   vaultKey (32, random)   protectedVaultKey, stored on the server
                                        |
                                        |-- wraps accountSecretKey (X25519)   encryptedPrivateKey, server
                                        |       (its public half is the account's sharing identity, 7.8)
                                        |
                                        |  wraps (one per record the account owns)
                                        v
                                   itemKey (32, random)    stored as record.key, and wrapped once more
                                        |                       for each account the record is shared with
                                        |
                                        |  encrypts
                                        v
                                   record payload          stored as record.data

recoveryKey (32, random, shown once)
      |-- HKDF "ownpass/v1/recovery-auth" --> recoveryAuthKey   registered with the server
      '-- HKDF "ownpass/v1/recovery-kek"  --> recoveryKek        wraps a second copy of vaultKey
```

Why three levels:

- **`vaultKey` between the password and the records** means a password change only re-wraps one 32-byte key. It also
  allows rotating the `vaultKey` without touching any record data (section 9).
- **A random `itemKey` per record** means a single key never encrypts many messages, which keeps random nonces safe
  (6.4). It also lets a later version share one item by wrapping its `itemKey` for another account.
- **Splitting `authKey` and `kek`** means the secret the server sees cannot decrypt anything, and the other way
  around. HKDF with different `info` strings makes them independent.

## 5. Account

### 5.1 KDF configuration

Stored on the server, public, returned before login (5.3). The configuration is versioned: `kdf.version` names a
profile, and v1 means exactly the algorithm and encoding described here. A client MUST reject a `kdf.version` it does
not know, and MUST NOT negotiate downwards.

| Field | v1 default | Accepted range |
|---|---|---|
| `kdf.version` | 1 | exactly 1 |
| `kdf.algorithm` | `argon2id` | exactly `argon2id` (Argon2 version 0x13, 32 bytes of output) |
| `kdf.memoryKiB` | 65536 (64 MiB) | 19456 to 262144 (19 MiB to 256 MiB) |
| `kdf.iterations` | 3 | 2 to 10 |
| `kdf.parallelism` | 1 | exactly 1 |
| `kdf.salt` | `random(16)`, hex | exactly 16 bytes |

Parallelism is fixed at 1 and always written out in the configuration, so that no implementation relies on a library
default. WASM Argon2 is single threaded, and a different `p` produces different output; cost is raised with memory and
iterations instead. The default has the memory and iteration count of the second recommended option of RFC 9106
section 4 (memory-constrained environments), but with `p = 1` where the RFC uses 4. That trades some attacker cost
for portability, which is why the minimums in the table are not lowered and why the calibration task below exists.

**A client MUST validate every field against the table, before starting any derivation, and refuse to continue on
any violation.** The lower bounds stop a malicious server from downgrading the KDF to make offline guessing cheap. The
upper bounds stop it from returning absurdly expensive parameters to freeze or crash the device. Defaults must stay
below the memory a modest phone can allocate, because an account created on a desktop must still unlock on a phone.

Clients SHOULD raise the defaults over time. After a successful login with parameters that are accepted but weaker
than the current defaults, a client re-derives with the current defaults and performs a password change (5.5).

Calibration is an open task: before the defaults are final, benchmark them on a low-end phone and on a typical
extension service worker (WASM). The target is an unlock between roughly 0.5 and 1.5 seconds on a mid-range device from
about five years ago.

### 5.2 Registration

1. `password` is the master password the user typed. `normalized = UTF8(NFKC(password))`. No trimming, no case
   folding.
2. Pick `kdf.salt = random(16)` and the default configuration.
3. `rootKey = Argon2id(normalized, kdf.salt, memoryKiB, iterations, parallelism, outputLength = 32)`.
4. `authKey = HKDF(ikm = rootKey, salt = empty, info = UTF8("ownpass/v1/auth"), L = 32)`.
   `kek = HKDF(ikm = rootKey, salt = empty, info = UTF8("ownpass/v1/kek"), L = 32)`.
   An empty salt means HashLen zero bytes, as defined by RFC 5869 section 2.2.
5. `accountId` = a new UUIDv7, created by the client because the AAD of step 7 needs it. The server rejects an
   `accountId` that already exists.
6. `vaultKey = random(32)`.
7. `protectedVaultKey = Enc(kek, vaultKey, aad = "ownpass/v1/vault-key:" || accountId)`.
8. Generate the account key pair (7.8.1): `accountSecretKey = random(32)` as an X25519 secret key, `publicKey` its
   public key, and `encryptedPrivateKey = Enc(vaultKey, accountSecretKey, aad = "ownpass/v1/account-private-key:" ||
   accountId)`.
9. Generate the recovery key (5.6) and its two derived values.
10. Send to the server: `accountId`, `email`, `name`, `kdf` (with salt), `authKey` as `b64url`, `protectedVaultKey`,
    `publicKey`, `encryptedPrivateKey`, `recoveryAuthKey`, `recoveryProtectedVaultKey`.

The master password, `rootKey` and `kek` MUST NOT be sent or stored anywhere.

### 5.3 Login

1. `GET /v1/auth/prelogin?email=...` returns `kdf`. For an unknown email address the server returns the current default
   configuration with a deterministic fake salt, `HMAC-SHA256(serverSecret, "prelogin:" || email)` truncated to
   16 bytes. The response MUST have the same shape and the same headers for known and unknown users, MUST take
   comparable time (the fake salt is computed for both, and only then is the account looked up), and the endpoint
   MUST be rate limited per address. An account that was never upgraded can still show older parameters than the
   default; this small leak is accepted, and upgrading on login (5.1) narrows it over time.
2. The client validates `kdf` (5.1), derives `rootKey`, `authKey` and `kek` as in 5.2 and sends `authKey` to the
   login endpoint over TLS.
3. The server verifies it (5.4) and returns `protectedVaultKey` together with the session. The client unwraps
   `vaultKey` with `kek`. If the AEAD tag fails, the client reports a wrong password or a damaged account.

How the session itself is issued (OAuth 2.0 token, device activation, TOTP as a second login factor) belongs to the
API specification. It is independent of this document, except that `authKey` replaces the password everywhere a
password would be sent. Nothing in a login response may instruct a client to use another cryptographic format.

### 5.4 Server verifier and what the server can do

The server treats `authKey` as a high-entropy password. It never stores it: it stores
`password_hash(b64url(authKey), PASSWORD_ARGON2ID)` with its own parameters and verifies with `password_verify`, so
a database leak does not hand an attacker a working login credential and forces them to pay both Argon2id costs per
guess. It MUST use `password_verify` and nothing hand-written, MUST NOT log request bodies of the login endpoints, and
SHOULD rate limit per account and per address.

The remaining exposure is a **live** malicious or compromised server: it sees `authKey` while a user logs in and could
replay it to impersonate that user at the API layer (read ciphertext, delete or roll back records). It still cannot
decrypt anything, because `authKey` and `kek` are independent (section 4). Defences that do not depend on the
server's honesty are limited here, and the options are weighed in section 13 (OPAQUE). What reduces the damage in v1:
a new device must be activated (existing device flow), a second login factor (TOTP) is checked by the server,
access tokens are short lived, and every client that unlocks locally detects some tampering (7.5).

Section 12 lists in full what a server compromise allows.

### 5.5 Changing the password

1. The client is unlocked and holds `vaultKey` in memory.
2. It picks a **new** `kdf.salt` (and the current default configuration), derives a new `authKey` and `kek`, and
   computes `protectedVaultKey = Enc(newKek, vaultKey, ...)`.
3. It sends the old `authKey` (proof) and the new `kdf`, `authKey` and `protectedVaultKey` in one request. The server
   replaces all three atomically and invalidates all other sessions.

No record changes. A fresh salt on every change keeps old and new derivations independent.

### 5.6 Recovery key

Zero-knowledge means a forgotten password cannot be reset by an administrator: the data would be gone. The recovery
key is an independent way back, and the only one.

1. `recoveryKey = random(32)` (256 bits). The server never receives it.
2. `recoveryAuthKey = HKDF(recoveryKey, "ownpass/v1/recovery-auth")` and
   `recoveryKek = HKDF(recoveryKey, "ownpass/v1/recovery-kek")`.
3. `recoveryProtectedVaultKey = Enc(recoveryKek, vaultKey, aad = "ownpass/v1/recovery-vault-key:" || accountId)`.
4. The server stores `recoveryProtectedVaultKey` and a hash of `recoveryAuthKey` (as in 5.4).

**Display format.** The user sees `recoveryKey || SHA-256(recoveryKey)[0..2]` (34 bytes: the key and a 2 byte
checksum) as RFC 4648 base32 without padding, in groups of 4 characters separated by dashes, for example
`MBQW-EY3E-...-3DI`. Input is case insensitive and ignores dashes and spaces. A client MUST verify the checksum, and
that the trailing unused bits are zero, before using the key, so that a typo is caught immediately and locally. The
recovery key is shown once and offered as a printable page; the user must confirm they stored it.

**Recovery.** The user enters the recovery key and a new password. The client derives `recoveryAuthKey` (the server
accepts it as proof for one password reset), unwraps `vaultKey` with `recoveryKek`, then performs 5.5 with that proof
instead of the old `authKey`. This path does not involve the old password at all and has its own test (section 14).

**Regeneration.** A user can generate a new recovery key at any time while unlocked. The server replaces
`recoveryProtectedVaultKey` and the `recoveryAuthKey` hash, so the **previous recovery key stops working**, and the
interface says so. The interface also states plainly that losing both the password and the recovery key means
permanent loss of all data.

## 6. Encrypted strings (EncString)

### 6.1 Format

```
EncString = "1" "." b64url(nonce) "." b64url(ciphertext || tag)
```

`1` identifies the suite (AES-256-GCM, 12-byte nonce, 16-byte tag, as in section 3). A client MUST reject any other
value instead of guessing. A new suite gets a new number. `.` does not occur in the base64url alphabet, so splitting
on it is unambiguous. The suite number is also authenticated, because it is part of every AAD (6.3).

### 6.2 Operations

`Enc(key, plaintext, aad)`:

1. `nonce = random(12)`.
2. `(ciphertext, tag) = AES-256-GCM-Encrypt(key, nonce, plaintext, aad = UTF8(aad))`.
3. Return the EncString of `nonce` and `ciphertext || tag`.

`Dec(key, encString, aad)` splits the string, rejects an unknown suite, runs AES-256-GCM-Decrypt and MUST fail without
returning any partial plaintext when the tag does not verify.

### 6.3 Associated data

Every AAD has the form `ownpass/v<suite>/<purpose>:<accountId>` followed by `:<recordId>` for record keys and data.
The parts are: the format version (the suite number of the EncString, 6.1), the purpose of the ciphertext, the
account and the record. A ciphertext therefore cannot be moved between accounts, between records, between purposes
(a wrapped key presented as data) or between format versions.

| What | AAD (suite 1) |
|---|---|
| `protectedVaultKey` | `ownpass/v1/vault-key:{accountId}` |
| `recoveryProtectedVaultKey` | `ownpass/v1/recovery-vault-key:{accountId}` |
| `encryptedPrivateKey` | `ownpass/v1/account-private-key:{accountId}` |
| record `key` (owner) | `ownpass/v1/item-key:{accountId}:{recordId}` |
| share `key` (recipient) | `ownpass/v1/share-key:{ownerId}:{recipientId}:{recordId}` |
| record `data` | `ownpass/v1/item-data:{accountId}:{recordId}` |
| emergency grant `key` | `ownpass/v1/emergency-key:{ownerId}:{contactId}:{grantId}` |
| folder document (7.11) | `ownpass/v1/folders:{accountId}` |

For records, `accountId` in these strings is always the **owner's** id, also when a recipient reads or edits the
record. Only the `share key` also names the recipient.

AAD only prevents substitution. It cannot prevent the server from replaying an **older valid ciphertext of the same
record** (rollback). See 7.5.

### 6.4 Nonce uniqueness

GCM breaks badly if a nonce repeats under the same key. v1 guarantees uniqueness probabilistically and by
construction:

- Every nonce is `random(12)` from the platform CSPRNG. Nonces are never counters, never derived from content and
  never reused.
- No key encrypts many messages: `kek` and `recoveryKek` one per password change (or recovery key regeneration),
  `vaultKey` one message per record created, shared or re-wrapped, a `shareWrapKey` (7.8.2) one per share or
  revocation, and an `itemKey` one per edit of its record.
- With random 96-bit nonces the collision risk only becomes meaningful after about 2^32 messages under one key. An
  item edited a million times stays around 2^-57. The most used key (`vaultKey`) would need billions of writes.

A client MUST use a fresh random nonce for every encryption, and MUST generate a new `itemKey` when a share is revoked
(7.8.5) and when an owner asks to rotate it (section 9).

## 7. Records

### 7.1 Server record

Items are stored as **records**. For each record the server stores and returns:

| Field | Encrypted | Notes |
|---|---|---|
| `id` | no | UUIDv7, created by the client |
| `ownerId` | no | the account that owns the record, set by the server from the session |
| `key` | yes | for the owner `Enc(vaultKey, itemKey, aad item-key)`. A recipient gets a share key instead (7.8.3). |
| `data` | yes | `Enc(itemKey, padded payload, aad item-data)` |
| `revision` | no | integer set by the server, increases on every write |
| `createdAt`, `updatedAt` | no | set by the server |
| `deletedAt` | no | set when deleted (7.4) |

`key` and `data` are written together whenever `key` changes. Sharing adds one **share** per recipient to a record
(7.8): the recipient account, an access level and a wrapped copy of `itemKey`.

### 7.2 Payload

`payload` is a UTF-8 JSON object:

```json
{
  "v": 1,
  "type": "login",
  "name": "Example",
  "fields": { "username": "alice", "password": "hunter2", "url": "https://example.com" }
}
```

- `v` is the payload version. A client MUST NOT write a payload version it does not know and MUST preserve unknown
  top-level keys when it rewrites a record, so that an older client does not destroy data of a newer one.
- `type` is the id of an item type (7.7). It is inside the ciphertext, so the server never learns which type any
  item uses.
- `fields` maps field names of that type to strings. A field the type does not know is kept, not dropped.
- Further keys (tags, favourite flag) are added later as optional keys without a version bump. Folders are not stored
  in the payload, see 7.11.

**Padding.** The plaintext that is encrypted is the UTF-8 JSON followed by spaces (0x20) up to the next multiple of
256 bytes. Trailing whitespace is valid JSON, so a reader needs no special handling. This hides the exact size of a
record (a short login and a long login look the same) at an average cost of 128 bytes per record. Ciphertext size still
reveals the bucket.

The `itemKey` of a record is created with the record and stays the same across edits, because every holder of a share
must be able to keep reading it. Each edit uses a fresh random nonce (6.4). It changes only when a share is revoked
(7.8.5) or the owner rotates it (section 9).

### 7.3 Search, indexes and caches

The server cannot search. Clients sync all records and search locally, in memory. A client MUST NOT write a plaintext
search index or a plaintext copy of any record to disk. A persistent offline cache MAY exist, but only as the same
records the server holds (ciphertext), or as data encrypted under `vaultKey` with the AAD rules of 6.3. Search
indexes are rebuilt after every unlock.

### 7.4 Deleting and syncing

Only the owner deletes a record. A recipient who removes a shared record only deletes their own share (7.8.5). A delete
is a **tombstone**: the server sets `deletedAt`, clears `key` and `data` (the ciphertext is gone from the
database), and keeps the row so other devices learn about the delete. Clients sync with a `since` revision cursor and
apply tombstones.

The server purges tombstones after a retention period (default 90 days). A device that was offline for longer than
that cannot trust the cursor and does a full resync. Local edits that never reached the server are then kept as
conflict copies (7.6), never silently dropped. A client MUST NOT resurrect a record that arrives as a tombstone.

### 7.5 Rollback

A malicious server can return an older valid version of a record, or hide a delete, and the AEAD tag will verify. v1
does not stop this cryptographically. What it requires of clients:

- Keep, per device, the highest `revision` seen for every record id and the highest sync cursor.
- Warn the user (and refuse to overwrite local newer data) when the server returns a lower revision than seen before,
  a record that was seen before without a tombstone disappears, or the cursor goes backwards.

This catches tampering on devices that have synced before. It cannot protect a new device, and a server that is
consistent from the first sync defeats it. Full protection needs a signed, client-held version log (section 13).

### 7.6 Concurrent edits

Each write carries the `revision` the client based its edit on (`If-Match`). The server rejects a stale write with a
conflict response. The client then fetches the new version and, because records are encrypted blobs the server cannot
merge, resolves it on the client: when the decrypted contents differ it **keeps both**, saving its own version as a
new record named "(conflict)". Last-write-wins on a password is never acceptable.

### 7.7 Item types

Item type definitions (the `schemas.js` of the mockup: label, plural, subtitle field, and the fields with their
flags) are **not secret and are not encrypted**. They are managed by the server's administrators and shared by every
account on that server, as in the mockup. Built-in types ship inside the clients as defaults, and the server list adds
and overrides on top of them.

What this reveals: the server (and anyone who reads it) knows which item types, and which field names and labels,
exist on this server. Because `type` is inside each encrypted payload, it does **not** reveal which types a user has
items of, how many, or any value. This is accepted. A type definition MUST NOT contain anything about a particular
user's data.

Because the server controls the definitions, clients treat them as **untrusted input**. A malicious server could
otherwise use a type to trick a client into exposing a secret or doing something unexpected. A client MUST:

- validate each definition against a strict schema, ignore unknown flags, and drop the whole definition when it does
  not validate;
- render labels only as plain text (never as HTML);
- allow only the known field kinds and flags (`secret`, `password`, `otp`, `barcode`, `url`, `date`, `textarea`,
  `choices`, and so on);
- not let a server-supplied definition turn a built-in type's secret field into a visible one (a definition may add
  types and fields, but cannot override the `secret` flag of a built-in field to false);
- open a `url` field only with an `http` or `https` scheme.

### 7.8 Sharing

An owner can share a record with other accounts on the same server, with access `view` or `edit`, as in the mockup.
Only the owner can share, change or revoke a share, rotate the key and delete the record. A recipient cannot share it
onwards. Cryptographically, a share is the `itemKey` wrapped for the recipient.

#### 7.8.1 Account key pair

Every account has an X25519 key pair (RFC 7748), created at registration (5.2):

- `publicKey` (32 bytes, `b64url`) is stored on the server, readable by every account on it, and is the account's
  sharing identity.
- `accountSecretKey` (32 bytes) is stored only as `encryptedPrivateKey`, wrapped with `vaultKey`. It exists in
  memory only while unlocked, and is handled like `vaultKey` (section 8). It is restored by the recovery key like
  everything else, since that unwraps `vaultKey`.
- The **fingerprint** of a public key is `SHA-256(UTF8("ownpass/v1/fingerprint") || publicKey)`, the first 16 bytes in
  hex as eight groups of four digits separated by dashes (`b91c-2294-...`). People compare it out of band.

The account key pair is not rotated in v1 (section 13).

#### 7.8.2 Sharing a record

The owner holds `itemKey`. To share with a recipient (an active account on the server):

1. Fetch the recipient's `publicKey` and check it against the pin (7.8.6).
2. `shared = X25519(ownerSecretKey, recipientPublicKey)`. A client MUST refuse an all-zero result (a low-order point,
   RFC 7748 section 6.1).
3. `shareWrapKey = HKDF(ikm = shared, salt = empty, info = UTF8("ownpass/v1/share:" || ownerId || ":" ||
   recipientId || ":" || recordId || ":" || hex(ownerPublicKey) || ":" || hex(recipientPublicKey)), L = 32)`.
4. `share.key = Enc(shareWrapKey, itemKey, aad = "ownpass/v1/share-key:" || ownerId || ":" || recipientId || ":" ||
   recordId)`.
5. Send the share (`recipientId`, `access`, `key`) to the server.

The key agreement is static to static, so **only the owner or the recipient can compute `shared`**. A server cannot
create a share that appears to come from the owner, and a share is bound to the owner, the recipient and the record by
both the HKDF info and the AAD. The cost is no forward secrecy for this wrapping, which is acceptable because the
`itemKey` it protects is long lived anyway.

#### 7.8.3 Receiving

The server returns a shared record with the viewer's share `key`, the owner's `ownerId` and the owner's `publicKey`.
The recipient checks the owner's pin (7.8.6), computes `shared = X25519(recipientSecretKey, ownerPublicKey)`, derives
the same `shareWrapKey`, unwraps `itemKey`, and then decrypts `data` as for any record (6.3, with the **owner's** account
id in the AAD of `data`: it is the record's `ownerId`).

#### 7.8.4 Access levels

`view` and `edit` are enforced **by the server**: it refuses writes from a `view` recipient, and refuses any change of
the shares, the key rotation or a deletion from anyone but the owner. Cryptography does not enforce it, because anyone holding `itemKey` can produce valid
ciphertext. So a malicious server could let a `view` recipient edit, or edit with a recipient's help. It still cannot
read or change a record without a holder of `itemKey`. An edit by a recipient re-encrypts `data` under the same
`itemKey` with a fresh nonce (7.2) and leaves `key` as it is.

#### 7.8.5 Revoking and leaving

To revoke a recipient, the owner generates a **new `itemKey`**, re-encrypts `data`, wraps the new key for the owner
(`key`, under `vaultKey`) and for every remaining recipient (7.8.2), and uploads all of it in one atomic request with
the expected `revision`. The server deletes the revoked share in the same request. A recipient can leave on their own
by deleting their share; this changes nothing for others.

A revoked recipient may have kept a copy of the old data. That cannot be undone, and the interface says so. The new
`itemKey` only protects later edits.

#### 7.8.6 Trusting a public key

The server distributes public keys, so a malicious server could hand out its own key in place of someone's (a
man-in-the-middle). v1 defends with trust on first use, and gives people a way to be sure:

- A client keeps a **pin** per account id: the `publicKey` seen the first time, stored locally (not on the server).
- When the key for an account differs from its pin, the client MUST stop (no sharing to it, and no showing items
  from it) and show a clear warning with both fingerprints. It continues only when the user accepts the new key.
- The interface shows the fingerprint of every account in the sharing screen and lets the user mark it as verified
  after comparing it out of band (in person, or by phone).

What remains: before a pin exists, or when it was never verified, a server can substitute a key. It can then read what
is shared afterwards with that account, or show a recipient a forged item "from" the owner. It cannot read earlier
data. Section 12 lists this, and a signed key directory (section 13) would improve it.

### 7.9 Sharing groups

A group is a client side rule on top of per item sharing (7.8). The server only sees ordinary records and shares.

- A group is a record with the payload type `@group`. `name` is the group name and `fields.members` is a JSON string:
  `[{"id": <accountId>, "access": "view" | "edit"}]`. The record's owner manages the group, is a member without being
  listed, and can always edit. The owner shares the record with `view` access with every member. A client MUST NOT
  show a `@group` record as an item.
- An item's groups are chosen by its owner and stored in the payload key `sharing`, an EncString under
  `HKDF(accountSecretKey, "ownpass/v1/owner-meta")` with AAD `ownpass/v1/group-meta:<ownerId>:<recordId>`. It holds
  `{"groups": [<groupRecordId>], "auto": {<accountId>: {"direct": "view" | "edit" | null}}}`. `auto` lists the
  recipients whose share is managed by a group, with the access they had on their own before. Only the owner can read
  or write it. Others with `edit` access MUST keep the key as it is.
- Each client manages the shares of its own items only: every other member of an item's groups gets a share at the
  highest access of those groups and of their direct share. A recipient who is no longer wanted is revoked (7.8.5), or
  returns to their direct access. Membership changes therefore reach a member's items when that member's client next
  syncs.
- A client MUST NOT give its items to a person that the owner of someone else's group added without its user agreeing.
  Choosing a group for an item is agreement to everyone in it at that moment.
- A client MUST NOT revoke because a group could not be read for now (a changed owner key, or a failed decryption).

Limits: an `edit` recipient can delete the `sharing` key, which leaves the existing shares in place as direct shares.
They can also put back an older value of it.

### 7.10 Emergency access

An account owner names a **trusted contact**, another account on the same server. The contact can later ask for
access. The owner is told by email and can refuse. If the owner does not refuse within the **waiting period**, the
contact can read the records the owner owns, and nothing else: the access is read only, and it does not include records
that others shared with the owner. It is meant for death and incapacity.

#### 7.10.1 Granting

The contact receives the owner's `vaultKey`, wrapped so that only the contact can open it. It follows sharing (7.8.2)
with its own labels, so a wrapped key can never serve the other purpose. The owner, while unlocked:

1. Fetches the contact's `publicKey`. The owner MUST compare its fingerprint out of band and confirm that it matches.
   Trust on first use (7.8.6) is not enough here, because this key opens everything.
2. Generates the grant id (a UUID) and computes `shared = X25519(ownerSecretKey, contactPublicKey)`, refusing an
   all-zero result.
3. `wrapKey = HKDF(ikm = shared, salt = empty, info = UTF8("ownpass/v1/emergency:" || ownerId || ":" || contactId ||
   ":" || grantId || ":" || hex(ownerPublicKey) || ":" || hex(contactPublicKey)), L = 32)`.
4. `grant.key = Enc(wrapKey, vaultKey, aad = "ownpass/v1/emergency-key:" || ownerId || ":" || contactId || ":" ||
   grantId)`.
5. Chooses the waiting period, a whole number of days from 1 to 90 (a client suggests 14), and sends the grant with
   the password proof.

An account has at most 5 contacts, and each acts alone.

#### 7.10.2 Reading

After the release, the server returns `grant.key`, the owner's `publicKey` and the owner's records. The contact checks
the owner's pin (7.8.6), derives the same `wrapKey`, unwraps `vaultKey`, unwraps each record's `itemKey` and decrypts
`data` with the **owner's** account id in the AAD. The client MUST keep the owner's `vaultKey` and the decrypted records
in memory only, and drop them on lock. It MUST NOT offer to change them.

The contact gets neither `encryptedPrivateKey`, so cannot act as the owner in sharing, nor `authKey`, so cannot sign in
as the owner.

#### 7.10.3 Waiting period

The waiting period is **enforced by the server**, not by cryptography. A grant is `ready`, `requested` or `released`;
released means requested, with the waiting period over by the server's clock. The owner can refuse a request and can
remove a grant at any time. Removing it after a release stops the server from serving the data, but cannot take back
what was read: the client advises a full rotation (section 9) and changing the passwords themselves.

A server MUST NOT start a waiting period when it cannot hand the email to the owner to its mail server. It reminds the
owner halfway through and one day before the release.

A deactivated owner's contacts keep their grants and can still request access, so that closing the account of someone
who died does not destroy what was meant for that case. The cost: a deactivated person who is alive cannot sign in to
refuse. A deactivated contact can do nothing.

A server can turn emergency access off (`EMERGENCY_ACCESS`, on by default). Grants are then kept, but cannot be
created, requested or read. Removing them still works.

#### 7.10.4 Effect on other operations

Changing the password (5.5) and recovery (5.6) leave `vaultKey` as it is, so grants stay valid. A vault key rotation
(section 9) MUST wrap every grant again in the same request. Before it does, the client MUST check each contact's
`publicKey` as the server offers it now: the existing `grant.key` must open with the `wrapKey` made from that key, and
give the old `vaultKey`. Only the key the owner verified when granting passes this, so it works on a device that has
no pin for the contact. When it fails, the client MUST NOT rotate until the owner removes that grant.

A client SHOULD tell the owner that what is needed within days, such as funeral wishes, belongs in a sharing group
(7.9): the waiting period may end too late for that. The contact SHOULD keep an encrypted backup (section 10), since
the server may not outlive its owner.

### 7.11 Folders

Folders are how one account arranges the records it can see. They are not part of a record, so a person can file a
record that others shared with them, also with `view` access, and nobody else learns where they keep it.

An account has at most one **folder document**:

```json
{
  "v": 1,
  "folders": [{ "id": "<uuid>", "name": "Work", "parent": null }, { "id": "<uuid>", "name": "Servers", "parent": "<uuid>" }],
  "items": { "<recordId>": "<folderId>" }
}
```

- A folder with `parent` null is at the top. A record that is not in `items` is in no folder (the root).
- It is stored as `Enc(folderKey, padded document, aad = "ownpass/v1/folders:" || accountId)`, padded as in 7.2, with
  `folderKey = HKDF(accountSecretKey, "ownpass/v1/folders")`. The key comes from the account key and not from
  `vaultKey`, so a vault key rotation (section 9) leaves the document as it is.
- The server numbers the document with a `revision`. A write names the revision it is based on. When the server refuses
  it, the client reads the document again and makes its change once more on top of it, so no change of another device
  is lost.
- A client MUST preserve unknown keys, of the document and of a folder. It MUST cope with a `parent` that does not
  exist or leads in a circle (show the folder at the top) and with a placement in a folder that does not exist (show the
  record in the root).
- Deleting a folder moves its folders and records to its parent. It never deletes a record.
- Folders are not covered by emergency access (7.10): the contact gets the records without them.
- Rollback: the server can return an older document (7.5). A client MUST ignore a revision lower than one it saw while
  unlocked.

## 8. Client key handling

- `accountSecretKey` (7.8.1) is held like `vaultKey`: in memory only, imported as a non-extractable `CryptoKey` where
  the platform allows, and discarded on lock.
- The web app and extensions keep `vaultKey` only in memory. They SHOULD import it as a non-extractable WebCrypto
  `CryptoKey` after unwrapping, and import every `itemKey` the same way for as short a time as possible.
- Extensions keep an unlocked vault in the background context only. They MUST NOT write `vaultKey`, `kek`,
  `rootKey` or the password to `storage.local`, `localStorage` or IndexedDB. Where the browser offers
  `storage.session`, holding the unlocked state there is acceptable; it is cleared when the browser closes.
- The Android app MAY store a copy of `vaultKey`, wrapped by a key in the Android Keystore that requires biometric
  authentication, to allow biometric unlock. This key never leaves the Keystore and the wrapped copy never goes to the
  server. When the person turns it on, the key MAY accept the screen lock of the phone (pattern, PIN or password) as
  well. That MUST be off by default, and the app MUST say that anyone who knows the screen lock can open the vault.
- The command line client keeps an unlocked vault only in a background process, reachable through a socket that only
  its user can open. It MUST NOT write `vaultKey`, `kek`, `rootKey`, the password or a session token to disk.
- The clipboard SHOULD be cleared 30 seconds after a secret was copied.
- A client MUST drop references to, and where the platform allows zero, the buffers that held the password,
  `rootKey`, `kek` and `authKey` as soon as they are no longer needed. Decrypted records exist only while unlocked.
  JavaScript cannot guarantee zeroing, so this is best effort there, and it is why keys are imported as
  non-extractable.

### 8.1 How long a vault stays unlocked

Unlocked is distinct from signed in: the server session may outlive the unlocked vault. After an auto-lock the client
discards all key material and asks for the password (or the biometric or screen lock on Android).

| Client | Default auto-lock | Also locks when |
|---|---|---|
| Web app | 15 minutes without interaction | tab closed, explicit lock or sign out |
| Browser extension | 15 minutes without interaction | browser closes, explicit lock |
| Android app | 1 minute in the background | screen off, explicit lock |
| Command line client | 15 minutes without a command | log out of the operating system, explicit lock or log out |

Users can shorten these. "Never" is not offered in v1. A client MUST lock immediately on sign out and when the
password is changed on another device (the session is invalidated, 5.5).

## 9. Key rotation

Rotating the `vaultKey` (after a suspected leak of a `vaultKey` or a device, or on request):

1. The unlocked client generates `vaultKey'`.
2. For every record it **owns** it unwraps `itemKey` with the old `vaultKey` and wraps it again with `vaultKey'`
   (`key` field only; `data` is untouched). It does the same for `encryptedPrivateKey`. Shares the account has
   received are wrapped with its key pair, not with `vaultKey`, and do not change.
3. It builds `protectedVaultKey'` (under `kek`) and `recoveryProtectedVaultKey'` (under `recoveryKek`), and wraps
   `vaultKey'` again for every emergency access grant (7.10.4).
4. It uploads everything in **one atomic request** that carries the expected `revision` of every record. If any
   record changed in the meantime the server rejects the whole request and the client repeats steps 2 to 4.
5. The server invalidates all other sessions.

If an attacker may have copied `itemKey`s or decrypted data, rotating `vaultKey` is not enough, because the old
`itemKey`s still decrypt the old ciphertext. A **full rotation** additionally generates a new `itemKey` for every
record and re-encrypts `data`. For a shared record the new `itemKey` is also wrapped for every recipient (7.8.5). It is
the same upload, only larger.

Rotating the master password (5.5) and the recovery key (5.6) are separate and cheap.

## 10. Backups and restore

Users must be able to restore without the server, and without trusting it.

- **Encrypted backup.** A JSON document holding the account's `accountId`, `kdf`, `protectedVaultKey`,
  `recoveryProtectedVaultKey` and every record exactly as the server stores it (ciphertext). It contains no
  plaintext. Anyone who has the file still needs the password or the recovery key, and it can be restored by any v1
  client, and decrypted by a standalone tool, without the original server. Because the AAD includes `accountId`, the
  backup keeps the original one. It also holds `publicKey` and `encryptedPrivateKey`, and the records shared with the
  account together with their share keys.
- **Restoring into the same account id** (a server restore) works directly.
- **Restoring into a new account** goes through the import path: the client decrypts every record with the backup's
  keys and re-encrypts it for the new account (new `itemKey`s, the new `accountId` in the AAD). Records that other
  accounts shared with the old account become copies owned by the new one, and are no longer shared by their
  original owner.
- **Server-side database backups** are ciphertext as well, and are equivalent to the encrypted backup.
- A plaintext export (CSV or JSON) is a separate feature that is clearly warned about and never written
  automatically.

## 11. Client integrity

Client-side encryption is only as trustworthy as the client. A server (or anyone who can change what it serves) that
replaces the JavaScript bundle with a modified one can capture the password, the derived keys and the decrypted
vault, without breaking any cryptography. CSP and SRI do not help against a server that can replace the page itself.
This cannot be fully solved for a web app; v1 reduces and documents it.

- **The extensions and the Android app are the trusted clients.** They ship their code through a store or a signed
  package, not from the OwnPass server. The web app is a convenience client with a lower trust level, and the
  documentation says so.
- **The frontend is a separate artefact from the API.** It has its own image and release, is published independently,
  and a self-hosting user can build, pin and serve it from a different host than the API.
- **Traceable releases.** Release files (command line client, browser extensions, GNOME extension, APK) and the
  server and web app images carry a signed build provenance attestation from GitHub Actions, which anyone can check with
  `gh attestation verify`. Downloadable files also come with a SHA-256 checksum. An attestation shows which commit and
  workflow produced a file, not that the code is safe.
- **A strict CSP** on the web app as it is shipped: `default-src 'none'` with only what is needed, no inline script and
  no `eval` (`'wasm-unsafe-eval'` for libsodium, and inline style attributes are allowed), `frame-ancestors 'none'`, no
  third-party scripts. A server that serves the app in another way has to send these headers itself.
- **Locked dependencies**, with integrity hashes in a lockfile.
- **Not there yet:** reproducible builds have not been verified, the web app shows its version but not a hash of what is
  running, and dependencies have not been audited.
- A dedicated desktop client is a possible later addition.

## 12. Threat model

What the server (or an attacker with its database, backups or logs) learns:

- email addresses and names, KDF configuration and salts, account creation time, device information and IP addresses;
- the number of records, their ids, timestamps, revisions, the size bucket of `key` and `data`, and the sync access
  pattern;
- whether an account uses folders, and the size bucket and revision of its folder document (7.11), not the folders;
- the **sharing graph**: which account shares which record with which account, and the access level. Public keys and
  their fingerprints.

What it knows by design: the item type definitions of the server (7.7), which it controls.

What it cannot learn: record contents, names, URLs, which item type any record uses, field values, the master
password, `kek`, `vaultKey` or any `itemKey`.

**Exception: website icons.** When a server offers icons (on by default; `ICONS=off` turns it off for the server, and `websiteIcons` for an account,
which a malicious server can ignore or switch back on), clients send it the
domain of each login's website, so it learns which sites are in a vault. It does not store them per account, but a
malicious server can.

What a compromise of the server allows:

| Capability | Database or backup leak | Live malicious server |
|---|---|---|
| Read vault contents | No | No |
| Offline guess the password | Yes, at the cost of two Argon2id runs per guess, against a ciphertext oracle | Same |
| Obtain a usable `authKey` | No (only a hash is stored) | Yes, for every user who logs in while it is compromised |
| Impersonate a user at the API | No | Yes, subject to device activation and the second factor |
| Delete, hide or roll back records | No | Yes. Detected on devices that synced before (7.5), not prevented |
| Read a shared item | No | Only after substituting a public key before the sender has a pin for it (7.8.6) |
| Forge a share or an item "from" someone | No | Only to a recipient who has not pinned or verified the sender's key (7.8.6) |
| Let a `view` recipient edit | No | Yes, access levels are server enforced (7.8.4) |
| See who shares with whom, and who trusts whom for emergency access | Yes | Yes |
| Release emergency access early, or ignore a refusal | No | Yes, but only the contact can decrypt (7.10) |
| Read the vault through emergency access without waiting | No | Only together with the contact |
| Serve a modified web client | No | Yes, defeats everything. See section 11 |
| Learn the recovery key | No (only `recoveryAuthKey`'s hash) | No |

Attacks and what stops them:

| Attack | Mitigation |
|---|---|
| Offline guessing after a leak | Argon2id with 64 MiB on the client, then another on the server. A strong password remains the main defence. |
| Server serves a weak or absurdly expensive KDF | Client validates a range, with minimums and maximums, before deriving (5.1) |
| Server swaps ciphertext between records, accounts or purposes | AAD binds account, record, purpose and format version (6.3) |
| Account enumeration through `prelogin` | Deterministic fake configuration, same shape and timing (5.3) |
| Server supplies a malicious item type definition | Clients validate it strictly and cannot be made to show a built-in secret field in the clear (7.7) |
| Rollback or hidden deletes | Partial detection only (7.5) |
| Modified JavaScript from the server | Trusted clients, traceable releases, separate frontend (11). Not solved for the web app. |
| Malware or XSS on an unlocked device | Out of scope. Auto-lock (8.1) and non-extractable keys narrow the window. |
| Stolen contact account requests emergency access | The owner is told by email and can refuse within the waiting period (7.10) |
| Server restored from an old backup | Not prevented: a removed grant can return, and an old request can count as released |
| Lost master password and recovery key | Data is unrecoverable by design. |

## 13. Deferred and open

These are deliberately not in v1, and none of them needs a format change when added:

- **Account key rotation and a signed key directory.** v1 pins keys on first use (7.8.6). A transparency log or a
  directory of signed keys would remove the first-use weakness and allow rotating the account key pair.
- **Shared vaults.** Groups (7.9) share record by record. A group key, joint ownership, and sharing by recipients are
  later additions.
- **Attachments.** Each attachment gets its own random key, wrapped by the owning record's `itemKey`, in a chunked
  streaming format. The file name, size class and MIME type live inside the encrypted record, never as server
  metadata, and the attachment ciphertext is padded like records.
- **Secret key.** An extra high-entropy value kept on the user's devices and mixed into the KDF, so a leaked server
  database alone can never be attacked offline. Needs a device-transfer flow.
- **OPAQUE.** An augmented PAKE (RFC 9807) would keep even `authKey` away from a live malicious server, so a captured
  login could not be replayed. It is the right answer to the impersonation row in section 12. It is deferred only
  because mature PHP and Kotlin implementations are not available to depend on today. It would replace the
  `authKey` login, not the key hierarchy, so the change stays small. This is the first item to revisit.
- **Rollback protection.** A signed per-account revision log or hash chain, held by clients and verified on every
  sync, which also protects new devices after they link to an existing one.
- **Calibration** of the Argon2id defaults on low-end phones (5.1).

## 14. Test vectors and verification

`test-vectors/crypto-v1.json` holds a complete worked example: input (password, salt, configuration, fixed keys
and nonces) and the expected `rootKey`, `authKey`, `kek`, the recovery keys, the displayed recovery key text, the
four EncStrings, the padded size and the sharing example: the account key pair, its
fingerprint, `encryptedPrivateKey`, the shared secret with a recipient, the `shareWrapKey` and the share `key`. Every implementation MUST reproduce `output`
exactly from `input`, and MUST decrypt every EncString.

- `generate.mjs` produces the file (Node, native crypto). Do not edit the JSON by hand.
- `verify.mjs` checks it with WebCrypto, the API the web app and extensions use. It decodes the recovery key from its
  text with an independent decoder, and unwraps the vault key through that **recovery path alone** (no password). Its
  negative tests cover a ciphertext under another record id, another account and another purpose, a
  `protectedVaultKey` under another account, a mistyped recovery key, a share under another recipient or record, and a
  low-order (all-zero) public key, which must be refused. The recipient side of the sharing example runs on WebCrypto
  X25519, independent of the generator.
- The vectors were also reproduced in PHP 8 with `sodium_crypto_pwhash`, `hash_hkdf`, `openssl_decrypt` and
  `json_decode` (including the padded payload), plus `sodium_crypto_scalarmult` for the key agreement of the sharing
  example, which is the stack of the API server.

The Android and PHP implementations get a test that loads the same JSON file from `test-vectors/`. Client
parameter validation (5.1) has its own unit tests: every field just below and just above its range, and a missing
field, must be refused before any derivation runs. A spec change means a new vector file (`crypto-v2.json`), never an
edit of the old one.
