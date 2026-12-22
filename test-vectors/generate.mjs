// Generates crypto-v1.json, the test vectors for crypto-spec.md.
// Usage: node generate.mjs > crypto-v1.json
// Every random value of the spec (salt, keys, nonces) is fixed here so the output is reproducible.
import { argon2Sync, createCipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, hkdfSync } from 'node:crypto';

const hex = (b) => Buffer.from(b).toString('hex');
const seq = (start, length) => Buffer.from(Array.from({ length }, (_, i) => (start + i) & 0xff));
const b64url = (b) => Buffer.from(b).toString('base64url');

function hkdf(ikm, info) {
    // RFC 5869, HKDF-SHA256, empty salt (treated as HashLen zero bytes), 32 bytes of output.
    return Buffer.from(hkdfSync('sha256', ikm, Buffer.alloc(0), Buffer.from(info), 32));
}

function encString(key, plaintext, aad, nonce) {
    const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    cipher.setAAD(Buffer.from(aad));
    const body = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);

    return `1.${b64url(nonce)}.${b64url(body)}`;
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// RFC 4648 base32 without padding, then groups of four joined with dashes.
function base32Groups(bytes) {
    let bits = '';
    for (const byte of bytes) bits += byte.toString(2).padStart(8, '0');
    let text = '';
    for (let i = 0; i < bits.length; i += 5) text += BASE32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];

    return text.match(/.{1,4}/g).join('-');
}

// The recovery key as shown to the user: the 32 key bytes plus the first two bytes of their SHA-256.
function recoveryKeyText(key) {
    const checksum = createHash('sha256').update(key).digest().subarray(0, 2);

    return base32Groups(Buffer.concat([key, checksum]));
}

// Payload padding: trailing spaces up to the next multiple of 256 bytes (JSON ignores trailing whitespace).
function pad(json) {
    const bytes = Buffer.from(json, 'utf8');

    return Buffer.concat([bytes, Buffer.alloc(Math.ceil(bytes.length / 256) * 256 - bytes.length, 0x20)]);
}

// X25519 (RFC 7748) from raw 32-byte keys, through the standard PKCS#8 and JWK wrappers.
const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const x25519Private = (secret) => createPrivateKey({ key: Buffer.concat([PKCS8_X25519, secret]), format: 'der', type: 'pkcs8' });
const x25519PublicOf = (secret) => Buffer.from(createPublicKey(x25519Private(secret)).export({ format: 'jwk' }).x, 'base64url');
const x25519Shared = (secret, publicKey) => diffieHellman({
    privateKey: x25519Private(secret),
    publicKey: createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: b64url(publicKey) }, format: 'jwk' }),
});

// A public key as shown to people, to compare out of band: 128 bits of SHA-256 in eight groups of four hex digits.
function fingerprint(publicKey) {
    const digest = createHash('sha256').update(Buffer.concat([Buffer.from('ownpass/v1/fingerprint'), publicKey])).digest('hex');

    return digest.slice(0, 32).match(/.{4}/g).join('-');
}

const input = {
    password: 'correct horse battery staple',
    kdf: { version: 1, algorithm: 'argon2id', memoryKiB: 65536, iterations: 3, parallelism: 1, salt: hex(seq(0x00, 16)) },
    accountId: '0193a7c0-0000-7000-8000-000000000001',
    itemId: '0193a7c0-0000-7000-8000-000000000002',
    vaultKey: hex(seq(0x20, 32)),
    accountSecretKey: hex(seq(0x80, 32)),
    recipient: { accountId: '0193a7c0-0000-7000-8000-000000000003', secretKey: hex(seq(0x90, 32)) },
    itemKey: hex(seq(0x40, 32)),
    grantId: '0193a7c0-0000-7000-8000-000000000004',
    recoveryKey: hex(seq(0x60, 32)),
    nonces: {
        protectedVaultKey: hex(seq(0xa0, 12)),
        recoveryProtectedVaultKey: hex(seq(0xb0, 12)),
        itemKey: hex(seq(0xc0, 12)),
        itemData: hex(seq(0xd0, 12)),
        accountPrivateKey: hex(seq(0xe0, 12)),
        shareKey: hex(seq(0xf0, 12)),
        emergencyKey: hex(seq(0x10, 12)),
    },
    payload: '{"v":1,"type":"login","name":"Example","fields":{"username":"alice","password":"hunter2","url":"https://example.com"}}',
};

const rootKey = Buffer.from(argon2Sync('argon2id', {
    message: Buffer.from(input.password.normalize('NFKC'), 'utf8'),
    nonce: Buffer.from(input.kdf.salt, 'hex'),
    memory: input.kdf.memoryKiB,
    passes: input.kdf.iterations,
    parallelism: input.kdf.parallelism,
    tagLength: 32,
}));

const authKey = hkdf(rootKey, 'ownpass/v1/auth');
const kek = hkdf(rootKey, 'ownpass/v1/kek');
const recoveryKey = Buffer.from(input.recoveryKey, 'hex');
const recoveryAuthKey = hkdf(recoveryKey, 'ownpass/v1/recovery-auth');
const recoveryKek = hkdf(recoveryKey, 'ownpass/v1/recovery-kek');
const vaultKey = Buffer.from(input.vaultKey, 'hex');
const itemKey = Buffer.from(input.itemKey, 'hex');
const nonce = (name) => Buffer.from(input.nonces[name], 'hex');

const accountSecret = Buffer.from(input.accountSecretKey, 'hex');
const recipientSecret = Buffer.from(input.recipient.secretKey, 'hex');
const accountPublic = x25519PublicOf(accountSecret);
const recipientPublic = x25519PublicOf(recipientSecret);
const sharedSecret = x25519Shared(accountSecret, recipientPublic);
// Static-static key agreement: only the sender or the recipient can derive it, so a share is authentic.
const shareInfo = `ownpass/v1/share:${input.accountId}:${input.recipient.accountId}:${input.itemId}:${hex(accountPublic)}:${hex(recipientPublic)}`;
const shareWrapKey = hkdf(sharedSecret, shareInfo);

// Emergency access wraps the vault key like a share, under its own labels. The recipient is the trusted contact.
const emergencyInfo = `ownpass/v1/emergency:${input.accountId}:${input.recipient.accountId}:${input.grantId}:${hex(accountPublic)}:${hex(recipientPublic)}`;
const emergencyWrapKey = hkdf(sharedSecret, emergencyInfo);

const output = {
    rootKey: hex(rootKey),
    authKey: hex(authKey),
    kek: hex(kek),
    recoveryAuthKey: hex(recoveryAuthKey),
    recoveryKek: hex(recoveryKek),
    protectedVaultKey: encString(kek, vaultKey, `ownpass/v1/vault-key:${input.accountId}`, nonce('protectedVaultKey')),
    recoveryProtectedVaultKey: encString(recoveryKek, vaultKey, `ownpass/v1/recovery-vault-key:${input.accountId}`, nonce('recoveryProtectedVaultKey')),
    itemKey: encString(vaultKey, itemKey, `ownpass/v1/item-key:${input.accountId}:${input.itemId}`, nonce('itemKey')),
    itemData: encString(itemKey, pad(input.payload), `ownpass/v1/item-data:${input.accountId}:${input.itemId}`, nonce('itemData')),
    accountPublicKey: b64url(accountPublic),
    accountFingerprint: fingerprint(accountPublic),
    encryptedPrivateKey: encString(vaultKey, accountSecret, `ownpass/v1/account-private-key:${input.accountId}`, nonce('accountPrivateKey')),
    recipientPublicKey: b64url(recipientPublic),
    sharedSecret: hex(sharedSecret),
    shareWrapKey: hex(shareWrapKey),
    shareKey: encString(shareWrapKey, itemKey, `ownpass/v1/share-key:${input.accountId}:${input.recipient.accountId}:${input.itemId}`, nonce('shareKey')),
    emergencyWrapKey: hex(emergencyWrapKey),
    emergencyKey: encString(emergencyWrapKey, vaultKey, `ownpass/v1/emergency-key:${input.accountId}:${input.recipient.accountId}:${input.grantId}`, nonce('emergencyKey')),
    paddedPayloadBytes: pad(input.payload).length,
    recoveryKeyText: recoveryKeyText(recoveryKey),
};

console.log(JSON.stringify({
    description: 'OwnPass crypto spec v1 test vectors. Generated by generate.mjs, do not edit by hand.',
    input,
    output,
}, null, 2));
