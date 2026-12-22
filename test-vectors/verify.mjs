// Verifies crypto-v1.json with WebCrypto (the API browsers and the extension use), not node:crypto.
// Usage: node verify.mjs
import { argon2Sync } from 'node:crypto';
import { readFileSync } from 'node:fs';

const { subtle } = globalThis.crypto;
const vectors = JSON.parse(readFileSync(new URL('./crypto-v1.json', import.meta.url)));
const { input, output } = vectors;
const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const enc = new TextEncoder();
let failures = 0;

function check(name, actual, expected) {
    const ok = actual === expected;
    if (!ok) failures++;
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}`);
    if (!ok) console.log(`     expected ${expected}\n     actual   ${actual}`);
}

async function hkdf(ikm, info) {
    const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(info) }, key, 256);

    return new Uint8Array(bits);
}

async function decryptEncString(keyBytes, encString, aad) {
    const [version, nonce, body] = encString.split('.');
    if (version !== '1') throw new Error('unsupported suite');
    const key = await subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
    const plain = await subtle.decrypt(
        { name: 'AES-GCM', iv: Buffer.from(nonce, 'base64url'), additionalData: enc.encode(aad), tagLength: 128 },
        key,
        Buffer.from(body, 'base64url'),
    );

    return new Uint8Array(plain);
}

async function rejects(fn) {
    try {
        await fn();
    } catch {
        return true;
    }

    return false;
}

// Written separately from the generator on purpose: lookup table decoder, checks the checksum.
async function decodeRecoveryKey(text) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const ch of text.replaceAll('-', '')) {
        const value = alphabet.indexOf(ch);
        if (value < 0) throw new Error('bad character');
        bits += value.toString(2).padStart(5, '0');
    }
    const bytes = Uint8Array.from(bits.slice(0, 34 * 8).match(/.{8}/g).map((b) => parseInt(b, 2)));
    if (/1/.test(bits.slice(34 * 8))) throw new Error('non-zero trailing bits');
    const key = bytes.slice(0, 32);
    const digest = new Uint8Array(await subtle.digest('SHA-256', key));
    if (digest[0] !== bytes[32] || digest[1] !== bytes[33]) throw new Error('checksum mismatch');

    return key;
}

const rootKey = new Uint8Array(argon2Sync('argon2id', {
    message: Buffer.from(input.password.normalize('NFKC'), 'utf8'),
    nonce: fromHex(input.kdf.salt),
    memory: input.kdf.memoryKiB,
    passes: input.kdf.iterations,
    parallelism: input.kdf.parallelism,
    tagLength: 32,
}));
check('rootKey', toHex(rootKey), output.rootKey);

const authKey = await hkdf(rootKey, 'ownpass/v1/auth');
const kek = await hkdf(rootKey, 'ownpass/v1/kek');
check('authKey', toHex(authKey), output.authKey);
check('kek', toHex(kek), output.kek);

const recoveryKey = fromHex(input.recoveryKey);
const recoveryKek = await hkdf(recoveryKey, 'ownpass/v1/recovery-kek');
check('recoveryAuthKey', toHex(await hkdf(recoveryKey, 'ownpass/v1/recovery-auth')), output.recoveryAuthKey);
check('recoveryKek', toHex(recoveryKek), output.recoveryKek);

// The recovery path is tested on its own: it starts from the text the user types, not from the password.
const typedKey = await decodeRecoveryKey(output.recoveryKeyText.toLowerCase().toUpperCase());
check('recoveryKeyText decodes to the recovery key', toHex(typedKey), input.recoveryKey);
const typedKek = await hkdf(typedKey, 'ownpass/v1/recovery-kek');

const vaultKey = await decryptEncString(kek, output.protectedVaultKey, `ownpass/v1/vault-key:${input.accountId}`);
check('protectedVaultKey decrypts to the vault key', toHex(vaultKey), input.vaultKey);

const viaRecovery = await decryptEncString(typedKek, output.recoveryProtectedVaultKey, `ownpass/v1/recovery-vault-key:${input.accountId}`);
check('recovery path: typed key unwraps the vault key', toHex(viaRecovery), input.vaultKey);

const itemKey = await decryptEncString(vaultKey, output.itemKey, `ownpass/v1/item-key:${input.accountId}:${input.itemId}`);
check('itemKey decrypts to the item key', toHex(itemKey), input.itemKey);

const payload = await decryptEncString(itemKey, output.itemData, `ownpass/v1/item-data:${input.accountId}:${input.itemId}`);
check('itemData has the padded length', String(payload.length), String(output.paddedPayloadBytes));
check('itemData decrypts to the payload (padding trimmed)', new TextDecoder().decode(payload).trimEnd(), input.payload);
check('padding is valid JSON whitespace', String(JSON.parse(new TextDecoder().decode(payload)).v), '1');

// Negative cases: the AAD binds a ciphertext to its account, record and purpose.
const otherAccount = '0193a7c0-0000-7000-8000-0000000000ff';
check('itemData is rejected under another item id', String(await rejects(() => decryptEncString(itemKey, output.itemData, `ownpass/v1/item-data:${input.accountId}:${input.accountId}`))), 'true');
check('itemData is rejected under another account', String(await rejects(() => decryptEncString(itemKey, output.itemData, `ownpass/v1/item-data:${otherAccount}:${input.itemId}`))), 'true');
check('itemData is rejected under another purpose', String(await rejects(() => decryptEncString(itemKey, output.itemData, `ownpass/v1/item-key:${input.accountId}:${input.itemId}`))), 'true');
check('protectedVaultKey is rejected under another account', String(await rejects(() => decryptEncString(kek, output.protectedVaultKey, `ownpass/v1/vault-key:${otherAccount}`))), 'true');

const typo = output.recoveryKeyText.replace('MBQW', 'MBQX');
check('a mistyped recovery key fails its checksum', String(await rejects(() => decodeRecoveryKey(typo))), 'true');


// Sharing. The recipient's side runs on WebCrypto X25519, independent of the generator's node:crypto.
const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');

async function sharedSecretFor(secretHex, publicKeyB64) {
    const privateKey = await subtle.importKey('pkcs8', Buffer.concat([PKCS8_X25519, fromHex(secretHex)]), { name: 'X25519' }, false, ['deriveBits']);
    const publicKey = await subtle.importKey('raw', Buffer.from(publicKeyB64, 'base64url'), { name: 'X25519' }, false, []);
    const bits = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: publicKey }, privateKey, 256));
    // RFC 7748 section 6.1: an all-zero result means a low-order point, and MUST be refused.
    if (bits.every((b) => b === 0)) throw new Error('low-order point');

    return bits;
}

const fromRecipient = await sharedSecretFor(input.recipient.secretKey, output.accountPublicKey);
check('recipient derives the same shared secret as the sender', toHex(fromRecipient), output.sharedSecret);

const shareInfo = `ownpass/v1/share:${input.accountId}:${input.recipient.accountId}:${input.itemId}:${toHex(Buffer.from(output.accountPublicKey, 'base64url'))}:${toHex(Buffer.from(output.recipientPublicKey, 'base64url'))}`;
const shareWrapKey = await hkdf(fromRecipient, shareInfo);
check('shareWrapKey', toHex(shareWrapKey), output.shareWrapKey);

const sharedItemKey = await decryptEncString(shareWrapKey, output.shareKey, `ownpass/v1/share-key:${input.accountId}:${input.recipient.accountId}:${input.itemId}`);
check('recipient unwraps the item key from the share', toHex(sharedItemKey), input.itemKey);

const accountSecret = await decryptEncString(vaultKey, output.encryptedPrivateKey, `ownpass/v1/account-private-key:${input.accountId}`);
check('encryptedPrivateKey decrypts to the account secret key', toHex(accountSecret), input.accountSecretKey);

const digest = toHex(new Uint8Array(await subtle.digest('SHA-256', Buffer.concat([Buffer.from('ownpass/v1/fingerprint'), Buffer.from(output.accountPublicKey, 'base64url')]))));
check('fingerprint', digest.slice(0, 32).match(/.{4}/g).join('-'), output.accountFingerprint);

const strangerId = '0193a7c0-0000-7000-8000-0000000000aa';
check('share is rejected for another recipient id', String(await rejects(() => decryptEncString(shareWrapKey, output.shareKey, `ownpass/v1/share-key:${input.accountId}:${strangerId}:${input.itemId}`))), 'true');
check('share is rejected for another record id', String(await rejects(() => decryptEncString(shareWrapKey, output.shareKey, `ownpass/v1/share-key:${input.accountId}:${input.recipient.accountId}:${strangerId}`))), 'true');
check('a low-order (all-zero) public key is refused', String(await rejects(() => sharedSecretFor(input.recipient.secretKey, b64urlZero()))), 'true');

// Emergency access: the contact opens the owner's vault key.
const emergencyInfo = `ownpass/v1/emergency:${input.accountId}:${input.recipient.accountId}:${input.grantId}:${toHex(Buffer.from(output.accountPublicKey, 'base64url'))}:${toHex(Buffer.from(output.recipientPublicKey, 'base64url'))}`;
const emergencyWrapKey = await hkdf(fromRecipient, emergencyInfo);
check('emergencyWrapKey', toHex(emergencyWrapKey), output.emergencyWrapKey);
const emergencyAad = `ownpass/v1/emergency-key:${input.accountId}:${input.recipient.accountId}:${input.grantId}`;
check('contact unwraps the vault key from the grant', toHex(await decryptEncString(emergencyWrapKey, output.emergencyKey, emergencyAad)), input.vaultKey);
check('grant is rejected under another grant id', String(await rejects(() => decryptEncString(emergencyWrapKey, output.emergencyKey, `ownpass/v1/emergency-key:${input.accountId}:${input.recipient.accountId}:${strangerId}`))), 'true');
check('grant is rejected as a share', String(await rejects(() => decryptEncString(shareWrapKey, output.emergencyKey, emergencyAad))), 'true');

function b64urlZero() {
    return Buffer.alloc(32).toString('base64url');
}

process.exit(failures === 0 ? 0 : 1);
