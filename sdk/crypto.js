// Boxed end-to-end encryption, as the website and apps do it (docs: encryption spec). Web Crypto only, so this runs
// unchanged in Node 18+, Deno, Bun and browsers. Nothing here talks to the network.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();
const ZERO_SALT = new Uint8Array(32);

export const CHUNK_SIZE = 16 * 1024 * 1024;
export const IV_BYTES = 12;
export const OVERHEAD = IV_BYTES + 16;
export const FORMAT_VERSION = 3;
export const MODEL = 'chunked-per-file-key';
const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };
const NAME_SIZES = [64, 128, 256, 512, 1024];

// ---- bytes --------------------------------------------------------------------------------------------------

export function toBase64(bytes) {
    bytes = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (typeof Buffer !== 'undefined') return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
    let text = '';
    for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(text);
}

export function fromBase64(text) {
    if (typeof text !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) throw new BoxedCryptoError('Not valid base64.');
    if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(text, 'base64'));
    return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

export const toBase64Url = (bytes) => toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const fromBase64Url = (text) => fromBase64(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4));

function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
}

export const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

export class BoxedCryptoError extends Error {
    constructor(message) { super(message); this.name = 'BoxedCryptoError'; }
}

async function hkdfBits(raw, info, bits = 256) {
    const material = await subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: ZERO_SALT, info: enc.encode(info) }, material, bits));
}

async function aesKey(raw, usages = ['encrypt', 'decrypt']) {
    return subtle.importKey('raw', raw, 'AES-GCM', false, usages);
}

async function gcmSeal(key, plain, aad) {
    const iv = randomBytes(IV_BYTES);
    return concat(iv, new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plain)));
}

async function gcmOpen(key, sealed, aad) {
    if (sealed.length < OVERHEAD) throw new BoxedCryptoError('Encrypted data is too short.');
    try {
        return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: sealed.subarray(0, IV_BYTES), additionalData: aad }, key, sealed.subarray(IV_BYTES)));
    } catch {
        throw new BoxedCryptoError('Decryption failed: wrong key, or the data was changed.');
    }
}

// ---- Tokens -------------------------------------------------------------------------------------------------

/**
 * Splits a token ("bxt_<16 letters or digits>_<43 base64url characters>") and derives what the API sees. The secret
 * itself never leaves this machine: requests carry only the credential, and the package key stays here.
 */
export async function parseToken(token) {
    const m = /^bxt_([a-z0-9]{16})_([A-Za-z0-9_-]{43})$/.exec(String(token || '').trim());
    if (!m) throw new BoxedCryptoError('That isn\'t a Boxed API token. Tokens look like bxt_… and are shown once when you make them in Settings → API access.');
    const secret = fromBase64Url(m[2]);
    if (secret.length !== 32) throw new BoxedCryptoError('That token is damaged.');
    const publicId = m[1];
    const auth = await hkdfBits(secret, `boxed-api-auth-v1|${publicId}`);
    const packageKey = await hkdfBits(secret, `boxed-api-package-v1|${publicId}`);
    const deliveryKey = await hkdfBits(secret, `boxed-api-delivery-v1|${publicId}`);
    secret.fill(0);
    return { publicId, credential: `bxa_${publicId}.${toBase64Url(auth)}`, authHash: await sha256Hex(auth), packageKey, deliveryKey };
}

/** A new token for the owner's browser to register (Settings → API access does this). */
export async function newToken() {
    const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
    const pick = randomBytes(64);
    let publicId = '';
    for (const b of pick) {
        if (b < 252) publicId += alphabet[b % 36]; // 252 = 7 × 36, so every character is equally likely
        if (publicId.length === 16) break;
    }
    if (publicId.length < 16) return newToken();
    return `bxt_${publicId}_${toBase64Url(randomBytes(32))}`;
}

export async function sha256Hex(bytes) {
    return [...new Uint8Array(await subtle.digest('SHA-256', bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const packageAad = (publicId, userId, kind) => enc.encode(`boxed-api-package-v1|${publicId}|${userId}|${kind}`);

/** Seals a key package (the owner's browser does this when making a token). */
export async function sealPackage(packageKey, publicId, userId, kind, contents) {
    const plain = enc.encode(JSON.stringify({ v: 1, ...contents, user_id: userId, kind }));
    const sealed = await gcmSeal(await aesKey(packageKey), plain, packageAad(publicId, userId, kind));
    plain.fill(0);
    return toBase64(sealed);
}

/**
 * Opens a token's key package and imports its keys. The package was sealed in the owner's browser, so Boxed can't
 * have changed it: whatever opens here is what the owner gave this token.
 */
export async function openPackage(packageKey, publicId, userId, kind, packageB64) {
    if (!packageB64) throw new BoxedCryptoError('This token has no keys. It may have been revoked.');
    const plain = await gcmOpen(await aesKey(packageKey), fromBase64(packageB64), packageAad(publicId, userId, kind));
    let contents;
    try { contents = JSON.parse(dec.decode(plain)); } finally { plain.fill(0); }
    return keysFromPackage(contents, userId, kind);
}

/**
 * Imports the keys in an opened package (a token's, or a computer's from `boxed login`). They stay in memory: the
 * CryptoKeys can't be exported, and the raw bytes are wiped once imported.
 */
export async function keysFromPackage(contents, userId, kind) {
    if (!contents || (contents.v !== 1 && contents.v !== 2) || contents.user_id !== userId || contents.kind !== kind) throw new BoxedCryptoError('This token\'s key package doesn\'t match it.');
    if (contents.v === 2) return keysFromFolderPackage(contents, userId, kind);
    const keys = {
        kind,
        userId,
        folderId: contents.folder_id ?? null,
        namesVersion: contents.names_version ?? 1,
        publicKeyB64: contents.public_key,
        publicKey: await subtle.importKey('spki', fromBase64(contents.public_key), RSA, false, ['encrypt']),
        privateKey: null,
        nameKey: null,
        macKey: null,
        secretKey: null, // the account secret (AES-GCM): opens the owner's own copies of share keys (catch-up)
        signingPublic: null, // the account's signing public key (Ed25519, raw), which signs its shares' member lists
    };
    if (contents.private_key) {
        const pkcs8 = fromBase64(contents.private_key);
        keys.privateKey = await subtle.importKey('pkcs8', pkcs8, RSA, false, ['decrypt']);
        const account = await accountKeys(pkcs8);
        pkcs8.fill(0);
        keys.macKey = account.macKey;
        keys.secretKey = account.secretKey;
        keys.signingPublic = account.signingPublic;
    }
    if (contents.name_key) {
        const raw = fromBase64(contents.name_key);
        keys.nameKey = await aesKey(raw);
        // Gallery thumbnails are sealed with a key made from the name key (js/names.js, the apps): API 1.6.0
        keys.thumbKey = await aesKey(await hkdfBits(raw, 'boxed-thumbs-v1'));
        raw.fill(0);
    }
    return keys;
}

/**
 * A folder-sealed package (v2): the key of a share on the token's folder, and the owner's public key (new files' keys
 * are wrapped to it too, so the owner keeps them). No private key and no account name key: names and file keys outside
 * that folder can't be opened with it, whatever the server sends.
 */
async function keysFromFolderPackage(contents, userId, kind) {
    const bad = () => new BoxedCryptoError('This token\'s key package doesn\'t match it.');
    const { share_id: id, share_version: version } = contents;
    if (!Number.isSafeInteger(id) || id < 1 || !Number.isSafeInteger(version) || version < 1 || typeof contents.public_key !== 'string') throw bad();
    let raw;
    try { raw = fromBase64(String(contents.share_key ?? '')); } catch { throw bad(); }
    if (raw.length !== 32) throw bad();
    const share = { id, version, keyId: `s${id}v${version}`, ...(await shareKeys(raw)) };
    raw.fill(0);
    // A connected computer that adds files has its own delivery key in the package (a token's comes from its secret)
    let deliveryKey = null;
    if (contents.delivery_key !== undefined) {
        try { deliveryKey = fromBase64(String(contents.delivery_key)); } catch { throw bad(); }
        if (deliveryKey.length !== 32) throw bad();
    }
    return {
        deliveryKey,
        kind,
        userId,
        folderId: null, // the token's own settings say which folder (its share's root)
        namesVersion: 2,
        publicKeyB64: contents.public_key,
        publicKey: await subtle.importKey('spki', fromBase64(contents.public_key), RSA, false, ['encrypt']),
        privateKey: null,
        nameKey: null,
        macKey: null,
        share,
    };
}

// ---- Shares (a folder-sealed token holds one share's key) ------------------------------------------------------

/**
 * The keys derived from a share key, as the website's js/shares.js derives them: HKDF-SHA256, zero salt. nameKey seals
 * names in the share (key id s<share>v<version>), wrapKey wraps file keys, thumbKey seals thumbnails; commit names
 * this exact key in signed letters.
 */
export async function shareKeys(raw) {
    if (!(raw instanceof Uint8Array) || raw.length !== 32) throw new BoxedCryptoError('A share key is 32 bytes.');
    const material = await subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey', 'deriveBits']);
    const params = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: ZERO_SALT, info: enc.encode(info) });
    const one = (info) => subtle.deriveKey(params(info), material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    return {
        nameKey: await one('boxed-share-names-v1'),
        wrapKey: await one('boxed-share-files-v1'),
        thumbKey: await one('boxed-share-thumbs-v1'),
        commit: toBase64(new Uint8Array(await subtle.deriveBits(params('boxed-share-commit-v1'), material, 256))),
    };
}

const shareFileAad = (shareId, version, fileId) => enc.encode(`boxed-share-file-v1|${shareId}|${version}|${fileId}`);

/** A file key wrapped with a share's file-wrap key, bound to the share, key version and file (js/shares.js wrapFileKey) */
export async function wrapShareFileKey(wrapKey, shareId, version, fileId, raw) {
    if (!(raw instanceof Uint8Array) || raw.length !== 32) throw new BoxedCryptoError('A file key is 32 bytes.');
    return toBase64(await gcmSeal(wrapKey, raw, shareFileAad(shareId, version, fileId)));
}

/** The raw file key from a grant under a share key. The caller zeroes it when done. */
export async function unwrapShareFileKey(wrapKey, shareId, version, fileId, wrappedB64) {
    let raw;
    try {
        raw = await gcmOpen(wrapKey, fromBase64(wrappedB64), shareFileAad(shareId, version, fileId));
    } catch {
        throw new BoxedCryptoError('This file\'s key couldn\'t be opened with the folder\'s key.');
    }
    if (raw.length !== 32) throw new BoxedCryptoError('This file\'s key couldn\'t be opened with the folder\'s key.');
    return raw;
}

/** A name sealed with a share's name key: what a folder-sealed token writes */
export async function sealShareName(share, isFolder, name, type) {
    return sealWith(share.nameKey, share.keyId, nameKind(isFolder), name, type);
}

const ED25519_PKCS8_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

/**
 * Keys derived from the account's private key, the same on every device: HKDF over the RSA exponent d (as the
 * website's js/keys.js derives them). signingPublic is the public half of the account's Ed25519 signing key (raw 32
 * bytes), or null where Ed25519 isn't available; its private half is never kept.
 */
export async function accountKeys(pkcs8) {
    const jwk = await subtle.exportKey('jwk', await subtle.importKey('pkcs8', pkcs8, RSA, true, ['decrypt']));
    const d = fromBase64Url(jwk.d);
    const mac = await hkdfBits(d, 'boxed-account-mac-v1');
    const secret = await hkdfBits(d, 'boxed-account-secret-v1');
    const seed = await hkdfBits(d, 'boxed-signing-v1');
    d.fill(0);
    const macKey = await subtle.importKey('raw', mac, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
    const secretKey = await aesKey(secret);
    mac.fill(0); secret.fill(0);
    let signingPublic = null;
    const der = concat(ED25519_PKCS8_PREFIX, seed);
    seed.fill(0);
    try {
        const signer = await subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
        signingPublic = fromBase64Url((await subtle.exportKey('jwk', signer)).x);
    } catch { /* no Ed25519 here: catch-up can't check signatures, so it does nothing */ }
    der.fill(0);
    return { macKey, secretKey, signingPublic };
}

// ---- File keys ----------------------------------------------------------------------------------------------

export async function newFileKey() {
    const raw = randomBytes(32);
    return { raw, key: await aesKey(raw) };
}

/** A file key encrypted to the account's public key: the "grant" Boxed stores with the file */
export async function wrapFileKey(publicKey, raw) {
    return toBase64(new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, raw)));
}

export async function unwrapFileKey(privateKey, grantB64) {
    try {
        const raw = new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, fromBase64(grantB64)));
        const key = await aesKey(raw);
        raw.fill(0);
        return key;
    } catch (e) {
        if (e instanceof BoxedCryptoError) throw e;
        throw new BoxedCryptoError('This file\'s key couldn\'t be opened with this account\'s private key.');
    }
}

/** The raw bytes of a file's key, to encrypt new contents with the same key (see BoxedClient.upload keepKey). */
export async function unwrapFileKeyRaw(privateKey, grantB64) {
    try {
        return new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, fromBase64(grantB64)));
    } catch {
        throw new BoxedCryptoError('This file\'s key couldn\'t be opened with this account\'s private key.');
    }
}

export async function fileKeyFromRaw(raw) {
    if (!(raw instanceof Uint8Array) || raw.length !== 32) throw new BoxedCryptoError('A file key is 32 bytes.');
    return aesKey(raw);
}

/** Proof that a grant came from the account itself, so a server can't slip in a key of its own */
export async function grantMac(macKey, grantB64) {
    return toBase64(new Uint8Array(await subtle.sign('HMAC', macKey, enc.encode(`boxed-own-grant-v1|${grantB64}`))));
}

/** The account's stamp on its own copy of a download link's key: the website uses no copy without it. */
export async function linkKeyMac(macKey, fileId, sealedKey) {
    return toBase64(new Uint8Array(await subtle.sign('HMAC', macKey, enc.encode(`boxed-link-key-v1|${Number(fileId)}|${sealedKey}`))));
}

/**
 * An upload-only token's proof that it sent this key grant: HMAC-SHA256 under the token's delivery key. The owner's
 * browser opens the delivery key with the account's own secret and checks this before trusting the key.
 */
export async function deliveryMac(deliveryKey, grantB64) {
    const key = await subtle.importKey('raw', deliveryKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return toBase64(new Uint8Array(await subtle.sign('HMAC', key, enc.encode(`boxed-api-delivery-v1|${grantB64}`))));
}

/** The delivery key sealed with the account's secret key, as the owner's browser stores it when making a token */
export async function sealDeliveryKey(secretKey, publicId, deliveryKey) {
    return toBase64(await gcmSeal(secretKey, deliveryKey, enc.encode(`boxed-api-delivery-v1|${publicId}`)));
}

/** What the owner's browser checks before confirming a key an upload-only token sent (js/keys.js tokenDeliveryValid) */
export async function deliveryMacValid(secretKey, publicId, sealedB64, grantB64, macB64) {
    try {
        const sealed = fromBase64(sealedB64);
        const raw = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: sealed.subarray(0, IV_BYTES), additionalData: enc.encode(`boxed-api-delivery-v1|${publicId}`) }, secretKey, sealed.subarray(IV_BYTES)));
        const key = await subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
        raw.fill(0);
        return await subtle.verify('HMAC', key, fromBase64(macB64), enc.encode(`boxed-api-delivery-v1|${grantB64}`));
    } catch {
        return false;
    }
}

export async function grantMacValid(macKey, grantB64, macB64) {
    if (typeof macB64 !== 'string') return false;
    try {
        return await subtle.verify('HMAC', macKey, fromBase64(macB64), enc.encode(`boxed-own-grant-v1|${grantB64}`));
    } catch {
        return false;
    }
}

// ---- File contents: 16 MiB chunks, each AES-256-GCM with its own IV --------------------------------------------

export const chunkCountFor = (size) => Math.max(1, Math.ceil(size / CHUNK_SIZE));
export const storedSizeFor = (size, chunkSize = CHUNK_SIZE) => size + Math.max(1, Math.ceil(size / chunkSize)) * OVERHEAD;

/** What Boxed stores beside the ciphertext. The name isn't in it: names are sealed separately. */
export function fileMetadata(size) {
    if (!Number.isSafeInteger(size) || size < 0) throw new BoxedCryptoError('Invalid file size.');
    return { version: FORMAT_VERSION, algorithm: 'AES-GCM', model: MODEL, chunkSize: CHUNK_SIZE, chunkCount: chunkCountFor(size), originalSize: size };
}

export function checkMetadata(m) {
    if (!m || m.version !== FORMAT_VERSION || m.algorithm !== 'AES-GCM' || m.model !== MODEL
        || !Number.isSafeInteger(m.chunkSize) || m.chunkSize < 4096 || m.chunkSize > 256 * 1024 * 1024
        || !Number.isSafeInteger(m.originalSize) || m.originalSize < 0
        || m.chunkCount !== Math.max(1, Math.ceil(m.originalSize / m.chunkSize))) {
        throw new BoxedCryptoError('This file uses an encryption format this SDK doesn\'t know. Update the SDK.');
    }
    return m;
}

const chunkAad = (m, index) => enc.encode(`boxed-chunked-v3|${index}|${m.chunkCount}|${m.chunkSize}|${m.originalSize}`);

export const plainChunkSize = (m, index) => Math.min(m.chunkSize, m.originalSize - index * m.chunkSize);
export const storedChunkOffset = (m, index) => index * (m.chunkSize + OVERHEAD);
export const storedChunkSize = (m, index) => plainChunkSize(m, index) + OVERHEAD;

export async function encryptChunk(key, m, index, plain) {
    if (plain.length !== plainChunkSize(m, index)) throw new BoxedCryptoError(`Chunk ${index} has the wrong size.`);
    return gcmSeal(key, plain, chunkAad(m, index));
}

export async function decryptChunk(key, m, index, stored) {
    const plain = await gcmOpen(key, stored, chunkAad(m, index));
    if (plain.length !== plainChunkSize(m, index)) throw new BoxedCryptoError(`Chunk ${index} has the wrong size.`);
    return plain;
}

// ---- Names: n1.<f|d>.<key id>.<base64 of IV + ciphertext + tag>, padded so the length doesn't show -------------

function padName(bytes) {
    const size = NAME_SIZES.find((s) => s >= bytes.length) || Math.ceil(bytes.length / 1024) * 1024;
    const out = new Uint8Array(size).fill(32);
    out.set(bytes);
    return out;
}

const nameAad = (kind, keyId) => enc.encode(`boxed-name-v1|${kind}|${keyId}`);

function nameKind(isFolder) { return isFolder ? 'd' : 'f'; }

function checkName(name) {
    if (typeof name !== 'string' || name === '' || name === '.' || name === '..' || /[\/\\\u0000]/.test(name) || name.length > 255) {
        throw new BoxedCryptoError(`Invalid name: ${JSON.stringify(name)}. Names are 1 to 255 characters without / or \\.`);
    }
}

async function sealWith(key, keyId, kind, name, type) {
    checkName(name);
    const plain = padName(enc.encode(JSON.stringify(type ? { n: name, t: type } : { n: name })));
    return `n1.${kind}.${keyId}.${toBase64(await gcmSeal(key, plain, nameAad(kind, keyId)))}`;
}

/** A name sealed with the account's name key (read-write tokens) */
export async function sealName(nameKey, isFolder, name, type) {
    return sealWith(nameKey, '1', nameKind(isFolder), name, type);
}

/** A name sealed to the account's public key (upload-only tokens). The owner's browser reseals it later. */
export async function sealNameForAccount(publicKey, isFolder, name, type) {
    const raw = randomBytes(32);
    const sealed = await sealWith(await aesKey(raw, ['encrypt']), 'inbox', nameKind(isFolder), name, type);
    const grant = new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, raw));
    raw.fill(0);
    return `${sealed}~${toBase64(grant)}`;
}

/**
 * Opens a sealed name with whichever key it needs. Returns { name, type, kind }. ownedShareNames: for a whole-account
 * client, the name keys of shares the account owns (a Map by key id, from catchup.js ownedShareNameKeys).
 */
export async function openName(keys, sealed, ownedShareNames = null) {
    const [head, grant] = String(sealed).split('~');
    const [version, kind, keyId, body] = head.split('.');
    if (version !== 'n1' || (kind !== 'f' && kind !== 'd') || !keyId || !body) throw new BoxedCryptoError('Not a sealed name.');
    let key;
    if (grant !== undefined) {
        if (!keys.privateKey) throw new BoxedCryptoError('This token has no private key to open names.');
        const raw = new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, keys.privateKey, fromBase64(grant)));
        key = await aesKey(raw, ['decrypt']);
        raw.fill(0);
    } else if (keyId === '1') {
        if (!keys.nameKey) throw new BoxedCryptoError('This token has no name key.');
        key = keys.nameKey;
    } else if (keys.share && keyId === keys.share.keyId) {
        // Sealed with the key of the share this folder token belongs to (only that share, only that key version)
        key = keys.share.nameKey;
    } else if (!keys.share && ownedShareNames && ownedShareNames.has(keyId)) {
        // Sealed with the key of a share this account owns, opened from the account's own copy of it
        key = ownedShareNames.get(keyId);
    } else {
        throw new BoxedCryptoError('This name was sealed with a shared folder\'s key, which API v1 doesn\'t open.');
    }
    const plain = await gcmOpen(key, fromBase64(body), nameAad(kind, keyId));
    const parsed = JSON.parse(dec.decode(plain));
    // The same rules as when sealing: a name with / or \, ".", ".." or NUL is refused, whoever made it
    checkName(parsed.n);
    const type = typeof parsed.t === 'string' && /^[\w.+-]{1,64}\/[\w.+-]{1,128}$/.test(parsed.t) ? parsed.t : null;
    // A name sealed to the public key ("inbox") could have been made by anyone with an upload link, or by the server;
    // only names sealed with the account's name key are known to be the owner's
    return { name: parsed.n, type, kind, confirmed: grant === undefined };
}

// ---- Download links (API 1.5.0) -------------------------------------------------------------------------------
// The same as the website (js/pages/my-files.js): a random 32-byte link key, carried only in the address after #k=.
// The file's key is wrapped with it ({ iv, wrapped_key } as base64 JSON), the link key is sealed to the account's
// public key so the owner can rebuild the address, and the link's own copy of the name is sealed with a key derived
// from the link key (HKDF, "boxed-link-name-v1"), so the person opening the link can read it.

/** A new link key (raw bytes); the caller zeroes it when done */
export function newLinkKey() { return randomBytes(32); }

/** The link key as it goes in the address: base64url without padding */
export function linkKeyForUrl(linkKey) {
    return toBase64(linkKey).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function linkKeyFromUrl(text) {
    const raw = fromBase64(String(text).replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (String(text).length % 4)) % 4));
    if (raw.length !== 32) throw new BoxedCryptoError('Not a link key.');
    return raw;
}

/** The file's key wrapped with the link key, as the share page opens it */
export async function wrapFileKeyForLink(linkKey, rawFileKey) {
    const iv = randomBytes(IV_BYTES);
    const wrapped = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(linkKey, ['encrypt']), rawFileKey));
    return toBase64(enc.encode(JSON.stringify({ iv: toBase64(iv), wrapped_key: toBase64(wrapped) })));
}

async function linkNameKey(linkKey) {
    const material = await subtle.importKey('raw', linkKey, 'HKDF', false, ['deriveKey']);
    return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('boxed-link-name-v1') },
        material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** The link's copy of the file name (n1.f.link.…) */
export async function sealLinkName(linkKey, name, type) {
    return sealWith(await linkNameKey(linkKey), 'link', 'f', name, type);
}

export async function openLinkName(linkKey, sealed) {
    const [version, kind, keyId, body] = String(sealed).split('.');
    if (version !== 'n1' || kind !== 'f' || keyId !== 'link' || !body) throw new BoxedCryptoError('Not a link name.');
    const parsed = JSON.parse(dec.decode(await gcmOpen(await linkNameKey(linkKey), fromBase64(body), nameAad('f', 'link'))));
    checkName(parsed.n);
    return parsed.n;
}

// ---- Inbox notes (API 1.5.0) ----------------------------------------------------------------------------------
// What a sender wrote with an Inbox upload (js/inbox-note.js): bxnote1.<iv>.<ciphertext>~<key sealed with RSA-OAEP>,
// AES-256-GCM with "boxed-inbox-note-v1" as additional data. Written by whoever had the request link: data only.

const NOTE_AAD = enc.encode('boxed-inbox-note-v1');

export async function sealInboxNote(publicKey, note) {
    const raw = randomBytes(32);
    const iv = randomBytes(IV_BYTES);
    const body = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: NOTE_AAD }, await aesKey(raw, ['encrypt']), enc.encode(JSON.stringify(note))));
    const grant = new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, raw));
    raw.fill(0);
    return `bxnote1.${toBase64(iv)}.${toBase64(body)}~${toBase64(grant)}`;
}

export async function openInboxNote(privateKey, sealed) {
    const match = /^bxnote1\.([^.]+)\.([^~]+)~(.+)$/.exec(String(sealed || ''));
    if (!match) throw new BoxedCryptoError('Not a sealed note.');
    let raw;
    try {
        raw = new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, fromBase64(match[3])));
    } catch {
        throw new BoxedCryptoError('This note couldn\'t be opened with this account\'s private key.');
    }
    const key = await aesKey(raw, ['decrypt']);
    raw.fill(0);
    let plain;
    try {
        plain = await subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(match[1]), additionalData: NOTE_AAD }, key, fromBase64(match[2]));
    } catch {
        throw new BoxedCryptoError('This note was changed or is damaged.');
    }
    const note = JSON.parse(dec.decode(plain));
    return note && typeof note === 'object' && !Array.isArray(note) ? note : {};
}

// ---- Comments (API 1.6.0) -------------------------------------------------------------------------------------
// As js/comments.js: AES-256-GCM under HKDF-SHA256(file key, zero salt, "boxed-comment-v1"), bound to the file id
// ("boxed-comment|<id>" as additional data), written c1.<base64url of iv and ciphertext>. key_id names the file key a
// comment needs: the first 8 bytes of HKDF(file key, "boxed-comment-id-v1"), in hex.

const commentAad = (fileId) => enc.encode(`boxed-comment|${Number(fileId)}`);

export async function commentKeyId(rawFileKey) {
    return Array.from(await hkdfBits(rawFileKey, 'boxed-comment-id-v1', 64), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sealComment(rawFileKey, fileId, text) {
    const key = await aesKey(await hkdfBits(rawFileKey, 'boxed-comment-v1'), ['encrypt']);
    return `c1.${toBase64Url(await gcmSeal(key, enc.encode(String(text)), commentAad(fileId)))}`;
}

export async function openComment(rawFileKey, fileId, sealed) {
    if (typeof sealed !== 'string' || !sealed.startsWith('c1.')) throw new BoxedCryptoError('Not a comment.');
    const key = await aesKey(await hkdfBits(rawFileKey, 'boxed-comment-v1'), ['decrypt']);
    return dec.decode(await gcmOpen(key, fromBase64Url(sealed.slice(3)), commentAad(fileId)));
}

// ---- Thumbnails (API 1.6.0) -----------------------------------------------------------------------------------
// As js/pages/photos.js: "t1.<base64 of iv and ciphertext>" with the account's thumbnail key, or, made on a device
// while Boxed was locked there, "s1.<key sealed with RSA-OAEP>.<picture>" (details "s1.<…>" use the same key).
// Additional data "boxed-thumb-v1|<image or meta>|<file id>".

const thumbAad = (part, fileId) => enc.encode(`boxed-thumb-v1|${part}|${Number(fileId)}`);

/** { image: bytes (JPEG or HEIC), meta: object or null }. sealedMeta may be null. */
export async function openThumbnail(keys, fileId, sealedThumb, sealedMeta) {
    let key = keys.thumbKey;
    let body = null;
    if (String(sealedThumb).startsWith('t1.')) {
        if (!key) throw new BoxedCryptoError('This token has no thumbnail key.');
        body = sealedThumb.slice(3);
    } else if (String(sealedThumb).startsWith('s1.')) {
        const parts = sealedThumb.split('.');
        if (parts.length !== 3 || !keys.privateKey) throw new BoxedCryptoError('This thumbnail can\'t be opened here.');
        const raw = await unwrapFileKeyRaw(keys.privateKey, parts[1]);
        key = await aesKey(raw, ['decrypt']);
        raw.fill(0);
        body = parts[2];
    } else {
        throw new BoxedCryptoError('Not a thumbnail.');
    }
    const image = await gcmOpen(key, fromBase64(body), thumbAad('image', fileId));
    let meta = null;
    if (sealedMeta && /^[ts]1\./.test(sealedMeta) && (sealedMeta.startsWith('s1.') === String(sealedThumb).startsWith('s1.'))) {
        try { meta = JSON.parse(dec.decode(await gcmOpen(key, fromBase64(sealedMeta.slice(3)), thumbAad('meta', fileId)))); } catch { meta = null; }
    }
    return { image, meta };
}

/**
 * Seals a small JPEG (or HEIC) and what's known about the photo for the gallery: { thumb, meta }. With the account's
 * thumbnail key, or, for an upload-only token, with a new key sealed to the account's public key.
 */
export async function sealThumbnail(keys, fileId, image, details) {
    const meta = enc.encode(JSON.stringify(details));
    if (keys.thumbKey) {
        return { thumb: 't1.' + toBase64(await gcmSeal(keys.thumbKey, image, thumbAad('image', fileId))), meta: 't1.' + toBase64(await gcmSeal(keys.thumbKey, meta, thumbAad('meta', fileId))) };
    }
    const { raw, key } = await newFileKey();
    const locked = await wrapFileKey(keys.publicKey, raw);
    raw.fill(0);
    return { thumb: `s1.${locked}.${toBase64(await gcmSeal(key, image, thumbAad('image', fileId)))}`, meta: 's1.' + toBase64(await gcmSeal(key, meta, thumbAad('meta', fileId))) };
}

// ---- Links to a folder or to several items (API 1.11.0) -------------------------------------------------------
// As js/folder-link-keys.js: every item is sealed with the link's key and bound to the link and the item, so Boxed
// can't move a name or a key to another one. Item ids are "f<file id>" and "d<folder id>".

function linkItemAad(kind, linkId, itemId) {
    if (!/^[fd]\d+$/.test(String(itemId)) || !Number.isSafeInteger(Number(linkId)) || Number(linkId) < 1) throw new BoxedCryptoError('Not a link item.');
    return enc.encode(`${kind}|${Number(linkId)}|${itemId}`);
}

export async function sealLinkItem(linkKey, linkId, itemId, { name, parent = null, stored_name = null }) {
    const item = { name: String(name), parent: parent === null ? null : String(parent) };
    if (stored_name !== null) item.stored_name = String(stored_name);
    return toBase64(await gcmSeal(await aesKey(linkKey), enc.encode(JSON.stringify(item)), linkItemAad('boxed-folder-link-v1', linkId, itemId)));
}

export async function openLinkItem(linkKey, linkId, itemId, sealed) {
    const item = JSON.parse(dec.decode(await gcmOpen(await aesKey(linkKey), fromBase64(sealed), linkItemAad('boxed-folder-link-v1', linkId, itemId))));
    if (!item || typeof item.name !== 'string') throw new BoxedCryptoError('Not a link item.');
    return item;
}

export async function lockLinkFileKey(linkKey, linkId, itemId, rawFileKey) {
    return toBase64(await gcmSeal(await aesKey(linkKey), rawFileKey, linkItemAad('boxed-folder-link-key-v1', linkId, itemId)));
}

/** The owner's copy of such a link's key: sealed with the account's name key, bound to the link and its folder (0 for several items) */
const linkOwnerAad = (linkId, folderId) => enc.encode(`boxed-folder-link-owner-v2|${Number(linkId)}|${Number(folderId) || 0}`);

export async function sealLinkKeyForOwner(nameKey, linkId, folderId, linkKey) {
    return toBase64(await gcmSeal(nameKey, linkKey, linkOwnerAad(linkId, folderId)));
}

export async function openLinkKeyForOwner(nameKey, linkId, folderId, sealed) {
    const raw = await gcmOpen(nameKey, fromBase64(sealed), linkOwnerAad(linkId, folderId));
    if (raw.length !== 32) throw new BoxedCryptoError('Not a link key.');
    return raw;
}

// ---- Request links' PINs (API 1.6.0) --------------------------------------------------------------------------
// The owner's copy of a request link's PIN, as js/names.js sealLocal keeps it: AES-GCM with the name key, additional
// data "boxed-local-v1|inbox-pin", the PIN as JSON. Boxed keeps only a hash of the PIN and this sealed copy.

const PIN_AAD = enc.encode('boxed-local-v1|inbox-pin');

export async function sealPin(nameKey, pin) {
    const iv = randomBytes(IV_BYTES);
    const data = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: PIN_AAD }, nameKey, enc.encode(JSON.stringify(String(pin)))));
    return JSON.stringify({ v: 1, iv: toBase64(iv), data: toBase64(data) });
}

export async function openPin(nameKey, sealed) {
    const record = JSON.parse(sealed);
    if (record.v !== 1) throw new BoxedCryptoError('Not a sealed PIN.');
    const plain = await subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(record.iv), additionalData: PIN_AAD }, nameKey, fromBase64(record.data));
    return JSON.parse(dec.decode(plain));
}
