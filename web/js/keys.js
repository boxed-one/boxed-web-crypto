/**
 * Boxed file storage - Client-side key management (v2)
 *
 * Responsibilities:
 * - Derive two separate secrets from the password (see deriveSecrets): one to log in, one to lock Priv_U.
 * - Generate per-user public/private key pair (Pub_U, Priv_U).
 * - Encrypt/decrypt private key with K_PW for storage on the server.
 * - Generate per-file AES-GCM keys (K_file).
 *
 * This module does NOT:
 * - Store any raw key material in localStorage/sessionStorage.
 * - Send raw keys to the server.
 *
 * All long-lived secrets at rest must be encrypted before leaving the browser.
 */
(function () {
    'use strict';

    if (!window.crypto || !window.crypto.subtle) {
        console.warn('Web Crypto API not available; BoxedKeys will be disabled.');
        window.BoxedKeys = {
            isSupported: false
        };
        return;
    }

    const subtle = window.crypto.subtle;

    // KDF parameters for K_PW (password-derived key used to encrypt Priv_U)
    const KDF_PARAMS = {
        name: 'PBKDF2',
        hash: 'SHA-256',
        iterations: 300000 // Higher than v1 (100k); can be tuned
    };

    // Current scheme: the server only ever receives the login secret, never the password or anything that unlocks Priv_U
    const SPLIT_KDF = {
        name: 'PBKDF2-HKDF-v2',
        hash: 'SHA-256',
        iterations: 600000
    };

    // Version 3: Argon2id instead of PBKDF2, so each guess needs 64 MB of memory and can't be run in bulk on graphics
    // cards. Its settings travel with the account, written "m=<KiB>,t=<passes>,p=<lanes>" in kdf_hash.
    const ARGON_KDF_NAME = 'ARGON2ID-SPLIT';
    // The settings new keys get: 64 MB, 3 passes, 1 lane, the same as the apps
    const ARGON_DEFAULT = 'm=65536,t=3,p=1';

    function argonSettings(text) {
        const found = /^m=(\d+),t=(\d+),p=(\d+)$/.exec(String(text || ''));
        if (!found) throw new Error('Unknown key settings');
        const [memory, passes, lanes] = found.slice(1).map(Number);
        // No weaker than what every Boxed account uses (64 MB, 3 passes): a server offering less would be trying to make
        // the login secret it receives cheap to guess. And within bounds, so a bad answer can't use gigabytes or loop for minutes.
        if (memory < 65536 || memory > 1048576 || passes < 3 || passes > 10 || lanes < 1 || lanes > 8) throw new Error('Unsupported key settings');
        return { memory, passes, lanes };
    }

    // AES-GCM parameters for wrapping the private key
    const WRAP_ALG = {
        name: 'AES-GCM',
        length: 256,
        ivBytes: 12
    };

    // RSA-OAEP parameters for user key pairs (used to encrypt small file keys K_file)
    const USER_KEY_PAIR_ALG = {
        name: 'RSA-OAEP',
        modulusLength: 4096,
        publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
        hash: 'SHA-256'
    };

    // AES-GCM parameters for per-file content keys (K_file)
    const FILE_KEY_ALG = {
        name: 'AES-GCM',
        length: 256,
        ivBytes: 12
    };

    /**
     * Encode/decode helpers
     */
    const enc = new TextEncoder();
    const dec = new TextDecoder();

    function arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    function base64ToArrayBuffer(base64) {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function getRandomBytes(length) {
        const arr = new Uint8Array(length);
        window.crypto.getRandomValues(arr);
        return arr;
    }

    /**
     * Derive password-based key K_PW from a password and per-user salt.
     *
     * @param {string} password
     * @param {ArrayBuffer|Uint8Array} saltBytes
     * @returns {Promise<CryptoKey>} AES-GCM key (non-extractable) usable for encrypt/decrypt ("wrap") operations.
     */
    async function derivePasswordKey(password, saltBytes) {
        const salt = saltBytes instanceof ArrayBuffer ? new Uint8Array(saltBytes) : new Uint8Array(saltBytes);

        const keyMaterial = await subtle.importKey(
            'raw',
            enc.encode(password),
            { name: 'PBKDF2' },
            false,
            ['deriveKey']
        );

        const key = await subtle.deriveKey(
            {
                name: KDF_PARAMS.name,
                salt,
                iterations: KDF_PARAMS.iterations,
                hash: KDF_PARAMS.hash
            },
            keyMaterial,
            {
                name: WRAP_ALG.name,
                length: WRAP_ALG.length
            },
            false, // non-extractable
            ['encrypt', 'decrypt']
        );

        return key;
    }

    /**
     * Derive the login secret and the key that locks Priv_U. HKDF keeps them independent,
     * so knowing the login secret reveals nothing about the locking key.
     *
     * @returns {Promise<{ authSecret: string, wrapKey: CryptoKey }>} authSecret is hex, sent as the account's password
     */
    // `kdf` is PBKDF2's round count (version 2), or { argon2: { memory, passes, lanes } } (version 3)
    async function deriveSecrets(password, saltBytes, kdf) {
        const argon = kdf && typeof kdf === 'object' ? kdf.argon2 : null;
        let master;
        if (argon) {
            if (!window.hashwasm || typeof window.hashwasm.argon2id !== 'function') throw new Error('Argon2id is not available');
            master = (await window.hashwasm.argon2id({
                password: enc.encode(password), salt: new Uint8Array(saltBytes),
                parallelism: argon.lanes, iterations: argon.passes, memorySize: argon.memory,
                hashLength: 32, outputType: 'binary'
            })).buffer;
        } else {
            const keyMaterial = await subtle.importKey('raw', enc.encode(password), { name: 'PBKDF2' }, false, ['deriveBits']);
            master = await subtle.deriveBits(
                { name: 'PBKDF2', salt: new Uint8Array(saltBytes), iterations: kdf, hash: SPLIT_KDF.hash },
                keyMaterial,
                256
            );
        }
        const hkdfKey = await subtle.importKey('raw', master, 'HKDF', false, ['deriveBits', 'deriveKey']);
        new Uint8Array(master).fill(0);
        const hkdf = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(info) });
        const version = argon ? 'v3' : 'v2';

        const authBytes = new Uint8Array(await subtle.deriveBits(hkdf('boxed-auth-' + version), hkdfKey, 256));
        const authSecret = Array.from(authBytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
        const wrapKey = await subtle.deriveKey(
            hkdf('boxed-wrap-' + version),
            hkdfKey,
            { name: WRAP_ALG.name, length: WRAP_ALG.length },
            false,
            ['encrypt', 'decrypt']
        );
        return { authSecret, wrapKey };
    }

    /*
     * A separate login password, sign-in version 4: Argon2id over the login password
     * with its own salt, then HKDF with its own label. Only this login secret goes to the server. The encryption
     * password never leaves the browser: it only opens the private key (deriveSecrets' wrapKey, with the account's key salt).
     */
    const LOGIN_VERSION = 4;

    async function deriveLoginSecret(password, saltBytes, argon) {
        if (!window.hashwasm || typeof window.hashwasm.argon2id !== 'function') throw new Error('Argon2id is not available');
        const master = await window.hashwasm.argon2id({
            password: enc.encode(password), salt: new Uint8Array(saltBytes),
            parallelism: argon.lanes, iterations: argon.passes, memorySize: argon.memory,
            hashLength: 32, outputType: 'binary'
        });
        const hkdfKey = await subtle.importKey('raw', master, 'HKDF', false, ['deriveBits']);
        master.fill(0);
        const bytes = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('boxed-login-v1') }, hkdfKey, 256));
        return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
    }

    /** A new login password's details for the server: a fresh salt, the settings, and the login secret */
    async function makeLoginSecret(password) {
        const salt = getRandomBytes(32);
        const secret = await deriveLoginSecret(password, salt, argonSettings(ARGON_DEFAULT));
        return { login_salt: arrayBufferToBase64(salt.buffer), login_kdf: ARGON_DEFAULT, auth_secret: secret };
    }

    /** The login secret for an answer from prelogin or auth_params, whichever version the account is on */
    async function secretFromParams(password, params) {
        if (params.version === LOGIN_VERSION) return deriveLoginSecret(password, base64ToArrayBuffer(params.salt), argonSettings(params.kdf));
        return (await deriveSecrets(password, base64ToArrayBuffer(params.salt), kdfFromParams(params))).authSecret;
    }

    /** The key settings from a sign-in answer: version 3 is Argon2id, version 2 PBKDF2 */
    function kdfFromParams(params) {
        if (params.version === 3 || params.version === LOGIN_VERSION) return { argon2: argonSettings(params.kdf) };
        // PBKDF2 below the 600,000 rounds every account uses is refused, for the same reason
        if (!Number.isInteger(params.iterations) || params.iterations < SPLIT_KDF.iterations || params.iterations > 10000000) {
            throw new Error('The server offered weaker password protection than Boxed accepts.');
        }
        return params.iterations;
    }

    // The strongest sign-in protection this browser has seen each account use. Once an account is on Argon2id here,
    // an answer with the older settings is refused. Kept as a hash of the email, never the email itself.
    async function kdfFloorKey(email) {
        const digest = new Uint8Array(await subtle.digest('SHA-256', enc.encode(String(email).trim().toLowerCase())));
        return 'boxedKdfFloor-' + Array.from(digest.slice(0, 12), (b) => b.toString(16).padStart(2, '0')).join('');
    }

    async function checkKdfFloor(email, params) {
        try {
            const floor = Number(localStorage.getItem(await kdfFloorKey(email)) || 0);
            if (params.version < floor) throw new Error('The server offered weaker sign-in protection than your account already uses. Please contact support.');
        } catch (error) {
            if (error && /weaker/.test(error.message)) throw error;
        }
    }

    async function recordKdfFloor(email, version) {
        try {
            const key = await kdfFloorKey(email);
            if (version > Number(localStorage.getItem(key) || 0)) localStorage.setItem(key, String(version));
        } catch (error) { /* storage unavailable: nothing remembered */ }
    }

    /**
     * Generate a new user key pair (Pub_U, Priv_U).
     *
     * @returns {Promise<{ publicKey: CryptoKey, privateKey: CryptoKey }>}
     */
    async function generateUserKeyPair() {
        const keyPair = await subtle.generateKey(
            USER_KEY_PAIR_ALG,
            true, // allow export of public key; private will be re-imported as non-extractable for runtime use
            ['encrypt', 'decrypt'] // RSA-OAEP for encrypting small blobs (K_file)
        );

        return {
            publicKey: keyPair.publicKey,
            privateKey: keyPair.privateKey
        };
    }

    /**
     * Export a CryptoKey to base64-encoded PKCS#8 (private) or SPKI (public).
     *
     * @param {CryptoKey} key
     * @param {'pkcs8'|'spki'} format
     * @returns {Promise<string>} base64-encoded DER.
     */
    async function exportKeyToBase64(key, format) {
        const der = await subtle.exportKey(format, key);
        return arrayBufferToBase64(der);
    }

    /**
     * Import a base64-encoded PKCS#8 private key as non-extractable CryptoKey.
     *
     * @param {string} base64Pkcs8
     * @returns {Promise<CryptoKey>}
     */
    async function importPrivateKeyFromBase64(base64Pkcs8) {
        const der = base64ToArrayBuffer(base64Pkcs8);
        const key = await subtle.importKey(
            'pkcs8',
            der,
            USER_KEY_PAIR_ALG,
            false, // non-extractable
            ['decrypt']
        );
        return key;
    }

    /**
     * Import a base64-encoded SPKI public key as CryptoKey.
     *
     * @param {string} base64Spki
     * @returns {Promise<CryptoKey>}
     */
    async function importPublicKeyFromBase64(base64Spki) {
        const der = base64ToArrayBuffer(base64Spki);
        const key = await subtle.importKey(
            'spki',
            der,
            USER_KEY_PAIR_ALG,
            true,
            ['encrypt']
        );
        return key;
    }

    /**
     * Encrypt a private key with a password-derived key K_PW.
     *
     * Flow:
     *  - Generate random salt (for KDF) and IV (for AES-GCM).
     *  - Derive K_PW using Argon2id with salt.
     *  - Export private key as PKCS#8, then encrypt bytes under K_PW.
     *
     * Returns an object suitable for sending to the server.
     *
     * @param {CryptoKey} privateKey
     * @param {string} password
     * @returns {Promise<{
     *   encPrivKey: string, // base64 AES-GCM ciphertext
     *   salt: string,       // base64 salt for KDF
     *   iv: string,         // base64 IV for AES-GCM
     *   kdf: { name: string, hash: string, iterations: number },
     *   authSecret: string  // goes to the server in place of the password
     * }>}
     */
    async function encryptPrivateKeyForStorage(privateKey, password) {
        const salt = getRandomBytes(32);
        const iv = getRandomBytes(WRAP_ALG.ivBytes);

        // New keys always use Argon2id (version 3)
        const { authSecret, wrapKey: kPw } = await deriveSecrets(password, salt, { argon2: argonSettings(ARGON_DEFAULT) });
        const pkcs8 = await subtle.exportKey('pkcs8', privateKey);

        const ciphertext = await subtle.encrypt(
            {
                name: WRAP_ALG.name,
                iv
            },
            kPw,
            pkcs8
        );

        return {
            encPrivKey: arrayBufferToBase64(ciphertext),
            salt: arrayBufferToBase64(salt.buffer),
            iv: arrayBufferToBase64(iv.buffer),
            kdf: {
                name: ARGON_KDF_NAME,
                hash: ARGON_DEFAULT,
                iterations: argonSettings(ARGON_DEFAULT).passes
            },
            authSecret
        };
    }

    // Recovery keys are 256 random bits, written in groups of base32 so they survive being copied by hand
    const RECOVERY_LABEL = 'boxed-recovery-v1';
    const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    function recoveryKeyToText(bytes) {
        let bits = '';
        bytes.forEach((byte) => { bits += byte.toString(2).padStart(8, '0'); });
        let text = '';
        for (let i = 0; i < bits.length; i += 5) {
            text += BASE32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
        }
        return text.match(/.{1,4}/g).join('-');
    }

    function recoveryKeyFromText(text) {
        const clean = String(text).toUpperCase().replace(/[^A-Z2-7]/g, '');
        if (clean.length !== 52) return null;
        let bits = '';
        for (const char of clean) bits += BASE32.indexOf(char).toString(2).padStart(5, '0');
        const bytes = new Uint8Array(32);
        for (let i = 0; i < 32; i++) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
        return bytes;
    }

    // One value proves possession to the server, and a separate one locks the private key, so the server can't derive it
    async function recoveryKeyParts(textOrBytes) {
        const bytes = typeof textOrBytes === 'string' ? recoveryKeyFromText(textOrBytes) : textOrBytes;
        if (!bytes) throw new Error('Invalid recovery key');
        const material = await subtle.importKey('raw', bytes, 'HKDF', false, ['deriveBits', 'deriveKey']);
        const hkdf = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(info) });
        const authBytes = new Uint8Array(await subtle.deriveBits(hkdf('boxed-recovery-auth-v1'), material, 256));
        const auth = Array.from(authBytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
        const wrapKey = await subtle.deriveKey(hkdf('boxed-recovery-wrap-v1'), material, { name: WRAP_ALG.name, length: WRAP_ALG.length }, false, ['encrypt', 'decrypt']);
        return { auth, wrapKey };
    }

    async function recoveryKeyAuth(text) {
        if (!recoveryKeyFromText(text)) return null;
        return (await recoveryKeyParts(text)).auth;
    }

    async function lockWithNewRecoveryKey(privateKey) {
        const bytes = getRandomBytes(32);
        const iv = getRandomBytes(WRAP_ALG.ivBytes);
        const { auth, wrapKey } = await recoveryKeyParts(bytes);
        const pkcs8 = await subtle.exportKey('pkcs8', privateKey);
        const wrapped = await subtle.encrypt({ name: WRAP_ALG.name, iv, additionalData: enc.encode(RECOVERY_LABEL) }, wrapKey, pkcs8);
        return { displayKey: recoveryKeyToText(bytes), auth, wrapped: arrayBufferToBase64(wrapped), iv: arrayBufferToBase64(iv.buffer) };
    }

    // Older bundles are locked directly with a PBKDF2 key, and migrate at their next login
    async function deriveLegacyWrapKey(password, salt, kdf) {
        const keyMaterial = await subtle.importKey('raw', enc.encode(password), { name: 'PBKDF2' }, false, ['deriveKey']);
        return subtle.deriveKey(
            { name: kdf.name, salt: new Uint8Array(salt), iterations: kdf.iterations, hash: kdf.hash },
            keyMaterial,
            { name: WRAP_ALG.name, length: WRAP_ALG.length },
            false,
            ['decrypt']
        );
    }

    /**
     * Decrypt an encrypted private key blob using password and stored KDF params.
     *
     * @param {string} password
     * @param {string} encPrivKeyB64
     * @param {string} saltB64
     * @param {string} ivB64
     * @param {{ name: string, hash: string, iterations: number }} kdfParams
     * @returns {Promise<CryptoKey>} non-extractable private key (Priv_U)
     */
    /**
     * The account's public key, worked out from the private key and checked against the server's copy. Every file key
     * this browser seals goes to this key, so a server that sent someone else's could read new files. A mismatch stops.
     */
    async function verifiedPublicKey(pkcs8, serverSpkiB64) {
        const full = await subtle.importKey('pkcs8', pkcs8, USER_KEY_PAIR_ALG, true, ['decrypt']);
        const jwk = await subtle.exportKey('jwk', full);
        const derived = await subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e, ext: true }, USER_KEY_PAIR_ALG, true, ['encrypt']);
        const mine = new Uint8Array(await subtle.exportKey('spki', derived));
        let served = new Uint8Array(0);
        try { served = new Uint8Array(base64ToArrayBuffer(String(serverSpkiB64 || '').replace(/\s/g, ''))); } catch (error) { /* compared as empty */ }
        if (mine.length !== served.length || mine.some((byte, index) => byte !== served[index])) {
            throw new Error('The server sent a public key that doesn\'t belong to your account, so Boxed stopped to keep your files safe. Please contact support.');
        }
        return derived;
    }

    async function decryptPrivateKeyFromStorage(password, encPrivKeyB64, saltB64, ivB64, kdfParams, extractable = false) {
        const salt = base64ToArrayBuffer(saltB64);
        const iv = new Uint8Array(base64ToArrayBuffer(ivB64));
        const ciphertext = base64ToArrayBuffer(encPrivKeyB64);

        const effectiveKdf = {
            name: kdfParams && kdfParams.name ? kdfParams.name : KDF_PARAMS.name,
            hash: kdfParams && kdfParams.hash ? kdfParams.hash : KDF_PARAMS.hash,
            iterations: kdfParams && kdfParams.iterations ? kdfParams.iterations : KDF_PARAMS.iterations
        };

        const kPw = effectiveKdf.name === ARGON_KDF_NAME
            ? (await deriveSecrets(password, salt, { argon2: argonSettings(effectiveKdf.hash) })).wrapKey
            : effectiveKdf.name === SPLIT_KDF.name
            ? (await deriveSecrets(password, salt, effectiveKdf.iterations)).wrapKey
            : await deriveLegacyWrapKey(password, salt, effectiveKdf);

        const pkcs8 = await subtle.decrypt(
            {
                name: WRAP_ALG.name,
                iv
            },
            kPw,
            ciphertext
        );

        const privateKey = await subtle.importKey(
            'pkcs8',
            pkcs8,
            USER_KEY_PAIR_ALG,
            extractable,
            ['decrypt']
        );

        return privateKey;
    }

    /**
     * Generate a random per-file AES-GCM key (K_file).
     *
     * NOTE: We mark this key as extractable so that we can export its raw bytes
     * in encryptFileKeyForRecipient() in order to wrap it to a recipient's
     * public key (RSA-OAEP). The raw bytes are never stored unencrypted at rest
     * and are wiped from memory after use.
     *
     * @returns {Promise<CryptoKey>}
     */
    async function generateFileKey() {
        const key = await subtle.generateKey(
            {
                name: FILE_KEY_ALG.name,
                length: FILE_KEY_ALG.length
            },
            true, // extractable so we can export raw bytes for wrapping; never persisted
            ['encrypt', 'decrypt']
        );

        return key;
    }

    /**
     * Encrypt arbitrary bytes (ArrayBuffer) with a given AES-GCM key (K_file).
     *
     * @param {CryptoKey} key
     * @param {ArrayBuffer} plainBuffer
     * @returns {Promise<{ cipherBuffer: ArrayBuffer, iv: string }>}
     */
    async function encryptBytesWithFileKey(key, plainBuffer) {
        const iv = getRandomBytes(FILE_KEY_ALG.ivBytes);

        const cipherBuffer = await subtle.encrypt(
            {
                name: FILE_KEY_ALG.name,
                iv
            },
            key,
            plainBuffer
        );

        return {
            cipherBuffer,
            iv: arrayBufferToBase64(iv.buffer)
        };
    }

    /**
     * Decrypt bytes with a given AES-GCM K_file and base64 IV.
     *
     * @param {CryptoKey} key
     * @param {ArrayBuffer} cipherBuffer
     * @param {string} ivB64
     * @returns {Promise<ArrayBuffer>}
     */
    async function decryptBytesWithFileKey(key, cipherBuffer, ivB64) {
        const iv = new Uint8Array(base64ToArrayBuffer(ivB64));
        const plainBuffer = await subtle.decrypt(
            {
                name: FILE_KEY_ALG.name,
                iv
            },
            key,
            cipherBuffer
        );
        return plainBuffer;
    }

    /**
     * Encrypt a per-file key K_file under a recipient's public key (Pub_U or link key).
     *
     * This uses RSA-OAEP directly on the raw AES key material. Since K_file is small
     * (256 bits), this is safe and efficient enough.
     *
     * @param {CryptoKey} recipientPublicKey (RSA-OAEP)
     * @param {CryptoKey} fileKey (AES-GCM K_file; extractable=false is OK as long as we can export raw)
     * @returns {Promise<string>} base64 ciphertext Enc(K_file, Pub_recipient)
     */
    async function encryptFileKeyForRecipient(recipientPublicKey, fileKey) {
        // Temporarily export raw K_file bytes. We rely on the fact that this function is only
        // used in controlled flows and that the exported bytes are never stored unencrypted.
        const raw = await subtle.exportKey('raw', fileKey);

        const cipher = await subtle.encrypt(
            {
                name: USER_KEY_PAIR_ALG.name
            },
            recipientPublicKey,
            raw
        );

        // Best-effort: zero-out raw bytes
        const rawView = new Uint8Array(raw);
        rawView.fill(0);

        return arrayBufferToBase64(cipher);
    }

    /**
     * Decrypt a wrapped K_file using the current user's private key.
     *
     * @param {CryptoKey} privateKey (Priv_U)
     * @param {string} encKFileB64
     * @returns {Promise<CryptoKey>} non-extractable AES-GCM key K_file
     */
    // ---- Own file keys: MACs under the account secret ----------------------------

    /** The MAC of one of this account's own grants, or null while locked. Only this account's devices can make it. */
    /** Whether an upload-only API token really sent this key: its HMAC under the token's delivery key */
    // via: { token (public id), key (its delivery key, sealed with this account's secret key), mac }. Only tokens that
    // can upload get a sealed delivery key, and only this account's browsers can make one.
    async function tokenDeliveryValid(via, grant) {
        try {
            if (!currentIdentity || !currentIdentity.secretKey || !via || !via.key || !via.mac) return false;
            const sealed = new Uint8Array(base64ToArrayBuffer(via.key));
            const raw = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: sealed.subarray(0, 12), additionalData: enc.encode(`boxed-api-delivery-v1|${via.token}`) },
                currentIdentity.secretKey, sealed.subarray(12)));
            const key = await subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
            raw.fill(0);
            return await subtle.verify('HMAC', key, base64ToArrayBuffer(via.mac), enc.encode(`boxed-api-delivery-v1|${grant}`));
        } catch (error) {
            return false;
        }
    }

    /**
     * Whether one of this account's request links really sent this key: the
     * sender's HMAC of the grant under the link's delivery key, which comes from the link's #k= secret. The key is the
     * copy sealed with this account's secret key and bound to the delivering link's id, so only this account's browsers
     * made it and a sealed key can't be passed off as another link's.
     * proof: { link_id, gen, delivery_key_sealed, mac }. gen is the generation of the link's
     * address the sealed key belongs to (1 when left out: links from before generations). It is bound into the seal,
     * so the number can't be changed without the key failing to open. A proof from a generation below the one this
     * account remembers for the link, or from a link this account deleted, is refused (js/link-keys.js): that is what
     * makes "New address" retire the old address's proofs.
     */
    async function linkDeliveryValid(proof, grant) {
        try {
            if (!currentIdentity || !currentIdentity.secretKey || !proof || typeof grant !== 'string' || typeof proof.mac !== 'string') return false;
            if (!window.BoxedLinkKeys || typeof window.BoxedLinkKeys.openDeliveryKey !== 'function') return false;
            const linkId = Number(proof.link_id);
            if (!Number.isSafeInteger(linkId) || linkId <= 0) return false;
            const gen = proof.gen === undefined || proof.gen === null ? 1 : proof.gen;
            if (typeof gen !== 'number' || !Number.isSafeInteger(gen) || gen < 1) return false;
            if (typeof window.BoxedLinkKeys.memory === 'function') {
                const seen = await window.BoxedLinkKeys.memory(linkId);
                // Below the generation remembered, or the one the link was deleted at
                if (gen < seen.gen || (seen.retired && gen <= seen.gen)) return false;
            }
            const key = await window.BoxedLinkKeys.openDeliveryKey(String(linkId), proof.delivery_key_sealed, gen);
            if (!key) return false;
            return await subtle.verify('HMAC', key, base64ToArrayBuffer(proof.mac), enc.encode(`boxed-link-delivery-v1|${grant}`));
        } catch (error) {
            return false;
        }
    }

    async function grantMac(grant) {
        if (!currentIdentity || typeof grant !== 'string') return null;
        const mac = await subtle.sign('HMAC', currentIdentity.macKey, enc.encode(`boxed-own-grant-v1|${grant}`));
        return arrayBufferToBase64(mac);
    }

    /**
     * Marks a document as written by this account (js/documents/doc-format.js): an HMAC, under the account's own MAC
     * key, of a fingerprint of the document's Word parts. With its own label, so it can never stand in for a grant's
     * MAC or the other way round. Null while locked.
     */
    async function documentMac(fingerprint) {
        if (!currentIdentity || typeof fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(fingerprint)) return null;
        const mac = await subtle.sign('HMAC', currentIdentity.macKey, enc.encode(`boxed-document-v1|${fingerprint}`));
        return arrayBufferToBase64(mac);
    }

    /**
     * Which grant a stamp is for, sent with every confirm: the SHA-256 of the grant string, in hex. The server stamps
     * a row only if it still holds that very grant, so a key that replaced it since the browser looked (an upload-only
     * token or a locked app saving over the file) is left unstamped and checked on its own later.
     */
    async function grantHash(grant) {
        const digest = new Uint8Array(await subtle.digest('SHA-256', enc.encode(String(grant))));
        return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
    }

    async function postGrants(action, body) {
        const response = await window.csrfFetch(`includes/grants_api.php?action=${action}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        const data = await response.json();
        if (!data.success) throw new Error(data.message || 'The request failed.');
        return data;
    }

    async function getGrants(query) {
        const data = await (await fetch(`includes/grants_api.php?${query}`, { credentials: 'same-origin' })).json();
        if (!data.success) throw new Error(data.message || 'The request failed.');
        return data;
    }

    const notMine = () => Object.assign(new Error("This file's key wasn't made by your account, so Boxed won't open it. Please contact support."), { permanent: true, untrusted: true });
    // "file:<id>" or "version:<id>" -> Promise<boolean>, so each asks once per visit. An answer is for that one thing:
    // saying yes to a file says nothing about its older versions, whose keys are other keys.
    const askedAbout = new Map();

    /**
     * Before opening one of this account's own files: a wrong MAC is refused; a missing one (made before this check
     * existed, while a device was locked, or by someone else) asks first, and if the person goes ahead, is confirmed.
     */
    async function checkOwnGrant(grant, mac, fileId, confirmAs, name) {
        // The account keys didn't load (setIdentity failed): nothing can be checked or stamped, so it's an error to
        // fix by reloading, never a question to answer, and trying again without a reload can't help (permanent)
        if (!currentIdentity) throw Object.assign(new Error("Boxed couldn't load your keys. Reload and try again."), { permanent: true, keysFailed: true });
        const expected = await grantMac(grant);
        if (mac) {
            if (mac !== expected) throw notMine();
            return;
        }
        // An older version confirms its own grant, never the file's
        const target = confirmAs || (fileId !== undefined && fileId !== null ? { kind: 'file', id: fileId } : null);
        // One that arrived after this unlock's check (a folder token's or a share member's upload, a request link's
        // delivery, say): the same check, for just this one, before asking
        let linkTitle = null;
        if (target) {
            const vouched = await vouchNow(target, grant, fileId);
            if (vouched.ok) return;
            // The request link the server says sent it, for the question's wording only (Task 5's dialog)
            linkTitle = vouched.linkTitle;
        }
        const askKey = target ? `${target.kind === 'version' ? 'version' : 'file'}:${target.id}` : `file:${fileId}`;
        if (!askedAbout.has(askKey)) {
            const shownName = typeof name === 'string' && name !== '' ? name : null;
            if (window.BoxedGrantAck && typeof window.BoxedGrantAck.ask === 'function') {
                askedAbout.set(askKey, window.BoxedGrantAck.ask({ fileId, name: shownName, linkTitle, key: askKey }));
            } else {
                // A page without the dialog (js/grant-ack.js): the browser's own question, in the same words
                askedAbout.set(askKey, Promise.resolve(window.confirm(
                    (linkTitle ? 'This file came through your request link \u201c' + linkTitle + '\u201d. Boxed can\'t confirm it was sent from that page.' : "Boxed can't confirm you added this file. It may have come from a device that was locked, someone you share with, or a change Boxed didn't expect.")
                    + (shownName ? '\n\n' + shownName : '') + '\n\nOpen it only if you expected it.')));
            }
        }
        if (!(await askedAbout.get(askKey))) throw Object.assign(new Error('Not opened.'), { permanent: true, declined: true });
        if (target) grantHash(grant).then((hash) => postGrants('confirm', { kind: target.kind, items: [{ id: Number(target.id), mac: expected, grant_hash: hash }] })).catch(() => {});
    }

    /**
     * The MAC for an unconfirmed grant this device can vouch for without asking, or null (see confirmOwnGrants and
     * the grants list).
     */
    async function vouchFor(row, kind = 'file') {
        // Another row of this account's with the very same grant string already carries the account's stamp (a copy,
        // or a restored version). Used only if it is the stamp for this grant: a MAC only this account's devices can
        // make, so anything else the server sends here is ignored
        if (typeof row.same_grant_mac === 'string' && row.same_grant_mac !== '' && row.same_grant_mac === await grantMac(row.grant)) return row.same_grant_mac;
        if (row.by_member) {
            if (!window.BoxedShares) return null;
            const proof = row.upload_proof || null;
            const fileId = row.file_id ?? row.id;
            // An Uploader's own signed grant (p.…), kept from before catch-up put the key under the folder key (or the
            // file left the folder): checked below exactly as when it was the folder's copy
            let shareGrant = row.share_grant;
            if (proof && typeof proof.kept_grant === 'string' && /^p\.[A-Za-z0-9+\/=]+\.[A-Za-z0-9+\/=]+\.\d+$/.test(proof.kept_grant)
                && !/^share:\d+:\d+:\d+:p\./.test(String(shareGrant || ''))
                && Number.isSafeInteger(Number(proof.share)) && Number.isSafeInteger(Number(proof.version)) && Number.isSafeInteger(Number(fileId))) {
                shareGrant = `share:${Number(proof.share)}:${Number(proof.version)}:${Number(fileId)}:${proof.kept_grant}`;
            }
            if (!shareGrant) {
                // No folder copy: the file has left the folder. An Editor's or Admin's signature is over this very
                // copy of the owner's key, so it still says who sent it. Checked as always: a share this account owns
                // (checkMemberUpload refuses any other), and a signer the owner's list names an Editor or Admin now
                if (!proof || proof.kind !== 'member' || !Number.isSafeInteger(Number(proof.share)) || typeof window.BoxedShares.checkMemberUpload !== 'function') return null;
                return (await window.BoxedShares.checkMemberUpload(Number(proof.share), proof.version, fileId, row.grant, proof.signer, proof.sig)) ? grantMac(row.grant) : null;
            }
            // 1. Proof that someone allowed to add files sent this very copy of the key. A matching folder copy alone
            //    isn't enough: this account's own browser copies keys into the folder when it catches up (and would copy
            //    one the server planted too), and Viewers and read-only tokens hold the folder key as well.
            //    - token: HMAC under the token's delivery key. Only tokens that can upload get a delivery key sealed
            //      with this account's secret key, which only this account's browsers can make.
            //    - member: an Editor's or Admin's signature, checked against their keys in the owner's signed list.
            //    - An Uploader's own grant (p.…) is signed by them, and unwrapGrant below checks that signature.
            //    Only through a share this account owns: one the server says it joined proves nothing.
            const shareOf = /^share:(\d+):\d+:\d+:(?:(p\.[^:]*\.(\d+))$)?/.exec(String(shareGrant));
            if (!shareOf || typeof window.BoxedShares.isOwnShare !== 'function' || !(await window.BoxedShares.isOwnShare(Number(shareOf[1])))) return null;
            // An Uploader's grant counts only if its signer may add files (not a Viewer, who can open grants too)
            let proven = !!shareOf[2] && typeof window.BoxedShares.checkUploadSigner === 'function'
                && await window.BoxedShares.checkUploadSigner(Number(shareOf[1]), Number(shareOf[3]));
            if (!proven && proof && proof.kind === 'token') proven = await tokenDeliveryValid(proof, row.grant);
            if (!proven && proof && proof.kind === 'member' && typeof window.BoxedShares.checkMemberUpload === 'function') {
                proven = await window.BoxedShares.checkMemberUpload(Number(shareOf[1]), proof.version, fileId, row.grant, proof.signer, proof.sig);
            }
            if (!proven) return null;
            // 2. And the owner's key and the members' key are the same key
            try {
                const viaShare = new Uint8Array(await subtle.exportKey('raw', await window.BoxedShares.unwrapGrant(shareGrant, fileId)));
                const own = new Uint8Array(await subtle.decrypt({ name: USER_KEY_PAIR_ALG.name }, currentUserPrivateKey, base64ToArrayBuffer(row.grant)));
                const same = viaShare.length === own.length && viaShare.every((b, i) => b === own[i]);
                viaShare.fill(0); own.fill(0);
                return same ? await grantMac(row.grant) : null;
            } catch (e) { return null; /* not confirmed; it asks when opened */ }
        }
        // The next two hold for an older version as for a file: the server keeps the proof a version's contents
        // arrived with, and it is checked here against the version's own grant (row.grant), never the file's
        if (row.via_token) {
            // Sent by one of this account's upload-only API tokens, proven with the token's delivery key, which only
            // this account can open: a key the server slipped in has no such proof
            return (await tokenDeliveryValid(row.via_token, row.grant)) ? await grantMac(row.grant) : null;
        }
        if (row.link_proof) {
            // Put straight into a folder by one of this account's request links, proven with the link's delivery key,
            // which only this account can open: a key the server slipped in has no such proof
            return (await linkDeliveryValid(row.link_proof, row.grant)) ? await grantMac(row.grant) : null;
        }
        // Anything else (a request link's delivery without its proof, a file from before keys were stamped, an app's
        // upload) only the person can vouch for: it asks once when opened.
        return null;
    }

    /**
     * True if one of this account's own file keys can be shared without asking anyone: it carries this account's stamp
     * for that very grant, or this device can vouch for it now (a proof from a request link, a folder token or a share
     * member, checked exactly as at unlock), in which case it is stamped too. Never asks the person; false otherwise,
     * and the file waits until they open it and say yes. row: { id, owner_grant, grant_mac }.
     */
    async function grantConfirmed(row) {
        if (!currentIdentity || !row || typeof row.owner_grant !== 'string' || row.owner_grant === '') return false;
        const expected = await grantMac(row.owner_grant);
        if (row.grant_mac) return row.grant_mac === expected;
        const id = Number(row.id);
        if (!Number.isSafeInteger(id) || id <= 0) return false;
        try {
            const one = await getGrants(`action=unconfirmed_one&kind=file&id=${id}`);
            const item = one.item;
            if (!item || item.grant !== row.owner_grant) return false;
            const mac = await vouchFor(item, 'file');
            if (!mac || mac !== expected) return false;
            await postGrants('confirm', { kind: 'file', items: [{ id, mac, grant_hash: await grantHash(row.owner_grant) }] });
            return true;
        } catch (e) { return false; }
    }

    /** The same for an older version's key: only its stamp counts (versions never hold anything up) */
    async function versionGrantConfirmed(row) {
        if (!currentIdentity || !row || typeof row.owner_grant !== 'string' || !row.owner_grant_mac) return false;
        return row.owner_grant_mac === await grantMac(row.owner_grant);
    }

    /**
     * Vouches for one file or version as it's opened. ok: it's now confirmed (no need to ask). linkTitle: the request
     * link the server says sent it (its current title, or the one saved when it was deleted), or null; for the
     * question's wording only, never as proof.
     */
    async function vouchNow(target, grant, fileId) {
        let linkTitle = null;
        try {
            if (!currentUserPrivateKey) return { ok: false, linkTitle };
            const kind = target.kind === 'version' ? 'version' : 'file';
            const one = await getGrants(`action=unconfirmed_one&kind=${kind}&id=${Number(target.id)}`);
            // Only for the very grant being opened
            if (!one.item || one.item.grant !== grant || Number(one.item.id) !== Number(target.id)) return { ok: false, linkTitle };
            // ...and for the file being opened, so a folder copy of some other file's key can't stand in for it
            if (kind === 'version' && (fileId === undefined || fileId === null || Number(one.item.file_id) !== Number(fileId))) return { ok: false, linkTitle };
            if (kind === 'file' && one.item.via_link === true && typeof one.item.link_title === 'string' && one.item.link_title !== '') linkTitle = one.item.link_title;
            const mac = await vouchFor(one.item, kind);
            if (!mac) return { ok: false, linkTitle };
            await postGrants('confirm', { kind, items: [{ id: Number(target.id), mac, grant_hash: await grantHash(grant) }] });
            return { ok: true, linkTitle };
        } catch (e) {
            return { ok: false, linkTitle };
        }
    }

    /**
     * Confirms own grants this device can vouch for, once per unlock: files the account's upload-only tokens sent
     * (with their delivery proof), and files a folder token or an Editor or Admin added to the owner's shared folder
     * (with their proof, and a key that matches the folder's copy). Everything else asks when opened. The arguments
     * are kept for callers; nothing is confirmed in bulk any more.
     */
    let confirming = false;
    async function confirmOwnGrants(knownDevice, ownerTag) {
        if (confirming || !currentIdentity || !currentUserPrivateKey) return;
        confirming = true;
        try {
            // No confirming in bulk: whether that was done before is only the server's word, so files from before keys
            // were stamped ask once each when opened instead
            for (const kind of ['file', 'version']) {
                let after = 0;
                for (;;) {
                    const page = await getGrants(`action=unconfirmed&kind=${kind}&after=${after}`);
                    const items = [];
                    for (const row of page.items) {
                        after = Math.max(after, row.id);
                        const mac = await vouchFor(row, kind);
                        if (mac) items.push({ id: row.id, mac, grant_hash: await grantHash(row.grant) });
                    }
                    if (items.length) await postGrants('confirm', { kind, items });
                    if (!page.more) break;
                }
            }
        } catch (error) {
            console.warn('Could not confirm file keys:', error.message);
        } finally {
            confirming = false;
        }
        // After that, the one-time question about files from before Boxed kept track of where files came from
        // (js/grant-ack.js). It never holds anything up.
        try {
            if (window.BoxedGrantAck && typeof window.BoxedGrantAck.legacy === 'function') Promise.resolve(window.BoxedGrantAck.legacy(ownerTag)).catch(() => {});
        } catch (error) { /* the question is asked another time */ }
    }

    /**
     * "Trust them all" on that one-time question: stamps the files and older versions the server lists as being from
     * before origins were kept (the grants list), a page at a time. Nothing else is touched:
     *   - only rows that list returns, and never more than `limit`, the number the person was shown and agreed to;
     *   - only a key made for this account (it opens with the account's private key), never a share's grant;
     *   - the stamp is the account's own MAC, and the server saves it only on this account's own unstamped rows.
     * Resolves to how many were saved. If it stops partway, what's left asks when it's opened, unless the caller
     * finishes it later: note(left, done), if given, hears how many of `limit` are still allowed just before each
     * batch is sent (so a count kept from it can never allow more than the person agreed to, even if the answer to
     * that request is lost), and done = true once there is nothing more to do (the lists ran out or the limit did).
     * js/grant-ack.js keeps that count in this browser and calls again with it at the next unlock.
     */
    async function trustLegacy(limit, note) {
        let left = Number.isSafeInteger(limit) && limit > 0 ? limit : 0;
        let saved = 0;
        let finished = false;
        const tell = (done) => { try { if (typeof note === 'function') note(left, done); } catch (e) { /* the caller's note is its own business */ } };
        try {
            if (!currentIdentity || !currentUserPrivateKey) return saved;
            for (const kind of ['file', 'version']) {
                let after = 0;
                while (left > 0) {
                    const page = await getGrants(`action=legacy_list&kind=${kind}&after=${after}`);
                    const rows = Array.isArray(page.items) ? page.items : [];
                    const items = [];
                    const from = after;
                    for (const row of rows) {
                        const id = Number(row && row.id);
                        if (!Number.isSafeInteger(id) || id <= after) continue;
                        after = id;
                        if (left <= 0) break;
                        if (typeof row.grant !== 'string' || row.grant === '') continue;
                        if (window.BoxedShares && typeof window.BoxedShares.isShareGrant === 'function' && window.BoxedShares.isShareGrant(row.grant)) continue;
                        try {
                            const raw = new Uint8Array(await subtle.decrypt({ name: USER_KEY_PAIR_ALG.name }, currentUserPrivateKey, base64ToArrayBuffer(row.grant)));
                            const isKey = raw.length === 32;
                            raw.fill(0);
                            if (!isKey) continue;
                        } catch (e) { continue; /* not a key made for this account */ }
                        const mac = await grantMac(row.grant);
                        if (!mac) continue;
                        items.push({ id, mac, grant_hash: await grantHash(row.grant) });
                        left--;
                    }
                    if (items.length) {
                        tell(false);
                        saved += (await postGrants('confirm', { kind, items })).saved || 0;
                    }
                    if (!page.more || after === from) break; // a list that doesn't move on is never asked twice
                }
            }
            finished = true;
        } catch (error) {
            console.warn('Could not finish trusting older files:', error.message);
        }
        if (finished) tell(true);
        return saved;
    }

    /**
     * The same check for one share's waiting files only, run by js/shares.js just before this account's browser removes
     * or downgrades a member or stops the share: a member's proof counts only against the member list as it is, so
     * this is the last moment those files can be vouched for without asking. Nothing is confirmed that an unlock
     * wouldn't confirm. Errors are the caller's to ignore; it never holds the change up. `until`, if given, is an
     * object whose `stop` the caller sets to end the check early (when it has waited long enough).
     */
    async function confirmShareGrants(shareId, until) {
        const share = Number(shareId);
        if (!Number.isSafeInteger(share) || share <= 0) return 0;
        return confirmSome(`share=${share}`, until);
    }

    /**
     * And for one request link's waiting files, run by js/pages/inbox.js just before this account's browser deletes
     * the link or gives it a new address: the link's delivery key goes with either, and without it the sender's proof
     * can't be checked, so this is the last moment those files (and older versions that kept the link's proof) can be
     * vouched for without asking. The same check as at unlock, nothing more; same `until`, and never holds the change up.
     */
    async function confirmLinkGrants(linkId, until) {
        const link = Number(linkId);
        if (!Number.isSafeInteger(link) || link <= 0) return 0;
        return confirmSome(`link=${link}`, until);
    }

    // The unlock check over the rows one filter of the server's list names (a filter only: each row is vouched for
    // exactly as at unlock)
    async function confirmSome(filter, until) {
        if (!currentIdentity || !currentUserPrivateKey) return 0;
        if (until && until.stop) return 0;
        let saved = 0;
        for (const kind of ['file', 'version']) {
            let after = 0;
            for (;;) {
                if (until && until.stop) return saved;
                const page = await getGrants(`action=unconfirmed&kind=${kind}&after=${after}&${filter}`);
                const items = [];
                for (const row of page.items) {
                    if (until && until.stop) return saved;
                    after = Math.max(after, row.id);
                    const mac = await vouchFor(row, kind).catch(() => null);
                    if (mac) items.push({ id: row.id, mac, grant_hash: await grantHash(row.grant) });
                }
                if (until && until.stop) return saved;
                if (items.length) saved += (await postGrants('confirm', { kind, items })).saved || 0;
                if (!page.more) break;
            }
        }
        return saved;
    }

    async function decryptFileKeyForCurrentUser(privateKey, encKFileB64, expectedFileId, expectedMac, confirmAs, name) {
        // A member of a share opens the file key with the share's key instead (js/shares.js), checking it is the
        // grant for the file that was asked for
        if (window.BoxedShares && window.BoxedShares.isShareGrant(encKFileB64)) return window.BoxedShares.unwrapGrant(encKFileB64, expectedFileId);
        // One of this account's own files: callers that pass the grant's MAC (even null) get it checked
        if (expectedMac !== undefined) await checkOwnGrant(encKFileB64, expectedMac, expectedFileId, confirmAs, name);
        const cipher = base64ToArrayBuffer(encKFileB64);
        const rawKFile = await subtle.decrypt(
            {
                name: USER_KEY_PAIR_ALG.name
            },
            privateKey,
            cipher
        );

        // Import K_file as extractable so that caller flows (e.g. link sharing)
        // can temporarily export and wrap it with another symmetric key.
        // Raw bytes must never be persisted and should be zeroed after use.
        const kFile = await subtle.importKey(
            'raw',
            rawKFile,
            {
                name: FILE_KEY_ALG.name,
                length: FILE_KEY_ALG.length
            },
            true, // extractable: true (needed to wrap K_file, never stored at rest)
            ['encrypt', 'decrypt']
        );

        // Best-effort: zero-out raw bytes
        const rawView = new Uint8Array(rawKFile);
        rawView.fill(0);

        return kFile;
    }

    /**
     * In-memory cache for the current session's keys.
     * These are cleared on reload; integrate with inactivity lock to clear references.
     */
    let currentUserPrivateKey = null;
    let currentUserPublicKey = null;
    let currentIdentity = null; // { signingKey, signingPublic (raw bytes), secretKey, macKey } or null

    /*
     * Keys derived from the account's RSA private key: nothing new is stored, every device
     * that can unlock the account derives the same ones, and a server can't substitute them.
     *   - an Ed25519 signing key, whose public half is published and covered by safety codes;
     *   - an account secret: an AES-GCM key and an HMAC key for things only this account should be able to make.
     * The input is the RSA private exponent d, the same bytes on every platform.
     */
    const ED25519_PKCS8_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
    const b64url = (text) => new Uint8Array(base64ToArrayBuffer(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4)));

    async function deriveIdentity(pkcs8) {
        const jwk = await subtle.exportKey('jwk', await subtle.importKey('pkcs8', pkcs8, USER_KEY_PAIR_ALG, true, ['decrypt']));
        const d = b64url(jwk.d);
        const material = await subtle.importKey('raw', d, 'HKDF', false, ['deriveBits', 'deriveKey']);
        d.fill(0);
        const params = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(info) });
        const identity = {
            signingKey: null,
            signingPublic: null,
            secretKey: await subtle.deriveKey(params('boxed-account-secret-v1'), material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
            macKey: await subtle.deriveKey(params('boxed-account-mac-v1'), material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign', 'verify']),
        };
        const seed = new Uint8Array(await subtle.deriveBits(params('boxed-signing-v1'), material, 256));
        const der = new Uint8Array(ED25519_PKCS8_PREFIX.length + 32);
        der.set(ED25519_PKCS8_PREFIX); der.set(seed, ED25519_PKCS8_PREFIX.length);
        seed.fill(0);
        try {
            // Extractable only long enough to read the public half, then imported again without that
            const full = await subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
            identity.signingPublic = b64url((await subtle.exportKey('jwk', full)).x);
            identity.signingKey = await subtle.importKey('pkcs8', der, { name: 'Ed25519' }, false, ['sign']);
        } catch (error) {
            // This browser has no Ed25519: everything else works, sharing says it isn't available here
            console.warn('Ed25519 is not available in this browser:', error && error.message);
        } finally {
            der.fill(0);
        }
        return identity;
    }

    async function setIdentity(pkcs8) {
        try { currentIdentity = await deriveIdentity(pkcs8); } catch (error) { currentIdentity = null; console.warn('Could not derive account keys:', error); }
        // Locked mode: tell the server this session holds the keys, so it sends the account's lists again
        if (currentIdentity) proveKeys().catch(() => {});
    }

    /*
     * "Stay unlocked after reload" (off unless chosen in Settings).
     *
     * At a password unlock, the private key is locked twice and kept in this browser's IndexedDB:
     *   inner: AES-GCM with a random half the server keeps for this signed-in session only
     *   outer: AES-GCM with a device key made here, stored as a non-extractable CryptoKey (script can use it,
     *          never read it)
     * Neither half opens it alone. The server hands its half back only to the same session while it's unlocked,
     * and deletes it when the session signs out or the time runs out, so the copy here goes dead with it.
     * It's kept through a lock, but only released again after the PIN or password unlocks the session.
     * Nothing here ever stores the key, the password or the server half in readable form.
     */
    const STAY_DB = 'boxed-stay-unlocked';
    const STAY_STORE = 'copies';
    const STAY_ENTRY = 'current';
    const STAY_LABEL = 'boxed-stay-unlocked-v1:';

    function stayStore(mode, run) {
        return new Promise((resolve, reject) => {
            if (!window.indexedDB) { reject(new Error('IndexedDB unavailable')); return; }
            const open = indexedDB.open(STAY_DB, 1);
            open.onupgradeneeded = () => open.result.createObjectStore(STAY_STORE);
            open.onerror = () => reject(open.error);
            open.onsuccess = () => {
                const db = open.result;
                const tx = db.transaction(STAY_STORE, mode);
                const request = run(tx.objectStore(STAY_STORE));
                tx.oncomplete = () => { db.close(); resolve(request ? request.result : undefined); };
                tx.onerror = tx.onabort = () => { db.close(); reject(tx.error); };
            };
        });
    }

    // Workspaces: a space tab keeps its own copy (only if Stay unlocked is on for that space; the server decides)
    const stayEntry = () => (activeSpace ? 'space-' + activeSpace : STAY_ENTRY);
    const stayClearLocal = () => stayStore('readwrite', (store) => store.delete(stayEntry())).catch(() => {});

    // Which account the copy belongs to, without keeping the email itself in this browser
    async function stayAccountTag() {
        const email = String(window.boxedUserEmail || '').trim().toLowerCase();
        if (!email) return '';
        const digest = new Uint8Array(await subtle.digest('SHA-256', enc.encode('boxed-stay-account-v1|' + email)));
        return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
    }

    async function stayPost(action, body) {
        if (typeof window.csrfFetch !== 'function') return { status: 0, data: {} };
        const response = await window.csrfFetch('includes/stay_unlocked_api.php?action=' + action, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body || {})
        });
        let data = {};
        try { data = await response.json(); } catch (error) { /* stays empty */ }
        return { status: response.status, data };
    }

    // Saves the twice-locked copy if Settings allow it. Never throws: an unlock must not fail because of this.
    // The latest save, so a page about to leave (the welcome page) can wait for it
    let stayPending = Promise.resolve();
    function stayRemember(pkcs8) {
        stayPending = stayRememberNow(pkcs8);
        return stayPending;
    }
    async function stayRememberNow(pkcs8) {
        if (typeof window.csrfFetch !== 'function' || !window.indexedDB) return;
        const copy = new Uint8Array(pkcs8.byteLength);
        copy.set(new Uint8Array(pkcs8));
        try {
            const { data } = await stayPost('save');
            if (!data.success || !data.enabled) { await stayClearLocal(); return; }
            const half = new Uint8Array(base64ToArrayBuffer(data.half));
            const serverKey = await subtle.importKey('raw', half, { name: 'AES-GCM' }, false, ['encrypt']);
            half.fill(0);
            const deviceKey = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
            const aad = enc.encode(STAY_LABEL + data.id);
            const innerIv = getRandomBytes(12);
            const outerIv = getRandomBytes(12);
            const inner = await subtle.encrypt({ name: 'AES-GCM', iv: innerIv, additionalData: aad }, serverKey, copy);
            const outer = await subtle.encrypt({ name: 'AES-GCM', iv: outerIv, additionalData: aad }, deviceKey, inner);
            const account = await stayAccountTag();
            await stayStore('readwrite', (store) => store.put({
                id: data.id,
                account,
                expiresAt: Date.now() + (Number(data.expires_in) || 0) * 1000,
                deviceKey, innerIv, outerIv, blob: outer
            }, stayEntry()));
        } catch (error) {
            console.warn('Could not save the stay-unlocked copy:', error);
            await stayClearLocal();
        } finally {
            copy.fill(0);
        }
    }

    // Puts the saved copy back in memory. True only when the keys are loaded and checked.
    // Whether this browser holds a Stay Unlocked copy for this account that hasn't run out (the lock screen uses
    // it to offer the PIN first). Says nothing about the server's half, which may still be gone.
    async function stayHasCopy() {
        try {
            if (!window.indexedDB) return false;
            const entry = await stayStore('readonly', (store) => store.get(STAY_ENTRY));
            const account = await stayAccountTag();
            return !!(entry && entry.id && entry.deviceKey && account && entry.account === account && entry.expiresAt > Date.now());
        } catch (error) {
            return false;
        }
    }

    async function stayRestore() {
        // A space tab restores its own space's copy, which the server releases only while the space is still open
        // in this session (proven since the last lock): after a lock, the space's password is asked for again
        if (typeof window.csrfFetch !== 'function' || !window.indexedDB) return false;
        // The lock screen always wins
        if (window.bxStartLocked && window.bxUnlocked) return false;
        if (window.inactivityLock && window.inactivityLock.isLocked) return false;
        let entry = null;
        try { entry = await stayStore('readonly', (store) => store.get(stayEntry())); } catch (error) { return false; }
        if (!entry || !entry.id || !entry.deviceKey) return false;
        const account = await stayAccountTag();
        if (!account || entry.account !== account || !(entry.expiresAt > Date.now())) {
            await stayForget();
            return false;
        }
        let pkcs8 = null;
        try {
            const { status, data } = await stayPost('fetch', { id: entry.id });
            if (!data.success) {
                // Gone, expired or turned off: the copy here is dead. Locked or rate-limited: leave it alone.
                if (status === 404) await stayClearLocal();
                return false;
            }
            const half = new Uint8Array(base64ToArrayBuffer(data.half));
            const serverKey = await subtle.importKey('raw', half, { name: 'AES-GCM' }, false, ['decrypt']);
            half.fill(0);
            const aad = enc.encode(STAY_LABEL + entry.id);
            const inner = await subtle.decrypt({ name: 'AES-GCM', iv: entry.outerIv, additionalData: aad }, entry.deviceKey, entry.blob);
            pkcs8 = await subtle.decrypt({ name: 'AES-GCM', iv: entry.innerIv, additionalData: aad }, serverKey, inner);
            new Uint8Array(inner).fill(0);
            // Same check as a password unlock: the key must match this account's public key
            const bundle = await (await fetch('includes/keys_api.php?action=get_user_key_bundle', { credentials: 'same-origin' })).json();
            if (!bundle.success || !bundle.bundle) return false;
            currentUserPublicKey = await verifiedPublicKey(pkcs8, bundle.bundle.public_key);
            currentUserPrivateKey = await subtle.importKey('pkcs8', pkcs8, USER_KEY_PAIR_ALG, false, ['decrypt']);
            await setIdentity(pkcs8);
            return true;
        } catch (error) {
            console.warn('Saved copy did not open; asking for the password instead:', error);
            await stayForget();
            return false;
        } finally {
            if (pkcs8) new Uint8Array(pkcs8).fill(0);
        }
    }

    // Forgets the copy here and (unless localOnly) the server's half for this session
    async function stayForget(options = {}) {
        await stayClearLocal();
        if (!options.localOnly) {
            try { await stayPost('forget'); } catch (error) { /* the server forgets it on sign-out and expiry anyway */ }
        }
    }

    // ---- Proving this browser holds the private key --------------------------------------

    const bytesToB64 = (bytes) => arrayBufferToBase64(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));

    async function serverBundle() {
        const data = await (await fetch('includes/keys_api.php?action=get_user_key_bundle', { credentials: 'same-origin' })).json();
        if (!data.success || !data.has_bundle || !data.bundle) throw new Error('Your encryption key could not be loaded.');
        return data.bundle;
    }

    async function postKeys(action, body) {
        const response = await window.csrfFetch(`includes/keys_api.php?action=${action}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        let data = {};
        try { data = await response.json(); } catch (error) { /* stays empty */ }
        return data;
    }

    /** Puts the signing public key on the server if it has none. False if the server holds a different one. */
    async function publishSigningKey(identity, bundle) {
        if (!identity || !identity.signingPublic || typeof window.csrfFetch !== 'function') return false;
        const mine = bytesToB64(identity.signingPublic);
        if (bundle && bundle.signing_public_key) {
            if (bundle.signing_public_key !== mine) console.warn('The server holds a different signing key for this account.');
            return bundle.signing_public_key === mine;
        }
        const answer = await postKeys('publish_signing_key', { signing_key: mine });
        return answer.success === true && answer.signing_key === mine;
    }

    // The text the server checks (KeyProof::message): label, purpose, account, challenge and what it's bound to
    async function signProof(identity, userId, purpose, challenge, binding) {
        if (!identity || !identity.signingKey) throw Object.assign(new Error('Signing is not available in this browser.'), { noSigning: true });
        const message = enc.encode(['boxed-key-proof-v1', purpose, String(userId), challenge, binding].join('\n'));
        return bytesToB64(await subtle.sign({ name: 'Ed25519' }, identity.signingKey, message));
    }

    /*
     * Locked mode. Until this session proves it holds the keys, the server
     * refuses the account's file lists and changes with 423 keys_locked. After any unlock, setIdentity proves once;
     * a request refused with keys_locked proves (if the keys are here) and is sent again once, so a race at page load
     * doesn't show. Without the keys, 'boxed:keys-locked' asks the page to show the unlock screen.
     */
    // Workspaces: the space this tab works in (0 = the default space). Kept per tab, so two tabs can be in different
    // spaces. Every request to the site names it (X-Boxed-Space), and the server serves only that space
    let activeSpace = 0;
    const tabSpace = () => activeSpace;
    try { activeSpace = Number(window.sessionStorage && window.sessionStorage.getItem('boxed-space')) || 0; } catch (error) { activeSpace = 0; }
    const isSiteCall = (url) => {
        try {
            const here = window.location && window.location.href ? window.location.href : 'https://boxed.one/';
            const u = new URL(String(url), here);
            return u.origin === new URL(here).origin && /\/includes\//.test(u.pathname);
        } catch (error) { return false; }
    };
    function withSpace(input, init) {
        if (!activeSpace) return init;
        const url = typeof input === 'string' ? input : (input && input.url) || '';
        if (!isSiteCall(url)) return init;
        const next = Object.assign({}, init || {});
        const headers = new Headers(next.headers || (input && typeof input !== 'string' && input.headers) || undefined);
        // A call that names the default space itself (proving it from a space tab, to move files there) keeps it
        if (headers.get('X-Boxed-Space') !== '0') headers.set('X-Boxed-Space', String(activeSpace));
        next.headers = headers;
        return next;
    }
    if (typeof XMLHttpRequest !== 'undefined' && !XMLHttpRequest.prototype.__bxSpace) {
        const open = XMLHttpRequest.prototype.open;
        const send = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.__bxSpace = true;
        XMLHttpRequest.prototype.open = function (method, url, ...rest) { this.__bxUrl = url; return open.call(this, method, url, ...rest); };
        XMLHttpRequest.prototype.send = function (body) {
            if (activeSpace && isSiteCall(this.__bxUrl)) this.setRequestHeader('X-Boxed-Space', String(activeSpace));
            return send.call(this, body);
        };
    }

    let provingNow = null;
    // space: the space this identity is the key of (this tab's own by default). Proving another space from here is how
    // Settings opens one for a token (apiTokenKeys with a space).
    function proveKeys(identity = currentIdentity, space = activeSpace) {
        if (!identity || !identity.signingKey || typeof window.csrfFetch !== 'function') return Promise.resolve(false);
        if (space !== activeSpace) return proveOnce(identity, space);
        if (provingNow) return provingNow;
        provingNow = proveOnce(identity, space).finally(() => { provingNow = null; });
        return provingNow;
    }
    function proveOnce(identity, activeSpace) {
        // The default space proved from a space tab: both calls name it, or the tab's own space would be sent
        const asDefault = (init) => (!activeSpace && tabSpace() ? Object.assign({}, init, { headers: Object.assign({}, init.headers || {}, { 'X-Boxed-Space': '0' }) }) : init);
        return (async () => {
            try {
                // In a space, the space's key proves the space; otherwise the account's key proves the account
                const data = await (await nativeFetch(activeSpace ? `includes/keys_api.php?action=key_challenge&space=${activeSpace}` : 'includes/keys_api.php?action=key_challenge&prove=1', asDefault(withSpace('includes/keys_api.php', { credentials: 'same-origin' })))).json();
                if (!data.success || data.purpose !== (activeSpace ? 'prove_space' : 'prove_keys')) return false;
                if (!data.has_signing_key && !(await publishSigningKey(identity, null))) return false;
                const token = typeof window.getCsrfToken === 'function' ? await window.getCsrfToken() : '';
                const signature = await signProof(identity, data.user, data.purpose, data.challenge, token || '');
                const response = await window.csrfFetch(`includes/inactivity_handler.php?action=${activeSpace ? 'prove_space' : 'prove_keys'}`, {
                    method: 'POST', headers: asDefault({ headers: { 'Content-Type': 'application/json' } }).headers, body: JSON.stringify({ challenge: data.challenge, signature, ...(activeSpace ? { space: activeSpace } : {}) })
                });
                let result = {};
                try { result = await response.json(); } catch (error) { /* stays empty */ }
                if (result.success === true) window.dispatchEvent(new Event('boxed:keys-proven'));
                return result.success === true;
            } catch (error) {
                return false;
            }
        })();
    }

    const nativeFetch = window.fetch.bind(window);
    // A PIN or login-password unlock doesn't prove the keys (the server can't tell), so the tab proves them right after
    if (typeof window.addEventListener === 'function') window.addEventListener('bx-session-unlocked', () => { proveKeys().catch(() => {}); });
    if (!window.__bxKeysFetch) {
        window.__bxKeysFetch = true;
        window.fetch = async function (input, init) {
            init = withSpace(input, init);
            const response = await nativeFetch(input, init);
            if (response.status !== 423) return response;
            let body = null;
            try { body = await response.clone().json(); } catch (error) { return response; }
            if (!body || (body.error !== 'keys_locked' && body.error !== 'space_locked')) return response;
            if (currentIdentity && await proveKeys()) return nativeFetch(input, init);
            window.dispatchEvent(new CustomEvent('boxed:keys-locked', { detail: { space: body.space || 0 } }));
            return response;
        };
    }

    async function bundleBinding(bundle) {
        const text = ['encrypted_private_key', 'kdf_salt', 'kdf_iv', 'kdf_name', 'kdf_hash', 'kdf_iterations'].map((name) => String(bundle[name] ?? '')).join('|');
        return Array.from(new Uint8Array(await subtle.digest('SHA-256', enc.encode(text))), (b) => b.toString(16).padStart(2, '0')).join('');
    }

    /** The private key locked again for a password with Argon2id, as the server keeps it (snake_case) */
    async function lockedBundle(privateKey, password, publicKeyB64) {
        const next = await encryptPrivateKeyForStorage(privateKey, password);
        const bundle = {
            public_key: publicKeyB64, encrypted_private_key: next.encPrivKey, kdf_salt: next.salt, kdf_iv: next.iv,
            kdf_name: next.kdf.name, kdf_hash: next.kdf.hash, kdf_iterations: next.kdf.iterations
        };
        // It has to open again before the server keeps it
        await decryptPrivateKeyFromStorage(password, bundle.encrypted_private_key, bundle.kdf_salt, bundle.kdf_iv, { name: bundle.kdf_name, hash: bundle.kdf_hash, iterations: bundle.kdf_iterations });
        return bundle;
    }

    /** Replaces the locked key on the server, proving with the signing key that this browser holds it */
    async function sendKeyBundle(identity, bundle, mode, confirmWith = null) {
        const data = await (await fetch('includes/keys_api.php?action=key_challenge', { credentials: 'same-origin' })).json();
        if (!data.success) throw new Error(data.message || 'Please try again in a few minutes.');
        if (!data.has_signing_key && !(await publishSigningKey(identity, null))) throw new Error("Boxed couldn't confirm this browser holds your key. Please reload and try again.");
        const signature = await signProof(identity, data.user, data.purpose, data.challenge, await bundleBinding(bundle));
        const answer = await postKeys('set_key_bundle', { key_bundle: bundle, challenge: data.challenge, signature, mode, ...(confirmWith || {}) });
        if (!answer.success) {
            throw Object.assign(new Error(answer.message || 'Your encryption password was not changed.'), { needsCode: !!answer.needs_code });
        }
    }

    /**
     * After the encryption password opened the key: the signing key is published if the server has none, and an
     * account with a separate login password moves older key settings (PBKDF2) to Argon2id, with the same password.
     * (An account with one password moves at sign-in instead, because its login secret comes from the same settings.)
     */
    async function afterPasswordUnlock(password) {
        if (typeof window.csrfFetch !== 'function' || !currentIdentity) return;
        const bundle = await serverBundle();
        await publishSigningKey(currentIdentity, bundle);
        if (!bundle.login_separate || bundle.kdf_name === ARGON_KDF_NAME) return;
        const priv = await decryptPrivateKeyFromStorage(password, bundle.encrypted_private_key, bundle.kdf_salt, bundle.kdf_iv,
            { name: bundle.kdf_name, hash: bundle.kdf_hash, iterations: bundle.kdf_iterations }, true);
        await sendKeyBundle(currentIdentity, await lockedBundle(priv, password, bundle.public_key), 'upgrade');
    }

    const BoxedKeys = {
        proveKeys,
        /**
         * Workspaces: keys for a new space, made here. The private key is locked with the given encryption password
         * (the space's own, or the account's for a same-password space) and never leaves in readable form. A space
         * with its own password also gets its own recovery key (shown once); a same-password space gets its key
         * sealed to the account's public key instead (accountSealed), so the account can always open it.
         * Returns { bundle, recovery?, recoveryText?, accountSealed? } in the shape the spaces create call takes.
         */
        // forRekey: also returns dest { publicKey, identity, nameKey } to re-lock a space's files with (spaces.js newKey)
        async newSpaceKeys(password, { sameAsAccount = false, forRekey = false } = {}) {
            const { publicKey, privateKey } = await generateUserKeyPair();
            const pkcs8 = await subtle.exportKey('pkcs8', privateKey);
            const identity = await deriveIdentity(pkcs8);
            if (!identity.signingPublic) throw new Error('This browser can\'t make a space. Please use a current browser.');
            const locked = await encryptPrivateKeyForStorage(privateKey, password);
            // Its own name key, sealed to its own public key, with a MAC under its own account secret
            const nameKey = getRandomBytes(32);
            const encryptedNameKey = arrayBufferToBase64(await subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, nameKey));
            const label = enc.encode('boxed-name-key-v1|');
            const joined = new Uint8Array(label.length + nameKey.length);
            joined.set(label); joined.set(nameKey, label.length);
            const nameKeyMac = arrayBufferToBase64(await subtle.sign('HMAC', identity.macKey, joined));
            const nameKeyCopy = forRekey ? nameKey.slice() : null;
            joined.fill(0); nameKey.fill(0);
            const out = {
                bundle: {
                    public_key: await exportKeyToBase64(publicKey, 'spki'), encrypted_private_key: locked.encPrivKey, kdf_salt: locked.salt, kdf_iv: locked.iv,
                    kdf_name: locked.kdf.name, kdf_hash: locked.kdf.hash, kdf_iterations: locked.kdf.iterations,
                    encrypted_name_key: encryptedNameKey, name_key_mac: nameKeyMac, signing_public_key: bytesToB64(identity.signingPublic)
                }
            };
            if (sameAsAccount) {
                if (!currentUserPublicKey) throw new Error('Open your default space first.');
                // A fresh AES key locks the private key; the account's public key locks that AES key
                const aes = getRandomBytes(32);
                const iv = getRandomBytes(12);
                const aesKey = await subtle.importKey('raw', aes, { name: 'AES-GCM' }, false, ['encrypt']);
                const body = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('boxed-space-seal-v1') }, aesKey, pkcs8));
                const sealedAes = new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, currentUserPublicKey, aes));
                aes.fill(0);
                const all = new Uint8Array(2 + sealedAes.length + iv.length + body.length);
                all[0] = sealedAes.length >> 8; all[1] = sealedAes.length & 255;
                all.set(sealedAes, 2); all.set(iv, 2 + sealedAes.length); all.set(body, 2 + sealedAes.length + iv.length);
                out.accountSealed = bytesToB64(all);
            } else {
                const recovery = await lockWithNewRecoveryKey(privateKey);
                out.recovery = { auth: recovery.auth, wrapped: recovery.wrapped, iv: recovery.iv };
                out.recoveryText = recovery.displayKey;
            }
            if (forRekey) out.dest = { publicKey: out.bundle.public_key, identity, nameKey: nameKeyCopy };
            new Uint8Array(pkcs8).fill(0);
            return out;
        },

        /** Workspaces: the space this tab works in (0 = default), and moving the tab to another (reloads the page) */
        currentSpace: () => activeSpace,
        switchSpace(spaceId) {
            const id = Number(spaceId) || 0;
            try { if (id) window.sessionStorage.setItem('boxed-space', String(id)); else window.sessionStorage.removeItem('boxed-space'); } catch (error) { /* stays */ }
            const reload = () => { if (window.location && typeof window.location.reload === 'function') window.location.reload(); };
            // The switching veil: shown now, and again on the next page before it draws
            const name = id ? ((window.BoxedSpaces && window.BoxedSpaces.spaceName && window.BoxedSpaces.spaceName(id)) || '') : 'Default space';
            try { window.sessionStorage.setItem('bx-switching', name); } catch (error) { /* no veil after the reload */ }
            if (typeof window.bxShowSwitching === 'function') {
                window.bxShowSwitching(name);
                setTimeout(reload, 160);
            } else {
                reload();
            }
        },
        isSupported: true,

        // ---- Separate login and encryption passwords ----
        LOGIN_VERSION,
        makeLoginSecret,

        /** Whether this password opens the account's private key: the check that a new login password isn't it */
        async opensPrivateKey(password, bundle) {
            try {
                await decryptPrivateKeyFromStorage(password, bundle.encrypted_private_key, bundle.kdf_salt, bundle.kdf_iv,
                    { name: bundle.kdf_name, hash: bundle.kdf_hash, iterations: bundle.kdf_iterations });
                return true;
            } catch (error) {
                return false;
            }
        },

        /**
         * Chooses (an account with one password, right after signing in) or changes the login password. Refused if it
         * is the encryption password. currentPassword is the current login password, or null right after sign-in.
         */
        async setLoginPassword(newPassword, currentPassword) {
            const bundle = await serverBundle();
            if (await this.opensPrivateKey(newPassword, bundle)) {
                return { error: 'This is your encryption password. Choose a different one.' };
            }
            const next = await makeLoginSecret(newPassword);
            const body = { login_salt: next.login_salt, login_kdf: next.login_kdf, auth_secret: next.auth_secret };
            if (currentPassword) body.current_secret = await this.sessionSecret(currentPassword);
            const answer = await postKeys('set_login_password', body);
            if (!answer.success) return { error: answer.message || 'Your login password was not saved.' };
            if (window.boxedUserEmail) await recordKdfFloor(window.boxedUserEmail, LOGIN_VERSION);
            return { ok: true, changed: !!answer.changed };
        },

        /**
         * A new encryption password: the private key is opened with the current one and locked with the new one here.
         * The server gets the locked key and a signature, never anything made from either password.
         */
        async changeEncryptionPassword(currentPassword, newPassword, confirmWith = null) {
            const bundle = await serverBundle();
            if (!bundle.login_separate) throw new Error('Choose a login password first.');
            let priv;
            try {
                priv = await decryptPrivateKeyFromStorage(currentPassword, bundle.encrypted_private_key, bundle.kdf_salt, bundle.kdf_iv,
                    { name: bundle.kdf_name, hash: bundle.kdf_hash, iterations: bundle.kdf_iterations }, true);
            } catch (error) {
                throw Object.assign(new Error("That isn't your current encryption password."), { wrongPassword: true });
            }
            const pkcs8 = await subtle.exportKey('pkcs8', priv);
            const identity = await deriveIdentity(pkcs8);
            await verifiedPublicKey(pkcs8, bundle.public_key);
            new Uint8Array(pkcs8).fill(0);
            await sendKeyBundle(identity, await lockedBundle(priv, newPassword, bundle.public_key), 'change', confirmWith);
        },

        /**
         * The lock screen, with the encryption password. The server can't check it, so this browser opens the key and
         * signs the server's challenge with the signing key derived from it. The keys are loaded either way, so if the
         * session has to be unlocked with the login password instead ({ fallback }), the files are already open.
         * Returns { unlocked } or { wrongPassword } or { fallback, message } or { loggedOut, message }.
         */
        // options.pkcs8: the key a passkey opened (js/passkey-unlock.js) instead of the password
        async unlockLockedSession(password, options = {}) {
            const data = await (await fetch('includes/keys_api.php?action=key_challenge&unlock=1', { credentials: 'same-origin' })).json();
            if (!data.success || !data.bundle) return { fallback: true, message: data.message || 'Please try again in a few minutes.' };
            const b = data.bundle;
            let pkcs8;
            if (options.pkcs8) pkcs8 = new Uint8Array(options.pkcs8).slice().buffer;
            else try {
                const extractable = await decryptPrivateKeyFromStorage(password, b.encrypted_private_key, b.kdf_salt, b.kdf_iv,
                    { name: b.kdf_name, hash: b.kdf_hash, iterations: b.kdf_iterations }, true);
                pkcs8 = await subtle.exportKey('pkcs8', extractable);
            } catch (error) {
                return { wrongPassword: true };
            }
            try {
                currentUserPublicKey = await verifiedPublicKey(pkcs8, b.public_key);
                currentUserPrivateKey = await subtle.importKey('pkcs8', pkcs8, USER_KEY_PAIR_ALG, false, ['decrypt']);
                await setIdentity(pkcs8);
                const signing = currentIdentity && currentIdentity.signingPublic ? bytesToB64(currentIdentity.signingPublic) : null;
                if (!signing || !data.has_signing_key || b.signing_public_key !== signing) {
                    return { fallback: true, message: 'Enter your login password to unlock this session.' };
                }
                const token = typeof window.getCsrfToken === 'function' ? await window.getCsrfToken() : '';
                const signature = await signProof(currentIdentity, data.user, data.purpose, data.challenge, token || '');
                const response = await window.csrfFetch('includes/inactivity_handler.php?action=verify_key_proof', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ challenge: data.challenge, signature })
                });
                const result = await response.json();
                if (result.success) {
                    if (activeSpace) {
                        // Workspaces: the session is unlocked with the account's keys, but this tab works in a space.
                        // Those keys don't open it, so they go: the space's own password is asked for next.
                        currentUserPrivateKey = null;
                        currentUserPublicKey = null;
                        currentIdentity = null;
                        return { unlocked: true };
                    }
                    stayRemember(pkcs8);
                    if (!options.pkcs8) afterPasswordUnlock(password).catch(() => {});
                    return { unlocked: true };
                }
                return result.logged_out ? { loggedOut: true, message: result.message } : { fallback: true, message: result.message };
            } finally {
                new Uint8Array(pkcs8).fill(0);
            }
        },


        kdfParams: Object.freeze({
            name: KDF_PARAMS.name,
            hash: KDF_PARAMS.hash,
            iterations: KDF_PARAMS.iterations
        }),

        userKeyPairAlg: Object.freeze({
            name: USER_KEY_PAIR_ALG.name,
            modulusLength: USER_KEY_PAIR_ALG.modulusLength,
            hash: USER_KEY_PAIR_ALG.hash
        }),

        fileKeyAlg: Object.freeze({
            name: FILE_KEY_ALG.name,
            length: FILE_KEY_ALG.length
        }),

        /**
         * Generate a full user key bundle on registration:
         *  - RSA key pair (Pub_U, Priv_U)
         *  - Encrypted private key blob Enc(Priv_U, K_PW)
         *  - Per-user KDF salt
         *
         * @param {string} password
         * @returns {Promise<{
         *   publicKeySpkiB64: string,
         *   encPrivKey: string,
         *   salt: string,
         *   iv: string,
         *   kdf: { name: string, hash: string, iterations: number }
         * }>}
         */
        async generateUserKeyBundle(password) {
            const { publicKey, privateKey } = await generateUserKeyPair();
            const publicKeySpkiB64 = await exportKeyToBase64(publicKey, 'spki');

            // Encrypt private key for storage
            const encBundle = await encryptPrivateKeyForStorage(privateKey, password);

            // Also import private key as non-extractable for this session
            const pkcs8B64 = await exportKeyToBase64(privateKey, 'pkcs8');
            currentUserPrivateKey = await importPrivateKeyFromBase64(pkcs8B64);
            currentUserPublicKey = publicKey;
            await setIdentity(base64ToArrayBuffer(pkcs8B64));

            return {
                publicKeySpkiB64,
                encPrivKey: encBundle.encPrivKey,
                salt: encBundle.salt,
                iv: encBundle.iv,
                kdf: encBundle.kdf,
                authSecret: encBundle.authSecret
            };
        },

        /**
         * Load the current user's key pair into memory using password and
         * encrypted private-key blob from the server.
         *
         * @param {string} password
         * @param {{
         *   publicKeySpkiB64: string,
         *   encPrivKey: string,
         *   salt: string,
         *   iv: string,
         *   kdf: { name: string, hash: string, iterations: number }
         * }} bundle
         */
        /**
         * Passkey unlock (js/passkey-unlock.js): the tab's keys from a private key a passkey opened. Checked against
         * this account's (or the tab's space's) public key like a password unlock, then proven to the server.
         */
        async loadUserKeysFromPkcs8(pkcs8Bytes) {
            const data = await (await fetch('includes/keys_api.php?action=get_user_key_bundle', { credentials: 'same-origin' })).json();
            if (!data.success || !data.bundle) throw new Error('Your keys could not be loaded. Please try again.');
            const pkcs8 = new Uint8Array(pkcs8Bytes).slice();
            try {
                const pub = await verifiedPublicKey(pkcs8, data.bundle.public_key);
                currentUserPrivateKey = await subtle.importKey('pkcs8', pkcs8, USER_KEY_PAIR_ALG, false, ['decrypt']);
                currentUserPublicKey = pub;
                await setIdentity(pkcs8);
                stayRemember(pkcs8);
            } finally {
                pkcs8.fill(0);
            }
        },

        async loadUserKeysFromBundle(password, bundle) {
            if (!bundle || !bundle.encPrivKey || !bundle.salt || !bundle.iv || !bundle.publicKeySpkiB64) {
                throw new Error('Invalid key bundle');
            }

            const extractable = await decryptPrivateKeyFromStorage(
                password,
                bundle.encPrivKey,
                bundle.salt,
                bundle.iv,
                bundle.kdf,
                true
            );
            const pkcs8 = await subtle.exportKey('pkcs8', extractable);
            const pub = await verifiedPublicKey(pkcs8, bundle.publicKeySpkiB64);

            currentUserPrivateKey = await subtle.importKey('pkcs8', pkcs8, USER_KEY_PAIR_ALG, false, ['decrypt']);
            currentUserPublicKey = pub;
            await setIdentity(pkcs8);
            // Takes its own copy before the wipe below (only if Stay Unlocked is on in Settings)
            stayRemember(pkcs8);
            new Uint8Array(pkcs8).fill(0);
            // Publishes the signing key, and moves older key settings to Argon2id, in the background
            afterPasswordUnlock(password).catch((error) => console.warn('Key upkeep after unlock:', error && error.message));
        },

        /**
         * Re-lock the stored private key with a new password. The key itself does not change,
         * so existing encrypted files and shares keep working.
         */
        async rewrapPrivateKey(currentPassword, newPassword, bundle) {
            const priv = await decryptPrivateKeyFromStorage(
                currentPassword,
                bundle.encPrivKey,
                bundle.salt,
                bundle.iv,
                bundle.kdf,
                true
            );
            return encryptPrivateKeyForStorage(priv, newPassword);
        },

        recoveryKeyAuth,

        /** The private key, unlocked with the key derived from the password at sign-in. */
        async loadUserKeysWithWrapKey(wrapKey, bundle) {
            const pkcs8 = await subtle.decrypt(
                { name: WRAP_ALG.name, iv: new Uint8Array(base64ToArrayBuffer(bundle.kdf_iv)) },
                wrapKey,
                base64ToArrayBuffer(bundle.encrypted_private_key)
            );
            currentUserPublicKey = await verifiedPublicKey(pkcs8, bundle.public_key);
            currentUserPrivateKey = await subtle.importKey('pkcs8', pkcs8, USER_KEY_PAIR_ALG, false, ['decrypt']);
            await setIdentity(pkcs8);
            // Takes its own copy before the wipe below (only if Stay Unlocked is on in Settings)
            stayRemember(pkcs8);
            new Uint8Array(pkcs8).fill(0);
            publishSigningKey(currentIdentity, bundle).catch(() => {});
        },

        /**
         * Makes a recovery key and locks a copy of the private key with it, using the current password
         * to unlock the existing copy. The key itself is only ever shown to the person.
         */
        async createRecoveryKey(password, bundle) {
            const priv = await decryptPrivateKeyFromStorage(password, bundle.encPrivKey, bundle.salt, bundle.iv, bundle.kdf, true);
            return lockWithNewRecoveryKey(priv);
        },

        /**
         * Unlocks the private key with a recovery key, then locks it again with the new password and a
         * new recovery key. A wrong key fails here, in the browser.
         */
        async resetWithRecoveryKey(recoveryKeyText, wrappedB64, ivB64, newPassword) {
            const { wrapKey } = await recoveryKeyParts(recoveryKeyText);
            const pkcs8 = await subtle.decrypt(
                { name: WRAP_ALG.name, iv: new Uint8Array(base64ToArrayBuffer(ivB64)), additionalData: enc.encode(RECOVERY_LABEL) },
                wrapKey,
                base64ToArrayBuffer(wrappedB64)
            );
            const priv = await subtle.importKey('pkcs8', pkcs8, USER_KEY_PAIR_ALG, true, ['decrypt']);
            return {
                next: await encryptPrivateKeyForStorage(priv, newPassword),
                recovery: await lockWithNewRecoveryKey(priv)
            };
        },

        /**
         * What to send the server as the password for this account, moving an older account
         * to separate secrets first. Falls back to the password itself only if the account can't move yet.
         * A wrong password comes back as { error }.
         *
         * Only updateOldAccount sends the typed password to the server, and only when the person asks for it,
         * since the server won't say which accounts are still on the old format.
         */
        async prepareLogin(email, password, csrfToken, updateOldAccount = false) {
            if (!updateOldAccount) {
                // The email goes in the body, so it stays out of the web server's log
                const params = await (await fetch('includes/keys_api.php?action=prelogin', {
                    method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email })
                })).json();
                if (!params.success) {
                    return { error: params.message || 'Please try again in a few minutes.' };
                }
                // A separate login password: only the login secret is made, and the files stay locked until the
                // encryption password is entered on the dashboard
                if (params.version === LOGIN_VERSION) {
                    try {
                        await checkKdfFloor(email, params);
                        const secret = await secretFromParams(password, params);
                        await recordKdfFloor(email, LOGIN_VERSION);
                        return { secret, separate: true };
                    } catch (error) {
                        return { error: error.message || 'Sign-in could not start.' };
                    }
                }
                let derived;
                try {
                    await checkKdfFloor(email, params);
                    derived = await deriveSecrets(password, base64ToArrayBuffer(params.salt), kdfFromParams(params));
                } catch (error) {
                    return { error: error.message || 'Sign-in could not start.' };
                }
                const { authSecret, wrapKey } = derived;
                // Remembered here; a wrong password just means nothing stronger was learned
                if (params.version === 3) await recordKdfFloor(email, 3);
                // Lets the dashboard open the name key without asking for the password again
                if (window.BoxedNames) await window.BoxedNames.holdSignInKey(wrapKey);
                // Still on PBKDF2: the Argon2id keys are made now, while the password is here, and the dashboard
                // finishes the move once signed in (see prepareKdfUpgrade). The password itself is never kept.
                if (params.version === 2 && window.BoxedNames && window.BoxedNames.holdKdfUpgrade && window.hashwasm) {
                    try {
                        const salt = getRandomBytes(32);
                        const next = await deriveSecrets(password, salt, { argon2: argonSettings(ARGON_DEFAULT) });
                        await window.BoxedNames.holdKdfUpgrade({
                            at: Date.now(), current: authSecret, next: next.authSecret,
                            oldWrapKey: wrapKey, wrapKey: next.wrapKey, salt: arrayBufferToBase64(salt.buffer)
                        });
                    } catch (error) {
                        console.warn('Could not prepare the Argon2id keys:', error);
                    }
                }
                return { secret: authSecret };
            }

            const post = async (action, body) => (await fetch('includes/keys_api.php?action=' + action, {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
                body: JSON.stringify(body)
            })).json();

            const begun = await post('migrate_begin', { email, password });
            if (begun.skip) {
                return { secret: password };
            }
            if (!begun.success) {
                return { error: begun.message || 'Invalid email or password' };
            }

            let next;
            if (begun.has_bundle) {
                const b = begun.bundle;
                try {
                    const priv = await decryptPrivateKeyFromStorage(password, b.encrypted_private_key, b.kdf_salt, b.kdf_iv, { name: b.kdf_name, hash: b.kdf_hash, iterations: b.kdf_iterations }, true);
                    next = await encryptPrivateKeyForStorage(priv, password);
                } catch (error) {
                    // The stored key is locked with some other password, so it can't move
                    console.warn('Could not move this account to separate secrets:', error);
                    return { secret: password };
                }
            } else {
                const { publicKey, privateKey } = await generateUserKeyPair();
                next = await encryptPrivateKeyForStorage(privateKey, password);
                next.publicKeySpkiB64 = await exportKeyToBase64(publicKey, 'spki');
            }

            const finished = await post('migrate_finish', {
                email,
                password,
                auth_secret: next.authSecret,
                key_bundle: {
                    public_key: next.publicKeySpkiB64 || null,
                    encrypted_private_key: next.encPrivKey,
                    kdf_salt: next.salt,
                    kdf_iv: next.iv,
                    kdf_name: next.kdf.name,
                    kdf_hash: next.kdf.hash,
                    kdf_iterations: next.kdf.iterations
                }
            });
            return { secret: finished.success ? next.authSecret : password };
        },

        /**
         * The request that moves a signed-in account from PBKDF2 to Argon2id, from what the sign-in page held:
         * the private key is unlocked with the old key and locked again with the new one, unchanged inside.
         * Null when there's nothing to move.
         */
        async prepareKdfUpgrade(held, bundle) {
            if (!held || !bundle || bundle.kdf_name !== SPLIT_KDF.name || !held.oldWrapKey || !held.wrapKey) return null;
            const pkcs8 = await subtle.decrypt(
                { name: WRAP_ALG.name, iv: new Uint8Array(base64ToArrayBuffer(bundle.kdf_iv)) },
                held.oldWrapKey,
                base64ToArrayBuffer(bundle.encrypted_private_key)
            );
            const iv = getRandomBytes(WRAP_ALG.ivBytes);
            const ciphertext = await subtle.encrypt({ name: WRAP_ALG.name, iv }, held.wrapKey, pkcs8);
            new Uint8Array(pkcs8).fill(0);
            // It has to open with the new key before the server keeps it
            await subtle.decrypt({ name: WRAP_ALG.name, iv }, held.wrapKey, ciphertext);
            // Chosen a login password since signing in: the server must not get secrets made from the encryption password
            const separate = !!bundle.login_separate;
            return {
                current_secret: separate ? '' : held.current,
                new_secret: separate ? '' : held.next,
                key_bundle: {
                    public_key: bundle.public_key,
                    encrypted_private_key: arrayBufferToBase64(ciphertext),
                    kdf_salt: held.salt,
                    kdf_iv: arrayBufferToBase64(iv.buffer),
                    kdf_name: ARGON_KDF_NAME,
                    kdf_hash: ARGON_DEFAULT,
                    kdf_iterations: argonSettings(ARGON_DEFAULT).passes
                }
            };
        },

        /**
         * What to send the server to re-check the signed-in person's password (lock screen, Settings).
         */
        async sessionSecret(password) {
            const params = await (await fetch('includes/keys_api.php?action=auth_params', { credentials: 'same-origin' })).json();
            // If the settings can't be had, stop: sending the password itself would put it in the server's hands
            if (!params || !params.success) throw new Error('Boxed could not check your password right now. Try again.');
            // Only an account from before derived sign-in (version 1) still signs in with the password itself
            if (params.version === 1) return password;
            if (params.version !== 2 && params.version !== 3 && params.version !== LOGIN_VERSION) {
                throw new Error('This version of the page doesn\'t know your account\'s sign-in settings. Reload the page.');
            }
            // With a separate login password this is always the login password, never the encryption password
            return secretFromParams(password, params);
        },

        /**
         * Clear in-memory references to keys (used on logout / inactivity lock).
         */
        clearInMemoryKeys() {
            currentUserPrivateKey = null;
            currentUserPublicKey = null;
            currentIdentity = null;
        },

        /** The account's derived keys (see deriveIdentity), or null while locked */
        getIdentity() {
            return currentIdentity;
        },

        /** Signs bytes with the account's Ed25519 key; throws if locked or this browser has no Ed25519 */
        async sign(bytes) {
            if (!currentIdentity || !currentIdentity.signingKey) throw Object.assign(new Error('Signing is not available in this browser.'), { noSigning: true });
            return new Uint8Array(await subtle.sign({ name: 'Ed25519' }, currentIdentity.signingKey, bytes));
        },

        /** Checks an Ed25519 signature against a raw 32-byte public key */
        async verify(publicKeyBytes, signature, bytes) {
            try {
                const key = await subtle.importKey('raw', publicKeyBytes, { name: 'Ed25519' }, false, ['verify']);
                return await subtle.verify({ name: 'Ed25519' }, key, signature, bytes);
            } catch (error) {
                return false;
            }
        },

        /** Reload without the password, from the saved copy, if Settings allow it and the session is unlocked. */
        restoreRemembered: stayRestore,
        whenRemembered: () => stayPending,
        hasRememberedCopy: stayHasCopy,

        /** Forgets the saved copy here, and the server's half unless { localOnly: true }. */
        forgetRemembered: stayForget,

        /**
         * Get current user's private key (Priv_U) or throw if not initialized.
         */
        getCurrentUserPrivateKeyOrThrow() {
            if (!currentUserPrivateKey) {
                throw new Error('User private key not loaded in this session');
            }
            return currentUserPrivateKey;
        },

        /**
         * Get current user's public key (Pub_U) or null.
         */
        getCurrentUserPublicKey() {
            return currentUserPublicKey;
        },

        /**
         * The keys a read API token carries, opened with the encryption password: the private key as
         * PKCS#8 bytes, the account's public key (checked to be the private key's own), and the name key (checked
         * against its MAC, so a planted one is refused). The caller seals them into the token's package and wipes them.
         */
        // options.space: a space's keys instead (its own encryption password, or the account's for a space that shares
        // it). Opening them proves that space to the server, which a token for it needs; identity is returned to seal
        // its delivery key with the space's own secret key.
        // options.defaultSpace: the default space's keys even from a space tab (moving files there)
        // options.pkcs8: the private key already opened (a passkey, BoxedPasskeyUnlock.openKey) instead of the password;
        // still checked against the bundle's public key. The caller keeps and wipes its own copy.
        async apiTokenKeys(password, options = {}) {
            const space = options.space ? Number(options.space) : null;
            const header = space ? String(space) : (options.defaultSpace ? '0' : (activeSpace ? String(activeSpace) : null));
            const data = await (await nativeFetch('includes/keys_api.php?action=get_user_key_bundle',
                { credentials: 'same-origin', headers: header !== null ? { 'X-Boxed-Space': header } : {} })).json();
            if (!data.success || !data.has_bundle) throw new Error('Your encryption keys could not be loaded.');
            const b = data.bundle;
            let priv;
            try {
                priv = options.pkcs8
                    ? await subtle.importKey('pkcs8', options.pkcs8, USER_KEY_PAIR_ALG, true, ['decrypt'])
                    : await decryptPrivateKeyFromStorage(password, b.encrypted_private_key, b.kdf_salt, b.kdf_iv,
                        { name: b.kdf_name, hash: b.kdf_hash, iterations: b.kdf_iterations }, true);
            } catch (error) {
                if (options.pkcs8) throw new Error("That passkey didn't open this space.");
                throw Object.assign(new Error("That isn't your encryption password."), { wrongPassword: true });
            }
            const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', priv));
            const publicKey = await verifiedPublicKey(pkcs8, b.public_key);
            const identity = await deriveIdentity(pkcs8);
            // Locked mode: opening the keys here (boxed.one/device, Settings) also proves them to the server
            if (space) {
                if (!(await proveKeys(identity, space))) throw new Error('This space could not be opened. Please try again.');
            } else if (options.defaultSpace && activeSpace) {
                if (!(await proveKeys(identity, 0))) throw new Error('Your default space could not be opened. Please try again.');
            } else {
                await proveKeys(identity);
            }
            let nameKey = null;
            if (b.encrypted_name_key) {
                nameKey = new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, priv, base64ToArrayBuffer(b.encrypted_name_key)));
                const label = enc.encode('boxed-name-key-v1|');
                const joined = new Uint8Array(label.length + nameKey.length);
                joined.set(label);
                joined.set(nameKey, label.length);
                const ok = b.name_key_mac && await subtle.verify('HMAC', identity.macKey, base64ToArrayBuffer(b.name_key_mac), joined);
                joined.fill(0);
                if (!ok) {
                    nameKey.fill(0);
                    throw new Error('Your name key could not be confirmed. Open your files once on a device you have used before, then try again.');
                }
            }
            return {
                pkcs8,
                publicKey: arrayBufferToBase64(await subtle.exportKey('spki', publicKey)),
                nameKey,
                ...(space || options.defaultSpace ? { identity } : {}),
            };
        },

        /**
         * Moving to another space (js/space-move.js): every file and version key in the plan,
         * opened with this tab's key and checked like any open (a wrong stamp is refused; a missing one asks), then
         * wrapped to the destination's public key and stamped with the destination's own MAC key. Names are done by
         * the caller. dest: { publicKey (SPKI base64), identity } from apiTokenKeys. onStep(done) for progress.
         */
        async rewrapForSpace(plan, dest, onStep) {
            const priv = currentUserPrivateKey;
            if (!priv) throw new Error('Unlock this space first.');
            const destKey = await importPublicKeyFromBase64(dest.publicKey);
            const stamp = async (grant) => arrayBufferToBase64(await subtle.sign('HMAC', dest.identity.macKey, enc.encode(`boxed-own-grant-v1|${grant}`)));
            const files = {};
            const versions = {};
            let done = 0;
            for (const f of plan.files) {
                if (!f.grant) throw Object.assign(new Error('A file here has no key of its own, so it can\'t move.'), { fileId: f.id });
                const key = await decryptFileKeyForCurrentUser(priv, f.grant, f.id, f.mac ?? null);
                const grant = await encryptFileKeyForRecipient(destKey, key);
                files[f.id] = { grant, mac: await stamp(grant) };
                if (onStep) onStep(++done);
            }
            for (const v of plan.versions) {
                if (!v.grant) throw Object.assign(new Error('An earlier version here has no key, so it can\'t move.'), { fileId: v.file_id });
                const key = await decryptFileKeyForCurrentUser(priv, v.grant, v.file_id, v.mac ?? null, { kind: 'version', id: v.id });
                const grant = await encryptFileKeyForRecipient(destKey, key);
                versions[v.id] = { grant, mac: await stamp(grant) };
                if (onStep) onStep(++done);
            }
            return { files, versions };
        },

        // Low-level helpers exposed for other modules (encryption.js, sharing.js)
        derivePasswordKey,
        generateFileKey,
        encryptBytesWithFileKey,
        decryptBytesWithFileKey,
        encryptFileKeyForRecipient,
        decryptFileKeyForCurrentUser,
        grantMac,
        documentMac,
        confirmOwnGrants,
        confirmShareGrants,
        grantConfirmed,
        versionGrantConfirmed,
        confirmLinkGrants,
        // "Trust them all" for files from before origins were kept: stamps at most `limit` of the rows legacy_list returns
        trustLegacy,
        // One file or version as it's opened: { ok, linkTitle } (the grant dialog asks only when ok is false)
        vouchNow,
        exportPublicKeyToBase64: (key) => exportKeyToBase64(key, 'spki'),
        importPublicKeyFromBase64
    };

    window.BoxedKeys = BoxedKeys;

    // Signing out: the server forgets its half, and the copy here goes too
    document.addEventListener('submit', (event) => {
        if (event.target && event.target.matches && event.target.matches('form.bx-logout')) stayClearLocal();
    }, true);
})();