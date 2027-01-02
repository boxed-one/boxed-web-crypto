// Encrypted file and folder names. Format: n1.<f or d>.<key id>.<base64 of IV + ciphertext + tag>, AES-GCM.
// The plain text is JSON padded with spaces to a fixed size, so the stored length doesn't reveal the name's length.
// Pages keep working with plain names: this layer fills them in on every response from our own server.
(function () {
    'use strict';

    const VERSION = 'n1';
    const IV_BYTES = 12;
    const PADDED_SIZES = [64, 128, 256, 512, 1024];
    const LOCKED_NAME = 'Locked name';
    // A name locked with the key of a share that no longer exists (or this account is no longer in), as in old notifications
    const SHARED_ITEM = 'A shared item';
    const unopened = (sealed) => (String(sealed).split('.')[2] || '').startsWith('s') ? SHARED_ITEM : LOCKED_NAME;
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();

    function additionalData(kind, keyId) {
        return encoder.encode(`boxed-name-v1|${kind}|${keyId}`);
    }

    function pad(bytes) {
        const size = PADDED_SIZES.find((candidate) => candidate >= bytes.length) || Math.ceil(bytes.length / 1024) * 1024;
        const out = new Uint8Array(size).fill(32);
        out.set(bytes);
        return out;
    }

    function toBase64(bytes) {
        let text = '';
        bytes.forEach((byte) => { text += String.fromCharCode(byte); });
        return btoa(text);
    }

    function fromBase64(text) {
        return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
    }

    async function seal(key, keyId, kind, name, type) {
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const plain = pad(encoder.encode(JSON.stringify(type ? { n: name, t: type } : { n: name })));
        const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: additionalData(kind, keyId) }, key, plain));
        const out = new Uint8Array(IV_BYTES + cipher.length);
        out.set(iv);
        out.set(cipher, IV_BYTES);
        return `${VERSION}.${kind}.${keyId}.${toBase64(out)}`;
    }

    // Characters that change the order text is shown in: "invoice\u202Efdp.exe" would read as "invoiceexe.pdf". A name
    // can come from anyone with a link, so they're taken out as it's opened, before it's shown, saved or sealed again.
    const cleanName = (name) => name.replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '') || 'Unnamed';

    async function open(key, sealed) {
        const [version, kind, keyId, body] = String(sealed).split('.');
        if (version !== VERSION || (kind !== 'f' && kind !== 'd') || !keyId || !body) throw new Error('Not an encrypted name');
        const stored = fromBase64(body.split('~')[0]);
        const plain = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: stored.subarray(0, IV_BYTES), additionalData: additionalData(kind, keyId) },
            key,
            stored.subarray(IV_BYTES)
        );
        const parsed = JSON.parse(decoder.decode(plain));
        if (typeof parsed.n !== 'string' || parsed.n === '') throw new Error('Empty encrypted name');
        return { kind, name: cleanName(parsed.n), type: typeof parsed.t === 'string' ? parsed.t : null };
    }

    // A name for one recipient: an inbox uploader only has the owner's public key
    // keyId names whose key it is: 'inbox' for an account's own public key, or a share key id (s<share>v<version>)
    // for a name an Uploader seals to the share's public key
    async function sealForRecipient(publicKeyBase64, name, type, keyId = 'inbox') {
        const raw = crypto.getRandomValues(new Uint8Array(32));
        const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
        const publicKey = await crypto.subtle.importKey('spki', fromBase64(publicKeyBase64), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
        const grant = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, raw));
        return `${await seal(key, keyId, 'f', name, type || undefined)}~${toBase64(grant)}`;
    }

    async function openFromRecipient(sealed, privateKey) {
        const [body, grant] = String(sealed).split('~');
        const raw = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, fromBase64(grant));
        return open(await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']), body);
    }

    // A share link's own copy of the name, readable by anyone holding the link key
    async function linkNameKey(linkKeyBytes) {
        const material = await crypto.subtle.importKey('raw', linkKeyBytes, 'HKDF', false, ['deriveKey']);
        return crypto.subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: encoder.encode('boxed-link-name-v1') },
            material,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    function isSealed(value) {
        return typeof value === 'string' && value.startsWith(`${VERSION}.`);
    }

    // The name key lives only in this page's memory, like the private key, so names stay locked after the tab is
    // closed or the page locks, until the password is entered again. Earlier versions kept it in IndexedDB until
    // sign-out; that saved copy is deleted on load (see below). The database still carries the sign-in hand-off.
    const DATABASE = 'boxed-names';
    const STORE = 'keys';
    const ENTRY = 'current';
    const SIGN_IN_ENTRY = 'sign-in';
    const UPGRADE_ENTRY = 'kdf-upgrade';

    function database() {
        return new Promise((resolve, reject) => {
            const request = indexedDB.open(DATABASE, 1);
            request.onupgradeneeded = () => request.result.createObjectStore(STORE);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
        });
    }

    async function storeAction(mode, action) {
        const db = await database();
        try {
            return await new Promise((resolve, reject) => {
                const request = action(db.transaction(STORE, mode).objectStore(STORE));
                request.onsuccess = () => resolve(request.result);
                request.onerror = () => reject(request.error);
            });
        } finally {
            db.close();
        }
    }

    function owner() {
        // Each space has its own name key, so its pin on this device is kept apart from the default space's
        const space = window.BoxedKeys && typeof window.BoxedKeys.currentSpace === 'function' ? window.BoxedKeys.currentSpace() : 0;
        return String(window.boxedUserEmail || '').trim().toLowerCase() + (space ? `#space-${space}` : '');
    }

    const originalFetch = window.fetch ? window.fetch.bind(window) : null;
    let keyPromise = null;
    let declined = false;
    let memoryKey = null;
    let thumbMemoryKey = null;
    // Search's cached rows, declared up here because lockNames() clears them, and the sign-in page calls forget()
    // (and so lockNames) while this file is still loading: further down, that threw and stopped the rest of the file
    let searchRows = null;
    let searchRowsAt = 0;
    let folderRows = null; // a promise of the folders alone, shared by everyone who asks
    let folderRowsAt = 0;
    let searchLoading = null;
    let resealing = false;

    // Thumbnails are sealed with a key derived from the name key, the same way the apps derive it
    // (HKDF-SHA256, 32 zero bytes of salt, "boxed-thumbs-v1"). Made while the name key's bytes are briefly in hand,
    // since the name key itself is kept where its bytes can't be read back.
    async function holdThumbKey(raw) {
        try {
            const material = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
            thumbMemoryKey = await crypto.subtle.deriveKey(
                { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode('boxed-thumbs-v1') },
                material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
        } catch (error) {
            thumbMemoryKey = null;
        }
    }

    // While the page is locked, names stay locked too: no password prompt opens behind the lock screen
    function pageLocked() {
        return Boolean(document.getElementById('lock-screen-overlay') || (window.inactivityLock && window.inactivityLock.isLocked));
    }

    function waitForNavigation() {
        return new Promise((resolve) => {
            let tries = 0;
            const check = () => {
                if (window.navigationManager || tries++ > 50) resolve();
                else setTimeout(check, 100);
            };
            check();
        });
    }

    // Sign-in once left keys here for the dashboard. It doesn't any more, so anything still there goes.
    async function sweepHandoffs() {
        for (const name of [SIGN_IN_ENTRY, UPGRADE_ENTRY]) await storeAction('readwrite', (store) => store.delete(name)).catch(() => {});
    }

    async function unwrapStoredKey() {
        const response = await originalFetch('includes/keys_api.php?action=get_user_key_bundle', { credentials: 'same-origin' });
        const data = await response.json();
        const sealedKey = data.success && data.bundle ? data.bundle.encrypted_name_key : null;
        if (!sealedKey) return null;
        let privateKey = null;
        try {
            privateKey = window.BoxedKeys.getCurrentUserPrivateKeyOrThrow();
        } catch (error) {
            await waitForNavigation();
            if (declined || pageLocked() || !window.navigationManager) return null;
            if (!await window.navigationManager.ensureV2EncryptionKeysForSession()) {
                declined = true;
                return null;
            }
            privateKey = window.BoxedKeys.getCurrentUserPrivateKeyOrThrow();
        }
        const opened = await window.BoxedKeys.decryptFileKeyForCurrentUser(privateKey, sealedKey);
        const raw = await crypto.subtle.exportKey('raw', opened);
        // The name key comes sealed to the public key, which the server also has, so nothing proves it's the account's own.
        // It carries a MAC under the account's own secret, which only the account can make; this browser also remembers
        // a one-way fingerprint of the first one it sees and refuses a different one later.
        if (!await nameKeyTrusted(raw, data.bundle.name_key_mac, false)) {
            new Uint8Array(raw).fill(0);
            declined = true;
            if (window.showToast) window.showToast('The server sent a different name key than this browser has seen, so names stay locked. Please contact support.', 'error');
            return null;
        }
        const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
        await holdThumbKey(raw);
        new Uint8Array(raw).fill(0);
        // Names the iPhone sealed while it was locked open with the private key, which is here now: they're sealed
        // again with the name key, so next time they open like every other name
        setTimeout(() => resealLockedNames(key, privateKey), 1500);
        return key;
    }

    async function resealLockedNames(key, privateKey) {
        if (resealing || !key || !privateKey) return;
        resealing = true;
        try {
            for (const kind of ['file', 'folder']) {
                const rows = (await allRows('list', kind, '&locked=1')).filter((row) => typeof row.encrypted_name === 'string' && row.encrypted_name.includes('~'));
                const items = [];
                for (const row of rows) {
                    try {
                        const opened = await openFromRecipient(row.encrypted_name, privateKey);
                        items.push({ kind, id: row.id, sealed: await seal(key, '1', kind === 'folder' ? 'd' : 'f', opened.name, opened.type || undefined) });
                    } catch (error) {
                        // One that won't open stays as it is, and shows as locked
                    }
                }
                if (items.length) await saveInBatches(items);
            }
        } catch (error) {
            console.warn('Could not reseal names sealed while locked:', error);
        } finally {
            resealing = false;
        }
    }

    /**
     * Whether to trust a name key. It must carry a MAC under the account's own secret,
     * which only the account can make, so a planted name key is refused on any device. An account without one yet gets
     * it only from a device that already knows this exact key (its remembered fingerprint matches) or that just made
     * it: a server could strip the MAC, so a device that has never seen the key can't vouch for it.
     */
    async function nameKeyTrusted(raw, storedMac, madeHere) {
        const pin = await nameKeyPinState(raw);
        // A different key is refused unless it carries a valid MAC (below): only the private key this browser just opened
        // with the user's password can make one, so it's the account's own new key (a space given a new key)
        if (pin === 'different' && !storedMac) return false;
        const identity = window.BoxedKeys.getIdentity && window.BoxedKeys.getIdentity();
        if (!identity) return false;
        const label = new TextEncoder().encode('boxed-name-key-v1|');
        const joined = new Uint8Array(label.length + raw.byteLength);
        joined.set(label);
        joined.set(new Uint8Array(raw), label.length);
        const mac = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('HMAC', identity.macKey, joined))));
        joined.fill(0);
        if (storedMac) {
            if (storedMac !== mac) return false;
        } else {
            if (pin !== 'same' && !madeHere) {
                if (window.showToast) window.showToast('Names stay locked on this device until you open Boxed once on a device you have used before.', 'error');
                return false;
            }
            try {
                const saved = await api('set_key_mac', { name_key_mac: mac });
                if (saved.name_key_mac && saved.name_key_mac !== mac) return false;
            } catch (error) {
                // Not saved this time; this device already knows the key, so it's still trusted here
                console.warn('Could not save the name key check:', error.message);
            }
        }
        await nameKeyMatchesPin(raw, pin === 'different');
        // Own file keys get confirmed (step 8), vouched for in bulk only by a device that already knew this account
        const knownDevice = pin === 'same' || madeHere;
        setTimeout(async () => {
            try {
                const tag = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(owner()))), (b) => b.toString(16).padStart(2, '0')).join('').slice(0, 24);
                await window.BoxedKeys.confirmOwnGrants(knownDevice, tag);
            } catch (error) { console.warn('Could not confirm file keys:', error.message); }
        }, 2500);
        return true;
    }

    /** 'same', 'none' or 'different': this browser's remembered fingerprint against this key (nothing is saved) */
    async function nameKeyPinState(raw) {
        try {
            const hex = (buffer) => Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
            const slot = 'boxedNameKeyPin-' + hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(owner()))).slice(0, 24);
            const label = new TextEncoder().encode('boxed-name-key-pin-v1|');
            const joined = new Uint8Array(label.length + raw.byteLength);
            joined.set(label);
            joined.set(new Uint8Array(raw), label.length);
            const print = hex(await crypto.subtle.digest('SHA-256', joined));
            const stored = localStorage.getItem(slot);
            return !stored ? 'none' : stored === print ? 'same' : 'different';
        } catch (error) {
            return 'none';
        }
    }

    async function nameKeyMatchesPin(raw, replace = false) {
        try {
            const hex = (buffer) => Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
            const slot = 'boxedNameKeyPin-' + hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(owner()))).slice(0, 24);
            const label = new TextEncoder().encode('boxed-name-key-pin-v1|');
            const joined = new Uint8Array(label.length + raw.byteLength);
            joined.set(label);
            joined.set(new Uint8Array(raw), label.length);
            const print = hex(await crypto.subtle.digest('SHA-256', joined));
            const stored = localStorage.getItem(slot);
            if (stored && stored !== print && !replace) return false;
            if (!stored || replace) localStorage.setItem(slot, print);
        } catch (error) {
            // No storage in this browser: nothing to compare with
        }
        return true;
    }

    function nameKey() {
        if (memoryKey) return Promise.resolve(memoryKey);
        if (!keyPromise) {
            keyPromise = unwrapStoredKey().catch((error) => {
                console.error('Could not load the name key:', error);
                return null;
            }).then((key) => {
                if (key) memoryKey = key; else keyPromise = null;
                return key;
            });
        }
        return keyPromise;
    }

    // Entries opened on this page, so showing them again doesn't open them again. In this tab's memory only, never in
    // browser storage, and gone when Boxed locks. One still opening at that moment lands in the map that was let go.
    let openedEntries = new Map();
    const OPENED_ENTRIES_KEPT = 1000;

    // Locking: the name key leaves memory with the private key, and the next unlock may ask again
    function lockNames() {
        openedEntries = new Map();
        if (typeof document !== 'undefined' && document.dispatchEvent && typeof CustomEvent === 'function') document.dispatchEvent(new CustomEvent('boxed:names-locked'));
        if (window.BoxedShares) window.BoxedShares.forget();
        searchRows = null;
        searchLoading = null;
        folderRows = null;
        memoryKey = null;
        thumbMemoryKey = null;
        keyPromise = null;
        declined = false;
    }

    function forget() {
        lockNames();
        return storeAction('readwrite', (store) => {
            store.delete(SIGN_IN_ENTRY);
            store.delete(UPGRADE_ENTRY);
            return store.delete(ENTRY);
        }).catch(() => {});
    }

    // Which plain field each encrypted field fills in
    const SEALED_FIELDS = ['encrypted_name', 'encrypted_old_name', 'encrypted_detail', 'encrypted_file_name', 'encrypted_folder_name'];

    // A notification sealed whole to the account's public key by the server: "e1." + body + "~" + key grant
    const ENTRY_PREFIX = 'e1.';
    const ENTRY_FIELDS = ['type', 'title', 'message', 'related_entity_type', 'related_entity_id', 'encrypted_name', 'encrypted_old_name', 'encrypted_detail', 'created_at'];
    const entryDecoder = new TextDecoder();
    // Details sealed to the account by the server: IP addresses, browsers, device names,
    // API activity. Each column holds one "e1." entry whose fields are copied onto the row once it opens.
    const DETAIL_KEYS = ['sealed_detail', 'sealed_ip'];
    const DETAIL_FIELDS = ['ip_address', 'user_agent', 'last_ip', 'device_name', 'action', 'entity_type', 'entity_id', 'status', 'network'];

    function isEntry(value) {
        return typeof value === 'string' && value.startsWith(ENTRY_PREFIX) && value.includes('~');
    }

    // One password prompt however many things need the private key at once
    let privateKeyAsk = null;
    function privateKeyOrAsk() {
        try {
            return Promise.resolve(window.BoxedKeys.getCurrentUserPrivateKeyOrThrow());
        } catch (error) {
            // Not unlocked yet
        }
        if (!privateKeyAsk) {
            privateKeyAsk = (async () => {
                await waitForNavigation();
                if (declined || pageLocked() || !window.navigationManager || !await window.navigationManager.ensureV2EncryptionKeysForSession()) {
                    declined = true;
                    return null;
                }
                return window.BoxedKeys.getCurrentUserPrivateKeyOrThrow();
            })().catch(() => null).finally(() => { privateKeyAsk = null; });
        }
        return privateKeyAsk;
    }

    async function openEntry(sealed, privateKey) {
        const kept = openedEntries;
        if (kept.has(sealed)) return kept.get(sealed);
        const [body, grant] = sealed.slice(ENTRY_PREFIX.length).split('~');
        const raw = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, fromBase64(grant));
        const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
        new Uint8Array(raw).fill(0);
        const bytes = fromBase64(body);
        const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, key, bytes.slice(12));
        const entry = JSON.parse(entryDecoder.decode(plain));
        const opened = entry && typeof entry === 'object' ? entry : {};
        if (kept.size >= OPENED_ENTRIES_KEPT) kept.delete(kept.keys().next().value);
        kept.set(sealed, opened);
        return opened;
    }

    function timeAgo(when) {
        const then = new Date(when);
        const seconds = Math.floor((Date.now() - then.getTime()) / 1000);
        if (!isFinite(seconds)) return '';
        if (seconds < 60) return 'Just now';
        const unit = (n, word) => `${n} ${word}${n === 1 ? '' : 's'} ago`;
        if (seconds < 3600) return unit(Math.floor(seconds / 60), 'minute');
        if (seconds < 86400) return unit(Math.floor(seconds / 3600), 'hour');
        if (seconds < 604800) return unit(Math.floor(seconds / 86400), 'day');
        return then.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
    }

    function applyEntry(row, entry) {
        ENTRY_FIELDS.forEach((field) => { if (field in entry) row[field] = entry[field]; });
        // The Recent page reads the sentence as description
        if (row.description == null) row.description = row.message;
        if (row.created_at) row.time_ago = timeAgo(row.created_at);
        delete row.sealed_entry;
    }

    function lockEntry(row) {
        row.title = 'Locked';
        row.message = 'Unlock to see this entry.';
        row.description = row.message;
        row.locked_entry = true;
        delete row.sealed_entry;
    }

    function collect(value, found) {
        if (Array.isArray(value)) {
            value.forEach((entry) => collect(entry, found));
        } else if (value && typeof value === 'object') {
            if (SEALED_FIELDS.some((field) => isSealed(value[field])) || isEntry(value.sealed_entry) || DETAIL_KEYS.some((k) => isEntry(value[k]))) found.push(value);
            Object.values(value).forEach((entry) => collect(entry, found));
        }
    }

    function fileTypeFor(mime) {
        if (!mime) return 'other';
        if (mime.startsWith('image/')) return 'image';
        if (mime.startsWith('video/')) return 'video';
        if (mime.startsWith('audio/')) return 'audio';
        if (mime === 'application/pdf') return 'pdf';
        if (mime.startsWith('application/')) {
            if (/word|excel|powerpoint|document|sheet|presentation/.test(mime)) return 'document';
            if (/zip|rar/.test(mime)) return 'archive';
        }
        return 'other';
    }

    function fillSentence(row, values) {
        ['message', 'description'].forEach((field) => {
            if (typeof row[field] !== 'string') return;
            if (values.detail) row[field] = values.detail;
            else row[field] = row[field].replace(/\{name\}/g, values.name || LOCKED_NAME).replace(/\{old\}/g, values.old || LOCKED_NAME);
        });
    }

    /**
     * Tells js/places.js which name this page shows for one of the account's items: a move or an upload is then only
     * vouched for if it is the item the person saw. Rows about something else (a notice, a link) aren't items.
     */
    function noteShown(row, opened) {
        if (!window.BoxedPlaces || !opened || !(Number(row.id) > 0) || !['f', 'd'].includes(opened.kind)) return;
        if (['message', 'description', 'sealed_entry', 'related_entity_id', 'link_id', 'share_id', 'entity_type', 'version_id'].some((k) => k in row)) return;
        window.BoxedPlaces.seen(opened.kind === 'd' ? 'folder' : 'file', row.id, opened.name);
    }

    async function fillRow(row, key, cache, quiet = false) {
        const openOne = async (sealed) => {
            if (!cache.has(sealed)) {
                let opening;
                if (sealed.includes('~') && (String(sealed).split('.')[2] || '').startsWith('s') && window.BoxedShares) {
                    // An Uploader's name in a share: sealed to the share's public key
                    opening = window.BoxedShares.openSharePub(sealed);
                } else if (sealed.includes('~')) {
                    // An inbox name needs the private key, not the name key
                    opening = (async () => {
                        const privateKey = await privateKeyOrAsk();
                        return privateKey ? openFromRecipient(sealed, privateKey) : null;
                    })();
                } else if ((String(sealed).split('.')[2] || '').startsWith('s') && window.BoxedShares) {
                    // Inside a share: sealed with that share's name key
                    opening = window.BoxedShares.nameKeyFor(String(sealed).split('.')[2]).then((shareKey) => shareKey ? open(shareKey, sealed) : null);
                } else {
                    opening = key ? open(key, sealed) : Promise.resolve(null);
                }
                cache.set(sealed, opening.catch((error) => {
                    console.error('Could not decrypt a name:', error);
                    return null;
                }));
            }
            return cache.get(sealed);
        };
        const values = {};
        if (isSealed(row.encrypted_name)) {
            const opened = await openOne(row.encrypted_name);
            values.name = opened ? opened.name : unopened(row.encrypted_name);
            row.name = values.name;
            if (quiet) row.unopened = !opened;
            else noteShown(row, opened);
            if (!opened || opened.kind === 'f') {
                row.original_name = values.name;
                if ('file_name' in row) row.file_name = values.name;
                if (opened && opened.type) {
                    row.mime_type = opened.type;
                    row.file_type = fileTypeFor(opened.type);
                }
            }
        }
        if (isSealed(row.encrypted_old_name)) {
            const opened = await openOne(row.encrypted_old_name);
            values.old = opened ? opened.name : unopened(row.encrypted_old_name);
        }
        if (isSealed(row.encrypted_detail)) {
            const opened = await openOne(row.encrypted_detail);
            values.detail = opened ? opened.name : null;
        }
        if (isSealed(row.encrypted_file_name)) {
            const opened = await openOne(row.encrypted_file_name);
            row.file_name = opened ? opened.name : unopened(row.encrypted_file_name);
        }
        if (isSealed(row.encrypted_folder_name)) {
            const opened = await openOne(row.encrypted_folder_name);
            row.folder_name = opened ? opened.name : unopened(row.encrypted_folder_name);
        }
        if (values.name || values.detail) fillSentence(row, values);
    }

    async function fillNames(data, { quiet = false } = {}) {
        const rows = [];
        collect(data, rows);
        if (!rows.length) return false;
        // Sealed entries open first: what's inside may carry encrypted names, which open below as usual
        const entries = rows.filter((row) => isEntry(row.sealed_entry));
        if (entries.length) {
            const privateKey = await privateKeyOrAsk();
            await Promise.all(entries.map(async (row) => {
                try {
                    if (!privateKey) throw new Error('locked');
                    applyEntry(row, await openEntry(row.sealed_entry, privateKey));
                } catch (error) {
                    lockEntry(row);
                }
            }));
        }
        const details = rows.filter((row) => DETAIL_KEYS.some((k) => isEntry(row[k])));
        if (details.length) {
            const privateKey = await privateKeyOrAsk();
            await Promise.all(details.map(async (row) => {
                for (const k of DETAIL_KEYS) {
                    if (!isEntry(row[k])) continue;
                    try {
                        if (!privateKey) throw new Error('locked');
                        const entry = await openEntry(row[k], privateKey);
                        DETAIL_FIELDS.forEach((field) => { if (field in entry) row[field] = entry[field]; });
                    } catch (error) {
                        row.detail_locked = true;
                    }
                    delete row[k];
                }
            }));
        }
        const needsKey = rows.some((row) => SEALED_FIELDS.some((field) => isSealed(row[field]) && !row[field].includes('~')));
        const key = needsKey ? await nameKey() : null;
        const cache = new Map();
        await Promise.all(rows.map((row) => fillRow(row, key, cache, quiet)));
        return true;
    }

    async function filledResponse(response) {
        const type = response.headers.get('Content-Type') || '';
        if (!response.ok || !type.includes('json')) return response;
        const text = await response.clone().text();
        if (!text.includes('"n1.') && !text.includes('"e1.')) return response;
        const data = JSON.parse(text);
        if (!await fillNames(data)) return response;
        return new Response(JSON.stringify(data), { status: response.status, statusText: response.statusText, headers: response.headers });
    }

    function isOurServer(input) {
        const url = new URL(input instanceof Request ? input.url : String(input), location.href);
        return url.origin === location.origin;
    }

    if (originalFetch && typeof location !== 'undefined') {
        window.fetch = async function (input, init) {
            const response = await originalFetch(input, init);
            // quiet=1: js/places.js checking items, which shows nobody their names
            if (!isOurServer(input) || /[?&]quiet=1(&|$)/.test(String(input))) return response;
            try {
                return await filledResponse(response);
            } catch (error) {
                console.error('Could not process encrypted names:', error);
                return response;
            }
        };
        // A name key saved by an earlier version, kept until sign-out, is deleted: keys now live in memory only
        storeAction('readwrite', (store) => store.delete(ENTRY)).catch(() => {});
        // Hand-offs from a sign-in that never reached the dashboard (code step abandoned, tab closed) don't linger
        sweepHandoffs();
        // An account without encrypted names has no use for the key held from sign-in, and one with them opens it now
        if (typeof window.boxedNamesVersion !== 'undefined') {
            if (Number(window.boxedNamesVersion) >= 1) nameKey();
            else switchOver();
        }
        // Signed out means the key is gone from this browser
        // (The code step of sign-in comes after the password, so the key it derived has to survive that page)
        if (/\/login\.php$/.test(location.pathname) && !document.querySelector('input[name="2fa_code"]')) forget();
    }

    const EXTENSION_TYPES = {
        jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp', heic: 'image/heic',
        mp4: 'video/mp4', mov: 'video/quicktime', m4v: 'video/mp4', webm: 'video/webm',
        mp3: 'audio/mpeg', wav: 'audio/wav', aac: 'audio/aac', m4a: 'audio/mp4', flac: 'audio/flac',
        pdf: 'application/pdf', zip: 'application/zip', rar: 'application/vnd.rar',
        doc: 'application/msword', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        xls: 'application/vnd.ms-excel', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        ppt: 'application/vnd.ms-powerpoint', pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
        txt: 'text/plain', csv: 'text/csv', md: 'text/markdown', json: 'application/json'
    };

    function typeForName(name) {
        return EXTENSION_TYPES[String(name).split('.').pop().toLowerCase()] || undefined;
    }

    // Browsers often report no type, and old rows hold the generic one
    function usefulType(type, name) {
        return type && type !== 'application/octet-stream' ? type : typeForName(name);
    }

    function active() {
        return Number(window.boxedNamesVersion || 0) >= 1;
    }

    // What to send for a new or changed name. Every account has encrypted names, so a page that says this one doesn't is
    // wrong (or the account is seconds old and still being set up): it stops here, and never sends the name readable.
    async function sealFor(isFolder, name, type) {
        if (!active()) throw new Error("Boxed is still setting up encrypted names. Reload the page and try again.");
        const key = await nameKey();
        if (!key) throw new Error('The name key is locked');
        return seal(key, '1', isFolder ? 'd' : 'f', name, isFolder ? undefined : usefulType(type, name));
    }

    // Small records this browser keeps between visits (a folder download's progress), locked with the name key so
    // nothing readable stays on disk. The label is bound in, so a record can't be passed off as another kind.
    // sealLocal gives null when the key isn't open or the account has no name key: the caller then keeps nothing.
    const LOCAL_LABEL = 'boxed-local-v1|';
    async function sealLocal(label, value) {
        if (!active()) return null;
        const key = await nameKey();
        if (!key) return null;
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const data = new Uint8Array(await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: encoder.encode(LOCAL_LABEL + label) }, key, encoder.encode(JSON.stringify(value))));
        return { v: 1, iv, data };
    }

    // The record, or null if it can't be opened (locked, another account's, damaged)
    async function openLocal(label, sealed) {
        try {
            if (!sealed || sealed.v !== 1 || !(sealed.iv instanceof Uint8Array) || !(sealed.data instanceof Uint8Array) || !active()) return null;
            const key = await nameKey();
            if (!key) return null;
            const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: sealed.iv, additionalData: encoder.encode(LOCAL_LABEL + label) }, key, sealed.data);
            return JSON.parse(decoder.decode(plain));
        } catch (error) {
            return null;
        }
    }

    async function api(action, body, query) {
        const url = `includes/names_api.php?action=${action}${query ? `&${query}` : ''}`;
        const response = body
            ? await window.csrfFetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
            : await originalFetch(url, { credentials: 'same-origin' });
        const data = await response.json();
        if (!data.success) throw new Error(data.message || 'The request failed.');
        return data;
    }

    async function allRows(action, kind, more = '') {
        const rows = [];
        let after = 0;
        for (;;) {
            const page = await api(action, null, `kind=${kind}&after=${after}${more}`);
            rows.push(...page.rows);
            if (page.rows.length < page.page) return rows;
            after = page.rows[page.rows.length - 1].id;
        }
    }

    async function saveInBatches(items, onProgress) {
        for (let index = 0; index < items.length; index += 200) {
            await api('save', { items: items.slice(index, index + 200) });
            if (onProgress) onProgress(Math.min(index + 200, items.length), items.length);
        }
    }

    function isPlaceholder(name) {
        return name === 'encrypted';
    }

    // Everything is written next to the plain names and read back before the account switches, so a failure changes nothing
    async function migrate(onProgress) {
        if (!await window.navigationManager.ensureV2EncryptionKeysForSession()) throw new Error('Your password is needed to encrypt your names.');
        const privateKey = window.BoxedKeys.getCurrentUserPrivateKeyOrThrow();
        const publicKey = window.BoxedKeys.getCurrentUserPublicKey();

        // Created once and never replaced. The server's answer is used, in case another device got there first.
        const fresh = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
        const stored = (await api('set_key', { encrypted_name_key: await window.BoxedKeys.encryptFileKeyForRecipient(publicKey, fresh) })).encrypted_name_key;
        const opened = await window.BoxedKeys.decryptFileKeyForCurrentUser(privateKey, stored);
        const raw = await crypto.subtle.exportKey('raw', opened);
        // The name key comes sealed to the public key, which the server also has, so nothing proves it's the account's own.
        // This browser remembers a one-way fingerprint of the first one it sees and refuses a different one later.
        const bundle = await (await originalFetch('includes/keys_api.php?action=get_user_key_bundle', { credentials: 'same-origin' })).json();
        const freshRaw = new Uint8Array(await crypto.subtle.exportKey('raw', fresh));
        const madeHere = freshRaw.length === raw.byteLength && freshRaw.every((b, i) => b === new Uint8Array(raw)[i]);
        freshRaw.fill(0);
        if (!await nameKeyTrusted(raw, bundle.bundle && bundle.bundle.name_key_mac, madeHere)) {
            new Uint8Array(raw).fill(0);
            declined = true;
            if (window.showToast) window.showToast('The server sent a different name key than this browser has seen, so names stay locked. Please contact support.', 'error');
            return null;
        }
        const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
        await holdThumbKey(raw);
        new Uint8Array(raw).fill(0);
        const probe = await open(key, await seal(key, '1', 'f', 'check'));
        if (probe.name !== 'check') throw new Error('The name key failed its check.');
        // Held in memory only, like every name key now
        memoryKey = key;
        keyPromise = Promise.resolve(key);

        const files = await allRows('list', 'file');
        const folders = await allRows('list', 'folder');
        const notifications = await allRows('list_log', 'notification');
        const activity = await allRows('list_log', 'activity');

        const items = [];
        const add = async (kind, rows, sealRow) => {
            for (const row of rows) items.push({ kind, id: row.id, sealed: await sealRow(row) });
        };
        await add('file', files.filter((row) => !row.encrypted_name), (row) => seal(key, '1', 'f', row.plain_name, usefulType(row.plain_type, row.plain_name)));
        await add('folder', folders.filter((row) => !row.encrypted_name), (row) => seal(key, '1', 'd', row.plain_name));
        await add('notification', notifications.filter((row) => row.sentence && !row.encrypted_detail), (row) => seal(key, '1', 'f', row.sentence));
        await add('activity', activity.filter((row) => row.sentence && !row.encrypted_detail), (row) => seal(key, '1', 'f', row.sentence));
        await saveInBatches(items, onProgress);

        // Read everything back and compare it with the plain copy, which is still there
        const check = async (rows, plainField, sealedField) => {
            for (const row of rows) {
                if (!row[sealedField]) throw new Error('A name was not saved.');
                const name = (await open(key, row[sealedField])).name;
                if (row[plainField] && !isPlaceholder(row[plainField]) && row[plainField] !== name) throw new Error('A name did not match after encrypting. Nothing was switched over.');
            }
        };
        await check(await allRows('list', 'file'), 'plain_name', 'encrypted_name');
        await check(await allRows('list', 'folder'), 'plain_name', 'encrypted_name');
        await check((await allRows('list_log', 'notification')).filter((row) => row.sentence), 'sentence', 'encrypted_detail');
        await check((await allRows('list_log', 'activity')).filter((row) => row.sentence), 'sentence', 'encrypted_detail');

        await api('finish', {});
        window.boxedNamesVersion = 1;
        return { files: files.length, folders: folders.length, entries: notifications.length + activity.length };
    }

    // Encrypted names are always on. An older account still on plain names switches over here, using the key held
    // from sign-in so there's no extra prompt. If anything stops it, nothing has changed and it tries again next sign-in.
    async function switchOver() {
        try {
            // A locked page waits for its unlock before asking for anything
            await (window.bxWhenUnlocked || Promise.resolve());
            const data = await (await originalFetch('includes/keys_api.php?action=get_user_key_bundle', { credentials: 'same-origin' })).json();
            if (!data.success || !data.bundle) return;
            await waitForNavigation();
            try {
                window.BoxedKeys.getCurrentUserPrivateKeyOrThrow();
            } catch (error) {
                return;
            }
            await migrate();
            window.location.reload();
        } catch (error) {
            console.error('Could not switch this account to encrypted names yet:', error);
        }
    }

    // Puts plain names back for anything created since the switch
    async function undo() {
        const key = await nameKey();
        if (!key) throw new Error('Your password is needed to restore your names.');
        const items = [];
        for (const [kind, rows] of [['file', await allRows('list', 'file')], ['folder', await allRows('list', 'folder')]]) {
            for (const row of rows) {
                if (isPlaceholder(row.plain_name)) items.push({ kind, id: row.id, name: (await open(key, row.encrypted_name)).name });
            }
        }
        await api('undo', { items });
        window.boxedNamesVersion = 0;
    }

    // Search runs here, because the server can't read names

    // What's asked while a list is still loading waits for that one, so a page never loads the same list twice at once
    function loadSearchRows() {
        if (searchRows && Date.now() - searchRowsAt < 30000) return Promise.resolve(searchRows);
        if (searchLoading) return searchLoading;
        const loading = readSearchRows(() => searchLoading === loading).finally(() => { if (searchLoading === loading) searchLoading = null; });
        searchLoading = loading;
        return loading;
    }

    // Accounts without encrypted names have readable names in the list; they're still searched here, so the
    // words someone searches for never leave this browser
    async function nameOpener() {
        const key = active() ? await nameKey() : null;
        const plain = (row) => (row.plain_name && !isPlaceholder(row.plain_name) ? row.plain_name : null);
        return { plain, open_: async (row) => (row.encrypted_name && key ? open(key, row.encrypted_name).catch(() => null) : null) };
    }

    // A few hundred names at a time: one by one each waits for the last, and all at once would hold up the page
    async function openRows(rows, open_, show) {
        for (let i = 0; i < rows.length; i += 500) {
            await Promise.all(rows.slice(i, i + 500).map(async (row) => show(row, await open_(row))));
        }
    }

    /** The folders alone, { folders, folderNames }: what paths need, without the list of every file */
    function loadFolderRows() {
        if (folderRows && Date.now() - folderRowsAt < 30000) return folderRows;
        const loading = (async () => {
            const { open_, plain } = await nameOpener();
            const folders = (await allRows('list', 'folder')).filter((row) => !Number(row.is_trashed));
            await openRows(folders, open_, (row, opened) => { row.shown = opened ? opened.name : (plain(row) || LOCKED_NAME); });
            const folderNames = new Map(folders.map((row) => [Number(row.id), row]));
            return { folders, folderNames };
        })();
        folderRows = loading;
        folderRowsAt = Date.now();
        loading.catch(() => { if (folderRows === loading) folderRows = null; });
        return loading;
    }

    async function readSearchRows(current) {
        const { open_, plain } = await nameOpener();
        const [{ folders, folderNames }, all] = await Promise.all([loadFolderRows(), allRows('list', 'file')]);
        const files = all.filter((row) => !Number(row.is_trashed));
        await openRows(files, open_, (row, opened) => {
            row.shown = opened ? opened.name : (plain(row) || LOCKED_NAME);
            row.shownType = fileTypeFor(opened ? opened.type : (plain(row) ? row.plain_type : null));
        });
        const rows = { folders, files, folderNames };
        // Cleared while it was loading: whoever asked gets it, but it isn't kept
        if (current()) { searchRows = rows; searchRowsAt = Date.now(); }
        return rows;
    }

    // The folders from My Files down to folderId, as [{ id, name }] (the names opened here), for "Show in My Files"
    /** Ids of Boxed's own hidden top-level .boxed folder and every folder inside it (js/app-data.js) */
    function appDataFolderSet(folders, folderNames) {
        const ids = new Set();
        const root = folders.find((row) => (row.parent === null || row.parent === undefined) && row.shown === '.boxed');
        if (!root) return ids;
        for (const row of folders) {
            let current = row;
            for (let hops = 0; current && hops < 64; hops++) {
                if (Number(current.id) === Number(root.id)) { ids.add(Number(row.id)); break; }
                current = current.parent === null || current.parent === undefined ? null : folderNames.get(Number(current.parent));
            }
        }
        return ids;
    }

    async function appDataFolders() {
        const { folders, folderNames } = await loadFolderRows();
        return appDataFolderSet(folders, folderNames);
    }

    async function folderPath(folderId) {
        let { folderNames } = await loadFolderRows();
        // One made since the list was kept (an upload can make folders) isn't in it: look again, unless the list is brand new
        if (folderId !== null && folderId !== undefined && !folderNames.has(Number(folderId)) && Date.now() - folderRowsAt > 2000) {
            folderRows = null;
            ({ folderNames } = await loadFolderRows());
        }
        const path = [];
        let current = folderId === null || folderId === undefined ? null : folderNames.get(Number(folderId));
        const seen = new Set();
        while (current && !seen.has(Number(current.id))) {
            seen.add(Number(current.id));
            path.unshift({ id: current.id, name: current.shown });
            current = current.parent === null || current.parent === undefined ? null : folderNames.get(Number(current.parent));
        }
        return path;
    }

    function clearSearchRows() {
        searchRows = null;
        searchLoading = null;
        folderRows = null;
    }

    const SEARCH_TYPES = { document: ['document', 'pdf'] };

    // filters: { type: 'all' | 'folder' | 'image' | 'video' | 'audio' | 'document' | 'archive' | 'other', days: 0 = any time }
    // Answers { results (at most `limit`), total }
    async function search(query, filters = {}, limit = 50) {
        const { folders, files, folderNames } = await loadSearchRows();
        const needle = String(query || '').trim().toLowerCase();
        const type = filters.type || 'all';
        const since = Number(filters.days) > 0 ? Date.now() / 1000 - Number(filters.days) * 86400 : null;
        const matches = (row) => (!needle || row.shown.toLowerCase().includes(needle)) && (since === null || Number(row.changed_ts || 0) >= since);
        const fileTypeMatches = (row) => type === 'all' || (SEARCH_TYPES[type] || [type]).includes(row.shownType);
        // Names that start with the words come first, then the most recently changed
        const rank = (a, b) => (b.shown.toLowerCase().startsWith(needle) - a.shown.toLowerCase().startsWith(needle)) || (Number(b.changed_ts || 0) - Number(a.changed_ts || 0));
        const pathOf = (id) => {
            const path = [];
            let current = id === null || id === undefined ? null : folderNames.get(Number(id));
            const seen = new Set();
            while (current && !seen.has(Number(current.id))) {
                seen.add(Number(current.id));
                path.unshift({ id: current.id, name: current.shown });
                current = current.parent === null || current.parent === undefined ? null : folderNames.get(Number(current.parent));
            }
            return path;
        };
        const parentName = (id) => {
            const folder = id === null || id === undefined ? null : folderNames.get(Number(id));
            return folder ? folder.shown : null;
        };
        // Nothing inside Boxed's own hidden .boxed folder (People, albums) shows in search
        const hiddenFolders = appDataFolderSet(folders, folderNames);
        const inBoxed = (parent) => parent !== null && parent !== undefined && hiddenFolders.has(Number(parent));
        const foundFolders = type === 'all' || type === 'folder' ? folders.filter((row) => matches(row) && !hiddenFolders.has(Number(row.id))).sort(rank) : [];
        const foundFiles = type === 'folder' ? [] : files.filter((row) => matches(row) && fileTypeMatches(row) && !inBoxed(row.parent)).sort(rank);
        // Unless only folders are wanted, a few folders and then files
        const results = foundFolders.slice(0, type === 'folder' ? limit : Math.min(10, limit)).map((row) => ({
            id: row.id, name: row.shown, entity_type: 'folder', path: pathOf(row.id), icon: 'fa-folder', changed_ts: row.changed_ts
        })).concat(foundFiles.slice(0, Math.max(0, limit - Math.min(foundFolders.length, limit))).map((row) => ({
            id: row.id, name: row.shown, type: row.shownType, entity_type: 'file', folder_id: row.parent, folder_name: parentName(row.parent),
            path: pathOf(row.parent), size_bytes: row.file_size === null ? null : Number(row.file_size), changed_ts: row.changed_ts
        })));
        return { results, total: foundFolders.length + foundFiles.length };
    }

    /**
     * A folder with everything in it, however deep: { id, name, parent, to (the name of the folder it's in), folders:
     * [{ path, id }], files: [{ path, id, file_size, changed_ts }] }. Paths start inside it, and '' is the folder itself.
     * null if it isn't there (or is in the Trash). shallow: only the folder itself.
     */
    async function tree(folderId, shallow = false) {
        if (!shallow) clearSearchRows();
        const { folders, files, folderNames } = await loadSearchRows();
        const top = folderNames.get(Number(folderId));
        if (!top) return null;
        const up = top.parent === null || top.parent === undefined ? null : folderNames.get(Number(top.parent));
        const found = { id: Number(top.id), name: top.shown, parent: up ? Number(up.id) : null, to: up ? up.shown : 'My Files', folders: [{ path: '', id: Number(top.id) }], files: [] };
        if (shallow) return found;
        const inside = new Map(); // folder id -> the folders in it
        for (const row of folders) {
            if (row.parent === null || row.parent === undefined) continue;
            const parent = Number(row.parent);
            if (!inside.has(parent)) inside.set(parent, []);
            inside.get(parent).push(row);
        }
        const paths = new Map([[found.id, '']]), join = (path, name) => (path ? `${path}/${name}` : name);
        for (const { path, id } of found.folders) { // grows while it's walked
            for (const row of inside.get(id) || []) {
                if (paths.has(Number(row.id))) continue;
                const one = { path: join(path, row.shown), id: Number(row.id) };
                paths.set(one.id, one.path);
                found.folders.push(one);
            }
        }
        for (const row of files) {
            const path = row.parent === null || row.parent === undefined ? undefined : paths.get(Number(row.parent));
            if (path !== undefined) found.files.push({ path: join(path, row.shown), id: Number(row.id), file_size: Number(row.file_size), changed_ts: row.changed_ts });
        }
        return found;
    }

    async function folderExists(parentId, name) {
        clearSearchRows();
        const { folders } = await loadFolderRows();
        const parent = parentId === null || parentId === undefined || parentId === '' ? null : Number(parentId);
        return folders.some((row) => (row.parent === null || row.parent === undefined ? null : Number(row.parent)) === parent && row.shown === name);
    }

    /**
     * Moving to another space (js/spaces.js): opens each stored name with this tab's keys and seals it again with the
     * destination's name key (raw bytes). sealed: [{ sealed, folder }] → the new sealed names, in order (null stays
     * null). Throws if a name can't be opened, so nothing moves with a name the destination can't read.
     */
    async function resealForSpace(rawKey, list) {
        const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt']);
        const own = await nameKey();
        const out = [];
        for (const item of list) {
            if (!item.sealed) { out.push(null); continue; }
            const sealed = String(item.sealed);
            const keyId = sealed.split('.')[2] || '';
            let opened = null;
            if (sealed.includes('~')) {
                const privateKey = await privateKeyOrAsk();
                opened = privateKey ? await openFromRecipient(sealed, privateKey) : null;
            } else if (keyId.startsWith('s') && window.BoxedShares) {
                const shareKey = await window.BoxedShares.nameKeyFor(keyId);
                opened = shareKey ? await open(shareKey, sealed) : null;
            } else if (own) {
                opened = await open(own, sealed);
            }
            if (!opened) throw new Error('A name here could not be opened, so it can\'t move.');
            out.push(await seal(key, '1', item.folder ? 'd' : 'f', opened.name, item.folder ? undefined : (opened.type || undefined)));
        }
        return out;
    }

    window.BoxedNames = {
        resealForSpace,
        seal, open, cleanName, openFromRecipient, forget, lockNames, fillNames, active, sealFor, sealForRecipient, linkNameKey, sealLocal, openLocal,
        // The account's own name key (for sharing), or null while locked or on an account without encrypted names
        accountNameKey: () => nameKey(),
        // fetch without filling in names (js/shares.js needs its share list before it can open names inside shares)
        rawFetch: (input, init) => (originalFetch || fetch)(input, init),
        migrate, undo, search, folderPath, folderExists, tree, appDataFolders, clearSearchRows, typeForName, status: () => api('status'), LOCKED_NAME,
        // The thumbnail key, once the name key is open; null on an account without encrypted names
        thumbKey: async () => (await nameKey()) ? thumbMemoryKey : null
    };
})();
