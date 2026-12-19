// Passkey unlock.
// A passkey can make a secret for a salt we choose (the WebAuthn PRF extension) that only that passkey can make and
// that never leaves this browser. A copy of the private key is locked with a key made from that secret; the server
// keeps the copy and can't open it. Unlocking asks the passkey again (with Face ID, fingerprint or PIN), opens the
// copy here, checks it against the public key like a password unlock, and proves it to the server.
(function () {
    'use strict';

    const DEVICE = 'boxed-unlock-device';
    const enc = new TextEncoder();
    const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const fromB64u = (text) => Uint8Array.from(atob(String(text).replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((String(text).length + 3) % 4)), (c) => c.charCodeAt(0));
    const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
    const fromB64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
    const space = () => (window.BoxedKeys && window.BoxedKeys.currentSpace ? window.BoxedKeys.currentSpace() : 0);

    // A random mark for this browser, cleared with the site's data. The server only keeps a hash of it.
    function device() {
        let mark = null;
        try { mark = localStorage.getItem(DEVICE); } catch (error) { mark = null; }
        if (!mark || !/^[A-Za-z0-9_-]{43}$/.test(mark)) {
            mark = b64u(crypto.getRandomValues(new Uint8Array(32)));
            try { localStorage.setItem(DEVICE, mark); } catch (error) { /* this page only */ }
        }
        return mark;
    }

    /** Whether this browser can do passkey unlock at all (WebAuthn with the PRF extension) */
    async function supported() {
        if (!window.PublicKeyCredential || !navigator.credentials || !window.isSecureContext) return false;
        try {
            if (typeof PublicKeyCredential.getClientCapabilities === 'function') {
                const caps = await PublicKeyCredential.getClientCapabilities();
                if (caps && 'extension:prf' in caps) return !!caps['extension:prf'];
            }
        } catch (error) { /* unknown: the passkey itself says */ }
        return true;
    }

    async function api(action, body, query = '') {
        const url = `includes/passkey_unlock_api.php?action=${action}${query}`;
        const response = body === undefined
            ? await fetch(url, { credentials: 'same-origin' })
            : await window.csrfFetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        let data = null;
        try { data = await response.json(); } catch (error) { data = null; }
        return data || { success: false, message: 'That did not work. Please try again.' };
    }

    // The key that locks the copy: HKDF over the passkey's secret, bound to the space (0 = the account) and passkey
    async function lockKey(secret, target, credentialId) {
        const label = `boxed-passkey-unlock-v1|${target}|${credentialId}`;
        const material = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
        const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(label) },
            material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
        return { key, aad: enc.encode(label) };
    }

    function requestOptions(o, prf) {
        return {
            challenge: fromB64u(o.challenge), rpId: o.rpId, timeout: o.timeout, userVerification: 'required',
            allowCredentials: o.allowCredentials.map((c) => ({ type: 'public-key', id: fromB64u(c.id), ...(c.transports ? { transports: c.transports } : {}) })),
            extensions: { prf },
        };
    }
    function answerOf(cred) {
        const r = cred.response;
        return { id: b64u(cred.rawId), clientDataJSON: b64u(r.clientDataJSON), authenticatorData: b64u(r.authenticatorData),
                 signature: b64u(r.signature), userHandle: r.userHandle ? b64u(r.userHandle) : null };
    }
    function secretOf(cred) {
        const results = cred.getClientExtensionResults && cred.getClientExtensionResults();
        const first = results && results.prf && results.prf.results && results.prf.results.first;
        if (!first) throw Object.assign(new Error("This passkey can't unlock files on this browser. Use your encryption password, or try a different passkey."), { noPrf: true });
        return new Uint8Array(first);
    }

    /**
     * The private key (PKCS#8 bytes) of the tab's space, or of the account (target 0), opened with a passkey. The
     * caller loads it (BoxedKeys.loadUserKeysFromPkcs8 or unlockLockedSession) and wipes it. Throws with a message.
     */
    async function openKey(target = space()) {
        const mark = device();
        const options = await api('options', { space: target, device: mark });
        if (!options.success) {
            if (options.error === 'none') hint(target, false);
            throw Object.assign(new Error(options.message || "Passkey unlock isn't on here."), { code: options.error });
        }
        const evalByCredential = {};
        for (const [id, salt] of Object.entries(options.salts || {})) evalByCredential[id] = { first: fromB64u(salt) };
        let cred;
        try {
            cred = await navigator.credentials.get({ publicKey: requestOptions(options.options, { evalByCredential }) });
        } catch (error) {
            throw Object.assign(new Error('The passkey was cancelled.'), { cancelled: true });
        }
        const secret = secretOf(cred);
        const answer = answerOf(cred);
        const copy = await api('finish', { space: target, device: mark, ...answer });
        if (!copy.success) { secret.fill(0); throw new Error(copy.message || "That passkey didn't unlock your files."); }
        try {
            const { key, aad } = await lockKey(secret, target, answer.id);
            return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(copy.iv), additionalData: aad }, key, fromB64(copy.locked_key)));
        } catch (error) {
            throw new Error("That passkey didn't unlock your files. Use your encryption password, then turn passkey unlock off and on again.");
        } finally {
            secret.fill(0);
        }
    }

    // Which spaces (0 = the account) this browser has seen passkey unlock on, so the button shows before the keys
    // are open. Only a hint: the server decides, and a wrong hint just gets "isn't on here".
    const HINT = 'boxed-passkey-unlock';
    function hints() { try { return JSON.parse(localStorage.getItem(HINT) || '{}') || {}; } catch (error) { return {}; } }
    function hint(target, on) {
        const all = hints();
        if (on) all[target] = 1; else delete all[target];
        try { localStorage.setItem(HINT, JSON.stringify(all)); } catch (error) { /* no hint */ }
    }
    /** Whether to show "Unlock with passkey" for this tab's space (or the account) */
    async function offered(target = space()) {
        return !!hints()[Number(target) || 0] && supported();
    }

    /** Opens the keys in this tab with a passkey (the unlock prompt after a reload, or a space's prompt) */
    async function unlockTab() {
        const pkcs8 = await openKey(space());
        try { await window.BoxedKeys.loadUserKeysFromPkcs8(pkcs8); } finally { pkcs8.fill(0); }
        return true;
    }

    /** The lock screen: unlocks this session with the account's passkey; same answers as unlockLockedSession */
    async function unlockSession() {
        const pkcs8 = await openKey(0);
        try { return await window.BoxedKeys.unlockLockedSession(null, { pkcs8 }); } finally { pkcs8.fill(0); }
    }

    /**
     * Turns passkey unlock on for this tab's space (or the account) with one of the account's passkeys. Needs the
     * encryption password (checked here, by opening the key with it), the login password and a two-factor code (the
     * server checks those).
     */
    async function turnOn(passkeyId, { encryptionPassword, password, code }) {
        const target = space();
        const opened = await window.BoxedKeys.apiTokenKeys(encryptionPassword);
        const pkcs8 = opened.pkcs8;
        if (opened.nameKey) opened.nameKey.fill(0);
        let secret = null;
        try {
            const options = await api('add_options', { passkey_id: passkeyId, password, code });
            if (!options.success) throw Object.assign(new Error(options.message || 'That did not work. Please try again.'), { answer: options });
            let cred;
            try {
                cred = await navigator.credentials.get({ publicKey: requestOptions(options.options, { eval: { first: fromB64u(options.salt) } }) });
            } catch (error) {
                throw Object.assign(new Error('The passkey was cancelled.'), { cancelled: true });
            }
            secret = secretOf(cred);
            const answer = answerOf(cred);
            const { key, aad } = await lockKey(secret, target, answer.id);
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const locked = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, pkcs8));
            const saved = await api('add_finish', { ...answer, locked_key: b64(locked), iv: b64(iv) });
            if (!saved.success) throw new Error(saved.message || 'That did not work. Please try again.');
            hint(target, true);
            return true;
        } finally {
            pkcs8.fill(0);
            if (secret) secret.fill(0);
        }
    }

    async function turnOff(passkeyId, { password, code }) {
        const answer = await api('remove', { passkey_id: passkeyId, password, code });
        if (answer.success && !(await status()).length) hint(space(), false);
        return answer;
    }
    /** Which of the account's passkeys unlock this tab's space (or the account): [{ passkey_id, created_at, last_used_at }] */
    async function status(target = space()) {
        const data = await api('status', undefined, `&space=${Number(target) || 0}`);
        if (data.success) hint(Number(target) || 0, data.passkeys.length > 0);
        return data.success ? data.passkeys : [];
    }

    // This browser had the keys open (a password unlock, Stay unlocked, or a passkey): it may use passkey unlock later
    let marked = false;
    /** Records this browser as one that had the keys open (needs them proven in this session) */
    async function remember() {
        const r = await api('device', { device: device() });
        if (r.success) marked = true;
        return r.success === true;
    }
    window.addEventListener('boxed:keys-proven', () => {
        if (marked || typeof window.csrfFetch !== 'function') return;
        marked = true;
        api('device', { device: device() }).then((r) => {
            if (!r.success) { marked = false; return; }
            // And learn whether passkey unlock is on for this space (turned on from another browser), so the button
            // shows here next time without a visit to Settings
            status(space()).catch(() => {});
        }).catch(() => { marked = false; });
    });

    window.BoxedPasskeyUnlock = { supported, offered, openKey, unlockTab, unlockSession, turnOn, turnOff, status, device, remember };
})();
