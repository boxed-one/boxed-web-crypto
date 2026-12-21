// Passkeys on the website: the "Sign in with a passkey" button on the sign-in page, and
// adding, listing and removing them in Settings. A passkey signs in; the encryption password still opens the files.
(function () {
    'use strict';

    const API = 'includes/passkeys_api.php';
    const supported = () => !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create);

    const toBytes = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4)), (c) => c.charCodeAt(0));
    const toText = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

    function csrf() {
        const field = document.querySelector('input[name="csrf_token"]');
        if (field && field.value) return field.value;
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.content : '';
    }

    async function call(action, body) {
        const send = typeof window.csrfFetch === 'function' && !document.querySelector('input[name="csrf_token"]') ? window.csrfFetch : fetch;
        const response = await send(`${API}?action=${action}`, body === undefined ? { credentials: 'same-origin' } : {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', ...(csrf() ? { 'X-CSRF-Token': csrf() } : {}) },
            body: JSON.stringify(body),
        });
        return response.json();
    }

    /** Plain words for what a browser says when a passkey prompt doesn't finish */
    function promptError(error) {
        if (error && error.name === 'NotAllowedError') return 'The passkey request was cancelled or timed out.';
        if (error && error.name === 'InvalidStateError') return 'This device already has a passkey for your Boxed account.';
        return (error && error.message) || 'The passkey request did not work.';
    }

    async function signIn() {
        const start = await call('login_options', {});
        if (!start.success) throw new Error(start.message || 'Passkey sign-in is not available right now.');
        const o = start.options;
        const credential = await navigator.credentials.get({ publicKey: {
            challenge: toBytes(o.challenge), rpId: o.rpId, timeout: o.timeout, userVerification: o.userVerification, allowCredentials: [],
        } }).catch((e) => { throw new Error(promptError(e)); });
        const r = credential.response;
        const done = await call('login_finish', {
            id: toText(credential.rawId), clientDataJSON: toText(r.clientDataJSON), authenticatorData: toText(r.authenticatorData),
            signature: toText(r.signature), userHandle: r.userHandle ? toText(r.userHandle) : null,
            // Keep me signed in, as ticked on the sign-in page
            keep_signed_in: !!(document.getElementById('keep-signed-in') || {}).checked,
        });
        if (!done.success) throw new Error(done.message || 'That passkey did not work.');
        return done.redirect || 'dashboard.php';
    }

    /**
     * Adding a passkey, step 1: confirms it's you. password is the session secret, code the two-factor code ('' at
     * first). Returns the server's answer: { needs_code, message }, { success: false, message } or { success, options }.
     */
    function beginAdd(password, code) {
        return call('register_options', { password, code: code || '' });
    }

    /** Step 2: this device makes the passkey with step 1's options, and Boxed stores it. Returns the passkey. */
    async function finishAdd(o, name) {
        const credential = await navigator.credentials.create({ publicKey: {
            challenge: toBytes(o.challenge), rp: o.rp,
            user: { id: toBytes(o.user.id), name: o.user.name, displayName: o.user.displayName },
            pubKeyCredParams: o.pubKeyCredParams, authenticatorSelection: o.authenticatorSelection,
            excludeCredentials: o.excludeCredentials.map((c) => ({ type: c.type, id: toBytes(c.id) })),
            attestation: o.attestation, timeout: o.timeout,
        } }).catch((e) => { throw new Error(promptError(e)); });
        const finish = await call('register_finish', {
            name: name || 'Passkey', clientDataJSON: toText(credential.response.clientDataJSON),
            attestationObject: toText(credential.response.attestationObject),
            transports: credential.response.getTransports ? credential.response.getTransports() : [],
        });
        if (!finish.success) throw new Error(finish.message || 'The passkey could not be added.');
        return finish.passkey;
    }

    async function list() {
        const data = await call('list');
        if (!data.success) throw new Error(data.message || 'Could not load your passkeys.');
        return data.passkeys || [];
    }

    /** Removes a passkey once it's you: returns the server's answer, as beginAdd does. */
    function remove(id, password, code) {
        return call('remove', { id, password, code: code || '' });
    }

    window.BoxedPasskeys = Object.freeze({ supported, signIn, beginAdd, finishAdd, list, remove });

    // The sign-in page's button
    document.addEventListener('DOMContentLoaded', () => {
        const button = document.getElementById('passkey-signin');
        if (!button || !supported()) return;
        button.hidden = false;
        const note = document.getElementById('passkey-error');
        button.addEventListener('click', async () => {
            button.disabled = true;
            if (note) note.textContent = '';
            try {
                const target = await signIn();
                // Back to the page that sent a signed-out person here, when it's one the sign-in page allows (same list)
                const back = ['device.php'].includes(button.dataset.next) ? button.dataset.next : null;
                window.location.assign(back && target === 'dashboard.php' ? back : target);
            } catch (error) {
                if (note) note.textContent = error.message;
                button.disabled = false;
            }
        });
    });
})();
