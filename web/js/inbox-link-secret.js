// The sender's side of a request link's delivery key (js/link-keys.js).
// A request link's address can end in "#k=<secret>", 32 random bytes in base64url. The page reads it once, on load,
// keeps it in this tab's sessionStorage under the link's id (so the PIN or password step, and a reload, still have
// it) and drops it from the address bar. It never goes to the server: only a proof per file does.
//   proof (delivery_mac) = base64(HMAC-SHA256(delivery key, "boxed-link-delivery-v1|<owner_grant>"))
// A missing, malformed or unusable secret just means no proof; the file is sent all the same.
// The page is also told which generation of the link's address this is (1, plus one for every "New address"); the
// delivery key is derived for that generation (js/link-keys.js), and the tab keeps each generation's secret apart.
// A wrong generation only makes a proof that doesn't check, so the file asks before the owner opens it.
(function () {
    'use strict';
    const NAME = 'boxed-link-k-';
    const FORMAT = /^[A-Za-z0-9_-]{43}$/;

    function decode(text) {
        if (typeof text !== 'string' || !FORMAT.test(text)) return null;
        try {
            const raw = window.atob(text.replace(/-/g, '+').replace(/_/g, '/') + '=');
            const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
            return bytes.length === 32 ? bytes : null;
        } catch (error) {
            return null;
        }
    }
    const encode = (bytes) => window.btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

    // The value of k in an address fragment ("#k=..." or "#a=b&k=..."): '' for none, the text otherwise
    function fragmentK(hash) {
        const found = /^#(?:.*&)?k=([^&]*)/.exec(typeof hash === 'string' ? hash : '');
        return found ? found[1] : null;
    }

    // The generation as a whole number from 1 up (1 when missing or not a number: links from before generations)
    function generation(gen) {
        const n = typeof gen === 'string' && /^\d{1,9}$/.test(gen) ? Number(gen) : gen;
        return typeof n === 'number' && Number.isSafeInteger(n) && n >= 1 ? n : 1;
    }

    /** The secret in an address fragment as 32 bytes, or null (none, or not exactly a 43-character base64url secret) */
    function parse(hash) {
        const k = fragmentK(hash);
        return k === null ? null : decode(k);
    }

    /**
     * Reads the secret for this link: from the address fragment if it has a good one (kept for the tab), else what the
     * tab kept earlier. A fragment with k in it is dropped from the address either way. Returns bytes or null.
     */
    function take({ hash, linkId, gen, storage, history, location }) {
        const name = NAME + String(linkId) + (generation(gen) > 1 ? '.' + generation(gen) : '');
        const fromAddress = parse(hash);
        let kept = null;
        try { kept = storage ? decode(storage.getItem(name)) : null; } catch (error) { kept = null; }
        const secret = fromAddress || kept;
        if (fromAddress && linkId !== undefined && linkId !== null) {
            try { storage.setItem(name, encode(fromAddress)); } catch (error) { /* private mode: this page load still has it */ }
        }
        if (fragmentK(hash) !== null) {
            try { history.replaceState(null, '', location.pathname + location.search); } catch (error) { /* nothing to drop it with */ }
        }
        return secret;
    }

    /** The proof for one file key (owner_grant), or null when it can't be made */
    async function mac(secret, linkId, grant, gen) {
        try {
            if (!secret || secret.length !== 32 || linkId === undefined || linkId === null || typeof grant !== 'string' || !window.BoxedLinkKeys) return null;
            const key = await window.BoxedLinkKeys.deliveryKey(secret, linkId, generation(gen));
            const sig = new Uint8Array(await window.crypto.subtle.sign('HMAC', key, new TextEncoder().encode('boxed-link-delivery-v1|' + grant)));
            return window.btoa(String.fromCharCode(...sig));
        } catch (error) {
            return null;
        }
    }

    /** The proof that goes with a form response's seal, or null when it can't be made */
    async function sealMac(secret, linkId, seal, gen) {
        try {
            if (!secret || secret.length !== 32 || typeof seal !== 'string' || !window.BoxedLinkKeys) return null;
            const key = await window.BoxedLinkKeys.deliveryKey(secret, linkId, generation(gen));
            return window.btoa(String.fromCharCode(...new Uint8Array(await window.crypto.subtle.sign('HMAC', key, new TextEncoder().encode('boxed-link-seal-v1|' + seal)))));
        } catch (error) {
            return null;
        }
    }

    window.BoxedInboxSecret = { parse, take, mac, sealMac };

    // The PIN or password page has no upload script: with data-link-id on this script's tag it keeps the secret for the
    // step after (and drops it from the address) the moment it loads
    const tag = typeof document !== 'undefined' ? document.currentScript : null;
    if (tag && tag.dataset && tag.dataset.linkId) {
        let storage = null;
        try { storage = window.sessionStorage; } catch (error) { /* no storage */ }
        take({ hash: window.location.hash, linkId: tag.dataset.linkId, gen: tag.dataset.linkGen, storage, history: window.history, location: window.location });
    }
})();
