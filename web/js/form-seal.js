// The tamper seal of a request-link form response. The sender's browser seals the answers before sending and the
// owner's Inbox checks the seal when it opens them. The seal is the SHA-256 of the response in a fixed (canonical)
// form, minus the seal itself, so changing any answer, the signature or the file list changes it.
(function () {
    'use strict';

    const NOTE_V = 2;

    // JSON with object keys sorted at every depth (by UTF-16 code unit, Array.prototype.sort's default), array
    // order kept, no whitespace. Undefined properties are dropped and undefined/function array entries become null,
    // as JSON.stringify does. The copies have no prototype, so an own "__proto__" key (JSON.parse makes one) stays
    // a plain key and is covered by the seal instead of silently dropping out.
    function sorted(value) {
        if (value && typeof value.toJSON === 'function') value = value.toJSON();
        if (Array.isArray(value)) return value.map(sorted);
        if (value && typeof value === 'object') {
            const out = Object.create(null);
            for (const key of Object.keys(value).sort()) {
                if (value[key] !== undefined) out[key] = sorted(value[key]);
            }
            return out;
        }
        return value;
    }
    const canonical = (value) => JSON.stringify(sorted(value));

    const toHex = (buffer) => Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');

    async function seal(body) {
        const copy = Object.assign(Object.create(null), body); // no prototype: an own "__proto__" key is copied as data
        delete copy.seal;
        const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(copy)));
        return toHex(digest);
    }

    // First 16 hex digits as 4 upper-case groups, for the receipt the sender keeps. '' if it isn't a seal.
    function receiptCode(hex) {
        if (typeof hex !== 'string' || !/^[0-9a-f]{16}/i.test(hex)) return '';
        return hex.slice(0, 16).toUpperCase().match(/.{4}/g).join('-');
    }

    async function verify(note) {
        try {
            if (!note || typeof note !== 'object' || typeof note.seal !== 'string' || !/^[0-9a-f]{64}$/.test(note.seal)) return false;
            return (await seal(note)) === note.seal;
        } catch (e) {
            return false;
        }
    }

    window.BoxedFormSeal = { canonical, seal, receiptCode, verify, NOTE_V };
})();
