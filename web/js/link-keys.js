// Request-link secrets. Each request link has a secret of 32 random bytes that
// lives only in its address, after "#k=", so it never reaches the server. The sender's page derives the link's
// delivery key from it and proves each file key it sends with that key. The owner's browser keeps two copies on the
// server, both sealed with the account's own secret key (the one API-token delivery keys use, js/api-tokens.js):
//   secret_sealed        = base64(iv 12 ‖ AES-GCM(secret,       aad "boxed-link-secret-v1|<link>"))   to show the address
//   delivery_key_sealed  = base64(iv 12 ‖ AES-GCM(delivery key, aad "boxed-link-delivery-v1|<link>")) to check proofs
//   delivery key         = HKDF-SHA256(secret, salt 32 zero bytes, info "boxed-link-delivery-v1|<link>"), 32 bytes
//   proof (delivery_mac) = base64(HMAC-SHA256(delivery key, "boxed-link-delivery-v1|<owner_grant>"))
//   owner_key_mac        = base64(HMAC-SHA256(delivery key, "boxed-link-owner-v1|<owner's public key, SPKI base64>"))
//   seal_mac             = base64(HMAC-SHA256(delivery key, "boxed-link-seal-v1|<seal of a form response>"))
// The owner's browser makes owner_key_mac; the sender's page checks it before it encrypts anything, so nobody can hand
// senders another key to encrypt to. The sender's page makes seal_mac; the owner's browser checks it.
// Only this account's browsers can open either copy; Boxed can't make a proof.
//
// Generations. Every "New address" starts a new generation of the link's secret (1, 2, 3, ...).
// <link> above is "<link id>" for generation 1, exactly the format from before generations existed, so every older
// link, seal and proof still works; from generation 2 on it is "<link id>|<generation>". A seal therefore opens only
// under the generation it was made for, and a delivery key belongs to one generation.
// This account also remembers, for each link, the highest generation it has seen and whether it deleted the link:
// in this browser (localStorage) and in the encrypted list every device shares (js/shares.js). That memory only moves
// forward. A proof from a generation below it, or from a deleted link, is refused (js/keys.js), so after "New address"
// the old address's proofs stop counting in every browser that knows. A browser that has never seen the link has
// nothing to compare with and accepts what checks, the same first-use limit as for shares.
(function () {
    'use strict';
    const MEMORY_SLOT = 'boxedLinkMemory-'; // + a tag only this account can make
    const subtle = window.crypto.subtle;
    const enc = new TextEncoder();
    const DELIVERY = 'boxed-link-delivery-v1|';
    const SECRET = 'boxed-link-secret-v1|';

    const toBase64 = (bytes) => { let s = ''; for (const b of bytes) s += String.fromCharCode(b); return window.btoa(s); };
    const fromBase64 = (text) => Uint8Array.from(window.atob(text), (c) => c.charCodeAt(0));
    const toBase64Url = (bytes) => toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

    function secretKey() {
        const identity = window.BoxedKeys && typeof window.BoxedKeys.getIdentity === 'function' ? window.BoxedKeys.getIdentity() : null;
        return identity && identity.secretKey ? identity.secretKey : null;
    }

    function makeSecret() {
        return window.crypto.getRandomValues(new Uint8Array(32));
    }

    /** "<link id>" for generation 1 (the format from before generations), "<link id>|<generation>" after; null if either isn't a whole number above 0 */
    function label(linkId, gen = 1) {
        const id = String(linkId);
        const g = gen === undefined ? 1 : gen;
        if (!/^[1-9]\d{0,15}$/.test(id) || typeof g !== 'number' || !Number.isSafeInteger(g) || g < 1) return null;
        return g === 1 ? id : `${id}|${g}`;
    }

    async function deliveryBytes(secret, linkId, gen) {
        const name = label(linkId, gen);
        if (name === null) throw new Error('Not a link.');
        const material = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
        return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(DELIVERY + name) }, material, 256));
    }

    async function hmacKey(raw, usages) {
        try {
            return await subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, usages);
        } finally {
            raw.fill(0);
        }
    }

    /** The link's delivery key, for the sender's page to sign proofs with (and to check them) */
    async function deliveryKey(secret, linkId, gen = 1) {
        return hmacKey(await deliveryBytes(secret, linkId, gen), ['sign', 'verify']);
    }

    async function sealWith(key, bytes, aad) {
        const iv = window.crypto.getRandomValues(new Uint8Array(12));
        const sealed = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, bytes));
        const out = new Uint8Array(12 + sealed.length);
        out.set(iv);
        out.set(sealed, 12);
        return toBase64(out);
    }

    async function openWith(sealedB64, aad) {
        try {
            const key = secretKey();
            if (!key || typeof sealedB64 !== 'string' || !sealedB64) return null;
            const sealed = fromBase64(sealedB64);
            if (sealed.length < 12 + 16) return null;
            return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: sealed.subarray(0, 12), additionalData: enc.encode(aad) }, key, sealed.subarray(12)));
        } catch (error) {
            return null;
        }
    }

    /** Both sealed copies for the server. Throws while locked. */
    async function seal(linkId, secret, gen = 1) {
        const key = secretKey();
        if (!key) throw new Error('Unlock your files first.');
        const name = label(linkId, gen);
        if (name === null) throw new Error('Not a link.');
        const delivery = await deliveryBytes(secret, linkId, gen);
        try {
            return {
                secret_sealed: await sealWith(key, secret, SECRET + name),
                delivery_key_sealed: await sealWith(key, delivery, DELIVERY + name),
            };
        } finally {
            delivery.fill(0);
        }
    }

    /** The link's secret from secret_sealed, or null (locked, another link's, or damaged) */
    async function openSecret(linkId, secretSealed, gen = 1) {
        const name = label(linkId, gen);
        const secret = name === null ? null : await openWith(secretSealed, SECRET + name);
        return secret && secret.length === 32 ? secret : null;
    }

    /** The link's delivery key from delivery_key_sealed, to check a sender's proofs; null if it can't be opened */
    async function openDeliveryKey(linkId, sealed, gen = 1) {
        const name = label(linkId, gen);
        const raw = name === null ? null : await openWith(sealed, DELIVERY + name);
        if (!raw || raw.length !== 32) return null;
        try { return await hmacKey(raw, ['verify']); } catch (error) { return null; }
    }

    const ownerKeyLine = (publicKey) => enc.encode(`boxed-link-owner-v1|${publicKey}`);

    /** Proves the owner's public key to whoever opens the link's address. secret: the link's own */
    async function ownerKeyMac(secret, linkId, gen, publicKey) {
        return toBase64(new Uint8Array(await subtle.sign('HMAC', await deliveryKey(secret, linkId, gen), ownerKeyLine(publicKey))));
    }

    /** On the sender's page: whether the owner of this link's secret vouched for this public key */
    async function ownerKeyOk(secret, linkId, gen, publicKey, mac) {
        try { return typeof mac === 'string' && await subtle.verify('HMAC', await deliveryKey(secret, linkId, gen), fromBase64(mac), ownerKeyLine(publicKey)); } catch (error) { return false; }
    }

    /**
     * Whether a form response's seal was proven by someone who had the link's address.
     * proof: { link_id, gen, delivery_key_sealed, mac }, as js/keys.js checks a file's
     */
    async function sealMacOk(proof, seal) {
        try {
            if (!proof || typeof proof.mac !== 'string' || typeof seal !== 'string') return false;
            const seen = await memory(proof.link_id);
            if (proof.gen < seen.gen || (seen.retired && proof.gen <= seen.gen)) return false;
            const key = await openDeliveryKey(proof.link_id, proof.delivery_key_sealed, proof.gen);
            return !!key && await subtle.verify('HMAC', key, fromBase64(proof.mac), enc.encode(`boxed-link-seal-v1|${seal}`));
        } catch (error) { return false; }
    }

    /** The address to send: the upload page, plus "#k=<secret>" when the secret is known */
    function address(token, secret) {
        const origin = window.location && window.location.origin ? String(window.location.origin).replace(/^http:/, 'https:') : '';
        const base = `${origin}/inbox.php?inbox_id=${encodeURIComponent(token)}`;
        return secret && secret.length ? `${base}#k=${toBase64Url(secret)}` : base;
    }

    // ---- What this account remembers about each link: the highest generation seen, and whether it was deleted ------

    // This browser's slot, named with a tag made from the account's own MAC key: nothing from the server is needed
    // to find it, and another account signed in to the same browser has another
    async function memorySlot() {
        const identity = window.BoxedKeys && typeof window.BoxedKeys.getIdentity === 'function' ? window.BoxedKeys.getIdentity() : null;
        if (!identity || !identity.macKey) throw Object.assign(new Error('Unlock your files first.'), { needsKey: true });
        const tag = new Uint8Array(await subtle.sign('HMAC', identity.macKey, enc.encode('boxed-link-memory-v1')));
        return MEMORY_SLOT + toBase64Url(tag.subarray(0, 16));
    }

    const linkKey = (linkId) => (/^[1-9]\d{0,15}$/.test(String(linkId)) ? String(linkId) : null);
    // One stored note, { g: generation, r: 1 if deleted }, as { gen, retired }; anything else counts as nothing
    function readNote(note) {
        const gen = note && Number.isSafeInteger(note.g) && note.g > 0 ? note.g : 0;
        return { gen, retired: !!(note && note.r === 1) };
    }
    const writeNote = (note) => (note.retired ? { g: note.gen, r: 1 } : { g: note.gen });
    // The later generation wins. "Retired" belongs to the generation the link was deleted at: it holds for that
    // generation and below, and a later generation (the same id in use again, after a database was restored) is past it.
    const join = (a, b) => (a.gen === b.gen ? { gen: a.gen, retired: a.retired || b.retired } : (a.gen > b.gen ? a : b));
    // What a caller asks to be remembered, { gen?, retired? }, as a note; null if it isn't one
    function patchNote(patch) {
        if (!patch || typeof patch !== 'object') return null;
        const gen = patch.gen === undefined ? 0 : patch.gen;
        if (typeof gen !== 'number' || !Number.isSafeInteger(gen) || gen < 0) return null;
        return { gen, retired: patch.retired === true };
    }

    function readLocal(slot) {
        try {
            const all = JSON.parse(window.localStorage.getItem(slot) || '{}');
            return all && typeof all === 'object' && !Array.isArray(all) ? all : {};
        } catch (error) { return {}; /* no storage, or not ours */ }
    }

    /**
     * { gen, retired } for one link: the highest generation this account has seen for it (0: never seen) and whether
     * this account deleted it at that generation. The higher of this browser's copy and the synced one. Throws while
     * locked. A synced copy that can't be read or trusted (js/shares.js: older than one already seen) is left out:
     * this browser's own copy then decides, and it only ever moved forward, so the answer is never below it.
     */
    async function memory(linkId) {
        const id = linkKey(linkId);
        if (id === null) return { gen: 0, retired: false };
        const slot = await memorySlot();
        const local = readNote(readLocal(slot)[id]);
        let synced = { gen: 0, retired: false };
        try {
            const shares = window.BoxedShares;
            if (shares && typeof shares.linkNotes === 'function') {
                const notes = (await shares.linkNotes()) || {};
                synced = readNote(notes[id]);
                keepSeen(slot, notes);
            }
        } catch (error) { /* unreachable or not to be trusted: this browser's copy alone */ }
        return join(local, synced);
    }

    // Whatever the synced copy says that is ahead of this browser's copy is kept here too, so once this browser has
    // seen a generation it stays seen, even if an older synced copy is handed back later
    let keptFrom = null; // the synced notes object last copied in (js/shares.js hands out a new one only when it changes)
    function keepSeen(slot, notes) {
        if (keptFrom && keptFrom.slot === slot && keptFrom.text === JSON.stringify(notes)) return;
        try {
            const all = readLocal(slot);
            let changed = false;
            for (const [rawId, stored] of Object.entries(notes)) {
                const id = linkKey(rawId);
                const theirs = readNote(stored);
                if (id === null || (theirs.gen === 0 && !theirs.retired)) continue;
                const mine = readNote(all[id]);
                const next = join(mine, theirs);
                if (next.gen === mine.gen && next.retired === mine.retired) continue;
                all[id] = writeNote(next);
                changed = true;
            }
            if (changed) window.localStorage.setItem(slot, JSON.stringify(all));
            keptFrom = { slot, text: JSON.stringify(notes) };
        } catch (error) { /* no storage */ }
    }

    /**
     * Remembers { [link id]: { gen?, retired? } }. Only ever forward: a lower generation changes nothing, and a
     * deleted link stays deleted. Kept in this browser at once, then in the synced copy (best effort).
     */
    async function remember(notes) {
        if (!notes || typeof notes !== 'object') return;
        const slot = await memorySlot();
        const moved = {};
        try {
            // Read and written in one go (no await between), so two calls can't undo each other
            const all = readLocal(slot);
            let changed = false;
            for (const [rawId, patch] of Object.entries(notes)) {
                const id = linkKey(rawId);
                const want = patchNote(patch);
                if (id === null || want === null || (want.gen === 0 && !want.retired)) continue;
                const before = readNote(all[id]);
                // Deleted with no generation said, or one behind: retired at the generation already remembered (1 at least)
                if (want.retired && want.gen < Math.max(before.gen, 1)) want.gen = Math.max(before.gen, 1);
                const next = join(before, want);
                moved[id] = next;
                if (next.gen === before.gen && next.retired === before.retired) continue;
                all[id] = writeNote(next);
                changed = true;
            }
            if (changed) window.localStorage.setItem(slot, JSON.stringify(all));
        } catch (error) { /* no storage: the synced copy still gets it */ }
        if (!Object.keys(moved).length) return;
        try {
            const shares = window.BoxedShares;
            if (shares && typeof shares.saveLinkNotes === 'function') await shares.saveLinkNotes(moved);
        } catch (error) { /* this browser has it; another device learns it when this one next saves */ }
    }

    window.BoxedLinkKeys = { makeSecret, deliveryKey, seal, openSecret, openDeliveryKey, address, memory, remember, ownerKeyMac, ownerKeyOk, sealMacOk };
})();
