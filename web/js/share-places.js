/**
 * Team Folders and shares in spaces.
 *
 * A share you were given stays the account's, and can be placed in one of your spaces. This file makes and checks:
 *   - space pins: the account's MAC over a space's public keys and key version (so the default space knows the space
 *     key it seals to is really that space's), and the space's MAC over the account's public keys (so a space tab
 *     knows which account signature to accept). Made once per space, when its key is opened with its password or
 *     passkey; the server only stores them and can't make either.
 *   - placement copies: the share key sealed to the space's public key and signed by the account, so a copy the
 *     server made itself is refused.
 *   - delegation statements (signDelegation, delegationOk): signed by the account, they let one space's signing key
 *     sign for the account in one share.
 * Everything the server returns here is checked; nothing is trusted because the server said so.
 */
(function () {
    'use strict';

    const API = 'includes/shares_api.php';
    const enc = new TextEncoder();
    const b64 = (bytes) => {
        const a = new Uint8Array(bytes);
        let s = '';
        for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000));
        return btoa(s);
    };
    const unb64 = (text) => Uint8Array.from(atob(String(text)), (c) => c.charCodeAt(0));
    const line = (...parts) => enc.encode(parts.map(String).join('|'));

    const untrusted = (why) => Object.assign(new Error("This space's keys couldn't be verified, so Boxed stopped to keep your files safe. Please contact support."), { untrusted: true, why });
    const needsTrust = () => Object.assign(new Error('Open this space once with its password to use shares in it.'), { needsTrust: true });
    const needsDefault = () => Object.assign(new Error('Open your default space once to use this share here.'), { needsDefault: true });

    async function api(action, body, query = '') {
        const url = `${API}?action=${action}${query}`;
        const response = body
            ? await (window.csrfFetch || fetch)(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
            : await fetch(url, { credentials: 'same-origin' });
        let data = null;
        try { data = await response.json(); } catch (e) { /* not JSON */ }
        if (!data || !data.success) {
            const error = new Error((data && data.message) || 'Something went wrong. Please try again.');
            error.status = response.status;
            throw error;
        }
        return data;
    }

    function identity() {
        const id = window.BoxedKeys.getIdentity();
        if (!id || !id.macKey) throw Object.assign(new Error('Unlock Boxed first.'), { needsKey: true });
        return id;
    }
    const here = () => Number(window.BoxedKeys.currentSpace && window.BoxedKeys.currentSpace()) || 0;

    // One spelling of an RSA public key, so the same key always MACs the same
    async function spki(b64Key) {
        const key = await window.BoxedKeys.importPublicKeyFromBase64(b64Key);
        return window.BoxedKeys.exportPublicKeyToBase64(key);
    }
    async function mac(key, bytes) { return b64(await crypto.subtle.sign('HMAC', key, bytes)); }
    async function macOk(key, sig, bytes) {
        try { return await crypto.subtle.verify('HMAC', key, unb64(sig), bytes); } catch (e) { return false; }
    }
    const pinLine = (account, space, s) => line('boxed-space-pin-v1', account, space, s.key_version, s.public_key, s.signing_public_key);
    const backLine = (account, a) => line('boxed-space-backpin-v1', account, a.public_key, a.signing_public_key);

    // The oldest key version still good for each of the account's spaces: a pin for one replaced since (a lost device)
    // is refused even if the server brings it back. Raised when a pin is checked and when a space gets a new key
    // (js/spaces.js), kept in this browser and, sealed, with the account (js/shares.js), and only moves forward.
    const SEEN = 'boxed-space-key-versions-v2';
    function seenHere(space) {
        try { return Number((JSON.parse(localStorage.getItem(SEEN) || '{}') || {})[space]) || 0; } catch (e) { return 0; }
    }
    function seeHere(space, version) {
        try {
            const all = JSON.parse(localStorage.getItem(SEEN) || '{}') || {};
            all[space] = Math.max(Number(version) || 0, seenHere(space));
            localStorage.setItem(SEEN, JSON.stringify(all));
        } catch (e) { /* no storage: the account's copy still has it */ }
    }
    /** In the default space: the least key version a space may have. Tells the account's copy what this browser learned. */
    async function seen(space) {
        const local = seenHere(space);
        const shares = window.BoxedShares;
        if (!shares || !shares.spaceNotes) return local;
        const synced = Number((await shares.spaceNotes())[space]) || 0;
        if (local > synced) await shares.saveSpaceNote(space, local);
        else seeHere(space, synced);
        return Math.max(local, synced);
    }

    async function pinFor(spaceId) {
        const r = await api('space_pin', null, `&space=${Number(spaceId)}`);
        const s = { ...r.space, public_key: await spki(r.space.public_key) };
        return { r, s, account: Number(r.account.id) };
    }

    /**
     * In the default space: a space's public keys, checked against the account's pin. Throws { needsTrust } with no
     * pin (trustSpace makes one), and "untrusted" if the pin doesn't match or is for an older key than this browser saw.
     */
    async function checkedSpaceKey(spaceId) {
        const { r, s, account } = await pinFor(spaceId);
        if (!r.pin) throw needsTrust();
        if (!(await macOk(identity().macKey, r.pin.pin, pinLine(account, Number(spaceId), s)))) throw untrusted("the space's key doesn't match its pin");
        const least = await seen(Number(spaceId));
        if (Number(s.key_version) < least) throw untrusted("the space's key is older than one already seen");
        if (Number(s.key_version) > least) { seeHere(Number(spaceId), s.key_version); await seen(Number(spaceId)); }
        return { publicKey: s.public_key, signingPublic: s.signing_public_key, keyVersion: Number(s.key_version), account };
    }

    /**
     * In the default space: makes the space's pins if there are none. Opens the space's key with its encryption
     * password ({ password }: the space's own, or the default space's for a space that shares it) or a passkey
     * ({ pkcs8 }, from BoxedPasskeyUnlock.openKey), checks it is the key the server lists, then pins both ways.
     */
    async function trustSpace(spaceId, { password, pkcs8 } = {}) {
        try { return await checkedSpaceKey(spaceId); } catch (error) { if (!error.needsTrust) throw error; }
        if (!password && !pkcs8) throw needsTrust();
        const { s, account } = await pinFor(spaceId);
        if (Number(s.key_version) < await seen(Number(spaceId))) throw untrusted("the space's key is older than one already seen");
        const mine = identity();
        const keys = await window.BoxedKeys.apiTokenKeys(password, { space: Number(spaceId), ...(pkcs8 ? { pkcs8 } : {}) });
        try {
            if ((await spki(keys.publicKey)) !== s.public_key) throw untrusted("the space's key isn't the one listed for it");
            if (!keys.identity.signingPublic || b64(keys.identity.signingPublic) !== s.signing_public_key) throw untrusted("the space's signing key isn't the one listed for it");
            const me = { public_key: await spki(await window.BoxedKeys.exportPublicKeyToBase64(window.BoxedKeys.getCurrentUserPublicKey())),
                         signing_public_key: b64(mine.signingPublic) };
            await api('set_space_pin', {
                space: Number(spaceId), key_version: Number(s.key_version),
                pin: await mac(mine.macKey, pinLine(account, Number(spaceId), s)),
                back_pin: await mac(keys.identity.macKey, backLine(account, me)),
            });
        } finally {
            if (keys.pkcs8) keys.pkcs8.fill(0);
            if (keys.nameKey) keys.nameKey.fill(0);
        }
        return checkedSpaceKey(spaceId);
    }

    /**
     * In a space tab: the account's id and public keys, checked against the space's own pin, so the server can't
     * name another signer. Throws { needsDefault } with no pin.
     */
    let accountPromise = null;
    function accountHere() {
        if (!accountPromise) {
            accountPromise = (async () => {
                const space = here();
                if (!space) throw new Error('Not in a space.');
                const r = await api('space_pin', null, `&space=${space}`);
                if (!r.pin) throw needsDefault();
                const a = { public_key: await spki(r.account.public_key), signing_public_key: r.account.signing_public_key };
                if (!(await macOk(identity().macKey, r.pin.back_pin, backLine(Number(r.account.id), a)))) throw untrusted("the account's keys don't match this space's pin");
                return { id: Number(r.account.id), public_key: a.public_key, signing_key: a.signing_public_key };
            })();
            accountPromise.catch(() => { accountPromise = null; });
        }
        return accountPromise;
    }

    const sha = async (bytes) => b64(await crypto.subtle.digest('SHA-256', bytes));
    const placeLine = (shareId, spaceId, version, digest) => line('boxed-share-place-v1', shareId, spaceId, version, digest);

    /** In the default space: the share key `raw` (for key version `version`) sealed to the space and signed by the account */
    async function placeCopy(shareId, version, spaceId, raw) {
        const space = await checkedSpaceKey(spaceId);
        const key = await window.BoxedKeys.importPublicKeyFromBase64(space.publicKey);
        const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, raw));
        const sig = await window.BoxedKeys.sign(placeLine(shareId, spaceId, version, await sha(raw)));
        return `p1.${b64(sealed)}.${b64(sig)}`;
    }

    /** In a space tab: the share key from a placement copy, checked to be the account's for this space and version */
    async function openPlaceCopy(shareId, version, copy) {
        const parts = String(copy || '').split('.');
        if (parts.length !== 3 || parts[0] !== 'p1') throw untrusted('a placed share key is malformed');
        const account = await accountHere();
        let raw;
        try {
            raw = new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, window.BoxedKeys.getCurrentUserPrivateKeyOrThrow(), unb64(parts[1])));
        } catch (e) {
            throw untrusted("a placed share key doesn't open with this space's key");
        }
        const ok = await window.BoxedKeys.verify(unb64(account.signing_key), unb64(parts[2]), placeLine(Number(shareId), here(), Number(version), await sha(raw)));
        if (!ok) { raw.fill(0); throw untrusted("a placed share key wasn't signed by your account"); }
        return raw;
    }

    // ---- Delegation: a space signing for the account in one share ----------------------------------------------
    const delegationLine = (statement) => line('boxed-share-delegation-v1', statement);
    const SEQ = 'boxed-delegation-seq';
    function seqSeen(member, share) {
        try { return Number((JSON.parse(localStorage.getItem(SEQ) || '{}') || {})[`${member}:${share}`]) || 0; } catch (e) { return 0; }
    }
    function seqSee(member, share, seq) {
        try {
            const all = JSON.parse(localStorage.getItem(SEQ) || '{}') || {};
            all[`${member}:${share}`] = Math.max(Number(seq) || 0, seqSeen(member, share));
            localStorage.setItem(SEQ, JSON.stringify(all));
        } catch (e) { /* no storage: only this check is lost */ }
    }

    /**
     * In the default space: the account's statement that, in share `shareId`, space `spaceId`'s signing key signs for
     * it (spaceId null: no space does). Each one gets the next sequence number; browsers refuse an older one.
     */
    async function signDelegation(shareId, spaceId, accountId) {
        const people = await api('members', null, `&share=${Number(shareId)}`);
        const me = Number(accountId);
        if (!me) throw new Error('Unlock Boxed first.');
        const had = (people.delegations || []).find((d) => Number(d.user_id) === me);
        const seq = Math.max(had ? Number(had.seq) : 0, seqSeen(me, shareId)) + 1;
        const space = spaceId ? await checkedSpaceKey(spaceId) : null;
        const statement = JSON.stringify({
            v: 'boxed-share-delegation-v1', account: me, share: Number(shareId), space: space ? Number(spaceId) : null,
            space_signing_key: space ? space.signingPublic : null, space_key_version: space ? space.keyVersion : null, seq, at: Date.now(),
        });
        const signature = b64(await window.BoxedKeys.sign(delegationLine(statement)));
        await api('set_delegation', { share: Number(shareId), seq, statement, signature });
        seqSee(me, shareId, seq);
    }

    /**
     * The space signing key a member's statement lets sign for them in this share, or null. accountKey: the member's
     * own signing key, already checked against the share's signed member list (shares.js signerKey), so only the
     * member can have made the statement. A statement older than one this browser has seen counts for nothing.
     */
    async function delegationOk(row, shareId, memberId, accountKey) {
        if (!row || !accountKey) return null;
        let st;
        try { st = JSON.parse(row.statement); } catch (e) { return null; }
        if (!st || st.v !== 'boxed-share-delegation-v1' || Number(st.account) !== Number(memberId) || Number(st.share) !== Number(shareId)) return null;
        if (!Number.isInteger(st.seq) || st.seq !== Number(row.seq)) return null;
        if (!(await window.BoxedKeys.verify(unb64(accountKey), unb64(row.signature), delegationLine(row.statement)))) return null;
        if (st.seq < seqSeen(memberId, shareId)) return null;
        seqSee(memberId, shareId, st.seq);
        return st.space && typeof st.space_signing_key === 'string' && st.space_signing_key ? st.space_signing_key : null;
    }

    async function place(shareId, spaceId, wrappedKey, version) {
        return api('place', { share: Number(shareId), space: Number(spaceId), wrapped_key: wrappedKey, key_version: Number(version) });
    }
    async function unplace(shareId) { return api('unplace', { share: Number(shareId) }); }

    window.BoxedSharePlaces = Object.freeze({ trustSpace, checkedSpaceKey, accountHere, placeCopy, openPlaceCopy, place, unplace, signDelegation, delegationOk,
        /** After a space got a new key: anything older is refused from now on */
        spaceKeyReplaced(space, was) { seeHere(Number(space), Math.max(Number(was) || 0, seenHere(Number(space))) + 1); },
        _reset() { accountPromise = null; } });
})();
