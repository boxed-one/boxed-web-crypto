// Sharing with other Boxed accounts. Everything secret happens here, in the browser:
//  - a share key: 32 random bytes, wrapped to the owner's and each member's public key (RSA-OAEP);
//  - from it, by HKDF-SHA256: a name key (names inside the share, key id s<share>v<version>) and a file-wrap key;
//  - each file key wrapped with the file-wrap key (AES-GCM, bound to the share, version and file id);
//  - safety codes and remembered key fingerprints, so a server can't quietly swap someone's public key.
(function () {
    'use strict';

    const API = 'includes/shares_api.php';
    const encoder = new TextEncoder();
    const IV_BYTES = 12;
    const FILE_ALG = { name: 'AES-GCM', length: 256 };

    let mineCache = null;          // the last ?action=mine answer
    const keyCache = new Map();    // "share:version" -> Promise<{ nameKey, wrapKey, raw }>
    let contactsStored = null;     // { sealed, base }: the synced copy contactsCache started from, and its contents then
    let contactsCache = null;      // { [userId]: { email, fp, verified }, __emails: { [address]: { [fp]: verified } } }
    const SHARE_OWNER = Symbol('share owner'); // marks what ownerOf checks; a symbol, so no server answer can carry it

    const b64 = (bytes) => { let s = ''; new Uint8Array(bytes).forEach((b) => { s += String.fromCharCode(b); }); return btoa(s); };
    const unb64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

    async function api(action, body, query = '', raw = false) {
        const url = `${API}?action=${action}${query}`;
        const response = body
            ? await (window.csrfFetch || fetch)(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
            : await (raw && window.BoxedNames ? window.BoxedNames.rawFetch : fetch)(url, { credentials: 'same-origin' });
        let data = null;
        try { data = await response.json(); } catch (e) { /* not JSON */ }
        if (!data || !data.success) {
            const error = new Error((data && data.message) || 'Something went wrong. Please try again.');
            error.status = response.status;
            error.data = data;
            throw error;
        }
        return data;
    }

    function privateKey() {
        try { return window.BoxedKeys.getCurrentUserPrivateKeyOrThrow(); } catch (e) { return null; }
    }

    async function privateKeyOrAsk() {
        const key = privateKey();
        if (key) return key;
        if (window.navigationManager && window.navigationManager.ensureV2EncryptionKeysForSession) {
            if (await window.navigationManager.ensureV2EncryptionKeysForSession()) return privateKey();
        }
        return null;
    }

    async function importPublic(spkiB64) {
        return crypto.subtle.importKey('spki', unb64(spkiB64), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    }

    async function wrapTo(spkiB64, raw) {
        return b64(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, await importPublic(spkiB64), raw));
    }

    async function myPublicKeyB64() {
        return window.BoxedKeys.exportPublicKeyToBase64(window.BoxedKeys.getCurrentUserPublicKey());
    }

    async function derive(raw) {
        const material = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey', 'deriveBits']);
        const params = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: encoder.encode(info) });
        const one = (info) => crypto.subtle.deriveKey(params(info), material, FILE_ALG, false, ['encrypt', 'decrypt']);
        return {
            nameKey: await one('boxed-share-names-v1'), wrapKey: await one('boxed-share-files-v1'), thumbKey: await one('boxed-share-thumbs-v1'),
            // Encrypts the private half of the share's key pair
            pairKey: await one('boxed-share-keypair-v1'),
            // Names this exact key in signed letters, without revealing it
            commit: b64(await crypto.subtle.deriveBits(params('boxed-share-commit-v1'), material, 256)),
        };
    }

    // ---- Trust: signatures, fingerprints, member lists and key letters ---------------------

    /** Length-prefixed fields after a context string, so a signature made for one purpose fits no other */
    function msg(context, ...fields) {
        const parts = [context, ...fields].map((f) => encoder.encode(String(f)));
        const out = new Uint8Array(parts.reduce((n, part) => n + 4 + part.length, 0));
        let at = 0;
        for (const part of parts) {
            new DataView(out.buffer).setUint32(at, part.length);
            out.set(part, at + 4);
            at += 4 + part.length;
        }
        return out;
    }

    async function sha(text) {
        return b64(await crypto.subtle.digest('SHA-256', encoder.encode(String(text))));
    }

    async function signMsg(context, ...fields) {
        return b64(await window.BoxedKeys.sign(msg(context, ...fields)));
    }

    // signingKeyB64: one key, or a list (a person's own key and a space's key their statement allows: delegatedKeys)
    async function verifyMsg(signingKeyB64, signatureB64, context, ...fields) {
        if (!signingKeyB64 || !signatureB64) return false;
        for (const key of Array.isArray(signingKeyB64) ? signingKeyB64 : [signingKeyB64]) {
            if (!key) continue;
            try { if (await window.BoxedKeys.verify(unb64(key), unb64(signatureB64), msg(context, ...fields))) return true; } catch (e) { /* next */ }
        }
        return false;
    }

    /** One fingerprint for a person's two public keys: encryption (RSA) and signing (Ed25519) */
    async function fingerprint(person) {
        if (!person || !person.public_key || !person.signing_key) return null;
        const a = unb64(person.public_key), b = unb64(person.signing_key);
        const both = new Uint8Array(a.length + 1 + b.length);
        both.set(a); both.set(b, a.length + 1);
        return b64(await crypto.subtle.digest('SHA-256', both));
    }

    const stalePlacement = () => Object.assign(new Error("This share's key changed. Open your default space once to update it."), { stale: true, needsDefault: true });
    const untrusted = (why) => Object.assign(new Error("This share's keys couldn't be verified, so Boxed stopped to keep your files safe. Please contact support."), { untrusted: true, why });

    let myKeysPromise = null;

    /** This account's id and public keys, with the signing key published (first time) and checked against the server */
    function myKeys() {
        if (!myKeysPromise) {
            myKeysPromise = (async () => {
                const identity = window.BoxedKeys.getIdentity();
                if (!identity) throw Object.assign(new Error('Unlock Boxed to share.'), { needsKey: true });
                if (!identity.signingKey) throw Object.assign(new Error("Sharing needs a newer browser. Please update this browser, or use another, to share."), { noSigning: true });
                const signing = b64(identity.signingPublic);
                const published = await api('set_signing_key', { signing_key: signing });
                if (published.signing_key !== signing) throw untrusted('the server holds a different signing key for this account');
                const data = mineCache || await api('mine', null, '', true);
                return { id: Number(data.me), public_key: await myPublicKeyB64(), signing_key: signing };
            })();
            myKeysPromise.catch(() => { myKeysPromise = null; });
        }
        return myKeysPromise;
    }

    /**
     * Who "me" is for a share. In a space tab, a share the account placed there (share-places.js) is used as the
     * account: its id and public keys, checked against the space's own pin. Anything else is this tab's own keys.
     */
    async function meFor(shareOrId) {
        const share = shareOrId && typeof shareOrId === 'object' ? shareOrId : findShare(shareOrId);
        if (share && share.placed) {
            const a = await window.BoxedSharePlaces.accountHere();
            return { id: a.id, public_key: a.public_key, signing_key: a.signing_key };
        }
        const keys = await myKeys();
        return share && share.moved === true && share.state === 'stopping' ? { ...keys, id: Number(share.owner_id) } : keys;
    }

    const peopleCache = new Map(); // share id -> Promise<members answer>

    function peopleOf(shareId, fresh) {
        if (fresh || !peopleCache.has(shareId)) {
            const loading = api('members', null, `&share=${shareId}`, true);
            loading.catch(() => peopleCache.delete(shareId));
            peopleCache.set(shareId, loading);
        }
        return peopleCache.get(shareId);
    }

    // ---- What this account remembers about each share: its owner, and the highest list and key versions seen --------
    // Kept with the remembered keys (encrypted, on every device) and in this browser, and only ever moves forward, so a
    // server can't swap a share's owner or bring back an older member list or share key.

    // The highest member list (lv), owner-signed list (olv) and key version (kv) seen; the oldest key version new things
    // may be locked with (mk) and the member list that last took a key holder off (rl)
    const FORWARD = ['lv', 'olv', 'kv', 'mk', 'rl'];

    function localMemorySlot(me) { return `boxedShareMemory-${me.id}`; }

    async function shareMemory(shareId) {
        const me = await meFor(shareId);
        let local = {};
        try { local = JSON.parse(localStorage.getItem(localMemorySlot(me)) || '{}')[shareId] || {}; } catch (e) { /* no storage */ }
        let synced = {};
        try { synced = ((await loadContacts()).__shares || {})[shareId] || {}; } catch (e) { if (e.untrusted) throw e; }
        if (local.owner && synced.owner && (local.owner !== synced.owner || local.ownerFp !== synced.ownerFp)) throw untrusted("this share's owner changed");
        return { owner: local.owner || synced.owner || null, ownerFp: local.ownerFp || synced.ownerFp || null,
                 ...Object.fromEntries(FORWARD.map((k) => [k, Math.max(local[k] || 0, synced[k] || 0)])) };
    }

    async function rememberShare(shareId, patch) {
        const me = await meFor(shareId);
        const before = await shareMemory(shareId);
        const next = { owner: before.owner || patch.owner || null, ownerFp: before.ownerFp || patch.ownerFp || null,
                       ...Object.fromEntries(FORWARD.map((k) => [k, Math.max(before[k], patch[k] || 0)])) };
        if (next.owner === before.owner && next.ownerFp === before.ownerFp && FORWARD.every((k) => next[k] === before[k])) return;
        try {
            const all = JSON.parse(localStorage.getItem(localMemorySlot(me)) || '{}');
            all[shareId] = next;
            localStorage.setItem(localMemorySlot(me), JSON.stringify(all));
        } catch (e) { /* no storage */ }
        try {
            const contacts = await loadContacts();
            contacts.__shares = { ...(contacts.__shares || {}), [shareId]: next };
            await saveContacts();
        } catch (e) { if (e.untrusted) throw e; }
    }

    // ---- Request links (js/link-keys.js): the same memory, for each link's key generation and whether it was deleted -
    // Kept in the same encrypted list as __links: { [link id]: { g: generation, r: 1 if deleted } }. js/link-keys.js
    // keeps this browser's own copy and joins the two; here it only moves forward as well.

    /** The synced notes, as stored. Throws untrusted if the list is older than one this browser has seen. */
    async function linkNotes() {
        return { ...((await loadContacts()).__links || {}) };
    }

    /** Joins { [link id]: { gen, retired } } into the synced notes and saves if anything moved forward */
    async function saveLinkNotes(notes) {
        const contacts = await loadContacts();
        const all = { ...(contacts.__links || {}) };
        let changed = false;
        for (const [id, note] of Object.entries(notes || {})) {
            if (!/^[1-9]\d{0,15}$/.test(id) || !note || !Number.isSafeInteger(note.gen) || note.gen < 0) continue;
            const before = all[id] || {};
            // As js/link-keys.js joins them: the later generation wins, and "retired" belongs to its generation
            const had = Number.isSafeInteger(before.g) && before.g > 0 ? before.g : 0;
            if (note.gen < had) continue;
            const gen = note.gen;
            const retired = note.retired === true || (gen === had && before.r === 1);
            if (gen === had && retired === (before.r === 1)) continue;
            all[id] = retired ? { g: gen, r: 1 } : { g: gen };
            changed = true;
        }
        if (!changed) return;
        contacts.__links = all;
        await saveContacts();
    }

    // ---- Spaces (js/share-places.js): the same memory, for each space's key version, as __spaces: { [space id]: version }

    async function spaceNotes() {
        return { ...((await loadContacts()).__spaces || {}) };
    }

    async function saveSpaceNote(spaceId, version) {
        const contacts = await loadContacts();
        const had = Number((contacts.__spaces || {})[spaceId]) || 0;
        if (!Number.isSafeInteger(version) || version <= had) return;
        contacts.__spaces = { ...(contacts.__spaces || {}), [spaceId]: version };
        await saveContacts();
    }

    /**
     * The share's owner, trusted the way any person's keys are (remembered at first sight, or compared codes), and
     * pinned to this share: the owner the server names must be the share's, and the one remembered for it.
     */
    async function ownerOf(share) {
        const me = await meFor(share);
        if (Number(share.owner_id) === me.id) {
            if (!mineCache || !mineCache.owned.some((s) => s.id === Number(share.id))) throw untrusted('a share says this account owns it, but it is not one of its own');
            return me;
        }
        const people = await peopleOf(share.id);
        if (!people.owner || Number(people.owner.user_id) !== Number(share.owner_id)) throw untrusted("the owner given isn't this share's owner");
        const owner = { ...people.owner, id: people.owner.user_id, [SHARE_OWNER]: true };
        if (!owner.signing_key) throw untrusted('the owner has no signing key');
        await checkKey(owner);
        const fp = await fingerprint(owner);
        const memory = await shareMemory(share.id);
        if (memory.owner && (memory.owner !== owner.id || memory.ownerFp !== fp)) throw untrusted("this share's owner changed");
        if (!memory.owner) await rememberShare(share.id, { owner: owner.id, ownerFp: fp });
        return owner;
    }

    async function ownerSigningKey(share) {
        return (await ownerOf(share)).signing_key;
    }

    function listMsgFields(share, list) {
        const entries = [...list.m].sort((x, y) => x[0] - y[0]);
        return [share.id, share.owner_id, share.root_type, share.root_id, list.v, list.by, entries.length, ...entries.flat()];
    }

    const ROLE_NAMES = ['viewer', 'editor', 'uploader', 'admin'];
    const listCache = new Map(); // share id -> { json, result }

    function parseSignedList(json) {
        let list;
        try { list = JSON.parse(json); } catch (e) { throw untrusted('the member list is unreadable'); }
        const shapeOk = list && Number.isInteger(list.v) && Number.isInteger(list.by) && Array.isArray(list.m) && typeof list.s === 'string'
            && list.m.every((e) => Array.isArray(e) && e.length === 3 && Number.isInteger(e[0]) && ROLE_NAMES.includes(e[1]) && typeof e[2] === 'string')
            && new Set(list.m.map((e) => e[0])).size === list.m.length;
        if (!shapeOk) throw untrusted('the member list is malformed');
        return list;
    }

    const adminsOf = (list) => list.m.filter((e) => e[1] === 'admin').map((e) => `${e[0]}:${e[2]}`).sort().join('|');

    /** A listed person's signing key, from the server but checked against the fingerprint a list gives them */
    async function listedSigningKey(share, id, fp) {
        const find = (people) => (people.listed || []).find((m) => m.user_id === id) || people.members.find((m) => m.user_id === id);
        let person = find(await peopleOf(share.id));
        if (!person || (await fingerprint(person)) !== fp) person = find(await peopleOf(share.id, true));
        if (!person || !person.signing_key || (await fingerprint(person)) !== fp) throw untrusted("a signer's keys don't match the member list");
        return [person.signing_key, ...(await delegatedKeys(share, id, person.signing_key))];
    }

    /**
     * A space's signing key that may sign for this listed person in this share: only under a statement the person
     * signed with their own key (share-places.js delegationOk). Their role is checked by the caller, from the list.
     */
    async function delegatedKeys(share, memberId, accountKey) {
        if (!window.BoxedSharePlaces) return [];
        const rowIn = (people) => (people.delegations || []).find((d) => Number(d.user_id) === Number(memberId));
        let row = rowIn(await peopleOf(share.id));
        if (!row) return [];
        const key = await window.BoxedSharePlaces.delegationOk(row, share.id, Number(memberId), accountKey).catch(() => null);
        return key ? [key] : [];
    }

    /**
     * The share's member list, checked: the chain of lists since the owner last signed one, each later one signed by an
     * Admin the list before names, changing no Admin and never naming the owner. It can't start before the newest
     * owner-signed list already seen (so an Admin who was removed can't fork from an older one), nor end before the
     * newest list seen. { v, m }
     */
    async function verifiedList(share) {
        const memory = await shareMemory(share.id);
        if (!share.member_list) {
            if (memory.lv > 0) throw untrusted('the member list is missing');
            return { v: 0, m: [] };
        }
        const cached = listCache.get(share.id);
        if (cached && cached.json === share.member_list && cached.result.v >= memory.lv) return cached.result;
        const chain = Array.isArray(share.member_list_chain) && share.member_list_chain.length ? share.member_list_chain : [share.member_list];
        if (chain[chain.length - 1] !== share.member_list) throw untrusted("the member list doesn't match its history");
        const lists = chain.map(parseSignedList);
        const ownerId = Number(share.owner_id);
        const first = lists[0];
        if (first.by !== ownerId) throw untrusted('the member list history does not start with the owner');
        if (first.v < memory.olv) throw untrusted('the member list history starts before one the owner signed later');
        if (!(await verifyMsg(await ownerSigningKey(share), first.s, 'boxed-share-list-v1', ...listMsgFields(share, first)))) {
            throw untrusted('the member list is not signed by the owner');
        }
        for (let i = 0; i < lists.length; i++) {
            const list = lists[i];
            if (list.m.some((e) => e[0] === ownerId)) throw untrusted('the member list names the owner');
            if (i === 0) continue;
            const before = lists[i - 1];
            const signer = before.m.find((e) => e[0] === list.by);
            if (list.v !== before.v + 1 || list.by === ownerId || !signer || signer[1] !== 'admin') throw untrusted('a member list was signed by someone who could not');
            if (adminsOf(list) !== adminsOf(before)) throw untrusted("an Admin's member list changed who the Admins are");
            const key = await listedSigningKey(share, list.by, signer[2]);
            if (!(await verifyMsg(key, list.s, 'boxed-share-list-v1', ...listMsgFields(share, list)))) throw untrusted("an Admin's member list has a bad signature");
        }
        const last = lists[lists.length - 1];
        if (last.v < memory.lv) throw untrusted('the member list is older than one already seen');
        if (last.v > memory.lv || first.v > memory.olv) await rememberShare(share.id, { lv: last.v, olv: first.v });
        const result = { v: last.v, m: last.m, by: last.by, chainLength: lists.length };
        listCache.set(share.id, { json: share.member_list, result });
        return result;
    }

    /** The owner, or an Admin, signs a new member list: the current one with changes. Returns its JSON; noteSigned() once saved. */
    async function signList(share, change) {
        const current = await verifiedList(share);
        const me = await meFor(share);
        const next = { v: current.v + 1, by: me.id, m: change(current.m.map((e) => [...e])) };
        next.s = await signMsg('boxed-share-list-v1', ...listMsgFields(share, next));
        const json = JSON.stringify(next);
        // Someone who held the share key no longer does: what's added from now on needs a newer key than today's
        const keeps = new Map(next.m.map((e) => [e[0], e[1]]));
        if (current.m.some((e) => e[1] !== 'uploader' && (!keeps.has(e[0]) || keeps.get(e[0]) === 'uploader'))) lostKey.set(json, share.key_version);
        return json;
    }

    // Signed lists of this browser that took the share key from someone -> the key version they held
    const lostKey = new Map();

    /** After the server took a list this browser signed: nothing older is accepted from now on */
    async function noteSigned(share, listJson) {
        const list = JSON.parse(listJson);
        listCache.delete(share.id);
        const patch = list.by === Number(share.owner_id) ? { lv: list.v, olv: list.v } : { lv: list.v };
        if (lostKey.has(listJson)) { patch.mk = Number(lostKey.get(listJson)) + 1; patch.rl = list.v; lostKey.delete(listJson); }
        await rememberShare(share.id, patch);
    }

    /** True if someone who held this share's key was taken off by a list seen here, and the key hasn't changed since */
    async function keyDue(share) {
        return Number(share.key_version) < (await shareMemory(share.id)).mk;
    }

    /**
     * The signing key of someone allowed to sign for this share: the owner, or a member the owner's list names in one
     * of the given roles, whose keys match the fingerprint in that list.
     */
    async function signerKey(share, signerId, roles) {
        if (Number(signerId) === Number(share.owner_id)) return ownerSigningKey(share);
        const me = await meFor(share);
        const list = await verifiedList(share);
        const entry = list.m.find((e) => e[0] === Number(signerId));
        if (!entry || !roles.includes(entry[1])) throw untrusted('signed by someone the owner did not list');
        let person = Number(signerId) === me.id ? me : null;
        if (!person) {
            // Their keys from the server, even if they've left; the fingerprint in the owner's list decides
            const find = (people) => (people.listed || []).find((m) => m.user_id === Number(signerId)) || people.members.find((m) => m.user_id === Number(signerId));
            person = find(await peopleOf(share.id));
            if (!person || (await fingerprint(person)) !== entry[2]) person = find(await peopleOf(share.id, true));
        }
        if (!person || (await fingerprint(person)) !== entry[2]) throw untrusted("a signer's keys don't match the owner's list");
        return [person.signing_key, ...(await delegatedKeys(share, Number(signerId), person.signing_key))];
    }

    const KEEPERS = ['editor', 'admin'];

    /** A signed key letter: the share key wrapped to one person, saying who it's for, in which role and version */
    async function makeLetter(share, version, person, role, raw, commit, listVersion) {
        const me = await meFor(share);
        const fp = await fingerprint(person);
        if (!fp) throw new Error(`${person.email || 'Someone in this share'} needs to open Boxed in an up-to-date browser before you can share with them.`);
        const k = await wrapTo(person.public_key, raw);
        const sig = await signMsg('boxed-share-key-v1', share.id, share.owner_id, version, person.user_id || person.id, role, fp, listVersion, commit);
        return `L1.${k}.${sig}.${me.id}.${listVersion}`;
    }

    /** Opens a key letter addressed to this account, checking who signed it and that it's the key they signed */
    async function openLetter(share, version, letter, role) {
        const parts = String(letter).split('.');
        if (parts.length !== 5 || parts[0] !== 'L1') throw untrusted('a share key is not in a signed letter');
        const [, k, sig, signerId, listVersion] = parts;
        const priv = await privateKeyOrAsk();
        if (!priv) throw Object.assign(new Error('Files are locked'), { needsKey: true });
        const raw = new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, priv, unb64(k)));
        const derived = await derive(raw);
        const me = await meFor(share);
        const signer = await signerKey(share, signerId, KEEPERS);
        const ok = await verifyMsg(signer, sig, 'boxed-share-key-v1', share.id, share.owner_id, version, me.id, role, await fingerprint(me), listVersion, derived.commit);
        if (!ok) { raw.fill(0); throw untrusted('a share key letter has a bad signature'); }
        // The newest list (which also records it, so an older one is refused from now on) must still name this
        // person in this role, and can't be older than the list the letter was written against
        const list = await verifiedList(share);
        const entry = list.m.find((e) => e[0] === me.id);
        const stillListed = role === 'owner' ? Number(share.owner_id) === me.id : (entry && entry[1] === role);
        if (!stillListed || Number(listVersion) > list.v) { raw.fill(0); throw untrusted("a share key letter doesn't match the member list"); }
        return { ...derived, raw, listVersion: Number(listVersion) };
    }

    // The owner's own copy: AES-GCM under their account secret, tied to the share, the shared item and the key version
    // (a2.). Before a new share has an id its first copy is tied to the item only (a1.); shareItem swaps it at once.
    const ownAad = (share, version) => (share.id
        ? msg('boxed-share-owner-v2', share.id, share.owner_id, share.root_type, share.root_id, version)
        : msg('boxed-share-owner-v1', share.owner_id, share.root_type, share.root_id, version));

    async function sealOwnCopy(share, version, raw) {
        const identity = window.BoxedKeys.getIdentity();
        if (!identity) throw Object.assign(new Error('Unlock Boxed to share.'), { needsKey: true });
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ownAad(share, version) }, identity.secretKey, raw));
        const out = new Uint8Array(IV_BYTES + cipher.length);
        out.set(iv); out.set(cipher, IV_BYTES);
        return `${share.id ? 'a2' : 'a1'}.${b64(out)}`;
    }

    async function openOwnCopy(share, version, sealed) {
        const identity = window.BoxedKeys.getIdentity();
        if (!identity) throw Object.assign(new Error('Files are locked'), { needsKey: true });
        const stored = unb64(String(sealed).slice(3));
        try {
            return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: stored.subarray(0, IV_BYTES), additionalData: ownAad(String(sealed).startsWith('a1.') ? { ...share, id: 0 } : share, version) }, identity.secretKey, stored.subarray(IV_BYTES)));
        } catch (e) {
            throw untrusted("the owner's copy of a share key doesn't open with this account's secret");
        }
    }

    // ---- Sealed under this account's own secret (only this account can make or open them) ----------------------

    async function sealForMe(prefix, aad, bytes) {
        const identity = window.BoxedKeys.getIdentity();
        if (!identity) throw Object.assign(new Error('Unlock Boxed to share.'), { needsKey: true });
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, identity.secretKey, bytes));
        const out = new Uint8Array(IV_BYTES + cipher.length);
        out.set(iv); out.set(cipher, IV_BYTES);
        return `${prefix}.${b64(out)}`;
    }

    async function openForMe(aad, sealed) {
        const identity = window.BoxedKeys.getIdentity();
        if (!identity) throw Object.assign(new Error('Files are locked'), { needsKey: true });
        const stored = unb64(String(sealed).slice(3));
        try {
            return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: stored.subarray(0, IV_BYTES), additionalData: aad }, identity.secretKey, stored.subarray(IV_BYTES)));
        } catch (e) {
            throw untrusted("a copy of a key sealed for this account doesn't open with its secret");
        }
    }

    // A member who joined by an invite link keeps the folder key as their own copy (m1.), tied to the folder, the key
    // version and them; a server can't make one, so it can't hand them a key of its own choosing later
    const memberAad = (share, version, userId) => msg('boxed-share-member-v1', share.id, share.owner_id, share.root_type, share.root_id, version, userId);

    /** The signature on a share public key: <signature>.<signer>.<list version> */
    async function signPair(share, version, publicKeyB64, listVersion) {
        const me = await meFor(share);
        const sig = await signMsg('boxed-share-pub-v1', share.id, share.owner_id, version, await sha(publicKeyB64));
        return `${sig}.${me.id}.${listVersion}`;
    }

    async function pairSignatureOk(share, pair) {
        const [sig, signerId] = String(pair.signature || '').split('.');
        try {
            const key = await signerKey(share, signerId, KEEPERS);
            return verifyMsg(key, sig, 'boxed-share-pub-v1', share.id, share.owner_id, pair.key_version, await sha(pair.public_key));
        } catch (e) { return false; }
    }

    // RSA-OAEP labels tie a wrapped file key to its share, key version and file, as the AES grants' additional data does
    const uploadLabel = (shareId, version, fileId) => encoder.encode(`boxed-share-upload-v1:${Number(shareId)}:${Number(version)}:${Number(fileId)}`);
    const ownLabel = (shareId, fileId) => encoder.encode(`boxed-share-own-v1:${Number(shareId)}:${Number(fileId)}`);

    // Anyone can lock a key to an account's public key, so an Uploader's own copy also carries this account's stamp
    const ownStampLine = async (shareId, fileId, g) => msg('boxed-share-own-v2', Number(shareId), Number(fileId), await sha(g));
    async function ownCopy(shareId, fileId, fileKey) {
        const g = await wrapLabelled(window.BoxedKeys.getCurrentUserPublicKey(), fileKey, ownLabel(shareId, fileId));
        return `${g}.${b64(await crypto.subtle.sign('HMAC', window.BoxedKeys.getIdentity().macKey, await ownStampLine(shareId, fileId, g)))}`;
    }
    async function ownStampOk(shareId, fileId, g, stamp) {
        const identity = window.BoxedKeys.getIdentity();
        try { return !!identity && !!stamp && await crypto.subtle.verify('HMAC', identity.macKey, unb64(stamp), await ownStampLine(shareId, fileId, g)); } catch (e) { return false; }
    }

    async function wrapLabelled(publicKey, fileKey, label) {
        const raw = new Uint8Array(await crypto.subtle.exportKey('raw', fileKey));
        try { return b64(await crypto.subtle.encrypt({ name: 'RSA-OAEP', label }, publicKey, raw)); } finally { raw.fill(0); }
    }

    async function unwrapLabelled(privateKey, wrapped, label) {
        const raw = new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP', label }, privateKey, unb64(wrapped)));
        try { return await crypto.subtle.importKey('raw', raw, FILE_ALG, true, ['encrypt', 'decrypt']); } finally { raw.fill(0); }
    }

    // ---- The share's key pair (what Uploaders encrypt to) ------------------------------------------------------

    const PAIR_AAD = encoder.encode('boxed-share-keypair-v1');

    /** A new key pair for one share key version: public half, private half under the share key, and a signature */
    async function makeKeyPair(derived, share, version, listVersion) {
        const pair = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
        const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
        const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: PAIR_AAD }, derived.pairKey, pkcs8));
        pkcs8.fill(0);
        const out = new Uint8Array(IV_BYTES + cipher.length);
        out.set(iv); out.set(cipher, IV_BYTES);
        const publicKey = b64(spki);
        return { public_key: publicKey, encrypted_private_key: b64(out), signature: await signPair(share, version, publicKey, listVersion) };
    }

    const pairCache = new Map(); // "share:version" -> Promise<CryptoKey> (private half)

    function sharePrivateKey(shareId, version) {
        const cacheKey = `${shareId}:${version}`;
        if (!pairCache.has(cacheKey)) {
            const loading = (async () => {
                const kp = await api('key_pair', null, `&share=${shareId}`, true);
                const pair = [kp.pair, kp.prev_pair].find((p) => p && p.key_version === Number(version) && p.encrypted_private_key);
                if (!pair) throw new Error('No key pair for this share');
                const share = findShare(shareId) || ((mineCache = trustedMine(await api('mine', null, '', true))) && findShare(shareId));
                if (!share || !(await pairSignatureOk(share, pair))) throw untrusted("the share's key pair is not signed by a keeper");
                const { pairKey } = await keysFor(shareId, version);
                const stored = unb64(pair.encrypted_private_key);
                const pkcs8 = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: stored.subarray(0, IV_BYTES), additionalData: PAIR_AAD }, pairKey, stored.subarray(IV_BYTES));
                return crypto.subtle.importKey('pkcs8', pkcs8, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
            })();
            loading.catch(() => pairCache.delete(cacheKey));
            pairCache.set(cacheKey, loading);
        }
        return pairCache.get(cacheKey);
    }

    /** An Uploader's name, sealed to the share's public key (key id s<share>v<version>, then ~grant) */
    async function openSharePub(sealed) {
        const match = /^s(\d+)v(\d+)$/.exec(String(sealed).split('.')[2] || '');
        if (!match) throw new Error('Not a share name');
        return window.BoxedNames.openFromRecipient(sealed, await sharePrivateKey(Number(match[1]), Number(match[2])));
    }

    /**
     * True if a stored key pair is really this share's: its private half opens with the share key, and the public
     * half is the one that goes with it. A server could otherwise swap in a public key of its own.
     */
    async function pairIsGenuine(shareId, pair) {
        try {
            const { pairKey } = await keysFor(shareId, pair.key_version);
            const stored = unb64(pair.encrypted_private_key);
            const pkcs8 = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: stored.subarray(0, IV_BYTES), additionalData: PAIR_AAD }, pairKey, stored.subarray(IV_BYTES));
            const jwk = await crypto.subtle.exportKey('jwk', await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']));
            const pub = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RSA-OAEP-256', ext: true }, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['encrypt']);
            return b64(await crypto.subtle.exportKey('spki', pub)) === pair.public_key;
        } catch (e) { return false; }
    }

    /** For shares made before key pairs: the first owner, Editor or Admin to check adds one */
    async function ensureKeyPair(shareId) {
        const kp = await api('key_pair', null, `&share=${shareId}`, true);
        const share = findShare(shareId) || ((await mine(true)) && findShare(shareId));
        if (kp.pair) {
            if (!(await pairIsGenuine(shareId, kp.pair)) || !(await pairSignatureOk(share, kp.pair))) throw untrusted("the share's key pair doesn't check out");
            return kp.pair;
        }
        const derived = await keysFor(shareId, kp.key_version);
        const pair = await makeKeyPair(derived, share, kp.key_version, (await verifiedList(share)).v);
        await api('set_key_pair', { share: shareId, key_version: kp.key_version, key_pair: pair }).catch((e) => { if (e.status !== 409) throw e; });
        return pair;
    }

    // ---- Shares and their keys --------------------------------------------------------------------------------

    let minePromise = null;

    /**
     * Shares you own and are in. Fetched without names filled in: opening the names inside needs this very list
     * (each share's wrapped key), so the list is stored first and its root names are opened afterwards.
     */
    /** Only shares whose owner is this account count as owned, and none of those as joined (the server's word on both) */
    function trustedMine(data) {
        const me = Number(data.me);
        // One that came along with an old drive still names the account it was made in. It's only ever
        // being stopped, and its key opens only with this drive's own secret, so the server's word gives it nothing more
        data.owned = (data.owned || []).filter((s) => Number(s.owner_id) === me || (s.moved === true && s.state === 'stopping'));
        data.joined = (data.joined || []).filter((s) => Number(s.owner_id) !== me);
        // A space tab: the account's shares placed here (share-places.js), used as the account. Never one this space
        // or the account owns
        if (Array.isArray(data.placed)) {
            const account = Number(data.account_id);
            const placed = data.placed.filter((s) => Number(s.owner_id) !== me && Number(s.owner_id) !== account && s.status === 'accepted')
                .map((s) => ({ ...s, placed: true }));
            data.joined = data.joined.filter((s) => !placed.some((p) => p.id === s.id)).concat(placed);
        }
        return data;
    }

    function mine(force) {
        if (mineCache && !force) return Promise.resolve(mineCache);
        if (!minePromise) {
            minePromise = (async () => {
                const data = trustedMine(await api('mine', null, '', true));
                mineCache = data;
                try { await window.BoxedNames.fillNames(data); } catch (e) { /* names stay locked */ }
                return data;
            })().finally(() => { minePromise = null; });
        }
        return minePromise;
    }

    function findShare(shareId) {
        if (!mineCache) return null;
        const id = Number(shareId);
        return mineCache.owned.find((s) => s.id === id) || mineCache.joined.find((s) => s.id === id) || null;
    }

    /** A share key older than one already seen could be one someone who left still holds. Remembers a newer one. */
    async function checkKeyVersion(share, note = true) {
        const memory = await shareMemory(share.id);
        if (share.key_version < memory.kv) throw untrusted('the share key is older than one already seen');
        if (note && share.key_version > memory.kv) await rememberShare(share.id, { kv: share.key_version });
        return memory;
    }

    /** The derived keys for a share version, unwrapping the share key with this account's private key */
    async function keysFor(shareId, version) {
        // Keys already held are checked too: the server may since have gone back to an older one
        const listed = findShare(shareId);
        if (listed && keyCache.has(`${shareId}:${version}`)) await checkKeyVersion(listed);
        const cacheKey = `${shareId}:${version}`;
        if (!keyCache.has(cacheKey)) {
            const loading = (async () => {
                // The current key, or the previous one while the owner's browser moves names and files to a new key
                const wrappedFor = (s) => !s ? null
                    : s.placed ? (Number(s.placement_key_version) === Number(version) ? s.wrapped_key : null)
                    : s.key_version === Number(version) ? s.wrapped_key
                    : s.prev_key_version === Number(version) ? s.prev_wrapped_key : null;
                let share = findShare(shareId);
                if (share && share.role === 'uploader') throw new Error('Uploaders hold no share key');
                if (!wrappedFor(share)) {
                    // A fresh list, fetched raw: waiting on mine() here could wait on itself while it opens names
                    mineCache = trustedMine(await api('mine', null, '', true));
                    share = findShare(shareId);
                }
                const wrapped = wrappedFor(share);
                if (!wrapped && share && share.placed) throw stalePlacement();
                if (!wrapped) throw new Error('No key for this share');
                const isOwner = mineCache.owned.includes(share);
                const memory = await checkKeyVersion(share, false);
                // A copy tied only to the item could be from an earlier share of it, whose people still hold that key.
                // It opens only for a share this account already knew at this version, and is swapped for one tied to it
                if (isOwner && String(wrapped).startsWith('a1.')) {
                    if (memory.kv !== Number(version)) throw untrusted("this share's key was never finished. Stop sharing it, then share it again");
                    const raw = await openOwnCopy(share, Number(version), wrapped);
                    await api('own_copy', { share: share.id, key_version: Number(version), wrapped_key: await sealOwnCopy(share, Number(version), raw) })
                        .catch((e) => console.warn('Could not keep the share key:', e.message));
                    return { ...(await derive(raw)), raw, listVersion: null };
                }
                await checkKeyVersion(share);
                // Placed in this space: the copy the account sealed to it and signed (share-places.js)
                if (share.placed) {
                    if (!String(wrapped).startsWith('p1.')) throw untrusted('a placed share has no placed copy of its key');
                    const raw = await window.BoxedSharePlaces.openPlaceCopy(share.id, Number(version), wrapped);
                    return { ...(await derive(raw)), raw, listVersion: null };
                }
                // The owner's own copy opens with their account secret; anything else must be a letter a keeper signed
                if (isOwner && String(wrapped).startsWith('a2.')) {
                    const raw = await openOwnCopy(share, Number(version), wrapped);
                    return { ...(await derive(raw)), raw, listVersion: null };
                }
                if (!isOwner && String(wrapped).startsWith('m1.')) {
                    const me = await myKeys();
                    const raw = await openForMe(memberAad(share, Number(version), me.id), wrapped);
                    return { ...(await derive(raw)), raw, listVersion: null };
                }
                const opened = await openLetter(share, Number(version), wrapped, isOwner ? 'owner' : share.role);
                // Made with a member list from before someone was taken off: whoever it was could have been given it
                if (isOwner && opened.listVersion < memory.rl) return { ...opened, stale: true };
                if (isOwner) {
                    // A letter an Editor left the owner becomes the owner's own copy, so it stays openable after they go
                    try { await api('own_copy', { share: share.id, key_version: Number(version), wrapped_key: await sealOwnCopy(share, Number(version), opened.raw) }); }
                    catch (e) { console.warn('Could not keep the share key:', e.message); }
                }
                return opened;
            })();
            loading.catch(() => keyCache.delete(cacheKey));
            keyCache.set(cacheKey, loading);
        }
        return keyCache.get(cacheKey);
    }

    /** For names.js: the name key for a key id like "s12v1", or null */
    async function nameKeyFor(keyId) {
        const match = /^s(\d+)v(\d+)$/.exec(String(keyId));
        if (!match) return null;
        try { return (await keysFor(Number(match[1]), Number(match[2]))).nameKey; } catch (e) { return null; }
    }

    function fileAad(shareId, version, fileId) {
        return encoder.encode(`boxed-share-file-v1|${shareId}|${version}|${fileId}`);
    }

    async function wrapFileKey(shareId, version, fileId, fileKey) {
        const { wrapKey } = await keysFor(shareId, version);
        const raw = new Uint8Array(await crypto.subtle.exportKey('raw', fileKey));
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: fileAad(shareId, version, fileId) }, wrapKey, raw));
        raw.fill(0);
        const out = new Uint8Array(IV_BYTES + cipher.length);
        out.set(iv); out.set(cipher, IV_BYTES);
        return b64(out);
    }

    function isShareGrant(grant) {
        return typeof grant === 'string' && grant.startsWith('share:');
    }

    /** A member's grant "share:<share>:<version>:<file>:<wrapped>" -> the file's AES-GCM key */
    async function unwrapGrant(grant, expectedFileId) {
        const [, shareId, version, fileId, wrapped] = grant.split(':');
        // The ids in a grant are only the server's word; the labels and signatures check them, and this checks they're
        // for the file that was asked for, so one file's key can't be handed over for another
        if (expectedFileId !== undefined && expectedFileId !== null && Number(fileId) !== Number(expectedFileId)) {
            throw untrusted('a file key was offered for a different file');
        }
        if (wrapped.startsWith('p.')) {
            // Added by an Uploader: wrapped to the share's public key for this file only, and signed by them
            const [, g, sig, uploaderId] = wrapped.split('.');
            let share = findShare(shareId);
            if (!share) { mineCache = trustedMine(await api('mine', null, '', true)); share = findShare(shareId); }
            if (!share) throw new Error('No key for this share');
            const key = await signerKey(share, uploaderId, ['uploader', 'editor', 'admin', 'viewer']);
            if (!(await verifyMsg(key, sig, 'boxed-share-upload-v1', shareId, version, fileId, await sha(g)))) throw untrusted("an upload's signature doesn't check out");
            return unwrapLabelled(await sharePrivateKey(Number(shareId), Number(version)), g, uploadLabel(shareId, version, fileId));
        }
        if (wrapped.startsWith('o.')) {
            // Only an Uploader's own copy of their own upload, which the server marks with version 0
            let mineShare = findShare(shareId);
            if (!mineShare) { mineCache = trustedMine(await api('mine', null, '', true)); mineShare = findShare(shareId); }
            if (Number(version) !== 0 || !mineShare || mineShare.role !== 'uploader') throw untrusted('an own-copy grant was offered outside an Uploader\'s own upload');
            // An Uploader's own copy: wrapped to their own public key, for this file only
            const priv = await privateKeyOrAsk();
            if (!priv) throw Object.assign(new Error('Unlock Boxed to open this.'), { needsKey: true });
            const [, g, stamp] = wrapped.split('.');
            if (!(await ownStampOk(shareId, fileId, g, stamp))) throw untrusted("an own copy of a file key wasn't made by this account");
            return unwrapLabelled(priv, g, ownLabel(shareId, fileId));
        }
        const { wrapKey } = await keysFor(Number(shareId), Number(version));
        const stored = unb64(wrapped);
        const raw = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: stored.subarray(0, IV_BYTES), additionalData: fileAad(shareId, version, fileId) },
            wrapKey, stored.subarray(IV_BYTES));
        const key = await crypto.subtle.importKey('raw', raw, FILE_ALG, true, ['encrypt', 'decrypt']);
        new Uint8Array(raw).fill(0);
        return key;
    }

    // ---- Thumbnails ---------------------------------------------------------------------------------------------
    // A thumbnail of a file in a share is sealed with the share's thumbnail key, under each key version like a grant:
    // "u1." + base64(iv + AES-GCM), bound to the share, key version and file. An Uploader's own file gets one sealed with
    // the Uploader's own thumbnail key instead (version 0), as they hold no share key.

    const THUMB_SIDE = 320;
    const THUMB_MAKE_MAX = 25 * 1024 * 1024;
    const THUMB_TYPES = /^image\/(jpeg|png|gif|webp|bmp|avif)$/;
    const thumbAad = (shareId, version, fileId) => encoder.encode(Number(version) === 0
        ? `boxed-share-own-thumb-v1|${shareId}|${fileId}` : `boxed-share-thumb-v1|${shareId}|${version}|${fileId}`);

    async function thumbKeyFor(shareId, version) {
        if (Number(version) === 0) {
            const own = window.BoxedNames && window.BoxedNames.thumbKey ? await window.BoxedNames.thumbKey() : null;
            if (!own) throw new Error('No thumbnail key');
            return own;
        }
        return (await keysFor(Number(shareId), Number(version))).thumbKey;
    }

    async function sealThumb(shareId, version, fileId, bytes) {
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: thumbAad(shareId, version, fileId) }, await thumbKeyFor(shareId, version), bytes));
        const out = new Uint8Array(IV_BYTES + cipher.length);
        out.set(iv); out.set(cipher, IV_BYTES);
        return `u1.${b64(out)}`;
    }

    async function openThumb(shareId, version, fileId, sealed) {
        if (!String(sealed).startsWith('u1.')) throw new Error('Not a share thumbnail');
        const stored = unb64(sealed.slice(3));
        return new Uint8Array(await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: stored.subarray(0, IV_BYTES), additionalData: thumbAad(shareId, version, fileId) },
            await thumbKeyFor(shareId, version), stored.subarray(IV_BYTES)));
    }

    /** The owner's own gallery thumbnail ("t1.", sealed with their account's thumbnail key, as js/pages/photos.js does) */
    async function openOwnGalleryThumb(fileId, sealed) {
        const key = window.BoxedNames && window.BoxedNames.thumbKey ? await window.BoxedNames.thumbKey() : null;
        if (!key || !String(sealed).startsWith('t1.')) throw new Error('No thumbnail key');
        const stored = unb64(sealed.slice(3));
        return new Uint8Array(await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: stored.subarray(0, IV_BYTES), additionalData: encoder.encode(`boxed-thumb-v1|image|${fileId}`) }, key, stored.subarray(IV_BYTES)));
    }

    /** A JPEG thumbnail (at most THUMB_SIDE on its longer side) of an image, or null if this browser can't draw it */
    async function thumbBytesOf(blob) {
        let bitmap;
        try { bitmap = await createImageBitmap(blob); } catch (e) { return null; }
        const scale = Math.min(1, THUMB_SIDE / Math.max(bitmap.width, bitmap.height));
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(bitmap.width * scale));
        canvas.height = Math.max(1, Math.round(bitmap.height * scale));
        const context = canvas.getContext('2d');
        context.imageSmoothingQuality = 'high';
        context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
        bitmap.close();
        for (const quality of [0.7, 0.5]) {
            const picture = await new Promise((resolve) => canvas.toBlob(resolve, 'image/jpeg', quality));
            if (picture && picture.size < 90000) return new Uint8Array(await picture.arrayBuffer());
        }
        return null;
    }

    const isThumbType = (type) => THUMB_TYPES.test(String(type || '').toLowerCase());

    /**
     * Makes and saves a thumbnail of an image in a share: under the share's current key for the owner, Editors and
     * Admins; under their own key for an Uploader. Viewers don't add thumbnails. Best effort: false if it couldn't.
     */
    async function saveThumbOf(shareId, fileId, blob) {
        try {
            await mine();
            const share = findShare(shareId);
            if (!share) return false;
            const role = mineCache.owned.includes(share) ? 'owner' : share.role;
            if (!['owner', 'editor', 'admin', 'uploader'].includes(role)) return false;
            const bytes = await thumbBytesOf(blob);
            if (!bytes) return false;
            const version = role === 'uploader' ? 0 : share.key_version;
            const thumb = await sealThumb(share.id, version, fileId, bytes);
            const saved = await api('put_thumbs', { share: share.id, items: [{ file_id: Number(fileId), key_version: version, thumb }] });
            thumbUrls.delete(`${share.id}:${fileId}`);
            return saved.saved.includes(Number(fileId));
        } catch (e) {
            return false;
        }
    }

    const thumbUrls = new Map(); // "share:file" -> object URL, or null when there's none

    const THUMBS_A_CALL = 24, THUMB_CALLS = 3;

    /**
     * Thumbnails for files of a share you're in or own: Map(file id -> object URL). Ones that don't open are left out.
     * They come in small groups, a few calls at once. each(urls): called with every group as it's here, so nothing waits for the
     * rest. order(ids): which of the ones left come first, asked before every call; an empty list ends it.
     * They're only ever in this page's memory, never kept in the browser as the account's own are (js/thumb-store.js): a share
     * can be taken away while this browser is closed, and then nothing here would take them out.
     */
    async function thumbsFor(shareId, ids, { each, order } = {}) {
        const out = new Map();
        let wanted = [], stopped = false;
        for (const id of ids.map(Number)) {
            const known = thumbUrls.get(`${shareId}:${id}`);
            if (known) out.set(id, known); else if (known === undefined) wanted.push(id);
        }
        if (each && out.size) each(new Map(out));
        const next = async () => {
            while (wanted.length && !stopped) {
                if (order) wanted = order(wanted);
                const batch = wanted.splice(0, THUMBS_A_CALL), got = new Map();
                if (!batch.length) return;
                let data;
                try { data = await api('thumbs', { share: Number(shareId), ids: batch }); } catch (e) { stopped = true; return; }
                // This page may not have loaded the share list yet, or loaded it before the key changed
                let share = findShare(shareId);
                if (!share || batch.some((id) => { const v = Number(((data.thumbs || {})[id] || {}).v); return v > Number(share.key_version); })) {
                    try { await mine(true); } catch (e) { /* keep what's known */ }
                    share = findShare(shareId);
                }
                const allowed = share ? (share.role === 'uploader' ? [0] : [share.key_version, share.prev_key_version].filter((v) => v !== null && v !== undefined).map(Number)) : [];
                await Promise.all(batch.map(async (id) => {
                    const item = (data.thumbs || {})[id];
                    let url = null;
                    if (item && !allowed.includes(Number(item.v))) return; // under a key this page doesn't know of yet
                    if (item) {
                        try {
                            url = URL.createObjectURL(new Blob([await openThumb(shareId, item.v, id, item.t)], { type: 'image/jpeg' }));
                        } catch (e) {
                            // Keys still locked, or the share's key changed since: ask again next time rather than remember "none"
                            return;
                        }
                    }
                    thumbUrls.set(`${shareId}:${id}`, url);
                    if (url) { out.set(id, url); got.set(id, url); }
                }));
                if (each && got.size) each(got);
            }
        };
        await Promise.all(Array.from({ length: THUMB_CALLS }, next));
        return out;
    }

    /** A file's contents, decrypted here (as js/pages/photos.js opens a photo), for making its thumbnail */
    // grants: what may be put in the share: the key the server gives has to be one of them (placesIn), or in a share this
    // account joined, that share's own copy
    async function decryptedForThumb(fileId, type, shared, shareId, grants) {
        const data = await (await fetch(`includes/file_upload_handler.php?action=get_file_url&id=${Number(fileId)}&lock=1&parts=4`, { credentials: 'same-origin' })).json();
        if (!data.success || !data.is_encrypted || !window.BoxedChunked || !window.BoxedChunked.isChunked(data.encryption_metadata) || !window.unlockChunkedFileKey) return null;
        const itsOwn = new RegExp(`^share:${Number(shareId)}:\\d+:${Number(fileId)}:`).test(String(data.key_grant));
        if (!itsOwn && (shared || !grants || grants.get(Number(fileId)) !== data.key_grant)) return null;
        const key = await window.unlockChunkedFileKey(data.key_grant, Number(fileId), data.key_grant_mac, undefined, undefined, shared);
        if (!key) return null;
        return window.BoxedChunked.decryptToBlob({ getUrl: window.chunkedUrlProvider(Number(fileId), data), key, metadata: data.encryption_metadata, type });
    }

    const filling = new Set();

    /**
     * Makes missing thumbnails for a few images in a share ([{id, name, type, size}]), one at a time, by decrypting them
     * here. For the owner, Editors and Admins (the whole share) and Uploaders (their own files). onEach(id) after each.
     */
    async function fillThumbs(shareId, files, onEach, limit = 6) {
        const key = `${shareId}`;
        if (filling.has(key)) return 0;
        filling.add(key);
        let made = 0;
        try {
            // In a share this account joined the files are someone else's; in its own share they're its own
            const joined = !!mineCache && mineCache.joined.some((s) => s.id === Number(shareId));
            const grants = joined ? null : new Map((await placesIn(shareId, files.map((f) => f.id))).ok.map((r) => [r.id, r.owner_grant]));
            for (const f of files) {
                if (made >= limit) break;
                const type = f.type || (window.BoxedNames && window.BoxedNames.typeForName ? window.BoxedNames.typeForName(f.name || '') : '');
                if (!isThumbType(type) || Number(f.size) > THUMB_MAKE_MAX) continue;
                let blob = null;
                try { blob = await decryptedForThumb(f.id, type, joined, shareId, grants); } catch (e) { blob = null; }
                if (blob && await saveThumbOf(shareId, f.id, blob)) {
                    made++;
                    if (onEach) onEach(f.id);
                }
            }
        } finally { filling.delete(key); }
        return made;
    }

    /**
     * The thumbnail work a keeper's browser does from prepare(): moves thumbnails to the current key after a key change,
     * seals the owner's own gallery thumbnails for the share, and (in the background) makes a few missing ones.
     * Returns how many it saved.
     */
    async function prepareThumbs(id, version, todo, isOwner, tried) {
        const thumbs = todo.thumbs || {};
        const items = [];
        for (const t of thumbs.moved || []) {
            if (tried.has(`m${t.file_id}`)) continue;
            tried.add(`m${t.file_id}`);
            try { items.push({ file_id: t.file_id, key_version: version, thumb: await sealThumb(id, version, t.file_id, await openThumb(id, t.key_version, t.file_id, t.thumb)) }); } catch (e) { /* made again later */ }
        }
        const own = isOwner ? (thumbs.own || []).filter((t) => !tried.has(`o${t.file_id}`)) : [];
        if (own.length) {
            // Only of files that belong in the share: the thumbnail is the account's own, whatever the server says of it
            const mayGo = new Set((await placesIn(id, own.map((t) => t.file_id))).ok.map((r) => r.id));
            for (const t of own) {
                tried.add(`o${t.file_id}`);
                if (!mayGo.has(Number(t.file_id))) continue;
                try { items.push({ file_id: t.file_id, key_version: version, thumb: await sealThumb(id, version, t.file_id, await openOwnGalleryThumb(t.file_id, t.thumb)) }); } catch (e) { /* made again later */ }
            }
        }
        let saved = 0;
        for (let at = 0; at < items.length; at += 20) {
            const r = await api('put_thumbs', { share: id, items: items.slice(at, at + 20) }).catch(() => ({ saved: [] }));
            saved += (r.saved || []).length;
        }
        return saved;
    }

    /** Opens the names of files without a thumbnail and makes a few, in the background */
    function fillMissingThumbs(id, missing) {
        if (!missing || !missing.length || filling.has(`${id}`)) return;
        (async () => {
            const files = [];
            for (const f of missing) {
                try {
                    const opened = await openOrPlain(f.encrypted_name);
                    files.push({ id: f.id, name: opened.name, type: opened.type, size: f.file_size });
                } catch (e) { /* skipped */ }
            }
            await fillThumbs(id, files);
        })().catch(() => {});
    }

    /**
     * Which of these files of this account may go into its share by themselves: proven to belong inside it (js/places.js),
     * or already in it, with a copy of their key under this share's own key. Returns { ok: [rows], proven(id), version(id,
     * version id), folder(id) } from what the server shows now; nothing in it is taken on the server's word.
     */
    async function placesIn(shareId, ids) {
        const none = { ok: [], proven: () => null, version: async () => null, folder: async () => undefined };
        const P = window.BoxedPlaces;
        const list = [...new Set(ids.map(Number))];
        if (!P) return none;
        const tree = await P.tree({ share: Number(shareId), files: list });
        const uid = await P.rootUid('share', shareId, tree.root.root_proof);
        const chk = await P.check({ type: tree.root.type, id: tree.root.id, uid }, tree.folders);
        const rows = new Map(tree.files.filter((f) => list.includes(Number(f.id))).map((f) => [Number(f.id), f]));
        const proven = new Map();
        const ok = [];
        for (const [id, row] of rows) {
            if (await chk.file(row)) { proven.set(id, row); ok.push(row); continue; }
            if (!row.share_grant || !new RegExp(`^share:${Number(shareId)}:\\d+:${id}:[^o]`).test(row.share_grant)) continue;
            try { await unwrapGrant(row.share_grant, id); ok.push(row); } catch (e) { /* not under this share's key */ }
        }
        return {
            ok,
            proven: (id) => proven.get(Number(id)) || null,
            version: async (id, versionId) => {
                const row = proven.get(Number(id));
                const v = row && row.versions.find((x) => Number(x.id) === Number(versionId));
                return v && await chk.version(row, v) ? v : null;
            },
            folder: chk.folder,
        };
    }

    // ---- Opening and re-sealing names ---------------------------------------------------------------------------

    /** Opens a sealed name with whichever key it was sealed with: the account's name key or a share's */
    async function openName(sealed) {
        const keyId = String(sealed).split('.')[2] || '';
        if (String(sealed).includes('~') && keyId.startsWith('s')) return openSharePub(sealed);
        if (keyId.startsWith('s')) {
            const key = await nameKeyFor(keyId);
            if (!key) throw new Error('No key for this share');
            return window.BoxedNames.open(key, sealed);
        }
        const key = await window.BoxedNames.accountNameKey();
        if (!key) throw new Error('Names are locked');
        return window.BoxedNames.open(key, sealed);
    }

    /**
     * Brings a share up to date from the owner's browser: wraps file keys that have no share grant yet and re-seals
     * names with the share's name key. Runs in batches until nothing is left. onProgress(done, remaining).
     * A key or name only the owner's key opens is shared only if this browser can prove it is this account's own and
     * belongs in this share (placesIn, BoxedKeys.grantConfirmed), also right after the owner shares the item: what it
     * can't prove is asked about first (js/place-review.js, from shareItem) and waits otherwise (held).
     */
    async function prepare(shareId, onProgress, { finishing = false } = {}) {
        const priv = await privateKeyOrAsk();
        if (!priv) throw Object.assign(new Error('Unlock Boxed to share.'), { needsKey: true });
        // Editors and Admins help too; they skip what only the owner's own key can open (files never granted yet)
        await mine(true);
        const isOwner = !!(mineCache && mineCache.owned.some((s) => s.id === Number(shareId)));
        let done = 0;
        // Files only the owner's key opens that this browser can't confirm are this account's own: never shared,
        // listed for the waiting notice (heldNotice) instead. Each is tried once per run.
        const held = new Map();
        const triedHeld = new Set();
        const confirmed = (row) => window.BoxedKeys && typeof window.BoxedKeys.grantConfirmed === 'function' ? window.BoxedKeys.grantConfirmed(row) : Promise.resolve(false);
        const triedThumbs = new Set();
        const triedVersions = new Set(); // a version that can't be done now isn't asked for again in this run
        for (let round = 0; round < 10000; round++) {
            const todo = await api('pending', null, `&share=${shareId}`);
            if (onProgress) onProgress(done, todo.remaining);
            const { id, key_version: version } = todo.share;
            if (id !== Number(shareId)) throw untrusted('the server answered for a different share');
            // Only ever under the key this account's own checked list says is the current one, never an earlier one
            let current = findShare(id);
            if (!current || Number(current.key_version) !== Number(version)) { await mine(true); current = findShare(id); }
            if (!current || Number(current.key_version) !== Number(version)) throw untrusted('the server named a different share key');
            await checkKeyVersion(current, false);
            if (!finishing && await keyDue(current)) throw Object.assign(new Error('The share key has to change first.'), { keyDue: true });
            if ((await keysFor(id, version)).stale) throw untrusted('the share key was made with an old member list');
            // Thumbnails don't hold up sharing: moved to the current key, or sealed from the owner's own, as they come
            const thumbsSaved = await prepareThumbs(id, version, todo, isOwner, triedThumbs).catch(() => 0);
            const versionsTodo = (todo.versions || []).filter((v) => !triedVersions.has(v.id));
            // The server's own list of ones with no proof: a filter only
            if (isOwner) {
                for (const h of todo.held || []) {
                    if (triedHeld.has(h.id)) { if (!held.has(h.id)) held.set(h.id, { id: h.id, folderId: h.folder_id }); continue; }
                    triedHeld.add(h.id);
                    held.set(h.id, { id: h.id, folderId: h.folder_id });
                }
                for (const d of todo.held_folders || []) held.set(`d${d}`, { id: Number(d), folder: true, folderId: Number(d) });
            }
            const finish = () => { if (isOwner) noteHeld(id, [...held.values()]); fillMissingThumbs(id, (todo.thumbs || {}).missing); return { done, held: [...held.values()] }; };
            if (!todo.remaining && !versionsTodo.length) {
                if (thumbsSaved > 0) continue; // more may be waiting
                return finish();
            }
            const prevVersion = todo.share.prev_key_version;
            // A grant to re-wrap must be this share's, for this file, under the previous key (or an Uploader's signed
            // grant under the current one): never another share's, never an own copy
            const oldGrantOk = (g, fileId) => {
                const [tag, sid, ver, fid, w] = String(g).split(':');
                if (tag !== 'share' || Number(sid) !== id || Number(fid) !== fileId || !w || w.startsWith('o.')) return false;
                return w.startsWith('p.') ? Number(ver) === version : (prevVersion !== null && prevVersion !== undefined && Number(ver) === Number(prevVersion));
            };
            // Someone else's share only gets names already sealed for it, never this account's own names
            const nameOk = (sealed) => isOwner || new RegExp(`^n1\\.[fd]\\.s${id}v\\d+\\.`).test(String(sealed));
            const { nameKey } = await keysFor(id, version);
            // Asked once a round, and only if something here needs the owner's own key
            let places = null;
            const placed = () => { places = places || placesIn(id, [...todo.files.map((f) => f.id), ...versionsTodo.map((v) => v.file_id)]); return places; };
            const shareName = (sealed) => new RegExp(`^n1\\.[fd]\\.s${id}v\\d+\\.`).test(String(sealed));
            const keyId = todo.name_key_id;
            const files = [];
            for (const f of todo.files) {
                const item = { id: f.id };
                if (f.needs_grant && !f.old_grant && !f.owner_grant) {
                    if (!f.needs_name) continue;
                } else if (f.needs_grant) {
                    // After a key change the old share grant opens with one AES step; otherwise the owner's own grant
                    let fileKey = null;
                    if (f.old_grant && oldGrantOk(f.old_grant, f.id)) { try { fileKey = await unwrapGrant(f.old_grant, f.id); } catch (e) { fileKey = null; } }
                    if (!fileKey) {
                        // Only the owner opens with their own key; anyone else leaves this one for the owner
                        if (!isOwner) { if (!f.needs_name || !nameOk(f.encrypted_name)) continue; }
                        else {
                            if (!f.owner_grant) throw new Error('A file in this folder has no key. It may still be uploading.');
                            // Never one this browser can't prove is its own and belongs here: it waits instead
                            const row = (await placed()).proven(f.id);
                            if (!row || row.owner_grant !== f.owner_grant || !(await confirmed({ id: f.id, owner_grant: f.owner_grant, grant_mac: f.grant_mac || null }))) {
                                held.set(f.id, { id: f.id, folderId: null });
                                continue;
                            }
                            fileKey = await window.BoxedKeys.decryptFileKeyForCurrentUser(priv, f.owner_grant);
                        }
                    }
                    if (fileKey) item.k = await wrapFileKey(id, version, f.id, fileKey);
                }
                if (f.needs_name) {
                    if (!nameOk(f.encrypted_name)) { if (!item.k) continue; files.push(item); continue; }
                    // The account's own name for a file: only one this browser gave it, for a file that belongs here
                    if (isOwner && !shareName(f.encrypted_name)) {
                        const here = await placed();
                        const known = here.proven(f.id) || (here.ok.some((r) => Number(r.id) === f.id) ? { proof: f.proof, encrypted_name: f.encrypted_name } : null);
                        if (!known || known.encrypted_name !== f.encrypted_name || !(await window.BoxedPlaces.nameProven('file', known))) {
                            held.set(f.id, { id: f.id, folderId: null });
                            if (item.k) files.push(item);
                            continue;
                        }
                    }
                    const opened = await openOrPlain(f.encrypted_name);
                    if (opened.kind && opened.kind !== 'f') throw untrusted("a folder's name was offered for a file");
                    item.name = await window.BoxedNames.seal(nameKey, keyId, 'f', opened.name, opened.type || undefined);
                    const proof = isOwner && window.BoxedPlaces ? await window.BoxedPlaces.carryName('file', f, item.name) : null;
                    if (proof) item.proof = proof;
                }
                files.push(item);
            }
            const folders = [];
            for (const d of todo.folders) {
                if (!nameOk(d.encrypted_name)) continue;
                if (isOwner && !shareName(d.encrypted_name)) {
                    // Proven to be inside the share, or (a folder someone else made) only renamed here
                    const p = window.BoxedPlaces ? window.BoxedPlaces.parse(d.proof) : null;
                    if (!p || !(await window.BoxedPlaces.nameProven('folder', d)) || (p.place !== '' && (await (await placed()).folder(d.id)) === undefined)) {
                        held.set(`d${d.id}`, { id: d.id, folder: true, folderId: d.id });
                        continue;
                    }
                }
                const opened = await openOrPlain(d.encrypted_name);
                if (opened.kind && opened.kind !== 'd') throw untrusted("a file's name was offered for a folder");
                const name = await window.BoxedNames.seal(nameKey, keyId, 'd', opened.name);
                const proof = isOwner && window.BoxedPlaces ? await window.BoxedPlaces.carryName('folder', d, name) : null;
                folders.push({ id: d.id, name, ...(proof ? { proof } : {}) });
            }
            // Custom role names, opened with the previous key and sealed with this one, like folder names
            const roles = [];
            for (const r of todo.roles || []) {
                if (!new RegExp(`^n1\\.d\\.s${id}v\\d+\\.`).test(String(r.name_sealed))) continue;
                try {
                    const opened = await openName(r.name_sealed);
                    roles.push({ id: r.id, name: await window.BoxedNames.seal(nameKey, keyId, 'd', opened.name) });
                } catch (e) { /* left for the next run */ }
            }
            // Older versions: the key each was encrypted with, under the share key, like the file's own
            const versions = [];
            for (const ver of versionsTodo) {
                triedVersions.add(ver.id);
                let fileKey = null;
                if (ver.old_grant && oldGrantOk(ver.old_grant, ver.file_id)) { try { fileKey = await unwrapGrant(ver.old_grant, ver.file_id); } catch (e) { fileKey = null; } }
                if (!fileKey && isOwner && ver.owner_grant && window.BoxedKeys && typeof window.BoxedKeys.versionGrantConfirmed === 'function'
                    && await window.BoxedKeys.versionGrantConfirmed(ver) && ((await (await placed()).version(ver.file_id, ver.id)) || {}).owner_grant === ver.owner_grant) {
                    try { fileKey = await window.BoxedKeys.decryptFileKeyForCurrentUser(priv, ver.owner_grant); } catch (e) { fileKey = null; }
                }
                // Anyone but the owner leaves a version with no share grant yet for the owner
                if (fileKey) versions.push({ id: ver.id, k: await wrapFileKey(id, version, ver.file_id, fileKey) });
            }
            if (!files.length && !folders.length && !versions.length && !roles.length) {
                // The rest waits for the owner; versions never hold up sharing; held files wait to be checked
                if (!isOwner || !todo.remaining || (todo.files.every((f) => held.has(f.id)) && todo.folders.every((d) => held.has(`d${d.id}`)))) return finish();
                throw new Error('Some items could not be prepared.');
            }
            await api('grants', { share: id, files, folders, versions, roles });
            done += files.length + folders.length + versions.length + roles.length;
        }
        throw new Error('Sharing is taking too long. Please try again.');
    }

    async function openOrPlain(sealed) {
        if (!sealed) throw new Error('Turn on encrypted names in Settings before sharing.');
        if (String(sealed).includes('~') && !(String(sealed).split('.')[2] || '').startsWith('s')) {
            const priv = await privateKeyOrAsk();
            return window.BoxedNames.openFromRecipient(sealed, priv);
        }
        return openName(sealed);
    }

    /**
     * True when every id is one of this account's own plain shares with nobody in it, by the server's counts and by
     * the member list the owner signed (which must be empty), and none has a sharing dialog open in this tab
     */
    async function allEmptyAndMine(ids) {
        await mine(true);
        for (const id of ids) {
            const share = mineCache.owned.find((s) => s.id === Number(id));
            if (!emptyPlainShare(share) || openDialogs.has(share.id)) return false;
            try { if ((await verifiedList(share)).m.length) return false; } catch (e) { return false; }
        }
        return true;
    }

    /** A new share's first key copy, tied to the share now that it has an id */
    async function finishOwnCopy(share, rootType, rootId, me, raw) {
        try {
            const target = { id: Number(share.id), owner_id: me.id, root_type: rootType, root_id: Number(rootId) };
            await api('own_copy', { share: target.id, key_version: 1, wrapped_key: await sealOwnCopy(target, 1, raw) });
        } finally { raw.fill(0); }
    }

    /** Makes a file or folder a share (or finds its existing share), then prepares it. Returns the share. */
    async function shareItem(rootType, rootId, onProgress, kind = 'share', batch = null) {
        if (!window.BoxedNames.active()) throw new Error('Turn on encrypted names in Settings before sharing.');
        const priv = await privateKeyOrAsk();
        if (!priv) throw Object.assign(new Error('Unlock Boxed to share.'), { needsKey: true });
        const me = await myKeys();
        const raw = crypto.getRandomValues(new Uint8Array(32));
        // A first share wraps what's already in the item. The server's "new share" answer alone doesn't decide that:
        // prepare checks the share key it really uses is this one, which no one else has been given
        const freshKey = b64(await crypto.subtle.digest('SHA-256', raw));
        const made = new Uint8Array(raw);
        let created;
        try {
            const draft = { root_type: rootType, root_id: Number(rootId), owner_id: me.id };
            const body = { root_type: rootType, root_id: Number(rootId), kind, wrapped_key: await sealOwnCopy(draft, 1, raw), ...(batch ? { batch } : {}) };
            try {
                created = await api('create', body);
            } catch (error) {
                // Still being stopped (here or around it): finish that first, then try once more
                const stopping = error.data && Number(error.data.stopping_share);
                // Only this account's own empty shares inside the folder (left by opening the sharing dialog): stop
                // those, then try once more. Each is checked here first, so nothing with people in it is stopped
                const empty = error.data && Array.isArray(error.data.empty_inside) ? error.data.empty_inside.map(Number) : [];
                if (stopping) await runUnshare(stopping);
                else if (empty.length && rootType === 'folder' && await allEmptyAndMine(empty)) {
                    for (const id of empty) await stopSharing(id, { reason: 'auto' });
                } else throw error;
                created = await api('create', body);
            }
        } finally { raw.fill(0); }
        if (!created.existing) await finishOwnCopy(created.share, rootType, rootId, me, made);
        await mine(true);
        if (!created.existing && b64(await crypto.subtle.digest('SHA-256', (await keysFor(created.share.id, 1)).raw)) !== freshKey) throw untrusted("the new share doesn't use the key just made for it");
        // Its key pair, signed now that the share has an id
        await ensureKeyPair(created.share.id);
        await mine(true);
        // What was already in it and can't be proven to belong there is asked about, by name, before anything is shared
        if (window.BoxedPlaceReview) await window.BoxedPlaceReview.ensure({ share: created.share.id }, { fresh: !created.existing });
        await prepare(created.share.id, onProgress);
        return { ...created.share, existing: !!created.existing };
    }

    /**
     * The share a folder-sealed API token or computer joins (Settings → API access): the folder's own share
     * if this account already shares it (any kind), else a new one of kind 'token' shared with nobody. Either way it's
     * brought up to date first, so the token can open everything in it. Returns { id, version, raw }: raw is a copy of
     * the share key for the token's package, which the caller wipes.
     */
    async function ensureTokenShare(folderId, onProgress) {
        const made = await shareItem('folder', folderId, onProgress, 'token');
        let share = (await mine(true)).owned.find((s) => s.id === Number(made.id));
        if (!share || share.root_type !== 'folder' || Number(share.root_id) !== Number(folderId)) throw new Error('Please refresh the page and try again.');
        // A key change someone's leaving started is finished first: a token made with the old key would stop at once
        if (share.rotate_needed || await keyDue(share)) {
            await rotate(share.id);
            share = (await mine(true)).owned.find((s) => s.id === Number(made.id));
            if (!share) throw new Error('Please refresh the page and try again.');
        }
        const version = Number(share.key_version);
        const { raw } = await keysFor(share.id, version);
        return { id: share.id, version, raw: new Uint8Array(raw) };
    }

    /** "Shared with 1 token" (API tokens and computers limited to the folder), or '' with none */
    function tokenLabel(count) {
        const n = Number(count) || 0;
        return n > 0 ? `Shared with ${n} ${n === 1 ? 'token' : 'tokens'}` : '';
    }

    /** A new top-level folder, made a Team Folder: its name sealed, then shared with nobody yet */
    async function createTeamFolder(name, onProgress) {
        if (!window.BoxedNames.active()) throw new Error('Turn on encrypted names in Settings first.');
        const sealed = await window.BoxedNames.sealFor(true, name);
        const response = await (window.csrfFetch || fetch)('includes/create_folder_handler.php', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ folderName: sealed ? '' : name, encrypted_name: sealed || undefined, parentId: null }),
        });
        const made = await response.json();
        if (!made.success || !made.folder) throw new Error(made.message || 'Could not make the folder.');
        return shareItem('folder', Number(made.folder.id), onProgress, 'team');
    }

    /**
     * A folder the account already has, made a Team Folder where it is. One already shared keeps its people. It ends with
     * stopSharing: everyone is removed and it's a normal folder again. Returns the share.
     */
    async function makeTeamFolder(folderId, onProgress) {
        const share = await shareItem('folder', Number(folderId), onProgress, 'team');
        if (share.kind === 'team') return share;
        await api('make_team', { share: share.id });
        await mine(true);
        return { ...share, kind: 'team' };
    }

    // ---- People: safety codes and remembered keys --------------------------------------------------------------

    /** 30 digits for one person's keys (encryption and signing): SHA-512 iterated 5200 times, 6 groups of 5 digits */
    async function codeHalf(person) {
        const a = unb64(person.public_key), b = unb64(person.signing_key || '');
        const key = new Uint8Array(a.length + 1 + b.length);
        key.set(a); key.set(b, a.length + 1);
        let data = new Uint8Array([0, 0, ...key]);
        for (let i = 0; i < 5200; i++) {
            const joined = new Uint8Array(data.length + key.length);
            joined.set(data); joined.set(key, data.length);
            data = new Uint8Array(await crypto.subtle.digest('SHA-512', joined));
        }
        const groups = [];
        for (let i = 0; i < 6; i++) {
            const chunk = data.subarray(i * 5, i * 5 + 5);
            const value = chunk.reduce((acc, byte) => acc * 256 + byte, 0) % 100000;
            groups.push(String(value).padStart(5, '0'));
        }
        return groups;
    }

    /** The safety code two people compare: the same 12 groups of 5 digits on both screens */
    async function safetyCode(personA, personB) {
        const [a, b] = await Promise.all([codeHalf(personA), codeHalf(personB)]);
        const [first, second] = a.join('') <= b.join('') ? [a, b] : [b, a];
        return [...first, ...second];
    }

    async function contactsKey() {
        const key = await window.BoxedNames.accountNameKey();
        if (!key) throw Object.assign(new Error('Unlock Boxed to share.'), { needsKey: true });
        return key;
    }

    // The remembered keys carry a counter, and this browser remembers the highest it has seen, so a server can't hand
    // back an empty or older list to make everyone first-seen again
    // Kept under the account's own signing key, which this browser works out itself. The account's number is only the
    // server's word: another one would point at an empty place, as if nothing had ever been remembered.
    async function contactsSlots() {
        const me = await myKeys();
        const print = b64(await crypto.subtle.digest('SHA-256', encoder.encode(`boxed-contacts-slot-v1|${me.signing_key}`)));
        return [`boxedContactsVersion-${print}`, `boxedContactsVersion-${me.id}`]; // the second is where it was kept before
    }

    const addressOf = (email) => String(email || '').trim().toLowerCase();

    /**
     * The address a person's key is remembered at, besides their id. No account's address has anything but printable
     * ASCII, so one that does (an invisible character, a lookalike letter) is refused.
     */
    function addressFor(person) {
        const address = addressOf(person.email);
        if (!/^[\x20-\x7e]+$/.test(address)) throw untrusted('an email address no account can have');
        return address;
    }

    /**
     * Fills in __emails, the keys remembered at each address, from people remembered before it was kept. Someone not
     * verified who is also remembered as a share's owner is left out, for good: that address may be a space's account's.
     */
    function withAddresses(list) {
        const kept = list.__emails || {};
        const emails = Object.assign(Object.create(null), kept);
        const owners = new Set(Object.values(list.__shares || {}).map((s) => `${s.owner}:${s.ownerFp}`));
        for (const [id, entry] of Object.entries(list)) {
            const address = id.startsWith('__') ? '' : addressOf(entry.email);
            if (!address || Object.hasOwn(kept, address)) continue;
            if (!entry.verified && owners.has(`${id}:${entry.fp}`)) { entry.email = ''; continue; }
            const keys = emails[address] || {};
            emails[address] = { ...keys, [entry.fp]: !!(entry.verified || keys[entry.fp]) };
        }
        list.__emails = emails;
        return list;
    }

    async function loadContacts() {
        if (contactsCache) return contactsCache;
        const stored = await fetchContacts();
        if (contactsCache) return contactsCache; // loaded meanwhile, and maybe changed since
        contactsStored = { sealed: stored.sealed, base: JSON.stringify(stored.list) };
        contactsCache = stored.list;
        // Kept with a plain count by earlier versions: saved again once with a time, which puts right a list an app
        // refuses because an open tab had put back one older than the app has seen
        if (stored.sealed && !((stored.list.__v || 0) >= CLOCK_VERSIONS)) saveContacts().catch((e) => console.warn('Could not save the remembered keys:', e && e.message));
        return contactsCache;
    }

    /** The synced list as it is now, checked: { sealed, list }. Throws untrusted if it's older than one seen here */
    async function fetchContacts() {
        const { sealed_list: sealed } = await api('contacts');
        // Outside the try: if asking for the account's keys fails, this stops, instead of counting as nothing remembered
        let slots = [];
        try { slots = await contactsSlots(); } catch (e) { if (!e.noSigning) throw e; }
        let seen = 0;
        try { seen = Math.max(0, ...slots.map((slot) => Number(localStorage.getItem(slot)) || 0)); } catch (e) { /* no storage */ }
        if (!sealed) {
            if (seen > 0) throw untrusted('the remembered keys are missing');
            return { sealed: '', list: withAddresses({}) };
        }
        const stored = unb64(sealed.slice(3));
        const plain = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: stored.subarray(0, IV_BYTES), additionalData: encoder.encode('boxed-contacts-v1') },
            await contactsKey(), stored.subarray(IV_BYTES));
        const loaded = JSON.parse(new TextDecoder().decode(plain)) || {};
        if ((loaded.__v || 0) < seen) throw untrusted('the remembered keys are older than ones already seen');
        return { sealed, list: withAddresses(loaded) };
    }

    // The list's version is the time it was saved, in seconds: always later than any count kept before
    const CLOCK_VERSIONS = 1700000000;
    const isMap = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
    const sameValue = (a, b) => (isMap(a) && isMap(b)
        ? Object.keys(a).length === Object.keys(b).length && Object.keys(a).every((k) => Object.hasOwn(b, k) && sameValue(a[k], b[k]))
        : JSON.stringify(a) === JSON.stringify(b));

    /** What this tab changed since base, on top of what's stored now. both(mine, theirs) settles what both changed */
    function joinMaps(base, mine, theirs, both) {
        const out = Object.create(null);
        for (const key of new Set([...Object.keys(theirs || {}), ...Object.keys(mine || {})])) {
            const [b, m, t] = [base, mine, theirs].map((from) => (from && Object.hasOwn(from, key) ? from[key] : undefined));
            const value = sameValue(m, b) ? t : sameValue(t, b) || t === undefined ? m : m === undefined ? undefined : both(m, t);
            if (value !== undefined) out[key] = value;
        }
        return out;
    }

    /** Two copies of the remembered keys, both changed since base. What only moves forward keeps the later of the two */
    function joinContacts(base, mine, theirs) {
        const people = (list) => Object.fromEntries(Object.entries(list || {}).filter(([key]) => !key.startsWith('__')));
        const out = { ...theirs, ...mine };
        for (const key of Object.keys(out)) if (!key.startsWith('__')) delete out[key];
        // A key someone verified isn't put back to one nobody did
        Object.assign(out, joinMaps(people(base), people(mine), people(theirs), (m, t) => (t.verified && !m.verified ? t : m)));
        out.__emails = joinMaps(base.__emails, mine.__emails, theirs.__emails, (m, t) => {
            const keys = { ...t, ...m };
            for (const fp of Object.keys(keys)) keys[fp] = !!((t && t[fp]) || (m && m[fp]));
            return keys;
        });
        out.__shares = joinMaps(base.__shares, mine.__shares, theirs.__shares, (m, t) => {
            if (m.owner && t.owner && (m.owner !== t.owner || m.ownerFp !== t.ownerFp)) throw untrusted("this share's owner changed");
            return { ...t, ...m, owner: m.owner || t.owner || null, ownerFp: m.ownerFp || t.ownerFp || null,
                     ...Object.fromEntries(FORWARD.map((k) => [k, Math.max(m[k] || 0, t[k] || 0)])) };
        });
        out.__links = joinMaps(base.__links, mine.__links, theirs.__links, (m, t) => ((m.g || 0) !== (t.g || 0) ? ((m.g || 0) > (t.g || 0) ? m : t) : m.r === 1 ? m : t));
        out.__spaces = joinMaps(base.__spaces, mine.__spaces, theirs.__spaces, (m, t) => Math.max(Number(m) || 0, Number(t) || 0));
        out.__v = Math.max(mine.__v || 0, theirs.__v || 0);
        return out;
    }

    // One save at a time in this tab
    let contactsSaving = Promise.resolve();
    function saveContacts() {
        const next = contactsSaving.then(saveContactsNow);
        contactsSaving = next.catch(() => {});
        return next;
    }

    /**
     * Saves this tab's changes into the list as it is on the server now: an app or another tab may have saved since this
     * one loaded it, and putting an older list back would make them refuse it.
     */
    async function saveContactsNow() {
        // Without encrypted names there's no key to keep the list with: remember for this visit only
        const key = await window.BoxedNames.accountNameKey();
        if (!key) return;
        for (let tries = 0; ; tries++) {
            const now = await fetchContacts();
            contactsCache = contactsCache || withAddresses({});
            if (!contactsStored || now.sealed !== contactsStored.sealed) {
                const joined = joinContacts(contactsStored ? JSON.parse(contactsStored.base) : {}, contactsCache, now.list);
                // The same object: whoever is using the list goes on with what it says now
                for (const k of Object.keys(contactsCache)) delete contactsCache[k];
                Object.assign(contactsCache, joined);
                contactsStored = { sealed: now.sealed, base: JSON.stringify(now.list) };
            }
            contactsCache.__v = Math.max((contactsCache.__v || 0) + 1, Math.floor(Date.now() / 1000));
            const plain = JSON.stringify(contactsCache);
            const sealed = await sealContacts(key, plain);
            // The server saves it only over the very list it was made from
            const saved = await api('save_contacts', { sealed_list: sealed, instead_of: await sha256Hex(now.sealed) });
            if (saved.changed) {
                if (tries >= 4) throw new Error('Something else kept changing your remembered keys. Please try again.');
                continue;
            }
            contactsStored = { sealed, base: plain };
            try { localStorage.setItem((await contactsSlots())[0], String(JSON.parse(plain).__v)); } catch (e) { /* no storage */ }
            return;
        }
    }

    async function sha256Hex(text) {
        return [...new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)))].map((n) => n.toString(16).padStart(2, '0')).join('');
    }

    async function sealContacts(key, plain) {
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const cipher = new Uint8Array(await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: encoder.encode('boxed-contacts-v1') },
            key, encoder.encode(plain)));
        const out = new Uint8Array(IV_BYTES + cipher.length);
        out.set(iv); out.set(cipher, IV_BYTES);
        return `c1.${b64(out)}`;
    }

    /**
     * Checks a person's public key against the one remembered for them, by their id and by their address (the server says
     * which id an address has). A first sight of either is remembered as not verified. A share's owner is checked by id
     * alone: a space's share shows its account's address with the space's keys.
     * Returns { known, verified }. Throws KeyChanged if it differs: sharing stops until codes are compared again.
     */
    async function checkKey(person) {
        const contacts = await loadContacts();
        const fp = await fingerprint(person);
        if (!fp) throw new Error(`${person.email || 'This person'} needs to open Boxed in an up-to-date browser before you can share with them.`);
        const known = contacts[person.id || person.user_id];
        const address = person[SHARE_OWNER] ? null : addressFor(person);
        const there = (address && contacts.__emails[address]) || {};
        // Another key is remembered at this address: only a verified key passes one that's verified
        const swapped = !there[fp] && Object.keys(there).some((other) => there[other] || !(fp in there));
        if (swapped || (known && known.fp !== fp)) {
            throw Object.assign(new Error(`${person.email}'s security key has changed. Compare safety codes with them before sharing again.`), { keyChanged: true, person });
        }
        const firstThere = !!address && !(fp in there);
        if (firstThere) contacts.__emails[address] = { [fp]: false };
        if (!known) contacts[person.id || person.user_id] = { email: address ? person.email : '', fp, verified: false };
        if (!known || firstThere) await saveContacts();
        return { known: !!known, verified: !!(known && known.verified) };
    }

    /** After comparing codes in person or by phone: remembers this key as verified (and accepts a changed key) */
    async function markVerified(person) {
        const contacts = await loadContacts();
        const address = addressFor(person);
        const fp = await fingerprint(person);
        contacts[person.id || person.user_id] = { email: person.email, fp, verified: true };
        // A share's owner may be a space, whose address is its account's: the account's own key stays remembered beside it
        contacts.__emails[address] = { ...(person[SHARE_OWNER] ? contacts.__emails[address] : null), [fp]: true };
        await saveContacts();
    }

    async function verifiedState(person) {
        const contacts = await loadContacts();
        const known = contacts[person.id || person.user_id];
        if (!known) return 'unknown';
        if (known.fp !== await fingerprint(person)) return 'changed';
        return known.verified ? 'verified' : 'unverified';
    }

    // ---- Inviting -------------------------------------------------------------------------------------------------

    async function invite(shareId, email, role = 'viewer', rootName = '', batch = null) {
        return inviteUser(shareId, await findPerson(email), role, rootName, batch);
    }

    /** The account at this exact address, its keys checked against the ones known here */
    async function findPerson(email) {
        const { user } = await api('lookup', { email });
        if (!Number.isInteger(user.id) || addressOf(user.email) !== addressOf(email)) throw untrusted("the account found isn't the one at the address typed");
        await checkKey(user);
        return user;
    }

    const TOGETHER = 100;
    /**
     * Shares several files with the same people: a share for each file, marked as one batch, so everyone sees one row and
     * gets one notice. Each person is looked up once. files: [id], people: [{email, role}]. One that is shared already
     * gets the new people too and stays a row of its own. Returns {batch, done: [file ids], failed: [{id, message}]}.
     */
    async function shareTogether(files, people, onProgress) {
        if (files.length > TOGETHER) throw new Error(`You can share up to ${TOGETHER} files at once.`);
        const found = [];
        for (const p of people) found.push({ user: await findPerson(p.email), role: p.role || 'viewer' });
        const batch = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
        const out = { batch, done: [], failed: [] };
        for (const [i, id] of files.entries()) {
            if (onProgress) onProgress({ done: i, total: files.length });
            try {
                const share = await shareItem('file', id, null, 'share', batch);
                for (const { user, role } of found) {
                    try { await inviteUser(share.id, user, role, '', batch); } catch (e) { if (!(e.status === 409 && /already have access/.test(e.message))) throw e; }
                }
                out.done.push(Number(id));
            } catch (e) {
                // Locked part way: the rest would all ask for the key
                if (e.needsKey) throw e;
                out.failed.push({ id: Number(id), message: e.message });
            }
        }
        if (onProgress) onProgress({ done: files.length, total: files.length });
        return out;
    }

    async function inviteUser(shareId, user, role = 'viewer', rootName = '', batch = null) {
        await mine(true);
        const share = findShare(shareId);
        if (!share) throw new Error('Please refresh the page and try again.');
        const person = { ...user, user_id: user.id };
        // The owner signs a new member list naming them in this role, with their keys' fingerprint
        const fp = await fingerprint(person);
        const memberList = await signList(share, (m) => [...m.filter((e) => e[0] !== user.id), [user.id, role, fp]]);
        const listVersion = JSON.parse(memberList).v;
        if (role === 'uploader') {
            // Uploaders get no share key: only the folder's name sealed to them, and the share's signed public key
            await ensureKeyPair(share.id);
            await api('invite', { share: share.id, user_id: user.id, role, wrapped_key: null, member_list: memberList,
                root_name: await window.BoxedNames.sealForRecipient(user.public_key, rootName || 'Shared folder') });
        } else {
            const { raw, commit } = await keysFor(share.id, share.key_version);
            await api('invite', { share: share.id, user_id: user.id, role, member_list: memberList, ...(batch ? { batch } : {}),
                wrapped_key: await makeLetter(share, share.key_version, person, role, raw, commit, listVersion) });
        }
        await noteSigned(share, memberList);
        peopleCache.delete(share.id);
        await mine(true);
        return user;
    }

    /**
     * Before the owner's browser signs a member list that takes someone off, lowers their role or names nobody: it
     * vouches for the files that share's members added and the owner hasn't opened yet (js/keys.js), while the list
     * the owner signed still names them. A member's proof only ever counts against the list as it is now, so after
     * the change those files would ask. Never holds the change up: if it fails, or takes too long (the check is then
     * told to stop), they just ask.
     */
    const VOUCH_WAIT_MS = 20000;
    async function vouchBeforeChange(share) {
        try {
            // One of this account's own shares (by id: the caller's copy may be from an earlier fetch of the list)
            if (!share || !mineCache || !mineCache.owned.some((s) => s.id === Number(share.id))) return;
            const keys = window.BoxedKeys;
            if (!keys || typeof keys.confirmShareGrants !== 'function') return;
            const until = { stop: false };
            let timer = null;
            const waited = new Promise((resolve) => { timer = setTimeout(resolve, VOUCH_WAIT_MS); });
            await Promise.race([Promise.resolve().then(() => keys.confirmShareGrants(share.id, until)).catch(() => {}), waited]);
            until.stop = true;
            clearTimeout(timer);
        } catch (e) {
            console.warn('Could not confirm files before the change:', e && e.message);
        }
    }

    /**
     * The same, once, for a caller about to make several changes to one share (removing a few people): it then
     * passes { vouched: true } to each, so the wait is for the whole action, not for each person.
     */
    async function vouchShare(shareId) {
        try {
            await mine(true);
            await vouchBeforeChange(findShare(shareId));
        } catch (e) { /* the files just ask later */ }
    }

    /**
     * The owner stops sharing with everyone: a new signed list naming nobody, which also disconnects the share's
     * computers and folder tokens and turns off its invite links. Then the full unshare (js/share-unshare.js) moves
     * every name back to the owner's own key and the share is deleted. onProgress(left) while it does; wait: false
     * returns once sharing has stopped and lets the rest finish in the background (BoxedShares.unsharing).
     * Returns BoxedUnshare.finish's answer ({ done, recovered, unchecked }), or { done: false } with wait: false.
     */
    async function stopSharing(shareId, { onProgress, wait = true, reason = 'stop' } = {}) {
        await mine(true);
        const share = findShare(shareId);
        if (!share || !mineCache.owned.includes(share)) throw new Error('Please refresh the page and try again.');
        if (share.state !== 'stopping') {
            await vouchBeforeChange(share);
            const emptyList = await signList(share, () => []);
            await api('stop', { share: share.id, member_list: emptyList, reason });
            await noteSigned(share, emptyList);
            peopleCache.delete(share.id);
            await mine(true);
        }
        const running = runUnshare(share.id, onProgress);
        if (!wait) { running.catch(() => {}); return { done: false, recovered: 0, unchecked: 0 }; }
        // Sharing has stopped by now whatever happens next; the rest is finished on a later visit
        return running.catch((error) => { error.stopped = true; throw error; });
    }

    // The unshares running in this tab, by share id (one each)
    const unshareRuns = new Map();
    function runUnshare(shareId, onProgress) {
        const id = Number(shareId);
        if (!window.BoxedUnshare) return Promise.resolve({ done: false, recovered: 0, unchecked: 0 });
        if (!unshareRuns.has(id)) {
            const run = window.BoxedUnshare.finish(id, { onProgress })
                .catch((error) => { console.warn('Could not finish stopping a share:', error && error.message); throw error; })
                .finally(() => unshareRuns.delete(id));
            unshareRuns.set(id, run);
        }
        return unshareRuns.get(id);
    }

    // Sharing dialogs open in this tab: their shares are never unshared automatically while open
    const openDialogs = new Set();
    function dialogOpened(shareId) { openDialogs.add(Number(shareId)); }

    /** A share with nobody in it, nothing syncing it and no way in: what opening the dialog alone leaves behind */
    function emptyPlainShare(share) {
        return !!share && share.state !== 'stopping' && share.kind === 'share' && !share.drive && !share.member_count && !share.token_count;
    }

    /**
     * The sharing dialog closed. If opening it made the share (createdNow) and nobody was invited, the share was only
     * made to show the dialog: it is undone at once. Never a Team Folder, a Shared Drive or a share already there.
     */
    async function dialogClosed(shareId, { createdNow = false } = {}) {
        const id = Number(shareId);
        openDialogs.delete(id);
        if (!createdNow) return;
        try {
            await mine(true);
            const share = mineCache.owned.find((s) => s.id === id);
            if (emptyPlainShare(share)) await stopSharing(id, { reason: 'dialog' });
        } catch (error) { console.warn('Could not undo the empty share:', error && error.message); }
    }

    /**
     * The owner changes someone's role: a new signed list, and a new key letter for Viewer or Editor (a letter names
     * the role). Becoming an Uploader takes the share key away, so the caller changes the key afterwards (returns true).
     */
    async function changeRole(shareId, userId, role, rootName = '') {
        await mine(true);
        const share = findShare(shareId);
        if (!share || !(mineCache.owned.includes(share) || (share.kind === 'team' && share.role === 'admin'))) throw new Error('Please refresh the page and try again.');
        const people = await peopleOf(share.id, true);
        const found = people.members.find((m) => m.user_id === Number(userId));
        if (!found) throw new Error('Please refresh the page and try again.');
        const person = { ...found, id: found.user_id };
        const fp = await fingerprint(person);
        // The signed list says which keys are theirs. Any others need safety codes compared first, and aren't
        // remembered here: checkKey alone would take whatever keys the server gives for someone not seen before
        const entry = (await verifiedList(share)).m.find((e) => e[0] === person.id);
        if (!entry) throw new Error('Please refresh the page and try again.');
        if (fp && entry[2] !== fp && (await verifiedState(person)) !== 'verified') {
            throw Object.assign(new Error(`${person.email}'s security key isn't the one on the signed member list. Compare safety codes with them before changing their role.`), { keyChanged: true, person });
        }
        await checkKey(person);
        // What they added counts only while the list gives them the role they added it in
        await vouchBeforeChange(share);
        if (role === 'uploader') {
            await ensureKeyPair(share.id);
            // Their own signed uploads move under the share key while they're still listed as able to sign them
            await prepare(share.id).catch((e) => console.warn('Could not finish preparing the share:', e.message));
        }
        const memberList = await signList(share, (m) => m.map((e) => (e[0] === person.id ? [e[0], role, fp] : e)));
        const listVersion = JSON.parse(memberList).v;
        const body = { share: share.id, user_id: person.id, role, member_list: memberList };
        if (role === 'uploader') {
            body.wrapped_key = null;
            body.root_name = await window.BoxedNames.sealForRecipient(person.public_key, rootName || 'Shared folder');
        } else {
            const { raw, commit } = await keysFor(share.id, share.key_version);
            body.wrapped_key = await makeLetter(share, share.key_version, person, role, raw, commit, listVersion);
        }
        await api('change_role', body);
        await noteSigned(share, memberList);
        peopleCache.delete(share.id);
        await mine(true);
        return role === 'uploader';
    }

    /** The owner removes someone: a new signed list without them, then a new share key (unless they were an Uploader) */
    async function removeMember(shareId, userId, { vouched = false } = {}) {
        await mine(true);
        const share = findShare(shareId);
        if (!share) throw new Error('Please refresh the page and try again.');
        // What they added is vouched for while the owner's list still names them (vouched: the caller already did)
        if (!vouched) await vouchBeforeChange(share);
        // An Uploader's signed uploads move under the share key first, while their signature can still be checked
        await prepare(share.id).catch((e) => console.warn('Could not finish preparing the share:', e.message));
        const memberList = await signList(share, (m) => m.filter((e) => e[0] !== Number(userId)));
        await api('remove', { share: share.id, user_id: Number(userId), member_list: memberList });
        await noteSigned(share, memberList);
        peopleCache.delete(share.id);
        await mine(true);
    }

    // ---- Changing the share key -----------------------------------------------------------------------------------

    /** Finishes a key change under way, even if that key has to change again right after */
    async function finishKeyChange(share, onProgress) {
        await prepare(share.id, onProgress, { finishing: true });
    }

    /**
     * After someone leaves or is removed: makes a new share key, wraps it for the owner and everyone still in the share
     * (each key checked against the one remembered for them), switches the share to it, then moves every name and
     * file key over (prepare). The person who left never gets the new key, so nothing added or renamed from now on
     * is readable with what they kept.
     */
    async function rotate(shareId, onProgress) {
        const priv = await privateKeyOrAsk();
        if (!priv) throw Object.assign(new Error('Unlock Boxed to finish.'), { needsKey: true });
        for (let attempt = 0; attempt < 3; attempt++) {
            await mine(true);
            const share = findShare(shareId);
            const isOwner = !!(share && mineCache.owned.includes(share));
            if (!share || !(isOwner || share.role === 'editor' || share.role === 'admin')) throw new Error('Please refresh the page and try again.');
            // A previous change still being finished goes first
            if (share.prev_key_version !== null && share.prev_key_version !== undefined) await finishKeyChange(share, onProgress);
            peopleCache.delete(share.id);
            const people = await peopleOf(share.id, true);
            // Only people on the owner's signed list get the new key, and only with the keys that list names.
            // The server can leave people out (that only takes access away); it can't add anyone.
            const list = await verifiedList(share);
            if (!isOwner) {
                const mine0 = await keysFor(share.id, share.key_version);
                if (mine0.listVersion !== null && list.v < mine0.listVersion) throw untrusted('the member list is older than the one the current key was made with');
            }
            let listed = new Map(list.m.map((e) => [e[0], e]));
            // The owner first takes people who left or declined off the list, so they can't be put back for this key
            const here = new Map(people.members.map((m) => [m.user_id, m.role]));
            if (isOwner && list.m.some((e) => here.get(e[0]) !== e[1])) {
                // The keys in use first, while whoever made them is still on the list
                await keysFor(share.id, share.key_version);
                if (share.prev_key_version !== null && share.prev_key_version !== undefined) await keysFor(share.id, share.prev_key_version);
                // And what they added, while this account's list still names them
                await vouchBeforeChange(share);
                const pruned = await signList(share, (m) => m.filter((e) => here.get(e[0]) === e[1]));
                await api('prune_list', { share: share.id, member_list: pruned });
                await noteSigned(share, pruned);
                await mine(true);
                continue;
            }
            const raw = crypto.getRandomValues(new Uint8Array(32));
            const next = share.key_version + 1;
            let commit;
            try {
                const derived = await derive(raw);
                commit = derived.commit;
                const keyPair = await makeKeyPair(derived, share, share.key_version + 1, list.v);
                const members = [];
                for (const m of people.members) {
                    if (m.role === 'uploader') continue; // Uploaders hold no share key
                    const entry = listed.get(m.user_id);
                    // Joined by an invite link and not confirmed yet, or never will be (their proof is wrong): they go
                    // without the new key until confirmJoiners puts them on the list, and don't hold up the change
                    if (!entry && m.joined_link_id && m.status === 'accepted') continue;
                    if (!entry || entry[1] !== m.role || entry[2] !== (await fingerprint(m))) throw untrusted("someone in this share isn't on the owner's signed list");
                    members.push({ user_id: m.user_id, k: await makeLetter(share, share.key_version + 1, m, m.role, raw, derived.commit, list.v) });
                }
                let ownerWrapped;
                if (isOwner) {
                    ownerWrapped = await sealOwnCopy(share, share.key_version + 1, raw);
                } else {
                    const owner = await ownerOf(share); // the share's pinned owner, not whoever the server names
                    ownerWrapped = await makeLetter(share, share.key_version + 1, { ...owner, user_id: owner.id }, 'owner', raw, derived.commit, list.v);
                }
                const fresh = findShare(share.id);
                if (!fresh || fresh.key_version !== share.key_version) continue;
                const answer = await api('rotate', { share: share.id, from_version: fresh.key_version, owner_wrapped_key: ownerWrapped, members, key_pair: keyPair });
                if (answer.stopping) return false; // sharing is being stopped: nobody else has any key
            } catch (error) {
                if (error.status === 409 && attempt < 2) continue; // someone joined or the key moved meanwhile
                throw error;
            } finally {
                raw.fill(0);
            }
            // The server's yes isn't enough: the old key is refused from here on, and the key now in the share must be this one
            await rememberShare(share.id, { kv: next });
            await mine(true);
            const changed = findShare(share.id);
            if (!changed || changed.key_version !== next || (await keysFor(share.id, next)).commit !== commit) throw untrusted("the share key didn't change");
            await prepare(share.id, onProgress);
            return true;
        }
        throw new Error('The share kept changing. Please try again.');
    }

    // ---- Keeping shares up to date --------------------------------------------------------------------------------

    let catchUpTimer = null;
    let catchingUp = false;

    /** The owner signs the current member list (without anyone who has since left), ending the chain of Admin lists */
    async function endorseList(share) {
        const list = await verifiedList(share);
        const people = await peopleOf(share.id, true);
        const here = new Map(people.members.map((m) => [m.user_id, m.role]));
        // If that takes anyone off, what they added is vouched for first, while the list still names them
        if (list.m.some((e) => here.get(e[0]) !== e[1])) await vouchBeforeChange(share);
        const signed = await signList(share, (m) => m.filter((e) => here.get(e[0]) === e[1]));
        await api('prune_list', { share: share.id, member_list: signed });
        await noteSigned(share, signed);
        await mine(true);
    }

    /**
     * Files a request link, Accept or Save to put into one of this account's shared folders wait, out of members'
     * sight, until this browser has checked each key (BoxedKeys.grantConfirmed) and shared it with its name under the
     * share key; the server then lets members see it. This is the normal bring-up-to-date run; it waits while the share's
     * key is changing (the change's own run uses the new key). Returns { adopted, held }.
     */
    async function adoptWaiting(shareId) {
        await mine(true);
        const share = mineCache.owned.find((s) => s.id === Number(shareId));
        if (!share || share.state === 'stopping') return { adopted: 0, held: [], busy: true };
        if (share.rotate_needed || await keyDue(share) || (share.prev_key_version !== null && share.prev_key_version !== undefined)) return { adopted: 0, held: [], busy: true };
        const result = await prepare(share.id);
        if (result.held && result.held.length) heldNotice(share.id, result.held, share.name || null);
        return { adopted: result.done, held: result.held };
    }

    const AUTO_UNSHARE_HOURS = 24;

    // What waits for the owner's OK in each of this account's shares, as this browser last found it. My Files marks these.
    const heldIn = new Map();
    function noteHeld(shareId, list) {
        const ids = new Set(list.map((h) => `${h.folder ? 'd' : 'f'}${Number(h.id)}`));
        const was = heldIn.get(Number(shareId));
        heldIn.set(Number(shareId), ids);
        if ((was ? was.size : 0) === ids.size && [...ids].every((i) => was && was.has(i))) return;
        if (typeof document !== 'undefined' && document.dispatchEvent && typeof CustomEvent === 'function') document.dispatchEvent(new CustomEvent('bx-share-held'));
    }
    /** The share an item ('f12', 'd5') waits in, or null */
    const waitingIn = (item) => { for (const [id, ids] of heldIn) if (ids.has(item)) return id; return null; };

    // Shares this visit has already told about files waiting to be checked
    const toldHeld = new Set();
    /**
     * Files in one of this account's shared folders that are waiting for the owner to check them (prepare's held):
     * one notice per share per visit. Clicking it lists them by name (js/place-review.js); what the owner says yes to is
     * shared at once.
     */
    function heldNotice(shareId, held, name) {
        const id = Number(shareId);
        if (!Array.isArray(held) || !held.length || toldHeld.has(id)) return;
        toldHeld.add(id);
        const n = held.length;
        const what = held.every((h) => h.folder) ? 'folder' : held.some((h) => h.folder) ? 'item' : 'file';
        const where = name ? ` in ${name}` : ' in a shared folder';
        const message = `${n} ${what}${n === 1 ? '' : 's'}${where} ${n === 1 ? 'is' : 'are'} waiting for you to check ${n === 1 ? 'it' : 'them'} before people you share with can see ${n === 1 ? 'it' : 'them'}.`;
        const check = () => reviewHeld(id).catch((e) => window.showNotification && window.showNotification(e.message || 'Something went wrong. Please try again.', 'error'));
        if (window.BoxedCornerCard) {
            window.BoxedCornerCard.show({
                icon: 'fa-user-check', title: 'Waiting for your OK', text: message, seconds: 60,
                actions: [{ id: 'later', label: 'Not now' }, { id: 'check', label: 'Check now', primary: true }],
            }).then((answer) => { if (answer.action === 'check') check(); });
            return;
        }
        if (!window.showNotification) return;
        const toast = window.showNotification(message, 'info');
        if (toast && typeof toast.addEventListener === 'function' && window.BoxedPlaceReview) {
            toast.style.cursor = 'pointer';
            toast.addEventListener('click', check);
        }
    }
    async function reviewHeld(shareId) {
        const answer = await window.BoxedPlaceReview.ensure({ share: Number(shareId) }, { again: true });
        if (answer.asked) await prepare(shareId);
        return answer;
    }
    let toldResuming = false;

    /** The owner's browser fixes anything new in its shares: uploads, new folders, renames and moves */
    async function catchUp() {
        if (catchingUp || !privateKey() || !window.BoxedNames.active()) return;
        catchingUp = true;
        // Folder download links set to add automatically (js/folder-links.js); never holds up the shares
        if (window.BoxedFolderLinks && typeof window.BoxedFolderLinks.autoAdd === 'function') window.BoxedFolderLinks.autoAdd().catch(() => {});
        try {
            let all = await mine(true);
            // Shares being stopped are finished; plain shares nobody has been in for a day (stopped before full
            // unshare existed, or made by opening the sharing dialog) are unshared. Each tab only sees its own space's.
            let unshared = false;
            for (const share of all.owned) {
                if (share.state === 'stopping') {
                    if (!toldResuming) { toldResuming = true; if (window.showNotification) window.showNotification('Finishing stopping a share…', 'info'); }
                    await runUnshare(share.id).catch(() => {});
                    unshared = true;
                } else if (emptyPlainShare(share) && !openDialogs.has(share.id) && Number(share.quiet_hours) >= AUTO_UNSHARE_HOURS) {
                    await stopSharing(share.id, { reason: 'auto' }).catch((e) => console.warn('Could not unshare an empty share:', e && e.message));
                    unshared = true;
                }
            }
            if (unshared) all = await mine(true);
            const owned = all.owned.filter((s) => s.state !== 'stopping');
            // Shares placed in this space are kept up from the default space, where the account's own keys are
            const joined = all.joined.filter((s) => !s.placed);
            if (!window.BoxedKeys.currentSpace || !window.BoxedKeys.currentSpace()) await refreshPlacements(joined);
            // Editors and Admins finish key changes too, so nothing waits for the owner to come back
            const keeping = joined.filter((s) => s.status === 'accepted' && (s.role === 'editor' || s.role === 'admin'));
            // Admins' changes, signed again by the owner while here, so the history browsers check stays short
            for (const share of owned) {
                if (!Array.isArray(share.member_list_chain) || share.member_list_chain.length < 2) continue;
                try { await endorseList(share); } catch (e) { console.warn("Could not sign the Admins' member list:", e.message); }
            }
            // People who joined by an invite link go on the signed list first, so a key change can include them
            for (const share of [...owned, ...joined.filter((s) => s.status === 'accepted' && s.role === 'admin')]) {
                if (share.kind !== 'team') continue;
                try { await confirmJoiners(share); } catch (e) { console.warn('Could not confirm people who joined by a link:', e.message); }
            }
            for (const share of [...owned, ...keeping]) {
                const due = share.rotate_needed || await keyDue(share).catch(() => false);
                const changingKey = due || (share.prev_key_version !== null && share.prev_key_version !== undefined);
                const mineToRun = owned.includes(share);
                // A share only API tokens and computers use (token_count) needs new files' keys too
                if (mineToRun ? (!share.member_count && !share.token_count && !changingKey) : !changingKey) continue;
                // A plain share with nobody in it gets no new key: it is unshared instead (above, once it's a day old)
                if (mineToRun && emptyPlainShare(share)) continue;
                try {
                    if (share.member_count || share.token_count || !mineToRun) await ensureKeyPair(share.id).catch(() => {});
                    if (due) await rotate(share.id);
                    else {
                        const result = await prepare(share.id);
                        if (mineToRun && result && result.held && result.held.length) heldNotice(share.id, result.held, share.name || null);
                    }
                } catch (e) { console.warn('Could not update a share:', e.message); }
            }
        } catch (e) {
            console.warn('Could not check shares:', e.message);
        } finally {
            catchingUp = false;
            caughtUpAt = Date.now();
        }
    }

    /**
     * In the default space: a share's copy placed in a space is sealed to one key version. After the share key
     * changes, a fresh copy is made here (no question: a space with no valid pin is left for "Move to a space…").
     */
    async function refreshPlacements(joined) {
        if (!window.BoxedSharePlaces) return;
        let placements = [];
        try { placements = (await api('placements', null, '', true)).placements || []; } catch (e) { return; }
        for (const p of placements) {
            if (!p.stale) continue;
            const share = joined.find((s) => s.id === Number(p.share_id) && s.status === 'accepted');
            if (!share || share.role === 'uploader') continue;
            try {
                const { raw } = await keysFor(share.id, share.key_version);
                const copy = await window.BoxedSharePlaces.placeCopy(share.id, share.key_version, Number(p.space_id), raw);
                await window.BoxedSharePlaces.place(share.id, Number(p.space_id), copy, share.key_version);
            } catch (e) { console.warn('Could not update a share placed in a space:', e.message); }
        }
    }

    /**
     * Places a share you were given in one of your spaces (or, with spaceId 0, back in the default space). From the
     * default space only. opts: { password } or { pkcs8 } for the space's one-time check (BoxedSharePlaces.trustSpace).
     */
    async function placeShare(shareId, spaceId, opts = {}) {
        if (window.BoxedKeys.currentSpace && window.BoxedKeys.currentSpace()) throw new Error('Do this from your default space.');
        await mine(true);
        const share = findShare(shareId);
        if (!share || mineCache.owned.includes(share) || share.status !== 'accepted') throw new Error('Share not found.');
        if (!Number(spaceId)) {
            await window.BoxedSharePlaces.unplace(share.id);
            await window.BoxedSharePlaces.signDelegation(share.id, null, Number(mineCache.me)).catch((e) => console.warn('Could not end the space signing for you:', e.message));
            await mine(true);
            return;
        }
        if (share.role === 'uploader') throw new Error("An Uploader's share stays in your default space.");
        await window.BoxedSharePlaces.trustSpace(Number(spaceId), opts);
        const { raw } = await keysFor(share.id, share.key_version);
        const copy = await window.BoxedSharePlaces.placeCopy(share.id, share.key_version, Number(spaceId), raw);
        await window.BoxedSharePlaces.place(share.id, Number(spaceId), copy, share.key_version);
        // So the space can sign for the account here (added files, Admin changes); a browser that can't sign doesn't
        // stop the move, the space just can't sign yet
        await window.BoxedSharePlaces.signDelegation(share.id, Number(spaceId), Number(mineCache.me)).catch((e) => console.warn('Could not let the space sign for you:', e.message));
        await mine(true);
    }

    // An upload finishes a batch every few seconds: its files are looked at once a minute at most, not after each one
    const AFTER_UPLOAD = 60000;
    let caughtUpAt = 0;
    const uploadDelay = () => Math.max(1500, caughtUpAt + AFTER_UPLOAD - Date.now());

    function scheduleCatchUp(delay = 1500) {
        clearTimeout(catchUpTimer);
        catchUpTimer = setTimeout(catchUp, delay);
    }

    // Anything that adds, renames or moves an item may touch a share
    const CHANGING = /file_upload_handler\.php\?action=(rename_file|rename_folder|move_file|move_folder|restore_file|restore_version|delete_folder|restore_folder)|create_folder_handler\.php|direct_upload\.php\?action=complete|inbox\/manage_files\.php|inbox\/links\.php\?action=deliveries|upload\.php/;
    if (typeof window.fetch === 'function') {
        const before = window.fetch;
        window.fetch = async function (input, init) {
            const response = await before(input, init);
            try {
                const url = input instanceof Request ? input.url : String(input);
                // catchUp itself checks whether this account shares anything with anyone
                if (CHANGING.test(url) && response.ok && (!mineCache || mineCache.owned.some((s) => s.member_count > 0 || s.token_count > 0 || s.rotate_needed || s.prev_key_version !== null)
                    || mineCache.joined.some((s) => s.rotate_needed || s.prev_key_version !== null))) scheduleCatchUp(/direct_upload\.php/.test(url) ? uploadDelay() : 1500);
            } catch (e) { /* never in the way */ }
            return response;
        };
    }

    // Once per unlock, the owner's browser also checks its shares for anything added from another device or an app
    let checkedThisUnlock = false;
    setInterval(() => {
        // Publishes this account's signing key once per unlock, so others can share with it
        if (privateKey() && !myKeysPromise && window.BoxedKeys.getIdentity()) myKeys().catch((e) => console.warn('Could not publish the signing key:', e.message));
        if (checkedThisUnlock || !privateKey() || !window.BoxedNames || !window.BoxedNames.active()) return;
        checkedThisUnlock = true;
        scheduleCatchUp(500);
    }, 10000);

    /**
     * A share that no longer exists (fully unshared): its keys, caches and remembered versions go. Share ids are never
     * reused, so nothing else could be mistaken for it.
     */
    async function forgetShare(shareId) {
        const id = Number(shareId);
        for (const cache of [keyCache, pairCache]) for (const k of [...cache.keys()]) if (k.startsWith(`${id}:`)) cache.delete(k);
        peopleCache.delete(id);
        listCache.delete(id);
        try {
            const me = await myKeys();
            const all = JSON.parse(localStorage.getItem(localMemorySlot(me)) || '{}');
            if (all[id]) { delete all[id]; localStorage.setItem(localMemorySlot(me), JSON.stringify(all)); }
        } catch (e) { /* no storage */ }
        try {
            const contacts = await loadContacts();
            if (contacts.__shares && contacts.__shares[id]) { delete contacts.__shares[id]; await saveContacts(); }
        } catch (e) { console.warn('Could not forget the share:', e && e.message); }
        await mine(true).catch(() => {});
    }

    function forget() {
        mineCache = null;
        contactsCache = null;
        contactsStored = null;
        keyCache.clear();
        pairCache.clear();
        peopleCache.clear();
        listCache.clear();
        myKeysPromise = null;
        checkedThisUnlock = false;
    }

    // ---- Changing things in someone else's share (Editor, Uploader) -----------------------------------------------

    /** The share's current key id and name key, for sealing names everyone in it can read */
    async function sealingFor(shareId) {
        // Fresh each time: the share's key may have changed since the page loaded
        await mine(true);
        const share = findShare(shareId);
        if (!share) throw new Error('This share is no longer available.');
        const version = share.key_version;
        const { nameKey } = await keysFor(share.id, version);
        return { share, version, keyId: `s${share.id}v${version}`, nameKey };
    }

    // ---- Invite links (the crypto is in js/team-invites.js) --------------------------------------------------------

    const inviteCtx = (share, version, role) => ({ share: Number(share.id), owner: Number(share.owner_id), root_type: share.root_type, root_id: Number(share.root_id), version: Number(version), role });
    const secretAad = (c) => msg('boxed-invite-secret-v1', c.share, c.owner, c.root_type, c.root_id, c.version, c.role);

    /**
     * The owner or an Admin makes an invite link to a Team Folder ({role: 'viewer'|'editor', days, uses}). Returns the
     * link, shown once: the server keeps only what can't open it. The maker keeps their own sealed copy of the secret
     * (no one else gets one: a copy for anyone else would be sealed to a public key, which a server could forge), so
     * their browser alone checks the proof of whoever joins.
     */
    async function makeInviteLink(shareId, { role, days = 7, uses = null }) {
        const I = window.BoxedTeamInvites;
        await mine(true);
        const share = findShare(shareId);
        const isOwner = !!(share && mineCache.owned.includes(share));
        if (!share || share.kind !== 'team' || !(isOwner || share.role === 'admin')) throw new Error('Please refresh the page and try again.');
        const version = share.key_version;
        const { raw } = await keysFor(share.id, version);
        const secret = I.newSecret();
        const ctx = inviteCtx(share, version, role);
        const secretBytes = encoder.encode(secret);
        const body = {
            share: share.id, token: (await I.derive(secret)).token, role, key_version: version, expires_days: days, max_uses: uses,
            sealed_key: await I.sealShareKey(secret, raw, ctx),
            secret_for_creator: await sealForMe('a1', secretAad(ctx), secretBytes),
        };
        await api('invite_link_create', body);
        return I.linkFor(location.origin, share.id, secret);
    }

    /**
     * Opens an invite link: checks the server's answer against the link itself (the sealed key only opens for the
     * folder, owner, key and role the link was made for). Returns what to show before joining, and join().
     */
    async function readInvite(shareId, secret) {
        const I = window.BoxedTeamInvites;
        const { token } = await I.derive(secret);
        const info = (await api('invite_link_info', { token })).invite;
        if (info.share !== Number(shareId)) throw new Error("This invite link doesn't match the folder it points to. Ask for a new one.");
        if (info.member) return { info, already: true };
        if (info.invited) return { info, invited: true };
        const target = { id: info.share, owner_id: info.owner_id, root_type: info.root_type, root_id: info.root_id };
        const ctx = inviteCtx(target, info.key_version, info.role);
        const raw = await I.openShareKey(secret, info.sealed_key, ctx);
        let name = null;
        try { name = (await window.BoxedNames.open((await derive(raw)).nameKey, info.root_name)).name || null; } catch (e) { /* shown without a name */ }
        return {
            info, name, already: false,
            async join() {
                const me = await myKeys();
                const fp = await fingerprint(me);
                const wrapped = await sealForMe('m1', memberAad(target, info.key_version, me.id), raw);
                const proof = await I.proof(secret, ctx, me.id, fp);
                await api('invite_link_join', { token, wrapped_key: wrapped, proof });
                raw.fill(0);
                await mine(true);
                return info.share;
            },
        };
    }

    /**
     * The owner or an Admin signs people who joined by a link onto the member list, once their proof checks out with
     * the link secret, in the link's role and with the keys they joined with. Anyone whose proof fails stays off it.
     */
    async function confirmJoiners(share) {
        const I = window.BoxedTeamInvites;
        if (!I || share.kind !== 'team') return;
        const isOwner = mineCache.owned.includes(share);
        if (!isOwner && share.role !== 'admin') return;
        const people = await peopleOf(share.id, true);
        const listed = new Set((await verifiedList(share)).m.map((e) => e[0]));
        const waiting = people.members.filter((m) => m.status === 'accepted' && m.joined_link_id && m.join_proof && !listed.has(m.user_id));
        if (!waiting.length) return;
        const links = (await api('invite_links', null, `&share=${share.id}`, true)).links;
        for (const m of waiting) {
            const link = links.find((l) => l.id === m.joined_link_id);
            if (!link || link.role !== m.role) continue;
            // Only a link of the key in use now: whoever was taken off left with an older one, so their old proof is
            // dead with it. And only while the link still lets people in, or did when they joined
            if (Number(link.key_version) !== Number(share.key_version) || await keyDue(share)) continue;
            const ctx = inviteCtx(share, link.key_version, link.role);
            let secret = null;
            // Only links this account made: their secret is sealed under its own account secret
            if (Number(link.created_by) !== (await myKeys()).id || !link.secret_for_creator) continue;
            try { secret = new TextDecoder().decode(await openForMe(secretAad(ctx), link.secret_for_creator)); } catch (e) { secret = null; }
            if (!secret) continue;
            const fp = await fingerprint(m);
            if (!fp || !(await I.checkProof(secret, ctx, m.user_id, fp, m.join_proof))) {
                console.warn(`Someone who joined ${share.id} by a link could not be confirmed; they stay off the member list`);
                continue;
            }
            const signed = await signList(share, (current) => [...current, [m.user_id, m.role, fp]]);
            // And a normal signed key letter, in place of the copy they sealed for themselves
            const { raw, commit } = await keysFor(share.id, share.key_version);
            const letter = await makeLetter(share, share.key_version, m, m.role, raw, commit, JSON.parse(signed).v);
            await api('confirm_joiner', { share: share.id, user_id: m.user_id, member_list: signed, wrapped_key: letter });
            await noteSigned(share, signed);
            await mine(true);
            share = findShare(share.id) || share;
        }
    }

    // ---- A member's upload, signed: an Editor or Admin signs the owner's copy of each file key they add ------------
    // The owner's browser checks the signature against their keys in the owner's own signed list, and that the list
    // gives them a role that adds files. The server can't sign as anyone, and a Viewer's signature doesn't count.
    async function memberUploadSig(shareId, version, fileId, ownerGrant) {
        return signMsg('boxed-share-member-upload-v1', Number(shareId), Number(version), Number(fileId), await sha(ownerGrant));
    }

    /**
     * A share this account owns, or null. Vouching for the account's own files goes only through its own shares: their
     * key opens with the account's own secret (or a letter a keeper on the account's own signed list left), and their
     * member list is signed by the account itself. A share the server says this account merely joined proves nothing.
     */
    async function ownShare(shareId) {
        const id = Number(shareId);
        const owned = () => (mineCache ? mineCache.owned.find((s) => s.id === id) : null) || null;
        if (!owned()) mineCache = trustedMine(await api('mine', null, '', true));
        return owned();
    }

    /** True only if this account owns the share (see ownShare) */
    async function isOwnShare(shareId) {
        try { return !!(await ownShare(shareId)); } catch (e) { return false; }
    }

    /** True only if uploaderId may add files to the account's own share: an Uploader, Editor or Admin on its list */
    async function checkUploadSigner(shareId, uploaderId) {
        try {
            const share = await ownShare(shareId);
            if (!share || !uploaderId) return false;
            await signerKey(share, uploaderId, ['uploader', ...KEEPERS]);
            return true;
        } catch (e) {
            return false;
        }
    }

    /** True only if signerId is an Editor or Admin in the owner's list and signed exactly this file's copy of the key */
    async function checkMemberUpload(shareId, version, fileId, ownerGrant, signerId, sig) {
        try {
            const share = await ownShare(shareId);
            if (!share || !signerId || Number(signerId) === Number(share.owner_id)) return false;
            const key = await signerKey(share, signerId, KEEPERS);
            return await verifyMsg(key, sig, 'boxed-share-member-upload-v1', Number(shareId), Number(version), Number(fileId), await sha(ownerGrant));
        } catch (e) {
            return false;
        }
    }

    /** A custom role's name, sealed with the share's current key like a folder name (Shares::saveRole checks it) */
    async function sealRoleName(shareId, name) {
        return sealIn(await sealingFor(shareId), 'folder', name);
    }

    function sealIn(sealing, kind, name, type) {
        return window.BoxedNames.seal(sealing.nameKey, sealing.keyId, kind === 'folder' ? 'd' : 'f', name, kind === 'folder' ? undefined : (type || undefined));
    }

    /**
     * Uploads files into a folder of a share you're an Editor or Uploader in. Each file is named with the share's key,
     * its key is wrapped to the owner (checked against the key you've seen for them before) and, once uploaded, under
     * the share key for everyone else.
     */
    async function uploadInto(shareId, folderId, files, onProgress) {
        if (!window.BoxedDirectUpload) throw new Error('Uploads are not available here.');
        await mine(true);
        const joined = findShare(shareId);
        if (joined && joined.role === 'uploader') return uploadAsUploader(joined, folderId, files, onProgress);
        const sealing = await sealingFor(shareId);
        // The share's own owner, pinned: a server naming someone else as owner would get every upload's key
        const owner = await ownerOf(findShare(sealing.share.id));
        const ownerPublicKey = await window.BoxedKeys.importPublicKeyFromBase64(owner.public_key);
        return window.BoxedDirectUpload.uploadToShare(files, folderId, {
            ownerPublicKey,
            sealName: (file) => sealIn(sealing, 'file', file.name, file.type || window.BoxedNames.typeForName(file.name)),
            afterUpload: async (fileId, fileKey, file, ownerGrant) => {
                const k = await wrapFileKey(sealing.share.id, sealing.version, fileId, fileKey);
                // Signed by this person, so the owner's browser knows an Editor or Admin sent this copy of the key
                // (A browser that can't sign sends none: the owner is then asked once, rather than the upload failing)
                const member_sig = ownerGrant ? await memberUploadSig(sealing.share.id, sealing.version, fileId, ownerGrant).catch(() => undefined) : undefined;
                const saved = await api('member_grant', { file_id: fileId, k, key_version: sealing.version, member_sig }).catch((e) => ({ success: e.status === 409, message: e.message }));
                if (!saved.success) throw new Error(saved.message || 'Uploaded, but others in the share may not see it yet.');
                // A thumbnail for everyone in the share, made from the picture already here (in the background)
                if (file && isThumbType(file.type) && file.size <= THUMB_MAKE_MAX) saveThumbOf(sealing.share.id, fileId, file);
            },
        }, onProgress);
    }

    /**
     * An Uploader holds no share key. Each file's key and name go to the share's public key (checked with the
     * Uploader's check key, so a server can't substitute its own), so every member can open it at once; to the owner
     * too; and an own copy to the Uploader, so they see what they added.
     */
    async function uploadAsUploader(share, folderId, files, onProgress) {
        const priv = await privateKeyOrAsk();
        if (!priv) throw Object.assign(new Error('Unlock Boxed to upload.'), { needsKey: true });
        // The share's public key, signed by the owner or a keeper on the owner's list, so a server can't swap in its own
        const verifiedPair = async () => {
            await mine(true);
            const current = findShare(share.id);
            const kp = await api('key_pair', null, `&share=${share.id}`);
            if (!current || !kp.pair) throw new Error("This shared folder isn't ready for uploads yet. Try again later.");
            if (!(await pairSignatureOk(current, kp.pair))) throw untrusted("the share's public key isn't signed");
            // An older pair is signed too, but someone who has left can open what's sealed to it
            if (kp.pair.key_version !== current.key_version) throw untrusted("the share's public key is older than the share's key");
            await checkKeyVersion(current);
            return { ...kp.pair, publicKey: await importPublic(kp.pair.public_key) };
        };
        let pair = await verifiedPair();
        const owner = await ownerOf(findShare(share.id));
        const ownerPublicKey = await window.BoxedKeys.importPublicKeyFromBase64(owner.public_key);
        const me = await myPublicKeyB64();
        const typeOf = (file) => file.type || window.BoxedNames.typeForName(file.name);
        return window.BoxedDirectUpload.uploadToShare(files, folderId, {
            ownerPublicKey,
            sealName: (file) => window.BoxedNames.sealForRecipient(pair.public_key, file.name, typeOf(file), `s${share.id}v${pair.key_version}`),
            afterUpload: async (fileId, fileKey, file) => {
                // Own copy first, so the Uploader always sees what they added
                const own = await api('uploader_copy', {
                    file_id: fileId,
                    own_grant: await ownCopy(share.id, fileId, fileKey),
                    own_name: await window.BoxedNames.sealForRecipient(me, file.name, typeOf(file)),
                }).catch((e) => ({ success: e.status === 409, message: e.message }));
                let saved = null;
                for (let attempt = 0; attempt < 2 && !(saved && saved.success); attempt++) {
                    if (attempt) pair = await verifiedPair(); // the share's key changed during the upload
                    const g = await wrapLabelled(pair.publicKey, fileKey, uploadLabel(share.id, pair.key_version, fileId));
                    const k = `p.${g}.${await signMsg('boxed-share-upload-v1', share.id, pair.key_version, fileId, await sha(g))}`;
                    saved = await api('member_grant', { file_id: fileId, k, key_version: pair.key_version })
                        .catch((e) => ({ success: false, retry: e.status === 409 && /changed/.test(e.message), already: e.status === 409 && !/changed/.test(e.message), message: e.message }));
                    if (saved.already) saved.success = true;
                    if (!saved.retry) break;
                }
                if (!saved.success) throw new Error(saved.message || 'Uploaded, but others in the share may not see it yet.');
                if (!own.success) throw new Error(own.message || 'Uploaded, but you may not see it in your list.');
                // The Uploader's own thumbnail, sealed with their own key (members' come from a keeper's browser)
                if (file && isThumbType(file.type) && file.size <= THUMB_MAKE_MAX) saveThumbOf(share.id, fileId, file);
            },
        }, onProgress);
    }

    async function createFolderIn(shareId, parentId, name) {
        const sealing = await sealingFor(shareId);
        const response = await (window.csrfFetch || fetch)('includes/create_folder_handler.php', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ folderName: '', encrypted_name: await sealIn(sealing, 'folder', name), parentId }),
        });
        return response.json();
    }

    /**
     * An Editor uploads a whole folder: its folders are made first (each name sealed for the share), then each
     * folder's files go up into it. Results are in the same shape as uploadInto's.
     */
    async function uploadTreeInto(shareId, folderId, files, onProgress) {
        const pathOf = (file) => file.webkitRelativePath || file.name;
        const dirOf = (path) => (path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '');
        const dirs = new Set();
        for (const file of files) {
            const parts = dirOf(pathOf(file)).split('/').filter(Boolean);
            for (let depth = 1; depth <= parts.length; depth++) dirs.add(parts.slice(0, depth).join('/'));
        }
        const ids = new Map([['', folderId]]);
        for (const dir of [...dirs].sort((a, b) => a.split('/').length - b.split('/').length)) {
            const made = await createFolderIn(shareId, ids.get(dirOf(dir)), dir.slice(dir.lastIndexOf('/') + 1));
            if (!made.success || !made.folder) throw new Error(made.message || 'Could not make a folder.');
            ids.set(dir, Number(made.folder.id));
        }
        const groups = new Map();
        for (const file of files) {
            const dir = dirOf(pathOf(file));
            if (!groups.has(dir)) groups.set(dir, []);
            groups.get(dir).push(file);
        }
        const results = [];
        for (const [dir, group] of groups) results.push(...await uploadInto(shareId, ids.get(dir), group, onProgress));
        return results;
    }

    async function renameIn(shareId, kind, id, name) {
        const sealing = await sealingFor(shareId);
        const form = new FormData();
        form.append(kind === 'folder' ? 'folder_id' : 'file_id', id);
        form.append('encrypted_name', await sealIn(sealing, kind, name, kind === 'folder' ? undefined : window.BoxedNames.typeForName(name)));
        const response = await (window.csrfFetch || fetch)(`includes/file_upload_handler.php?action=${kind === 'folder' ? 'rename_folder' : 'rename_file'}`, { method: 'POST', body: form });
        return response.json();
    }

    /** Moves to the owner's trash; only the owner can restore or delete it for good */
    async function trashIn(kind, id) {
        if (kind === 'folder') {
            const response = await (window.csrfFetch || fetch)('includes/file_upload_handler.php?action=delete_folder', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ folder_id: id }),
            });
            return response.json();
        }
        const form = new FormData();
        form.append('file_id', id);
        const response = await (window.csrfFetch || fetch)('includes/file_upload_handler.php?action=delete_file', { method: 'POST', body: form });
        return response.json();
    }

    window.BoxedShares = {
        /** Settles once every unshare running in this tab has finished or failed */
        get unsharing() { return Promise.allSettled([...unshareRuns.values()]); },
        uploadInto, uploadTreeInto, createFolderIn, renameIn, trashIn, rotate, checkMemberUpload, checkUploadSigner, isOwnShare, openSharePub, ensureKeyPair, removeMember, vouchShare, changeRole, createTeamFolder, makeTeamFolder, stopSharing, myKeys,
        api, mine, findShare, keysFor, placeShare, nameKeyFor, isShareGrant, unwrapGrant, wrapFileKey, openName, prepare, shareItem, thumbsFor, fillThumbs, isThumbType,
        fingerprint, safetyCode, checkKey, markVerified, verifiedState, invite, shareTogether, TOGETHER, catchUp, scheduleCatchUp, forget, forgetShare, sharePrivateKey, dialogOpened, dialogClosed, heldNotice, reviewHeld, waitingIn, placesIn, adoptWaiting, sealRoleName,
        ensureTokenShare, tokenLabel, makeInviteLink, readInvite, confirmJoiners, linkNotes, saveLinkNotes, spaceNotes, saveSpaceNote,
        ROLES: { viewer: 'Viewer', editor: 'Editor', uploader: 'Uploader', admin: 'Admin' },
    };
})();
