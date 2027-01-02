/**
 * Place proofs (needs js/keys.js and js/names.js, unlocked): which key, folder and name go with each of this account's
 * files and folders, stamped with the account's own secret by the browser that put them there. The server keeps the
 * stamps but can't make them, so moving a private file into a shared folder on the server's side, or giving it another
 * file's name, shows: anything this browser would share by itself has to be proven first (js/shares.js,
 * js/folder-links.js), and the rest is listed for the owner's yes.
 *
 * One string per item: p1.<uid>.<key>.<place>.<name>. uid is random and picked here, never by the
 * server; a folder's contents name its uid, so an id the server answers with is never trusted. What a proof covers is
 * in it, so one that has gone out of date simply doesn't match.
 *
 * Proofs are added to the page's own requests (fetch below): create, upload, move, rename and copy. An existing item
 * keeps its uid only if its key and name are proven AND its name is the one this page showed for that id.
 */
(function () {
    'use strict';

    const MAC = /^[A-Za-z0-9+/]{43}=$/;
    const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    const newUid = () => hex(crypto.getRandomValues(new Uint8Array(16)));
    const sha = async (text) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text)))));
    const K = () => window.BoxedKeys;
    const mac = (label, ...parts) => (K() && typeof K().placeMac === 'function' ? K().placeMac(label, parts) : Promise.resolve(null));
    const letter = (kind) => (kind === 'folder' ? 'd' : 'f');

    const keyMac = async (uid, grant) => (typeof grant === 'string' && grant ? mac('key', uid, await sha(grant)) : null);
    const placeMac = (kind, uid, parentUid) => mac('place', letter(kind), uid, parentUid === null ? '0' : parentUid);
    const nameMac = async (kind, uid, sealed) => (typeof sealed === 'string' && sealed ? mac('name', letter(kind), uid, await sha(sealed)) : null);

    function parse(proof) {
        const p = String(proof || '').split('.');
        if (p.length !== 5 || p[0] !== 'p1' || !/^[0-9a-f]{32}$/.test(p[1]) || p.slice(2).some((m) => m !== '' && !MAC.test(m))) return null;
        return { uid: p[1], key: p[2], place: p[3], name: p[4] };
    }
    const build = (p) => ['p1', p.uid, p.key || '', p.place || '', p.name || ''].join('.');

    /** What an item's proof still says: {uid, key, name} (key is always true for a folder), or null with none. Place is asked apart. */
    async function read(kind, row) {
        const p = parse(row && row.proof);
        if (!p) return null;
        const same = async (value, expected) => value !== '' && value === await expected;
        return {
            ...p,
            keyOk: kind === 'folder' ? true : await same(p.key, keyMac(p.uid, row.owner_grant)),
            nameOk: await same(p.name, nameMac(kind, p.uid, row.encrypted_name)),
        };
    }

    // parentUid: the folder's uid, or null for the top level
    const inPlace = async (kind, p, parentUid) => p.place !== '' && parentUid !== undefined && p.place === await placeMac(kind, p.uid, parentUid);

    /** A new item's proof. Null while locked. */
    async function make(kind, { uid = newUid(), grant = null, parentUid, sealed }) {
        const p = {
            uid,
            key: kind === 'folder' ? '' : await keyMac(uid, grant),
            place: parentUid === undefined ? '' : await placeMac(kind, uid, parentUid),
            name: await nameMac(kind, uid, sealed),
        };
        return p.name && (kind === 'folder' || p.key) && p.place !== null ? build(p) : null;
    }

    /** The same item with its name sealed again (js/shares.js, for a share's key): only a proven name is carried over */
    async function carryName(kind, row, sealed) {
        const p = await read(kind, row);
        return p && p.nameOk ? build({ ...p, name: await nameMac(kind, p.uid, sealed) }) : null;
    }

    async function nameProven(kind, row) {
        const p = await read(kind, row);
        return !!p && p.nameOk;
    }

    // ---- What a share or link is of ---------------------------------------------------------------------------------
    // "<uid>.<mac>": the uid of the shared folder or file, as the owner saw it when sharing. A link's also covers what
    // happens to things added later, so the server can't turn on adding by itself.
    const rootProof = async (what, id, uid, mode = '') => { const m = await mac('root', what, Number(id), uid, mode); return m ? `${uid}.${m}` : null; };
    async function rootUid(what, id, proof, mode = '') {
        const uid = String(proof || '').split('.')[0];
        return /^[0-9a-f]{32}$/.test(uid) && proof === await rootProof(what, id, uid, mode) ? uid : null;
    }

    /**
     * Checks a tree from its root. uid: the root's proven uid (rootUid), or null for the whole account from the top.
     * folders: every folder with id, parent_id, encrypted_name, proof. Returns { folder(id) -> uid or undefined,
     * file(row) -> true if its key, name and place are all proven inside the root }.
     */
    async function check({ type, id, uid }, folders) {
        const byId = new Map((folders || []).map((f) => [Number(f.id), f]));
        const known = new Map();
        async function folder(folderId, depth = 0) {
            const key = Number(folderId);
            if (known.has(key)) return known.get(key);
            known.set(key, undefined); // a loop ends here
            const row = byId.get(key);
            if (!row || depth > 200) return undefined;
            const p = await read('folder', row);
            let good;
            if (p && p.nameOk) {
                if (type === 'folder' && key === Number(id)) good = uid && p.uid === uid ? p.uid : undefined;
                else {
                    const parent = row.parent_id === null ? (type === null ? null : undefined) : await folder(row.parent_id, depth + 1);
                    good = parent !== undefined && await inPlace('folder', p, parent) ? p.uid : undefined;
                }
            }
            known.set(key, good);
            return good;
        }
        async function file(row) {
            const p = await read('file', row);
            if (!p || !p.keyOk || !p.nameOk) return false;
            if (type === 'file') return Number(row.id) === Number(id) && !!uid && p.uid === uid;
            const parent = row.folder_id === null ? (type === null ? null : undefined) : await folder(row.folder_id);
            return parent !== undefined && inPlace('file', p, parent);
        }
        // An older version: of this very file, by its uid
        async function version(row, v) {
            const own = parse(row.proof);
            const p = parse(v.proof);
            return !!own && !!p && p.uid === own.uid && p.key !== '' && p.key === await keyMac(p.uid, v.owner_grant) && file(row);
        }
        return { folder, file, version };
    }

    // ---- Names this page showed -------------------------------------------------------------------------------------
    // A move or rename is of what the person saw: the name shown for that id. Two different names for one id (the
    // server changed its mind) means neither counts, until the person renames it here.
    const shown = new Map(); // "f12" -> Set of names
    function seen(kind, id, name) {
        const key = letter(kind) + Number(id);
        if (!shown.has(key)) shown.set(key, new Set());
        shown.get(key).add(String(name));
    }
    function renamed(kind, id, name) { shown.set(letter(kind) + Number(id), new Set([String(name)])); }
    const shownAs = (kind, id, name) => { const s = shown.get(letter(kind) + Number(id)); return !!s && s.size === 1 && s.has(String(name)); };

    /** Opens one sealed name (the account's or a share's), or null */
    async function openName(sealed) {
        const row = { encrypted_name: sealed };
        await window.BoxedNames.fillNames([row], { quiet: true });
        return typeof row.name === 'string' && row.unopened !== true ? row.name : null;
    }

    // quiet=1: js/names.js leaves the answer alone, so its names don't count as shown
    async function ask(action, body) {
        const response = await window.csrfFetch(`includes/grants_api.php?action=${action}&quiet=1`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        const data = await response.json();
        if (!data.success) throw new Error(data.message || 'The request failed.');
        return data;
    }

    const items = (files, folders) => ask('places', { files, folders });

    /** Proven and shown: the item is the one the person means. Returns its parsed proof, or null. */
    async function meant(kind, row) {
        const p = row && await read(kind, row);
        if (!p || !p.keyOk || !p.nameOk) return null;
        const name = await openName(row.encrypted_name);
        return name !== null && shownAs(kind, row.id, name) ? p : null;
    }

    /**
     * For something shared by itself (a download link to one file, a picture in a shared note): whether `grant`, the key
     * the server gave for file id, is the one of the file called `name` here. 'yes' if both are proven, 'no' if they are
     * proven to be something else, 'unknown' if this browser never vouched for the file.
     */
    async function isFile(id, grant, name) {
        const row = (await items([Number(id)], [])).files[0];
        if (!row || row.owner_grant !== grant) return { answer: 'no' };
        const p = await read('file', row);
        const called = await openName(row.encrypted_name);
        if (called === null || called !== String(name)) return { answer: 'no' };
        if (!p || !p.key || !p.name) return { answer: 'unknown', row };
        return { answer: p.keyOk && p.nameOk ? 'yes' : 'unknown', row };
    }

    /** isFile, asking about a file this browser never vouched for; a yes is kept as its proof */
    async function sureOf(id, grant, name) {
        const { answer, row } = await isFile(id, grant, name);
        if (answer !== 'unknown') return answer === 'yes';
        const question = {
            title: 'Share this file?',
            message: `Boxed can't tell that you added “${name}” from this account yourself. It may be older, from another device, or sent by someone else. If you aren't sure what it is, open it first.`,
            confirmText: 'Share it', cancelText: 'Cancel', icon: 'fa-link',
        };
        if (!(typeof window.bxConfirm === 'function' ? await window.bxConfirm(question) : window.confirm(question.message))) return null;
        const uid = newUid();
        await confirmItems({ files: [{ id: Number(id), grant_hash: await sha(grant), proof: await make('file', { uid, grant, sealed: row.encrypted_name }) }] });
        return true;
    }
    const confirmItems = (body) => ask('place_confirm', body);

    // The folder something goes into: its uid, null for the top level, undefined if it can't be vouched for
    async function target(folderId, rows) {
        if (folderId === null || folderId === undefined || folderId === '' || folderId === 'null' || folderId === 'root' || Number(folderId) === 0) return null;
        const row = rows.find((r) => Number(r.id) === Number(folderId));
        const p = await meant('folder', row);
        return p ? p.uid : undefined;
    }
    const recent = new Map(); // folder id -> { at, uid }: many files go into one folder
    async function targetOf(folderId) { return (await targetsOf([folderId]))[0]; }

    /** targetOf for many, asked in one request, in the same order */
    async function targetsOf(folderIds) {
        const top = (id) => id === null || id === undefined || id === '' || Number(id) === 0;
        const known = (key) => { const r = recent.get(key); return r && Date.now() - r.at < 20000 ? r.uid : null; };
        const found = new Map(), ask = [];
        for (const key of new Set(folderIds.filter((id) => !top(id)).map(Number))) { if (known(key)) found.set(key, known(key)); else ask.push(key); }
        if (ask.length) {
            const rows = (await items([], ask)).folders;
            for (const key of ask) {
                const uid = await target(key, rows);
                if (uid) recent.set(key, { at: Date.now(), uid });
                found.set(key, uid);
            }
        }
        return folderIds.map((id) => (top(id) ? null : found.get(Number(id))));
    }

    // ---- Proofs for the page's own changes ----------------------------------------------------------------------------
    const uploads = new Map(); // upload id -> { grant, sealed, folder }

    async function uploadProof(id, replaces) {
        const u = uploads.get(String(id));
        if (!u || !u.grant) return null;
        if (replaces) {
            // New contents for a file: the same uid, name and place, if they are proven and it's the one shown
            const row = (await items([Number(replaces)], [])).files[0];
            const p = await meant('file', row);
            if (!p) return null;
            return build({ uid: p.uid, key: await keyMac(p.uid, u.grant), place: p.place, name: u.sealed ? await nameMac('file', p.uid, u.sealed) : p.name });
        }
        const parentUid = await targetOf(u.folder);
        return u.sealed ? make('file', { grant: u.grant, parentUid, sealed: u.sealed }) : null;
    }

    async function moveProofs(fileIds, folderIds, to) {
        const into = Number(to) > 0 ? [Number(to)] : [];
        const data = await items(fileIds, [...folderIds, ...into]);
        const out = { files: {}, folders: {} };
        const parentUid = await target(to, data.folders);
        if (parentUid === undefined) return out;
        for (const [kind, rows, wanted] of [['file', data.files, new Set(fileIds.map(Number))], ['folder', data.folders, new Set(folderIds.map(Number))]]) {
            for (const row of rows) {
                if (!wanted.has(Number(row.id))) continue;
                const p = await meant(kind, row);
                if (p) out[`${kind}s`][row.id] = build({ ...p, place: await placeMac(kind, p.uid, parentUid) });
            }
        }
        return out;
    }

    async function renameProof(kind, id, sealed) {
        const data = await items(kind === 'file' ? [Number(id)] : [], kind === 'folder' ? [Number(id)] : []);
        const row = data[`${kind}s`][0];
        if (!row) return null;
        const p = await meant(kind, row);
        if (p) return build({ ...p, name: await nameMac(kind, p.uid, sealed) });
        // Proven, but not the name this page showed: left alone. Not vouched for so far: only the new name is, under a
        // uid nothing else uses
        const known = await read(kind, row);
        if (known && known.keyOk && known.nameOk) return null;
        const uid = newUid();
        return build({ uid, name: await nameMac(kind, uid, sealed) });
    }

    /** Adds proofs to one request's body. Returns what to do with the answer, or nothing. */
    async function prove(url, init) {
        const handler = /includes\/(direct_upload|create_folder_handler|file_upload_handler)\.php(?:\?action=([a-z_]+))?/.exec(url);
        if (!handler || !init || String(init.method || '').toUpperCase() !== 'POST') return null;
        const [, file, action] = handler;
        const form = (typeof FormData !== 'undefined' && init.body instanceof FormData) || (typeof URLSearchParams !== 'undefined' && init.body instanceof URLSearchParams);
        if (file === 'file_upload_handler' && (action === 'rename_file' || action === 'rename_folder')) {
            const kind = action === 'rename_file' ? 'file' : 'folder';
            const body = form ? init.body : new URLSearchParams(String(init.body || ''));
            const id = body.get(`${kind}_id`), sealed = body.get('encrypted_name');
            if (!sealed || body.get('proof')) return null;
            const proof = await renameProof(kind, id, sealed);
            if (proof) { body.set('proof', proof); if (!form) init.body = body.toString(); }
            const name = await openName(sealed);
            return (data) => { if (data && data.success && name !== null) renamed(kind, id, name); };
        }
        if (typeof init.body !== 'string') return null;
        let body;
        try { body = JSON.parse(init.body); } catch (e) { return null; }
        if (!body || typeof body !== 'object') return null;
        const put = (more) => { init.body = JSON.stringify({ ...body, ...more }); };
        const remember = (f, id) => { if (id && f && typeof f.owner_grant === 'string') uploads.set(String(id), { grant: f.owner_grant, sealed: f.encrypted_name || null, folder: f.folder_id ?? null }); };

        if (file === 'create_folder_handler' && Array.isArray(body.folders)) {
            const parents = await targetsOf(body.folders.map((f) => f.parentId ?? null));
            const folders = await Promise.all(body.folders.map(async (f, i) => {
                const proof = f.encrypted_name && !f.proof ? await make('folder', { parentUid: parents[i], sealed: f.encrypted_name }) : null;
                return proof ? { ...f, proof } : f;
            }));
            put({ folders });
            const names = await Promise.all(folders.map((f) => (f.encrypted_name ? openName(f.encrypted_name) : null)));
            return (data) => { ((data && data.results) || []).forEach((r, i) => { const id = r && r.success && r.folder && r.folder.id; if (id && names[i] != null) seen('folder', id, names[i]); }); };
        }
        if (file === 'create_folder_handler') {
            if (!body.encrypted_name || body.proof) return null;
            const proof = await make('folder', { parentUid: await targetOf(body.parentId ?? null), sealed: body.encrypted_name });
            if (proof) put({ proof });
            const name = await openName(body.encrypted_name);
            // The new folder is on the page's word: the person just named it here
            return (data) => { const id = data && data.success && data.folder && data.folder.id; if (id && name !== null) seen('folder', id, name); };
        }
        if (file === 'direct_upload') {
            if (action === 'start') return (data) => { if (data && data.success) remember(body, data.upload_id); };
            if (action === 'start_batch') return (data) => { ((data && data.results) || []).forEach((r, i) => { if (r && r.success) remember((body.files || [])[i], r.upload_id); }); };
            if (action === 'complete') {
                const proof = await uploadProof(body.upload_id, body.replaces_file_id);
                if (proof) put({ proof });
                return (data) => { if (data && data.success) uploads.delete(String(body.upload_id)); };
            }
            if (action === 'complete_batch' && Array.isArray(body.uploads)) {
                const list = [];
                for (const u of body.uploads) {
                    const proof = u && await uploadProof(u.upload_id, u.replaces_file_id).catch(() => null);
                    list.push(proof ? { ...u, proof } : u);
                }
                put({ uploads: list });
                return (data) => { ((data && data.results) || []).forEach((r, i) => { if (r && r.success && body.uploads[i]) uploads.delete(String(body.uploads[i].upload_id)); }); };
            }
            return null;
        }
        if (action === 'move_file') {
            const proof = (await moveProofs([body.file_id], [], body.folder_id)).files[Number(body.file_id)];
            if (proof) put({ proof });
        } else if (action === 'move_folder') {
            const proof = (await moveProofs([], [body.folder_id], body.target_folder_id)).folders[Number(body.folder_id)];
            if (proof) put({ proof });
        } else if (action === 'move_items') {
            put({ proofs: await moveProofs(body.file_ids || [], body.folder_ids || [], body.target_folder_id) });
        } else if (action === 'copy_file' && body.encrypted_name) {
            const row = (await items([Number(body.file_id)], [])).files[0];
            if (!await meant('file', row)) return null;
            // A copy is its own item: a new uid, with the same key
            const proof = await make('file', { grant: row.owner_grant, parentUid: await targetOf(body.folder_id ?? null), sealed: body.encrypted_name });
            if (proof) put({ proof });
        }
        return null;
    }

    if (typeof window.fetch === 'function') {
        const before = window.fetch;
        window.fetch = async function (input, init) {
            let after = null, sent = init;
            // Never in the way: without a proof the change still goes through, and the item waits for the owner's yes
            if (init && typeof input === 'string' && K() && K().getIdentity && K().getIdentity()) {
                sent = { ...init };
                try { after = await prove(input, sent); } catch (e) { sent = init; console.warn('No place proof for this change:', e && e.message); }
            }
            const response = await before.call(this, input, sent);
            if (after && response.ok) { try { after(await response.clone().json()); } catch (e) { /* not JSON */ } }
            return response;
        };
    }

    window.BoxedPlaces = {
        newUid, make, read, parse, build, check, rootProof, rootUid, carryName, nameProven, meant, seen, renamed, openName, items,
        keyMac, placeMac, nameMac, sha,
        tree: (body) => ask('place_tree', body),
        confirm: confirmItems, isFile, sureOf,
    };
})();
