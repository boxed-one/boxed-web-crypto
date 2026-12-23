/**
 * Asks the owner about items this browser can't prove they put where they are (js/places.js): files from before Boxed
 * kept track, from a device that was locked, from an API token, a request link or a share member, or ones the server
 * moved. They are listed by name and folder, and a yes proves exactly what was listed: the key, name and folder each
 * one had when it was shown.
 *
 *   BoxedPlaceReview.ensure(scope, options) -> { asked, left }
 *     scope: {share: id} | {link: id, mode} | {} (the whole account)
 *     options.fresh: the share or link was just made, by the person, for the item this page showed them
 *     options.again: ask even about what was left out earlier in this visit
 *     options.only: Set of 'f12', 'd5': ask about just these and the folders they are in
 */
(function () {
    'use strict';

    const P = () => window.BoxedPlaces;
    const CHUNK = 200;
    const shareKeyed = (sealed, share) => share !== null && new RegExp(`^n1\\.[fd]\\.s${Number(share)}v\\d+\\.`).test(String(sealed)) && !String(sealed).includes('~');

    async function readTree(scope) {
        const body = scope.share ? { share: Number(scope.share) } : scope.link ? { link: Number(scope.link) } : {};
        let first = null;
        const files = [];
        for (let after = 0; ;) {
            const page = await P().tree({ ...body, after });
            first = first || page;
            files.push(...page.files);
            if (!page.more || !page.files.length) break;
            after = page.files[page.files.length - 1].id;
        }
        return { root: first.root, folders: first.folders, files };
    }

    /** Whether the share's own copy of a file's key opens here: someone with the share's key put it in the share */
    async function inShare(row) {
        if (!row.share_grant || !window.BoxedShares || typeof window.BoxedShares.unwrapGrant !== 'function') return false;
        try { await window.BoxedShares.unwrapGrant(row.share_grant, row.id); return true; } catch (e) { return false; }
    }

    async function gather(scope, { fresh = false } = {}) {
        const tree = await readTree(scope);
        const share = scope.share ? Number(scope.share) : null;
        const { root } = tree;
        let uid = null, signRoot = false;
        if (root.type) {
            uid = await P().rootUid(share !== null ? 'share' : 'link', share !== null ? share : scope.link, root.root_proof, scope.mode || '');
            if (uid === null) {
                signRoot = true;
                const row = root.type === 'folder' ? tree.folders.find((f) => f.id === root.id) : tree.files.find((f) => f.id === root.id);
                const p = row && fresh ? await P().meant(root.type, row) : null;
                if (p) uid = p.uid;
            }
        }
        const chk = await P().check({ type: root.type, id: root.id, uid }, tree.folders);
        const folders = new Map(tree.folders.map((f) => [f.id, f]));
        const dead = (id, depth = 0) => { const f = folders.get(id); return !!f && depth < 200 && (f.trashed || (id !== root.id && f.parent_id !== null && dead(f.parent_id, depth + 1))); };
        const found = [];
        for (const f of tree.folders) {
            if (dead(f.id) || (await chk.folder(f.id)) !== undefined) continue;
            // A folder named with the share's key was already in the share; it only gets proven with something in it
            found.push({ kind: 'folder', row: f, needed: !shareKeyed(f.encrypted_name, share) || (f.id === root.id && fresh) });
        }
        for (const f of tree.files) {
            if (f.trashed || !f.owner_grant || (f.folder_id !== null && dead(f.folder_id))) continue;
            if (await chk.file(f)) {
                const old = [];
                for (const v of f.versions) if (!(await chk.version(f, v))) old.push(v);
                if (old.length) found.push({ kind: 'file', row: f, versionsOnly: true, needed: false });
                continue;
            }
            // Already shared, under its share name: nothing to ask. Its name sealed with the account's key: asks
            if (share !== null && await inShare(f) && shareKeyed(f.encrypted_name, share)) continue;
            if (f.grant_mac && f.grant_mac !== await window.BoxedKeys.grantMac(f.owner_grant)) continue; // never this account's key
            found.push({ kind: 'file', row: f, needed: true });
        }
        // Names, all opened at once
        const clones = found.map((i) => ({ encrypted_name: i.row.encrypted_name }));
        const paths = tree.folders.map((f) => ({ id: f.id, encrypted_name: f.encrypted_name }));
        await window.BoxedNames.fillNames([...clones, ...paths], { quiet: true });
        const names = new Map(paths.map((f) => [f.id, f.name]));
        const locked = window.BoxedNames.LOCKED_NAME || 'Locked name';
        found.forEach((i, n) => { i.name = clones[n].name; i.locked = typeof i.name !== 'string' || clones[n].unopened === true; });
        const path = (id) => {
            const parts = [];
            for (let at = id, n = 0; at !== null && at !== undefined && n < 200; n++) {
                const f = folders.get(at);
                if (!f) break;
                parts.unshift(names.get(at) || locked);
                if (at === root.id) break;
                at = f.parent_id;
            }
            return parts.join(' / ');
        };
        const list = found.filter((i) => !i.locked);
        for (const i of list) i.path = path(i.kind === 'file' ? i.row.folder_id : (i.row.id === root.id ? null : i.row.parent_id));
        return { scope, share, root, folders, chk, uid, signRoot, list, locked: found.length - list.length };
    }

    /** Proves what the person said yes to, exactly as it was listed */
    async function prove(g, chosen) {
        const wanted = new Set(chosen);
        const byFolder = new Map(g.list.filter((i) => i.kind === 'folder').map((i) => [i.row.id, i]));
        const out = { folders: [], files: [], versions: [] };
        const stamps = { file: [], version: [] };
        const uids = new Map();
        // The folder's uid, proving it and the folders above it on the way; undefined when one of them was left out
        async function folderUid(id) {
            if (id === null || id === undefined) return g.root.type === null ? null : undefined;
            if (uids.has(id)) return uids.get(id);
            uids.set(id, undefined);
            let uid = await g.chk.folder(id);
            const item = byFolder.get(id);
            if (uid === undefined && item && (wanted.has(item) || !item.needed)) {
                const isRoot = g.root.type === 'folder' && id === g.root.id;
                const parent = isRoot ? undefined : await folderUid(item.row.parent_id);
                if (isRoot || parent !== undefined) {
                    const known = await P().read('folder', item.row);
                    uid = known && known.nameOk ? known.uid : P().newUid();
                    // The root's own place is outside what was shown, so it's kept as it is
                    const place = isRoot ? (known && known.nameOk ? known.place : '') : await P().placeMac('folder', uid, parent);
                    out.folders.push({ id, proof: P().build({ uid, place, name: await P().nameMac('folder', uid, item.row.encrypted_name) }) });
                }
            }
            uids.set(id, uid);
            return uid;
        }
        let rootUid = g.uid;
        if (g.root.type === 'folder') rootUid = await folderUid(g.root.id);
        for (const i of g.list) {
            if (i.kind === 'folder') { if (wanted.has(i)) await folderUid(i.row.id); continue; }
            if (!wanted.has(i)) continue;
            const f = i.row;
            const known = await P().read('file', f);
            const isRoot = g.root.type === 'file';
            const parent = isRoot ? undefined : await folderUid(f.folder_id);
            if (!isRoot && parent === undefined) continue;
            const uid = known && known.keyOk ? known.uid : P().newUid();
            if (isRoot) rootUid = uid;
            const grant_hash = await P().sha(f.owner_grant);
            if (!i.versionsOnly) {
                const place = isRoot ? (known && known.keyOk ? known.place : '') : await P().placeMac('file', uid, parent);
                out.files.push({ id: f.id, grant_hash, proof: P().build({ uid, key: await P().keyMac(uid, f.owner_grant), place, name: await P().nameMac('file', uid, f.encrypted_name) }) });
                if (!f.grant_mac) stamps.file.push({ id: f.id, grant: f.owner_grant });
            }
            for (const v of f.versions) {
                const mac = await window.BoxedKeys.grantMac(v.owner_grant);
                if (v.owner_grant_mac && v.owner_grant_mac !== mac) continue;
                out.versions.push({ id: v.id, grant_hash: await P().sha(v.owner_grant), proof: P().build({ uid, key: await P().keyMac(uid, v.owner_grant) }) });
                if (!v.owner_grant_mac) stamps.version.push({ id: v.id, grant: v.owner_grant });
            }
        }
        // Stamps first: if this stops halfway, a file without its proof is still listed to ask about again
        for (const kind of ['file', 'version']) {
            for (let at = 0; at < stamps[kind].length; at += CHUNK) await window.BoxedKeys.stampGrants(kind, stamps[kind].slice(at, at + CHUNK));
        }
        for (const kind of ['folders', 'files', 'versions']) {
            for (let at = 0; at < out[kind].length; at += CHUNK) await P().confirm({ [kind]: out[kind].slice(at, at + CHUNK) });
        }
        if (g.signRoot && rootUid) await signRoot(g.scope, rootUid);
    }

    async function signRoot(scope, uid) {
        const what = scope.share ? 'share' : 'link';
        const root_proof = await P().rootProof(what, scope[what], uid, scope.mode || '');
        if (root_proof) await P().confirm({ [what]: Number(scope[what]), root_proof });
    }

    const refused = new Map(); // scope -> the items last left out, so a question answered isn't asked again this visit
    const scopeKey = (s) => (s.share ? `s${s.share}` : s.link ? `l${s.link}` : 'all');
    const itemKey = (i) => (i.kind === 'folder' ? 'd' : 'f') + i.row.id;

    async function ensure(scope, { fresh = false, again = false, only = null, root = false } = {}) {
        const g = await gather(scope, { fresh });
        // root: the shared folder itself has to be confirmed, even with nothing else to ask about
        if (root && !g.uid) for (const i of g.list) if (i.kind === g.root.type && i.row.id === g.root.id) i.needed = true;
        if (only) {
            // Just these, with the folders they are in
            const wanted = new Set(only);
            for (const i of g.list) {
                if (!only.has(itemKey(i))) continue;
                for (let at = i.kind === 'file' ? i.row.folder_id : i.row.parent_id, n = 0; at !== null && at !== undefined && n < 200; n++) {
                    wanted.add(`d${at}`);
                    at = g.folders.has(at) ? g.folders.get(at).parent_id : null;
                }
            }
            g.list = g.list.filter((i) => wanted.has(itemKey(i)));
        }
        const needed = g.list.filter((i) => i.needed);
        if (!needed.length) {
            if (g.signRoot && g.uid) await signRoot(scope, g.uid);
            return { asked: false, left: g.locked };
        }
        const before = refused.get(scopeKey(scope));
        if (!again && before && needed.every((i) => before.has(itemKey(i)))) return { asked: false, left: needed.length + g.locked };
        // Older versions a listed or already proven file has are part of the question
        const chosen = await window.BoxedPlaceReview.ask(g, g.list.filter((i) => i.needed || i.versionsOnly));
        const left = needed.filter((i) => !chosen.includes(i));
        refused.set(scopeKey(scope), new Set(left.map(itemKey)));
        if (chosen.length) await prove(g, chosen);
        return { asked: true, left: left.length + g.locked };
    }

    /**
     * Settings > Confirm your files: everything in the account at once. What is shared already is then signed as the
     * folder or file it is (its key names that item, js/shares.js), and links that add files by themselves are asked
     * about one by one, since that choice has to be the owner's too. Returns { asked, left }.
     */
    async function confirmAll() {
        const answer = await ensure({}, { again: true });
        const S = window.BoxedShares;
        const shares = S && typeof S.mine === 'function' ? ((await S.mine(true)).owned || []).filter((s) => s.state !== 'stopping') : [];
        if (shares.length) {
            const g = await gather({});
            const files = new Map((await P().items(shares.filter((s) => s.root_type === 'file').map((s) => Number(s.root_id)), [])).files.map((f) => [Number(f.id), f]));
            for (const s of shares) {
                const id = Number(s.root_id);
                let uid = null;
                if (s.root_type === 'folder') uid = await g.chk.folder(id);
                else if (files.has(id) && await g.chk.file(files.get(id))) uid = (await P().read('file', files.get(id))).uid;
                if (uid) await signRoot({ share: Number(s.id) }, uid);
            }
        }
        const F = window.BoxedFolderLinks;
        for (const l of F ? await F.load() : []) {
            if (l.mode === 'auto' && l.state === 'active' && Number(l.is_active)) await ensure({ link: Number(l.link_id), mode: 'auto' }, { again: true, root: true });
        }
        if (S && typeof S.catchUp === 'function') S.catchUp();
        return answer;
    }

    // ---- The question -----------------------------------------------------------------------------------------------

    const CSS = `
.bx-pr{position:fixed;inset:0;z-index:10060;display:flex;align-items:center;justify-content:center;padding:16px;background:rgba(9,11,15,.42);animation:bx-pr-fade .18s ease-out both}
.bx-pr-panel{display:flex;flex-direction:column;width:100%;max-width:520px;max-height:calc(100vh - 32px);background:var(--bx-panel,#fff);color:var(--bx-ink,#1f2328);border:1px solid var(--bx-line,#e6e7ea);border-radius:18px;padding:22px;box-shadow:0 24px 64px -12px rgba(15,23,42,.28);font-family:inherit}
.bx-pr-panel:focus{outline:none}
.bx-pr h3{margin:0 0 6px;font-size:17px;line-height:1.3;font-weight:600}
.bx-pr p{margin:0;font-size:14px;line-height:1.55;color:var(--bx-soft,#4b5058)}
.bx-pr ul{list-style:none;margin:14px 0 0;padding:4px;overflow-y:auto;border:1px solid var(--bx-line,#e6e7ea);border-radius:12px;min-height:60px}
.bx-pr li{content-visibility:auto;contain-intrinsic-size:auto 40px}
.bx-pr label{display:flex;gap:10px;align-items:center;padding:7px 8px;border-radius:8px;cursor:pointer;font-size:14px}
.bx-pr label:hover{background:var(--bx-raise,#f6f7f8)}
.bx-pr input{width:16px;height:16px;margin:0;flex:none;accent-color:var(--bx-accent,#2f7d5b)}
.bx-pr i{flex:none;width:16px;text-align:center;color:var(--bx-muted,#6b7079)}
.bx-pr-name{min-width:0;overflow-wrap:anywhere}
.bx-pr-name small{display:block;font-size:12px;color:var(--bx-muted,#6b7079)}
.bx-pr-all{margin-top:12px;font-weight:600}
.bx-pr-row{display:flex;justify-content:flex-end;gap:8px;margin-top:18px}
.bx-pr-btn{min-height:38px;padding:0 16px;border-radius:10px;font:inherit;font-size:14px;font-weight:600;cursor:pointer}
.bx-pr-btn:focus-visible,.bx-pr input:focus-visible{outline:2px solid var(--bx-accent,#2f7d5b);outline-offset:2px}
.bx-pr-btn.is-ghost{background:transparent;color:var(--bx-ink,#1f2328);border:1px solid var(--bx-line-2,#dcdfe4)}
.bx-pr-btn.is-primary{background:var(--bx-accent,#2f7d5b);color:var(--bx-accent-ink,#fff);border:1px solid transparent}
.bx-pr-btn[disabled]{opacity:.5;cursor:default}
@keyframes bx-pr-fade{from{opacity:0}to{opacity:1}}
@media (max-width:520px){.bx-pr{align-items:flex-end;padding:0}.bx-pr-panel{max-width:none;border-radius:20px 20px 0 0;padding-bottom:calc(22px + env(safe-area-inset-bottom))}}
@media (prefers-reduced-motion:reduce){.bx-pr{animation:none}}`;

    function words(g, count) {
        const n = `${count.toLocaleString()} item${count === 1 ? '' : 's'}`;
        const why = "Boxed can't tell that you put ".concat(count === 1 ? 'this' : 'these', ' here yourself. It may be older, from another device, or sent by someone else.');
        if (g.scope.share) return { title: `Check ${n} before sharing`, body: `${why} Share only what you recognise. People in this share can open what you leave ticked.`, yes: 'Share ticked items', no: 'Leave out' };
        if (g.scope.link) return { title: `Check ${n} before adding to the link`, body: `${why} Add only what you recognise. Anyone with the link can open what you leave ticked.`, yes: 'Add ticked items', no: 'Leave out' };
        return { title: `Confirm ${n}`, body: 'These are your files and folders as they are now. Untick anything you don\'t recognise. Confirming them means Boxed won\'t ask about them when you share.', yes: 'Confirm ticked items', no: 'Not now' };
    }

    /** Shows the list and resolves to the items left ticked ([] for no) */
    function ask(g, list) {
        return new Promise((resolve) => {
            if (!document.getElementById('bx-pr-css')) {
                const style = document.createElement('style');
                style.id = 'bx-pr-css';
                style.textContent = CSS;
                document.head.appendChild(style);
            }
            const back = document.activeElement;
            const make = (tag, className, text) => { const n = document.createElement(tag); if (className) n.className = className; if (text !== undefined) n.textContent = text; return n; };
            const say = words(g, list.length);
            const overlay = make('div', 'bx-pr');
            const panel = make('div', 'bx-pr-panel');
            panel.setAttribute('role', 'dialog');
            panel.setAttribute('aria-modal', 'true');
            panel.setAttribute('aria-labelledby', 'bx-pr-t');
            panel.setAttribute('aria-describedby', 'bx-pr-d');
            panel.tabIndex = -1;
            const title = make('h3', '', say.title); title.id = 'bx-pr-t';
            const body = make('p', '', say.body); body.id = 'bx-pr-d';
            const row = (text, small, icon) => {
                const label = make('label');
                const box = make('input');
                box.type = 'checkbox';
                box.checked = true;
                const name = make('span', 'bx-pr-name', text);
                if (small) name.append(make('small', '', small));
                label.append(box);
                if (icon) { const i = make('i', icon); i.setAttribute('aria-hidden', 'true'); label.append(i); }
                label.append(name);
                return { label, box };
            };
            const all = row('All of them');
            all.label.classList.add('bx-pr-all');
            const ul = make('ul');
            const rows = list.map((item) => {
                const older = item.kind === 'file' && item.row.versions.length ? `${item.row.versions.length} older version${item.row.versions.length === 1 ? '' : 's'}` : '';
                const r = row(item.name, [item.path, older].filter(Boolean).join(', with '), item.kind === 'folder' ? 'fa-solid fa-folder' : 'fa-regular fa-file');
                const li = make('li');
                li.append(r.label);
                ul.append(li);
                return { item, box: r.box };
            });
            const buttons = make('div', 'bx-pr-row');
            const no = make('button', 'bx-pr-btn is-ghost', say.no);
            const yes = make('button', 'bx-pr-btn is-primary', say.yes);
            no.type = yes.type = 'button';
            buttons.append(no, yes);
            panel.append(title, body, ...(list.length > 1 ? [all.label] : []), ul, buttons);
            overlay.append(panel);
            const sync = () => {
                const on = rows.filter((r) => r.box.checked).length;
                all.box.checked = on === rows.length;
                all.box.indeterminate = on > 0 && on < rows.length;
                yes.disabled = on === 0;
            };
            all.box.addEventListener('change', () => { rows.forEach((r) => { r.box.checked = all.box.checked; }); sync(); });
            ul.addEventListener('change', sync);
            const done = (items) => {
                document.removeEventListener('keydown', onKey, true);
                overlay.remove();
                if (back && back.isConnected) { try { back.focus({ preventScroll: true }); } catch (e) { /* gone */ } }
                resolve(items);
            };
            const onKey = (event) => {
                if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); done([]); return; }
                if (event.key !== 'Tab') return;
                const stops = [...panel.querySelectorAll('input,button:not([disabled])')];
                const at = stops.indexOf(document.activeElement);
                const next = event.shiftKey ? (at <= 0 ? stops.length - 1 : at - 1) : (at === stops.length - 1 ? 0 : at + 1);
                event.preventDefault();
                stops[next].focus();
            };
            no.addEventListener('click', () => done([]));
            yes.addEventListener('click', () => done(rows.filter((r) => r.box.checked).map((r) => r.item)));
            document.addEventListener('keydown', onKey, true);
            // Locking the page takes the question away unanswered
            document.addEventListener('boxed:locked', () => { if (overlay.isConnected) done([]); }, { once: true });
            document.body.append(overlay);
            no.focus();
        });
    }

    window.BoxedPlaceReview = { ensure, confirmAll, gather, prove, ask };
})();
