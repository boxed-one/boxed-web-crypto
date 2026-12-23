/**
 * Folder download links, the owner's side (needs js/folder-link-keys.js, js/keys.js and js/names.js, unlocked).
 *
 * Making a link: the owner's browser lists the folder (names opened here), makes a random link key, seals every
 * folder and file with it (js/folder-link-keys.js) and sends them in batches of 200 to a draft that visitors can't
 * open, then finishes it. Left out, and listed for the owner: what this browser can't prove belongs in the folder
 * (js/places.js, after asking with js/place-review.js) and items whose names can't be opened (with what's inside).
 * What the link is of, and whether later additions go in by themselves, is signed by the owner's browser (root_proof).
 * The owner keeps a copy of the link key sealed with the account's name key, which the server never has, and bound
 * to the folder, so the server can't swap in a key of its own for later additions.
 */
(function () {
  'use strict';

  const API = 'includes/folder_links_api.php';
  const BATCH = 200;
  const MAX_FILES = 5000;
  const MAX_FOLDERS = 1000;
  const OWNER_LABEL = 'boxed-folder-link-owner-v2|';
  const K = () => window.BoxedFolderLinkKeys;

  const tooMany = (counts) => counts.files > MAX_FILES
    ? 'A folder link can hold up to 5,000 files. Make links to the folders inside it instead.'
    : counts.folders > MAX_FOLDERS ? 'A folder link can hold up to 1,000 folders. Make links to the folders inside it instead.' : null;

  async function call(action, body, query) {
    const url = `${API}?action=${action}${query ? `&${query}` : ''}`;
    const send = body === undefined ? window.fetch : (window.csrfFetch || window.fetch);
    const response = await send(url, body === undefined
      ? { credentials: 'same-origin' }
      : { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const data = await response.json().catch(() => null);
    if (!data || !data.success) throw Object.assign(new Error((data && data.message) || 'Something went wrong. Please try again.'), { status: response.status, data });
    return data;
  }

  /** The folder as it is now, names opened in this browser */
  async function tree(query) {
    const names = window.BoxedNames;
    const send = names && names.rawFetch ? names.rawFetch : window.fetch;
    const response = await send(`${API}?action=tree&${query}`, { credentials: 'same-origin' });
    const data = await response.json().catch(() => null);
    if (!data || !data.success) throw new Error((data && data.message) || 'Could not read this folder. Please try again.');
    if (data.too_many) throw new Error(tooMany(data.counts) || 'This folder is too big for one link.');
    if (names && typeof names.fillNames === 'function') await names.fillNames(data, { quiet: true });
    return data;
  }

  const lockedName = (row) => {
    const locked = (window.BoxedNames && window.BoxedNames.LOCKED_NAME) || 'Locked name';
    return typeof row.name !== 'string' || row.name === '' || row.name === locked || row.name === 'A shared item';
  };

  async function ownerAes() {
    const names = window.BoxedNames;
    const key = names && typeof names.accountNameKey === 'function' ? await names.accountNameKey() : null;
    if (!key) throw new Error('Unlock your files first, then try again.');
    return key;
  }

  // Bound to the link and its folder, so the server can't hand back the key of another link, or of a removed one
  const ownerAad = (linkId, folderId) => new TextEncoder().encode(`${OWNER_LABEL}${Number(linkId)}|${Number(folderId)}`);

  async function sealForOwner(linkId, folderId, raw) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ownerAad(linkId, folderId) }, await ownerAes(), raw));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv);
    out.set(ct, 12);
    return K().toB64(out);
  }

  async function openForOwner(linkId, folderId, sealed) {
    try {
      const all = K().fromB64(sealed);
      const raw = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: all.subarray(0, 12), additionalData: ownerAad(linkId, folderId) }, await ownerAes(), all.subarray(12)));
      if (raw.length !== 32) throw new Error('bad');
      return raw;
    } catch (e) {
      throw new Error('This link\'s key could not be opened. Please refresh the page and try again.');
    }
  }

  function linkUrl(token, raw) {
    const base = String((window.location && window.location.origin) || '').replace(/^http:/, 'https:');
    return `${base}/share.php?t=${encodeURIComponent(token)}#${K().fragment(raw)}`;
  }

  /**
   * Which items can go in the link, from a tree: folders whose names open (and every folder above them does), and
   * files in those whose names open and that are proven to belong there. leftOut lists the rest. uid: the linked
   * folder's, from the link's own signed root (rootOf).
   */
  async function choose(data, uid) {
    const chk = await window.BoxedPlaces.check({ type: 'folder', id: Number(data.folder_id), uid }, data.folders);
    const folders = new Map(data.folders.map((f) => [Number(f.id), f]));
    const ok = new Map();
    const leftOut = { unconfirmed: [], locked: [] };
    const usable = async (id) => {
      if (ok.has(id)) return ok.get(id);
      const f = folders.get(id);
      let good = !!f && !lockedName(f) && (await chk.folder(id)) !== undefined;
      if (good && f.parent_id !== null) good = await usable(Number(f.parent_id));
      ok.set(id, good);
      return good;
    };
    for (const f of data.folders) {
      const id = Number(f.id);
      if (lockedName(f)) leftOut.locked.push(`d${id}`);
      await usable(id);
    }
    const files = [];
    for (const f of data.files) {
      const folder = folders.get(Number(f.folder_id));
      if (!(await usable(Number(f.folder_id)))) { if (folder && !lockedName(folder)) leftOut.unconfirmed.push(Number(f.id)); continue; }
      if (lockedName(f)) { leftOut.locked.push(`f${f.id}`); continue; }
      if (!f.owner_grant || !(await chk.file(f)) || !(await window.BoxedKeys.grantConfirmed({ id: f.id, owner_grant: f.owner_grant, grant_mac: f.grant_mac }))) {
        leftOut.unconfirmed.push(Number(f.id));
        continue;
      }
      files.push(f);
    }
    return { folders: data.folders.filter((f) => ok.get(Number(f.id))), files, leftOut };
  }

  /** The linked folder's uid, if the owner's browser signed it for this link as it is set now; null otherwise */
  const rootOf = (linkId, data) => window.BoxedPlaces.rootUid('link', Number(linkId), data.root_proof, data.mode);

  /** Asks about what can't be proven to belong in the link (only: just these ids), then reads the folder again */
  async function checked(linkId, mode, options) {
    await window.BoxedPlaceReview.ensure({ link: Number(linkId), mode }, options);
    const data = await tree(`link_id=${Number(linkId)}`);
    return { data, chosen: await choose(data, await rootOf(linkId, data)) };
  }

  /** One item as the server takes it: sealed with the link key, a file's key locked with it */
  async function sealOne(kLink, linkId, kind, row) {
    const key = K();
    if (kind === 'folder') {
      const parent = row.parent_id === null ? null : `d${row.parent_id}`;
      return { kind, id: Number(row.id), parent: row.parent_id === null ? null : Number(row.parent_id), sealed: await key.sealItem(kLink, linkId, `d${row.id}`, { name: row.name, parent }) };
    }
    const priv = window.BoxedKeys.getCurrentUserPrivateKeyOrThrow();
    const kFile = await window.BoxedKeys.decryptFileKeyForCurrentUser(priv, row.owner_grant, Number(row.id), row.grant_mac ?? null);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kFile));
    try {
      return {
        kind, id: Number(row.id), parent: Number(row.folder_id), stored_name: row.stored_name,
        sealed: await key.sealItem(kLink, linkId, `f${row.id}`, { name: row.name, parent: `d${row.folder_id}`, stored_name: row.stored_name }),
        key: await key.lockFileKey(kLink, linkId, `f${row.id}`, raw),
      };
    } finally {
      raw.fill(0);
    }
  }

  /**
   * Seals and sends the given rows in batches of 200, then finishes the link. onProgress({done, total}) per batch.
   * automatic: the owner wasn't asked, so the server refuses anything someone else is behind.
   */
  async function send(linkId, kLink, rows, held, onProgress, automatic = false) {
    const total = held + rows.length;
    let done = held;
    for (let i = 0; i < rows.length; i += BATCH) {
      const batch = [];
      for (const r of rows.slice(i, i + BATCH)) batch.push(await sealOne(kLink, linkId, r.kind, r.row));
      await call('items', { link_id: linkId, items: batch, automatic });
      done += batch.length;
      if (onProgress) onProgress({ done, total });
    }
    return total;
  }

  const rowsOf = (chosen) => [
    ...chosen.folders.map((row) => ({ kind: 'folder', row, id: `d${row.id}` })),
    ...chosen.files.map((row) => ({ kind: 'file', row, id: `f${row.id}` })),
  ];

  /**
   * Makes a folder link. options: {mode: 'ask'|'auto'|'off', expires_at, password, max_downloads, require_account,
   * allowed_emails}. Returns {linkId, url, leftOut: {unconfirmed: [file ids], locked: ['f12', 'd5']}}.
   * A failure part way leaves a draft, which finishDraft completes (or the daily cleanup removes after a day).
   */
  async function create(folderId, options, onProgress) {
    await tree(`folder_id=${Number(folderId)}`); // refuses a folder that's too big before anything is made
    const { raw, key } = await K().makeLinkKey();
    try {
      const made = await call('create', { ...(options || {}), folder_id: Number(folderId) });
      const linkId = Number(made.link_id);
      await call('bind', { link_id: linkId, owner_key: await sealForOwner(linkId, folderId, raw) });
      const { chosen } = await checked(linkId, (options && options.mode) || 'ask', { fresh: true });
      if (!chosen.folders.length) {
        await call('revoke', { link_id: linkId });
        throw new Error('No link was made, because the folder was left out.');
      }
      const count = await send(linkId, key, rowsOf(chosen), 0, onProgress);
      await call('finish', { link_id: linkId, count });
      return { linkId, url: linkUrl(made.token, raw), leftOut: chosen.leftOut };
    } finally {
      raw.fill(0);
    }
  }

  /** The link key from the owner's copy, and the folder as it is now */
  async function linkKeyFor(linkId) {
    const data = await tree(`link_id=${Number(linkId)}`);
    const raw = await openForOwner(linkId, data.folder_id, data.owner_key);
    return { data, raw, key: await K().importLinkKey(raw) };
  }

  /** Completes a draft left by a closed tab: sends what the server doesn't hold yet, then finishes it */
  async function finishDraft(linkId, onProgress) {
    const { data, raw, key } = await linkKeyFor(linkId);
    try {
      const held = new Set(data.held);
      const { chosen } = await checked(linkId, data.mode, { again: true });
      const rows = rowsOf(chosen).filter((r) => !held.has(r.id));
      const count = await send(Number(linkId), key, rows, held.size, onProgress);
      await call('finish', { link_id: Number(linkId), count });
      return { linkId: Number(linkId), url: linkUrl(data.token, raw), leftOut: chosen.leftOut };
    } finally {
      raw.fill(0);
    }
  }

  /**
   * Adds (or brings up to date) the given items, ['f12', 'd5'], in a working link: Review's Add, adding
   * automatically, the upload toast and the editor's question. Items that can't go in come back in leftOut.
   */
  async function addItems(linkId, ids, onProgress, options) {
    const { data, raw, key } = await linkKeyFor(linkId);
    try {
      const wanted = new Set(ids.map(String));
      const automatic = !!(options && options.automatic);
      // Nothing goes in by itself unless the owner's browser signed that this link adds automatically
      if (automatic && (data.mode !== 'auto' || !(await rootOf(linkId, data)))) return { added: [], leftOut: { unconfirmed: [], locked: [] } };
      const chosen = automatic ? await choose(data, await rootOf(linkId, data)) : (await checked(linkId, data.mode, { again: true, only: wanted })).chosen;
      let rows = rowsOf(chosen).filter((r) => wanted.has(r.id));
      if (automatic) {
        for (const r of rows) if (r.row.link_item && !(await sameName(linkId, key, r))) r.row.others = true;
        rows = automaticRows(data, rows);
      }
      for (let i = 0; i < rows.length; i += BATCH) await send(Number(linkId), key, rows.slice(i, i + BATCH), 0, null, automatic);
      if (onProgress) onProgress({ done: rows.length, total: rows.length });
      return { added: rows.map((r) => r.id), leftOut: chosen.leftOut };
    } finally {
      raw.fill(0);
    }
  }

  /**
   * link_item is there when a member sent the item's current name: a rename, or the same name sealed again after a key
   * change. The server can't tell which, so the name is compared with the one the link holds.
   */
  async function sameName(linkId, key, r) {
    const held = await K().openItem(key, Number(linkId), r.id, r.row.link_item).catch(() => null);
    return !!held && held.name === r.row.name;
  }

  /**
   * What adding automatically may add: never what someone else added, changed, renamed or moved (a member, a request
   * link), which waits for Review, and nothing inside a folder that was left out or that isn't in the link.
   */
  function automaticRows(data, rows) {
    const left = new Set(data.left_out || []);
    const inLink = new Set((data.held || []).filter((id) => !left.has(id)));
    inLink.add(`d${data.folder_id}`);
    const adding = new Set(rows.map((r) => r.id));
    const parentOf = (r) => (r.kind === 'folder' ? r.row.parent_id : r.row.folder_id);
    const ok = (r, depth = 0) => {
      if (r.row.others) return false;
      const parent = `d${parentOf(r)}`;
      if (inLink.has(parent)) return true;
      const up = adding.has(parent) && rows.find((x) => x.id === parent);
      return !!up && depth < 64 && ok(up, depth + 1);
    };
    return rows.filter((r) => ok(r));
  }

  const REVIEW_SHOWN = 200;

  /**
   * What changed in a link since its items were added, with names opened here: {new, changed, renamed, moved} as
   * [{id: 'f12', kind, name, others}] (at most 200 each; counts has every total), and gone (removed already).
   */
  async function review(linkId) {
    const status = await call('status', { link_id: Number(linkId) });
    const data = await tree(`link_id=${Number(linkId)}`);
    const rows = new Map([
      ...data.folders.map((f) => [`d${f.id}`, { kind: 'folder', row: f }]),
      ...data.files.map((f) => [`f${f.id}`, { kind: 'file', row: f }]),
    ]);
    const item = (id) => {
      const r = rows.get(id);
      return { id, kind: id[0] === 'f' ? 'file' : 'folder', name: r && !lockedName(r.row) ? r.row.name : 'Locked name', others: !!(r && r.row.others) };
    };
    const ref = (x) => (typeof x === 'object' ? `${x.kind === 'file' ? 'f' : 'd'}${x.id}` : `f${x}`);
    const out = { counts: {}, gone: Number(status.gone) || 0, off: !!status.off };
    for (const part of ['new', 'changed', 'renamed', 'moved']) {
      const ids = [...new Set((status[part] || []).map(ref))];
      out.counts[part] = ids.length;
      out[part] = ids.slice(0, REVIEW_SHOWN).map(item);
    }
    return out;
  }

  /** Changes what happens when something is added. Signed here, so the server can't turn on adding automatically. */
  async function setMode(linkId, mode) {
    const data = await tree(`link_id=${Number(linkId)}`);
    const uid = await rootOf(linkId, data);
    await call('update', { link_id: Number(linkId), mode, root_proof: uid ? await window.BoxedPlaces.rootProof('link', Number(linkId), uid, mode) : null });
    if (!uid && mode === 'auto') await window.BoxedPlaceReview.ensure({ link: Number(linkId), mode }, { again: true, root: true });
  }

  /** Leave out ['f12', 'd5'] from a link: they aren't added or asked about again */
  async function leaveOut(linkId, ids) {
    const items = ids.map((id) => ({ kind: String(id)[0] === 'f' ? 'file' : 'folder', id: Number(String(id).slice(1)) }));
    for (let i = 0; i < items.length; i += BATCH) await call('leave_out', { link_id: Number(linkId), items: items.slice(i, i + BATCH) });
  }

  const pending = (r) => [...r.new, ...r.changed, ...r.renamed, ...r.moved].map((i) => i.id);

  /** Brings one automatic link up to date with what this browser vouches for */
  async function catchUpLink(linkId) {
    const r = await review(linkId);
    if (r.off) return;
    const ids = pending(r);
    if (ids.length) await addItems(linkId, ids, null, { automatic: true });
  }

  // Adding automatically: the owner's next visit (js/shares.js catchUp, on unlock and after changes) adds what
  // changed in links set to Add them automatically. One run at a time.
  let autoRunning = null;
  async function autoAdd() {
    if (autoRunning) return autoRunning;
    autoRunning = (async () => {
      try {
        const links = await load();
        for (const l of links) {
          if (l.mode !== 'auto' || l.state !== 'active' || !Number(l.is_active)) continue;
          try { await catchUpLink(l.link_id); } catch (e) { /* tried again next visit */ }
        }
      } finally {
        autoRunning = null;
      }
    })();
    return autoRunning;
  }

  async function covering(folderId) {
    if (!folderId) return [];
    return (await call('covering', undefined, `folder_id=${Number(folderId)}`)).links || [];
  }

  /**
   * After this browser uploads into a folder: for each link over it, adds automatically or asks
   * ask({text, actions: ['add', 'not_now']}) → 'add' | 'not_now'. Only the files this tab uploaded (ids) are offered,
   * by name, with new folders, or a file in one would be in the link where visitors can't see it.
   */
  async function afterUpload(folderId, ask, seen, uploaded) {
    for (const l of await covering(folderId)) {
      if (seen) { if (seen.has(l.link_id)) continue; seen.add(l.link_id); }
      if (l.mode === 'auto') { await catchUpLink(l.link_id); continue; }
      if (l.mode !== 'ask') continue;
      const r = await review(l.link_id);
      const mine = [...r.new, ...r.changed].filter((i) => i.kind === 'file' && uploaded && uploaded.has(Number(i.id.slice(1))));
      if (!mine.length) continue;
      const ids = [...mine, ...r.new.filter((i) => i.kind === 'folder')].map((i) => i.id);
      const n = mine.length;
      const names = mine.slice(0, 3).map((i) => `“${i.name}”`).join(', ') + (n > 3 ? ` and ${(n - 3).toLocaleString()} more` : '');
      const answer = await (ask || askBar)({
        text: `This folder has a download link. Add ${names} to it, so people with the link get ${n === 1 ? 'it' : 'them'}?`,
        actions: ['add', 'not_now'],
      });
      if (answer === 'add') await addItems(l.link_id, ids);
    }
  }

  /**
   * After a note or document is saved: asked once per file in this tab; with Add, each later save is added too.
   */
  async function afterSave(fileId, folderId, ask) {
    const store = window.sessionStorage;
    const memo = `bxFolderLinkSave:${Number(fileId)}`;
    let choice = store ? store.getItem(memo) : null;
    if (choice === 'not_now') return;
    for (const l of await covering(folderId)) {
      if (l.mode === 'auto') { await catchUpLink(l.link_id); continue; }
      if (l.mode !== 'ask') continue;
      const r = await review(l.link_id);
      const id = `f${Number(fileId)}`;
      if (![...r.new, ...r.changed, ...r.renamed, ...r.moved].some((i) => i.id === id)) continue;
      if (!choice) {
        choice = await (ask || askBar)({ text: 'This file is in a folder with a download link. Add your changes to the link? Your later saves in this tab are added too.', actions: ['add', 'not_now'] });
        choice = choice === 'add' ? 'add' : 'not_now';
        if (store) store.setItem(memo, choice);
      }
      if (choice === 'add') await addItems(l.link_id, [id]); else return;
    }
  }

  /** The page's question: a bar at the bottom with Add to link and Not now; Not now after a minute */
  function askBar(q) {
    return new Promise((resolve) => {
      if (typeof document === 'undefined') { resolve('not_now'); return; }
      const bar = document.createElement('div');
      bar.className = 'bx-fl-ask';
      bar.setAttribute('role', 'dialog');
      bar.setAttribute('aria-live', 'polite');
      bar.style.cssText = 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);z-index:10050;max-width:min(560px,calc(100vw - 32px));display:flex;gap:12px;align-items:center;flex-wrap:wrap;padding:14px 16px;border-radius:14px;background:var(--bx-panel,#fff);color:var(--bx-ink,#1f2328);border:1px solid var(--bx-line,#e6e7ea);box-shadow:0 12px 32px rgba(15,23,42,.18);font-size:14px';
      const text = document.createElement('span');
      text.style.cssText = 'flex:1 1 260px';
      text.textContent = q.text;
      const add = document.createElement('button');
      add.type = 'button';
      add.textContent = 'Add to link';
      add.style.cssText = 'min-height:36px;padding:0 14px;border:0;border-radius:999px;background:oklch(0.62 0.11 165);color:#fff;font-weight:600;cursor:pointer';
      const later = document.createElement('button');
      later.type = 'button';
      later.textContent = 'Not now';
      later.style.cssText = 'min-height:36px;padding:0 14px;border:1px solid var(--bx-line,#e6e7ea);border-radius:999px;background:transparent;color:inherit;cursor:pointer';
      let timer = null;
      const done = (v) => { clearTimeout(timer); bar.remove(); resolve(v); };
      add.addEventListener('click', () => done('add'));
      later.addEventListener('click', () => done('not_now'));
      bar.append(text, later, add);
      document.body.appendChild(bar);
      timer = setTimeout(() => done('not_now'), 60000);
      add.focus();
    });
  }

  /** The link's address again, from the owner's copy of its key (Publicly Shared's Copy link) */
  async function urlFor(linkId) {
    const { data, raw } = await linkKeyFor(linkId);
    try { return linkUrl(data.token, raw); } finally { raw.fill(0); }
  }

  // Which of the owner's folders have a link, for the folder menu (Create or Manage). Filled by load(); a menu opened
  // before it's filled says Create, and the dialog then finds the link and offers to manage or finish it.
  let linked = null;
  // My Files redraws its Link tags on folders when this changes (bxSyncFolderLinkTags)
  const changed = () => {
    try {
      if (typeof document !== 'undefined' && document.dispatchEvent && typeof CustomEvent === 'function') document.dispatchEvent(new CustomEvent('bx-folder-links-changed'));
    } catch (e) { /* no page to tell */ }
  };
  async function load() {
    const data = await call('list');
    linked = new Map(data.links.map((l) => [Number(l.folder_id), l]));
    changed();
    return data.links;
  }
  const linkFor = (folderId) => (linked && linked.get(Number(folderId))) || null;
  /** A link that's set up and turned on: the folder shows a Link tag */
  const hasLink = (folderId) => {
    const l = linkFor(folderId);
    return !!l && l.state === 'active' && Number(l.is_active) !== 0;
  };
  function remember(folderId, linkId) {
    if (!linked) linked = new Map();
    linked.set(Number(folderId), { link_id: Number(linkId), folder_id: Number(folderId), state: 'active', is_active: 1 });
    changed();
  }
  function forget(folderId) {
    if (linked) linked.delete(Number(folderId));
    changed();
  }

  window.BoxedFolderLinks = { create, finishDraft, addItems, review, leaveOut, autoAdd, afterUpload, afterSave, setMode, urlFor, call, load, linkFor, hasLink, remember, forget, MAX_FILES, MAX_FOLDERS };

  /**
   * Watches this tab's finished uploads (js/direct-upload.js, Notes, the document editor: all finish through
   * direct_upload.php): new files ask once per link a little after the last one finishes; a saved file asks afterSave's
   * question. Nothing is asked of an account with no folder links.
   */
  function watchUploads() {
    const before = window.fetch;
    if (typeof before !== 'function') return;
    const folders = new Map(); // folder id -> ids of the files this tab just put there
    let timer = null;
    const flush = async () => {
      const list = [...folders];
      const ids = new Set(list.flatMap(([, files]) => [...files]));
      folders.clear();
      const seen = new Set();
      for (const [f] of list) await afterUpload(f, null, seen, ids).catch(() => {});
    };
    window.fetch = async function (input, init) {
      const response = await before.apply(this, arguments);
      try {
        const url = typeof Request !== 'undefined' && input instanceof Request ? input.url : String(input);
        const m = /direct_upload\.php\?action=(complete|complete_batch)(?:&|$)/.exec(url);
        if (m && response.ok && linked && linked.size) {
          let body = {};
          try { body = JSON.parse((init && typeof init.body === 'string' && init.body) || '{}'); } catch (e) { body = {}; }
          response.clone().json().then((data) => {
            const results = m[1] === 'complete' ? [data] : ((data && data.results) || []);
            const sent = m[1] === 'complete' ? [body] : (Array.isArray(body.uploads) ? body.uploads : []);
            results.forEach((r, i) => {
              const item = r && r.success && r.item;
              if (!item || item.folder_id === null || item.folder_id === undefined) return;
              if (sent[i] && sent[i].replaces_file_id) afterSave(item.id, item.folder_id).catch(() => {});
              else {
                const at = Number(item.folder_id);
                if (!folders.has(at)) folders.set(at, new Set());
                folders.get(at).add(Number(item.id));
              }
            });
            if (folders.size) { clearTimeout(timer); timer = setTimeout(flush, 2500); }
          }).catch(() => {});
        }
      } catch (e) { /* never in the way */ }
      return response;
    };
  }

  // The dashboard learns which folders have links once it's open (nothing to do on the visitor's page)
  if (typeof document !== 'undefined' && document.getElementById && window.csrfFetch) {
    watchUploads();
    const start = () => { if (document.getElementById('my-files-container') || document.querySelector('[data-page]')) load().catch(() => {}); };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else setTimeout(start, 0);
  }
})();
