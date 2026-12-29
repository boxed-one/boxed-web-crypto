/**
 * One download link for several picked files and folders ("a set link"), the owner's side. Needs js/folder-links.js,
 * js/places.js and js/place-review.js, unlocked. Items are sealed exactly as a folder link's. What differs: the link is
 * of no folder, so a picked thing has no parent in it, nothing ever joins by itself, and the owner's copy of the link key
 * is bound to folder number 0. The server checks every item against the account (includes/SetLinks.php).
 *
 *   BoxedSetLinks.create([{type: 'file'|'folder', id, name}], options, onProgress) -> {linkId, url, leftOut}
 *   BoxedSetLinks.add(linkId, items)   contents(linkId)   update(linkId)   check(items)   say(row)
 */
(function () {
  'use strict';

  const MAX_FILES = 500;
  const MAX_FOLDERS = 100;
  const FL = () => window.BoxedFolderLinks;
  const letter = (type) => (type === 'folder' ? 'd' : 'f');
  const TOO_MANY = 'One link can hold up to 500 files and 100 folders. Pick fewer, or put them in a folder and make a link to that.';

  /** What the server has for the picked things (and what's in the folders among them), names opened here */
  async function tree(body) {
    const response = await window.csrfFetch('includes/folder_links_api.php?action=set_tree&quiet=1', {
      method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    const data = await response.json().catch(() => null);
    if (data && data.too_many) throw new Error(TOO_MANY);
    if (!data || !data.success) throw new Error((data && data.message) || 'These items could not be read. Please try again.');
    await window.BoxedNames.fillNames(data, { quiet: true });
    return data;
  }

  /**
   * Which rows can go in: a picked thing whose key and name this browser vouches for and that is the one picked here by
   * that name, and in a picked folder what is proven to belong there. names: 'f12' -> the name it was picked by.
   */
  async function choose(data, names) {
    const P = window.BoxedPlaces;
    const locked = FL().inner.lockedName;
    const leftOut = { unconfirmed: [], locked: [] };
    const folders = new Map(data.folders.map((f) => [Number(f.id), f]));
    const mine = async (type, row) => {
      const p = await P.read(type, row);
      const called = names.get(`${letter(type)}${Number(row.id)}`);
      return !!p && p.keyOk && p.nameOk && (called === undefined || called === row.name) ? p : null;
    };
    // Each picked folder is the root of its own proof
    const roots = new Map();
    for (const f of data.folders) {
      if (f.parent_id !== null) continue;
      const p = locked(f) ? null : await mine('folder', f);
      roots.set(Number(f.id), p ? await P.check({ type: 'folder', id: Number(f.id), uid: p.uid }, data.folders) : null);
    }
    const rootOf = (id) => {
      for (let n = 0; n < 200; n++) {
        const f = folders.get(Number(id));
        if (!f || f.parent_id === null) return f ? Number(f.id) : null;
        id = f.parent_id;
      }
      return null;
    };
    const ok = new Map();
    const usable = async (id) => {
      if (ok.has(id)) return ok.get(id);
      ok.set(id, false); // a loop ends here
      const f = folders.get(id);
      const chk = roots.get(rootOf(id));
      let good = !!f && !!chk && !locked(f) && (await chk.folder(id)) !== undefined;
      if (good && f.parent_id !== null) good = await usable(Number(f.parent_id));
      ok.set(id, good);
      return good;
    };
    const rows = [];
    for (const f of data.folders) {
      if (await usable(Number(f.id))) rows.push({ kind: 'folder', row: f, id: `d${f.id}` });
      else if (locked(f)) leftOut.locked.push(`d${f.id}`);
      else leftOut.unconfirmed.push(`d${f.id}`);
    }
    // The server wants a folder in the link before what's in it
    const depth = (f) => { let n = 0; for (let at = f; at && at.parent_id !== null && n < 200; at = folders.get(Number(at.parent_id))) n++; return n; };
    rows.sort((a, b) => depth(a.row) - depth(b.row));
    for (const f of data.files) {
      const id = `f${f.id}`;
      const inside = f.folder_id !== null;
      if (inside && !(await usable(Number(f.folder_id)))) { leftOut.unconfirmed.push(id); continue; }
      if (locked(f)) { leftOut.locked.push(id); continue; }
      const good = f.owner_grant && (inside ? await roots.get(rootOf(f.folder_id)).file(f) : await mine('file', f))
        && await window.BoxedKeys.grantConfirmed({ id: f.id, owner_grant: f.owner_grant, grant_mac: f.grant_mac });
      if (good) rows.push({ kind: 'file', row: f, id }); else leftOut.unconfirmed.push(id);
    }
    return { rows, leftOut };
  }

  const wanted = (items) => items.map((i) => ({ kind: i.type === 'folder' ? 'folder' : 'file', id: Number(i.id) }));
  const namesOf = (items) => new Map(items.filter((i) => typeof i.name === 'string' && i.name !== '').map((i) => [`${letter(i.type)}${Number(i.id)}`, i.name]));

  /** The picked things as the server has them. An answer about anything that wasn't picked is never used */
  async function pickedTree(items) {
    const data = await tree({ items: wanted(items) });
    const picked = new Set(items.map((i) => `${letter(i.type)}${Number(i.id)}`));
    const others = [...data.folders.filter((f) => f.parent_id === null).map((f) => `d${f.id}`), ...data.files.filter((f) => f.folder_id === null).map((f) => `f${f.id}`)].filter((id) => !picked.has(id));
    if (others.length) throw new Error('The answer from Boxed didn\'t match what you picked, so nothing was done. Please refresh the page and try again.');
    return data;
  }

  /** Reads and checks what was picked. ask: things this browser never vouched for are asked about once */
  async function check(items, { ask = true } = {}) {
    const names = namesOf(items);
    let data = await pickedTree(items);
    let chosen = await choose(data, names);
    if (ask && chosen.leftOut.unconfirmed.length && window.BoxedPlaceReview) {
      await window.BoxedPlaceReview.ensure({}, { only: new Set(chosen.leftOut.unconfirmed), again: true, fresh: true });
      data = await pickedTree(items);
      chosen = await choose(data, names);
    }
    return { ...chosen, linksOff: Number(data.links_off) || 0 };
  }

  /** options: {expires_at, password, max_downloads, require_account}. If anything fails part way, the unfinished link is removed */
  async function create(items, options, onProgress) {
    const { rows, leftOut } = await check(items);
    if (!rows.some((r) => r.kind === 'file')) throw new Error(rows.length ? 'There are no files in what you picked.' : 'No link was made, because nothing you picked could be confirmed.');
    const { inner, call } = FL();
    const { raw, key } = await window.BoxedFolderLinkKeys.makeLinkKey();
    let linkId = null;
    try {
      const made = await call('create', { ...(options || {}), set: true });
      linkId = Number(made.link_id);
      await call('bind', { link_id: linkId, owner_key: await inner.sealForOwner(linkId, 0, raw) });
      const count = await inner.send(linkId, key, rows, 0, onProgress);
      await call('finish', { link_id: linkId, count });
      return { linkId, url: inner.linkUrl(made.token, raw), leftOut };
    } catch (error) {
      if (linkId) await call('revoke', { link_id: linkId }).catch(() => {});
      throw error;
    } finally {
      raw.fill(0);
    }
  }

  async function withKey(linkId, work) {
    const { data, raw, key } = await FL().inner.linkKeyFor(linkId);
    try { return await work(data, key); } finally { raw.fill(0); }
  }

  /** Puts more files and folders in a link that's there */
  async function add(linkId, items, onProgress) {
    const { rows, leftOut } = await check(items);
    return withKey(linkId, async (data, key) => {
      const held = FL().inner.inLinkNow(data);
      // One that's in the link already, perhaps inside a folder, stays where it is
      const fresh = rows.filter((r) => !held.has(r.id));
      const has = new Set([...data.files.map((f) => `f${f.id}`), ...fresh.map((r) => r.id)]);
      const files = [...has].filter((id) => id[0] === 'f').length;
      const folders = new Set([...data.folders.map((f) => `d${f.id}`), ...fresh.filter((r) => r.kind === 'folder').map((r) => r.id)]).size;
      if (files > MAX_FILES || folders > MAX_FOLDERS) throw new Error(TOO_MANY);
      if (fresh.length) await FL().inner.send(Number(linkId), key, fresh, 0, onProgress);
      FL().itemsChanged();
      return { added: fresh.map((r) => r.id), already: rows.length - fresh.length, leftOut };
    });
  }

  /** What the link holds now: [{id: 'f12', kind, parent: 'd5'|null, name, locked, size}] */
  async function contents(linkId) {
    const data = await tree({ link_id: Number(linkId) });
    const locked = FL().inner.lockedName;
    const item = (kind, row, parent) => ({ id: `${letter(kind)}${row.id}`, kind, parent: parent === null ? null : `d${parent}`, name: locked(row) ? 'Locked name' : row.name, locked: locked(row), size: Number(row.size) || 0 });
    return [...data.folders.map((f) => item('folder', f, f.parent_id)), ...data.files.map((f) => item('file', f, f.folder_id))];
  }

  /** Files changed or renamed since they were added: [{id: 'f12', name}] */
  async function changed(linkId) {
    const status = await FL().call('status', { link_id: Number(linkId) });
    const ref = (x) => (typeof x === 'object' ? `${letter(x.kind)}${x.id}` : `f${x}`);
    const ids = new Set((status.changed || []).map(ref));
    const renamed = (status.renamed || []).map(ref).filter((id) => !ids.has(id));
    // Sharing a file seals its name again, which looks like a new name to the server: only a name that reads differently counts
    if (renamed.length) {
      await withKey(linkId, async (data, key) => {
        const rows = new Map([...data.files.map((f) => [`f${f.id}`, f]), ...data.folders.map((f) => [`d${f.id}`, f])]);
        for (const id of renamed) {
          const row = rows.get(id);
          const held = row && row.link_item ? await window.BoxedFolderLinkKeys.openItem(key, Number(linkId), id, row.link_item).catch(() => null) : null;
          if (row && !(held && !FL().inner.lockedName(row) && held.name === row.name)) ids.add(id);
        }
      });
    }
    return ids.size ? (await contents(linkId)).filter((i) => ids.has(i.id)) : [];
  }

  /** Brings those files up to date in the link. The owner pressed it. */
  async function update(linkId, ids) {
    const want = new Set(ids);
    return withKey(linkId, async (_, key) => {
      const { rows, leftOut } = await choose(await tree({ link_id: Number(linkId) }), new Map());
      const now = rows.filter((r) => want.has(r.id));
      if (now.length) await FL().inner.send(Number(linkId), key, now, 0);
      FL().itemsChanged();
      return { added: now.map((r) => r.id), leftOut };
    });
  }

  const count = (n, one) => `${Number(n).toLocaleString()} ${one}${Number(n) === 1 ? '' : 's'}`;
  /** "12 files", "2 folders", "5 items": a set link's row has no name of its own */
  const say = (l) => {
    // Folders among them bring more files than were picked, so files are counted only when there are no folders
    if (!Number(l.folders)) return count(l.files, 'file');
    return count(l.items, 'item');
  };

  window.BoxedSetLinks = { create, add, check, contents, changed, update, say, count, MAX_FILES, MAX_FOLDERS };
})();
