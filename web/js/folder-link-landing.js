/**
 * The page a folder download link opens: share.php?t=<token>#k=<link key> for a folder.
 *
 * The server sends the link's items sealed (the info call). This page opens each with the key
 * from the address, which the server never sees (js/folder-link-keys.js), and builds the folders from the parents
 * sealed inside the items, never from what the server says. An item that doesn't open, or whose folder isn't in the
 * link, isn't shown. A file is fetched only after this visit is counted (download), and only if the address the server
 * hands out is for the very object sealed in the item (a changed or swapped file is refused); its contents are then
 * checked as they're decrypted. Download all uses js/bulk-download.js (a folder on disk, or a ZIP).
 */
(function () {
  'use strict';

  const API = 'includes/folder_links_api.php';
  const ZIP_MEMORY_LIMIT = 2 * 1024 * 1024 * 1024;
  const NOTE_LIMIT = 4 * 1048576;
  const K = () => window.BoxedFolderLinkKeys;

  // ------------------------------------------------------------------------------------------- opening the items

  /** Every item that opens with the link key, as {id, kind, item_id, name, parent, stored_name, key, size, state} */
  async function openAll(kLink, linkId, items) {
    const out = [];
    for (const it of items || []) {
      const id = `${it.kind === 'file' ? 'f' : 'd'}${Number(it.item_id)}`;
      try {
        const opened = await K().openItem(kLink, linkId, id, it.sealed);
        if (it.kind === 'file' && typeof opened.stored_name !== 'string') continue;
        out.push({
          id, kind: it.kind === 'file' ? 'file' : 'folder', item_id: Number(it.item_id), name: opened.name, parent: opened.parent,
          stored_name: opened.stored_name || null, key: it.key || null, size: Number(it.size) || 0, type: it.type || null, state: it.state || 'ok',
        });
      } catch (e) { /* not listed */ }
    }
    return out;
  }

  const byName = (a, b) => (a.kind === b.kind ? 0 : a.kind === 'folder' ? -1 : 1)
    || String(a.name).localeCompare(String(b.name), undefined, { sensitivity: 'base', numeric: true }) || (a.id < b.id ? -1 : 1);

  /**
   * The folders as sealed: the one top folder (sealed with no parent), and under it everything whose sealed parent is
   * reachable from it. Returns {root, children: Map(folder id → sorted items), all: [the root and every reachable item], byId}.
   */
  function buildTree(opened) {
    const tops = opened.filter((i) => i.kind === 'folder' && i.parent === null);
    const root = tops.length === 1 ? tops[0] : null;
    const children = new Map();
    const all = [];
    const byId = new Map();
    if (!root) return { root: null, children, all, byId };
    const under = new Map();
    for (const item of opened) {
      if (item === root || item.parent === null) continue;
      if (!under.has(item.parent)) under.set(item.parent, []);
      under.get(item.parent).push(item);
    }
    const seen = new Set([root.id]);
    byId.set(root.id, root);
    all.push(root);
    const queue = [root];
    while (queue.length) {
      const folder = queue.shift();
      const list = (under.get(folder.id) || []).filter((i) => !seen.has(i.id)).sort(byName);
      list.forEach((i) => { seen.add(i.id); byId.set(i.id, i); all.push(i); if (i.kind === 'folder') queue.push(i); });
      children.set(folder.id, list);
    }
    return { root, children, all, byId };
  }

  // ------------------------------------------------------------------------------------------- Download all

  const RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;
  function safeName(name) {
    let clean = String(name || '').replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').replace(/[. ]+$/, '').trim();
    if (!clean) clean = 'Untitled';
    if (RESERVED.test(clean)) clean = `_${clean}`;
    return clean.slice(0, 200);
  }
  function uniqueIn(taken, name) {
    let candidate = name;
    const dot = name.lastIndexOf('.');
    const [base, ext] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ''];
    for (let n = 2; taken.has(candidate.toLowerCase()); n++) candidate = `${base} (${n})${ext}`;
    taken.add(candidate.toLowerCase());
    return candidate;
  }

  /** Where each file goes in a download of the whole link: {title, dirs, items: [{id, path, size, item}], totalBytes} */
  function zipPlan(tree) {
    const dirs = [];
    const items = [];
    const walk = (folderId, prefix) => {
      const taken = new Set();
      for (const item of tree.children.get(folderId) || []) {
        if (item.kind === 'folder') {
          const path = prefix + uniqueIn(taken, safeName(item.name));
          dirs.push(path);
          walk(item.id, `${path}/`);
        } else if (item.state !== 'updating') {
          items.push({ id: item.id, path: prefix + uniqueIn(taken, safeName(item.name)), size: item.size, item });
        }
      }
    };
    if (tree.root) walk(tree.root.id, '');
    return { title: safeName(tree.root ? tree.root.name : 'Download'), dirs, items, totalBytes: items.reduce((s, i) => s + i.size, 0) };
  }

  /** Why Download all can't run in this browser, or null */
  function tooBig(totalBytes, canPickFolder, canPickFile) {
    if (totalBytes <= ZIP_MEMORY_LIMIT || canPickFolder || canPickFile) return null;
    return 'This folder is over 2 GB, too big to save at once in this browser. Download the files one by one, or open the link in Chrome or Edge.';
  }

  /** A note small enough to read on the page, as file links offer */
  function noteAction(item) {
    return item && item.kind === 'file' && /\.(md|markdown)$/i.test(String(item.name)) && item.size > 0 && item.size < NOTE_LIMIT ? 'Read the note here' : null;
  }

  // ------------------------------------------------------------------------------------------- the server

  async function post(action, body) {
    const response = await window.fetch(`${API}?action=${action}`, {
      method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    const data = await response.json().catch(() => null);
    return { status: response.status, data: data || {} };
  }

  const NOT_WORKING = 'This link isn\'t working. It may have expired or been turned off. Ask the person who shared it for a new link.';

  /** Opens the link: {token, linkId, key, tree, signedIn} or throws with a message for the visitor (error.code too) */
  async function load(token, hash) {
    let raw;
    try { raw = K().fromFragment(hash); } catch (e) { throw Object.assign(new Error(e.message), { code: 'no_key' }); }
    const key = await K().importLinkKey(raw);
    raw.fill(0);
    const r = await post('info', { token });
    if (r.status !== 200 || !r.data.success) {
      const code = r.data.error || 'invalid_or_expired';
      throw Object.assign(new Error(code === 'invalid_or_expired' ? NOT_WORKING : (r.data.message || NOT_WORKING)), { code });
    }
    const linkId = Number(r.data.link_id);
    const tree = buildTree(await openAll(key, linkId, r.data.items));
    if (!tree.root) throw Object.assign(new Error('This link couldn\'t be opened. Check that you have the whole link, including everything after #.'), { code: 'no_open' });
    return { token, linkId, key, tree, counted: !!r.data.counted, signedIn: !!r.data.signed_in };
  }

  /** Counts this visit toward the link's download limit, once */
  async function count(view) {
    if (view.counted) return;
    const r = await post('download', { token: view.token, kind: 'file' });
    if (r.status !== 200 || !r.data.success) throw new Error(r.data.message || NOT_WORKING);
    view.counted = true;
  }

  function objectOf(url) {
    try { return decodeURIComponent(new URL(url).pathname.split('/').pop() || ''); } catch (e) { return ''; }
  }

  /** A short address for one file, checked to be for the object sealed in its item: {url, metadata} */
  // An address for one piece of a file; without from and to, the first piece, which is all of a small file
  async function fileUrl(view, item, from, to) {
    await count(view);
    const r = await post('file_url', { token: view.token, item_id: item.item_id, ...(from === undefined ? { lock: 1 } : { from, to }) });
    if (r.status === 404) throw Object.assign(new Error('This file is no longer in the link.'), { permanent: true });
    if (r.status === 409) throw Object.assign(new Error('This file is being updated. Try again later.'), { permanent: true });
    if (r.status !== 200 || !r.data.success || !r.data.url) throw window.BoxedChunked.noLink(r.data, 'Could not get this file. Try again.');
    if (objectOf(r.data.url) !== item.stored_name) {
      throw Object.assign(new Error('This isn\'t the file that was shared, so it wasn\'t opened.'), { permanent: true, isIntegrity: true });
    }
    let metadata = r.data.encryption_metadata;
    if (typeof metadata === 'string') { try { metadata = JSON.parse(metadata); } catch (e) { metadata = null; } }
    if (!metadata) throw Object.assign(new Error('This file is missing its encryption details.'), { permanent: true });
    return { url: r.data.url, from: r.data.from, to: r.data.to, metadata };
  }

  async function fileKeyRaw(view, item) {
    try {
      return await K().unlockFileKey(view.key, view.linkId, item.id, item.key);
    } catch (e) {
      throw Object.assign(new Error('This file\'s key couldn\'t be opened, so it wasn\'t downloaded.'), { permanent: true, isIntegrity: true });
    }
  }

  const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
  const fromB64 = (s) => K().fromB64(s);

  /** One file's decrypted bytes in order to write(); each piece is checked as it's decrypted */
  async function streamItem(view, item, write, signal, onBytes) {
    const first = await fileUrl(view, item);
    const raw = await fileKeyRaw(view, item);
    try {
      const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
      const metadata = first.metadata;
      if (window.BoxedChunked && window.BoxedChunked.isChunked(metadata)) {
        await window.BoxedChunked.decryptStream({
          getUrl: window.BoxedChunked.linkSource(first, async (host, from, to) => (await fileUrl(view, item, from, to)).url),
          key, metadata, signal, onProgress: onBytes || (() => {}), onChunk: async (plain) => write(new Uint8Array(plain)),
        });
        return;
      }
      // Older files: one encrypted piece, checked whole
      const response = await window.fetch(first.url, { signal, headers: { Range: `bytes=${first.from}-${first.to}` } });
      if (!response.ok) throw new Error(`Storage responded ${response.status}`);
      const cipher = await response.arrayBuffer();
      if (onBytes) onBytes(cipher.byteLength);
      const fail = () => Object.assign(new Error('This file failed its integrity check. It may be damaged or may have been tampered with.'), { permanent: true, isIntegrity: true });
      if (metadata.hmac) {
        const mac = await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
        if (hex(await crypto.subtle.sign('HMAC', mac, cipher)) !== String(metadata.hmac).toLowerCase()) throw fail();
      }
      let plain;
      try { plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(metadata.iv) }, key, cipher); } catch (e) { throw fail(); }
      await write(new Uint8Array(plain));
    } finally {
      raw.fill(0);
    }
  }

  /** A whole (small) file, for notes and tests */
  async function readFile(view, item) {
    const parts = [];
    await streamItem(view, item, async (bytes) => { parts.push(bytes); });
    const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }

  const api = { openAll, buildTree, zipPlan, tooBig, noteAction, load, count, fileUrl, streamItem, readFile, safeName };
  window.BoxedFolderLinkLanding = api;

  // ------------------------------------------------------------------------------------------- the page

  if (typeof document === 'undefined' || !document.getElementById) return;

  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
    return `${(bytes / 1024 ** i).toFixed(i ? 1 : 0)} ${units[i]}`;
  }
  const typeFor = (name) => (window.BoxedNames && window.BoxedNames.typeForName ? window.BoxedNames.typeForName(name) : null) || 'application/octet-stream';

  function start() {
    const root = document.getElementById('folder-link-root');
    if (!root) return;
    const token = root.getAttribute('data-token') || '';
    const status = document.getElementById('fl-status');
    const list = document.getElementById('fl-list');
    const crumbs = document.getElementById('fl-crumbs');
    const title = document.getElementById('fl-title');
    const summary = document.getElementById('fl-summary');
    const allBtn = document.getElementById('fl-all');
    const note = document.getElementById('fl-note');
    const say = (text, error) => { status.textContent = text || ''; status.classList.toggle('is-error', !!error); status.hidden = !text; };
    // The key stays in the address only as long as needed: it's in this page's memory from here on
    const hash = window.location.hash;
    let view = null;
    let current = null;

    function show(folderId) {
      current = folderId;
      note.hidden = true;
      note.innerHTML = '';
      const path = [];
      for (let f = view.tree.byId.get(folderId); f; f = f.parent ? view.tree.byId.get(f.parent) : null) path.unshift(f);
      crumbs.innerHTML = path.map((f, i) => i === path.length - 1
        ? `<span aria-current="page">${esc(f.name)}</span>`
        : `<button type="button" data-open="${esc(f.id)}">${esc(f.name)}</button><span aria-hidden="true">/</span>`).join('');
      const items = view.tree.children.get(folderId) || [];
      list.innerHTML = items.length ? items.map((item) => {
        if (item.kind === 'folder') {
          const n = (view.tree.children.get(item.id) || []).length;
          return `<li class="fl-row"><button type="button" class="fl-name" data-open="${esc(item.id)}"><span class="visit-tile"><i class="fa-solid fa-folder" aria-hidden="true"></i></span><span class="fl-text" title="${esc(item.name)}">${esc(item.name)}</span></button><span class="fl-meta">${n.toLocaleString()} item${n === 1 ? '' : 's'}</span></li>`;
        }
        const updating = item.state !== 'ok';
        const read = noteAction(item);
        return `<li class="fl-row"><span class="fl-name"><span class="visit-tile"><i class="fa-regular fa-file" aria-hidden="true"></i></span><span class="fl-text" title="${esc(item.name)}">${esc(item.name)}</span></span>
          <span class="fl-meta">${updating ? 'Being updated' : esc(formatBytes(item.size))}</span>
          <span class="fl-acts">${read && !updating ? `<button type="button" class="fl-btn" data-read="${esc(item.id)}">${esc(read)}</button>` : ''}
          <button type="button" class="fl-btn" data-get="${esc(item.id)}"${updating ? ' disabled' : ''} aria-label="Download ${esc(item.name)}"><i class="fa-solid fa-download" aria-hidden="true"></i></button></span></li>`;
      }).join('') : '<li class="fl-empty">This folder is empty.</li>';
    }

    async function getOne(item, button) {
      button.disabled = true;
      say(`Downloading ${item.name}…`);
      try {
        const first = await fileUrl(view, item);
        const raw = await fileKeyRaw(view, item);
        const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
        raw.fill(0);
        if (window.BoxedChunked && window.BoxedChunked.isChunked(first.metadata)) {
          const saved = await window.BoxedChunked.downloadFile({
            getUrl: window.BoxedChunked.linkSource(first, async (host, from, to) => (await fileUrl(view, item, from, to)).url),
            key, metadata: first.metadata, fallbackName: item.name, type: typeFor(item.name),
            onProgress: (done) => say(`Downloading ${item.name}… ${Math.round((done / Math.max(1, first.metadata.originalSize)) * 100)}%`),
          });
          say(saved ? `Downloaded ${item.name}.` : '');
        } else {
          const bytes = await readFile(view, item);
          const a = document.createElement('a');
          a.href = URL.createObjectURL(new Blob([bytes], { type: typeFor(item.name) }));
          a.download = item.name;
          document.body.appendChild(a);
          a.click();
          setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 30000);
          say(`Downloaded ${item.name}.`);
        }
      } catch (error) {
        say(error.message || 'That file couldn\'t be downloaded.', true);
      } finally {
        button.disabled = false;
      }
    }

    async function readNote(item, button) {
      button.disabled = true;
      try {
        const text = new TextDecoder().decode(await readFile(view, item));
        const md = window.BoxedMarkdown;
        const parsed = md ? md.parseFrontMatter(text) : { body: text, meta: { tags: [] } };
        note.innerHTML = `<h3>${esc(item.name.replace(/\.(md|markdown)$/i, ''))}</h3>` + (md ? md.mdToHtml(parsed.body) : `<pre>${esc(text)}</pre>`);
        note.querySelectorAll('[contenteditable]').forEach((n) => n.removeAttribute('contenteditable'));
        note.querySelectorAll('figure[data-file-id]').forEach((n) => n.remove());
        note.hidden = false;
        note.scrollIntoView({ behavior: 'smooth', block: 'start' });
      } catch (error) {
        say(error.message || 'This note couldn\'t be opened.', true);
      } finally {
        button.disabled = false;
      }
    }

    async function getAll() {
      const plan = zipPlan(view.tree);
      if (!plan.items.length) { say('There are no files to download here.', true); return; }
      const why = tooBig(plan.totalBytes, typeof window.showDirectoryPicker === 'function', typeof window.showSaveFilePicker === 'function');
      if (why) { say(why, true); return; }
      try {
        await count(view);
      } catch (error) {
        say(error.message, true);
        return;
      }
      window.BoxedBulkDownload.startList({
        title: plan.title, dirs: plan.dirs, totalBytes: plan.totalBytes,
        items: plan.items.map((p) => ({ id: p.id, path: p.path, size: p.size, encrypted: false, status: 'pending',
          stream: (write, signal, onBytes) => streamItem(view, p.item, write, signal, onBytes) })),
      });
    }

    root.addEventListener('click', (e) => {
      const open = e.target.closest('[data-open]');
      if (open) { show(open.getAttribute('data-open')); return; }
      const get = e.target.closest('[data-get]');
      if (get) { getOne(view.tree.byId.get(get.getAttribute('data-get')), get); return; }
      const read = e.target.closest('[data-read]');
      if (read) readNote(view.tree.byId.get(read.getAttribute('data-read')), read);
    });
    allBtn.addEventListener('click', getAll);

    (async () => {
      try {
        view = await load(token, hash);
      } catch (error) {
        title.textContent = error.code === 'account_required' ? 'Sign in to open this folder' : 'This link can\'t be opened';
        say(error.message, true);
        if (error.code === 'account_required') {
          const a = document.getElementById('fl-sign-in');
          a.href = 'login.php';
          // As for a file link: the whole address, key included, is kept in this tab only, and signing in comes back to it (js/navigation.js)
          try { sessionStorage.setItem('boxedPendingShare', JSON.stringify({ url: window.location.href, at: Date.now() })); } catch { /* private browsing: they reopen the link */ }
          a.hidden = false;
        }
        return;
      }
      const files = view.tree.all.filter((i) => i.kind === 'file');
      const bytes = files.reduce((s, i) => s + i.size, 0);
      title.textContent = view.tree.root.name;
      document.title = `${view.tree.root.name} - Boxed`;
      summary.textContent = `${files.length.toLocaleString()} file${files.length === 1 ? '' : 's'}, ${formatBytes(bytes)}. Files are decrypted in your browser.`;
      allBtn.hidden = !files.length;
      say('');
      show(view.tree.root.id);
    })();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
