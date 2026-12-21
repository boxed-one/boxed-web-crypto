/**
 * Folder download links: sealing and opening a link's items, in the owner's and the visitor's browser.
 *
 * Each link has its own random 256-bit AES-GCM key, which travels only in the address after '#' (k=<base64url>) and,
 * sealed for the owner, on the server. Every item of the link (a file or a folder inside the linked folder) is sealed
 * with it: its name, its parent item and, for a file, the stored object it was added with. A file's key is locked
 * with it too. Each sealed piece is bound to its link and item, so the server can't move one to another item or link:
 *   item      AES-GCM(kLink, iv, JSON{name, parent, stored_name?}, AAD "boxed-folder-link-v1|<link id>|<item id>")
 *   file key  AES-GCM(kLink, iv, raw file key,                     AAD "boxed-folder-link-key-v1|<link id>|<item id>")
 * stored as base64(iv 12 bytes ‖ ciphertext). Item ids are "f<file id>" and "d<folder id>".
 * Test vectors: docs/test-vectors.json (folder_link).
 */
(function () {
  'use strict';

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function toB64(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function fromB64(text) {
    const s = atob(String(text));
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }
  function label(kind, linkId, itemId) {
    const id = String(itemId);
    if (!/^[fd]\d+$/.test(id) || !Number.isSafeInteger(Number(linkId)) || Number(linkId) < 1) throw new Error('Bad folder link item');
    return enc.encode(`${kind}|${Number(linkId)}|${id}`);
  }
  async function seal(kLink, aad, bytes) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, kLink, bytes));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv);
    out.set(ct, 12);
    return toB64(out);
  }
  async function open(kLink, aad, sealed) {
    const all = fromB64(sealed);
    if (all.length < 12 + 16) throw new Error('Bad folder link item');
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.subarray(0, 12), additionalData: aad }, kLink, all.subarray(12)));
  }

  async function makeLinkKey() {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
    return { raw, key };
  }

  async function importLinkKey(raw) {
    return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }

  async function sealItem(kLink, linkId, itemId, data) {
    const item = { name: String(data.name), parent: data.parent == null ? null : String(data.parent) };
    if (data.stored_name != null) item.stored_name = String(data.stored_name);
    return seal(kLink, label('boxed-folder-link-v1', linkId, itemId), enc.encode(JSON.stringify(item)));
  }

  async function openItem(kLink, linkId, itemId, sealed) {
    const item = JSON.parse(dec.decode(await open(kLink, label('boxed-folder-link-v1', linkId, itemId), sealed)));
    if (!item || typeof item.name !== 'string') throw new Error('Bad folder link item');
    const out = { name: item.name, parent: item.parent == null ? null : String(item.parent) };
    if (typeof item.stored_name === 'string') out.stored_name = item.stored_name;
    return out;
  }

  function lockFileKey(kLink, linkId, itemId, rawFileKey) {
    return seal(kLink, label('boxed-folder-link-key-v1', linkId, itemId), rawFileKey);
  }

  function unlockFileKey(kLink, linkId, itemId, locked) {
    return open(kLink, label('boxed-folder-link-key-v1', linkId, itemId), locked);
  }

  /** The address after '#': k=<base64url, no padding>, the same as file links */
  function fragment(raw) {
    return 'k=' + toB64(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function fromFragment(text) {
    const params = new URLSearchParams(String(text || '').replace(/^#/, ''));
    const value = (params.get('k') || '').replace(/-/g, '+').replace(/_/g, '/');
    if (!/^[A-Za-z0-9+/]{43}$/.test(value)) throw new Error('This link is incomplete. Ask for the whole link, including everything after #.');
    const raw = fromB64(value + '=');
    if (raw.length !== 32) throw new Error('This link is incomplete. Ask for the whole link, including everything after #.');
    return raw;
  }

  window.BoxedFolderLinkKeys = { makeLinkKey, importLinkKey, sealItem, openItem, lockFileKey, unlockFileKey, fragment, fromFragment, toB64, fromB64 };
})();
