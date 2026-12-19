// Builds test-vectors/folder-package.json: what a folder-sealed (v2) token opens, made by the website's own code.
// The share keys come from web/js/shares.js (derive), the sealed names from web/js/names.js (seal), and the
// wrapped file key from shares.js wrapFileKey, each run here in a stand-in window. Inputs are fixed; IVs are random, so
// the outputs are known ciphertexts to open rather than ones to reproduce.
//
//     node test-vectors/make-folder-package.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import vm from 'node:vm';

const subtle = crypto.subtle;
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const b64 = (b) => Buffer.from(new Uint8Array(b)).toString('base64');
const b64url = (b) => b64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fill = (n, start) => Uint8Array.from({ length: n }, (_, i) => (start + i) & 0xff);
const site = (path) => readFileSync(new URL(`../web/js/${path}`, import.meta.url), 'utf8');

function windowWith(source, filename, extra = {}) {
    const store = new Map();
    const ctx = {
        crypto: globalThis.crypto, TextEncoder, TextDecoder, btoa, atob, console, Map, Set, Promise,
        setInterval: () => 0, clearInterval: () => {}, setTimeout: () => 0, clearTimeout: () => {},
        localStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)) },
        fetch: async () => { throw new Error('offline'); },
        ...extra,
    };
    ctx.window = ctx;
    vm.createContext(ctx);
    vm.runInContext(source, ctx, { filename });
    return ctx;
}

// names.js: seal and open exactly as the website does
const names = windowWith(site('names.js'), 'names.js').BoxedNames;

// shares.js, with its private derive and key cache handed out at the end of its closure (nothing else changed), so
// the share key can be set here instead of being opened from a letter
const sharesSource = site('shares.js').replace(/\}\)\(\);\s*$/, 'window.__vectors = { derive, keyCache };\n})();');
if (!sharesSource.includes('window.__vectors')) throw new Error('shares.js changed shape: update this script');
const sharesWin = windowWith(sharesSource, 'shares.js');
const shares = sharesWin.BoxedShares;
const { derive, keyCache } = sharesWin.__vectors;

// ---- The share ----------------------------------------------------------------------------------------------------
const SHARE = 42;
const VERSION = 3;
const KEY_ID = `s${SHARE}v${VERSION}`;
const shareRaw = fill(32, 0x40);
const derived = await derive(shareRaw);
keyCache.set(`${SHARE}:${VERSION}`, Promise.resolve({ ...derived, raw: shareRaw, listVersion: null }));

const v = {
    about: 'Folder-sealed (v2) API token vectors, made by web/js/shares.js and names.js (make-folder-package.mjs). '
        + 'Bytes are hex unless named _b64. Share keys: HKDF-SHA256 of the 32-byte share key, zero salt, infos '
        + 'boxed-share-names-v1 / boxed-share-files-v1 / boxed-share-thumbs-v1 / boxed-share-commit-v1.',
    share: { id: SHARE, version: VERSION, key_id: KEY_ID, share_key: hex(shareRaw), commit_b64: derived.commit },
};

// ---- Names sealed with the share's name key -------------------------------------------------------------------------
v.file_name = { sealed: await names.seal(derived.nameKey, KEY_ID, 'f', 'report.pdf', 'application/pdf'), name: 'report.pdf', type: 'application/pdf', kind: 'f' };
v.folder_name = { sealed: await names.seal(derived.nameKey, KEY_ID, 'd', 'Quarterly'), name: 'Quarterly', type: null, kind: 'd' };
for (const n of [v.file_name, v.folder_name]) {
    const opened = await names.open(derived.nameKey, n.sealed);
    if (opened.name !== n.name) throw new Error('names.js did not open its own name');
}

// ---- A file key wrapped with the share's file-wrap key ------------------------------------------------------------
const FILE_ID = 1234;
const fileRaw = fill(32, 0x80);
const fileKey = await subtle.importKey('raw', fileRaw, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
const wrapped = await shares.wrapFileKey(SHARE, VERSION, FILE_ID, fileKey);
const back = await shares.unwrapGrant(`share:${SHARE}:${VERSION}:${FILE_ID}:${wrapped}`, FILE_ID);
if (hex(await subtle.exportKey('raw', back)) !== hex(fileRaw)) throw new Error('shares.js did not unwrap its own grant');
v.file_key = { file_id: FILE_ID, file_key: hex(fileRaw), wrapped_b64: wrapped, aad: `boxed-share-file-v1|${SHARE}|${VERSION}|${FILE_ID}`,
    notes: 'wrapped = base64(IV 12 bytes || AES-256-GCM(file key) || tag), key = the share file-wrap key, AAD as given. The API sends it as key_grant with key_grant_kind "share" and key_grant_version.' };

// ---- A v2 key package, sealed as a token's package (AAD as for v1) ------------------------------------------------
const publicId = 'folderpackage001';
const secret = fill(32, 0x20);
const token = `bxt_${publicId}_${b64url(secret)}`;
const material = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
const packageRaw = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(`boxed-api-package-v1|${publicId}`) }, material, 256));
const pair = await subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
const USER = 7;
const KIND = 'read_write';
const contents = { v: 2, share_id: SHARE, share_version: VERSION, share_key: b64(shareRaw), public_key: b64(await subtle.exportKey('spki', pair.publicKey)), user_id: USER, kind: KIND };
const aad = `boxed-api-package-v1|${publicId}|${USER}|${KIND}`;
const iv = fill(12, 0x10);
const sealed = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, await subtle.importKey('raw', packageRaw, 'AES-GCM', false, ['encrypt']), enc.encode(JSON.stringify(contents))));
v.package = { token, public_id: publicId, user_id: USER, kind: KIND, package_key: hex(packageRaw), aad, sealed_b64: b64([...iv, ...sealed]), contents,
    notes: 'A v2 package holds only the share key and the owner\'s public key (to wrap the owner\'s copy of new files\' keys): no private_key, no name_key.' };

writeFileSync(new URL('./folder-package.json', import.meta.url), JSON.stringify(v, null, 2) + '\n');
console.log('wrote folder-package.json');
