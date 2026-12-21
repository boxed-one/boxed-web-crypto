// Builds spec/test-vectors.json: fixed inputs and the exact outputs a Boxed client must produce or accept.
// Random parts (IVs, keys) are fixed here so the results are reproducible. RSA-OAEP output is randomised by design,
// so its vector is a known ciphertext to decrypt rather than one to reproduce.
import { writeFileSync } from 'node:fs';
import * as bc from '../sdk/crypto.js';

const subtle = crypto.subtle;
const enc = new TextEncoder();
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const fill = (n, start) => Uint8Array.from({ length: n }, (_, i) => (start + i) & 0xff);
const gcm = async (rawKey, iv, plain, aad) => {
    const key = await subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt']);
    return new Uint8Array([...iv, ...new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, plain))]);
};

const v = { about: 'Boxed API v1 encryption test vectors. Bytes are hex unless named _b64 or _b64url. See boxed.one/docs/encryption.', vectors: {} };

// 1. Token → credential, auth hash, package key
const secret = fill(32, 0x00);
const publicId = 'abcdefghijklmnop';
const token = `bxt_${publicId}_${bc.toBase64Url(secret)}`;
const parsed = await bc.parseToken(token);
v.vectors.token = { token, public_id: publicId, credential: parsed.credential, auth_hash_sha256_hex: parsed.authHash, package_key: hex(parsed.packageKey),
    notes: 'credential = "bxa_" + public_id + "." + base64url(HKDF-SHA256(secret, salt=32 zero bytes, info="boxed-api-auth-v1|"+public_id, 32 bytes)); package_key = same with info "boxed-api-package-v1|"+public_id' };

// 2. Key package (upload kind, public key only, a placeholder SPKI string)
const pkgIv = fill(12, 0xa0);
const contents = { v: 1, public_key: 'MIIC-example-spki', names_version: 1, folder_id: null, user_id: 42, kind: 'upload' };
const pkgPlain = JSON.stringify(contents);
v.vectors.key_package = { package_key: hex(parsed.packageKey), public_id: publicId, user_id: 42, kind: 'upload', iv: hex(pkgIv), plaintext: pkgPlain,
    aad: `boxed-api-package-v1|${publicId}|42|upload`, sealed_b64: bc.toBase64(await gcm(parsed.packageKey, pkgIv, enc.encode(pkgPlain), `boxed-api-package-v1|${publicId}|42|upload`)) };

// 3. File chunks: a 20-byte file split into 8-byte chunks (real files use 16 MiB chunks; the rules are the same)
const fileKey = fill(32, 0x10);
const plain = fill(20, 0x41);
const meta = { version: 3, algorithm: 'AES-GCM', model: 'chunked-per-file-key', chunkSize: 8, chunkCount: 3, originalSize: 20 };
const chunks = [];
for (let i = 0; i < 3; i++) {
    const iv = fill(12, 0xc0 + i);
    const aad = `boxed-chunked-v3|${i}|3|8|20`;
    chunks.push({ index: i, iv: hex(iv), aad, plaintext: hex(plain.subarray(i * 8, i * 8 + 8)), stored: hex(await gcm(fileKey, iv, plain.subarray(i * 8, i * 8 + 8), aad)) });
}
v.vectors.file_chunks = { file_key: hex(fileKey), metadata: meta, stored_size: 20 + 3 * 28, chunks };

// 4. Names
const nameKey = fill(32, 0x20);
const nameIv = fill(12, 0xd0);
const padded = new Uint8Array(64).fill(32);
padded.set(enc.encode(JSON.stringify({ n: 'Report.pdf', t: 'application/pdf' })));
v.vectors.name = { name_key: hex(nameKey), kind: 'f', key_id: '1', name: 'Report.pdf', type: 'application/pdf', iv: hex(nameIv), padded_plaintext: hex(padded),
    aad: 'boxed-name-v1|f|1', sealed: `n1.f.1.${bc.toBase64(await gcm(nameKey, nameIv, padded, 'boxed-name-v1|f|1'))}` };

// 5. Grant MAC and account MAC key, from a fixed RSA exponent d
const d = fill(64, 0x30);
const macRaw = await (async () => { const m = await subtle.importKey('raw', d, 'HKDF', false, ['deriveBits']); return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('boxed-account-mac-v1') }, m, 256)); })();
const macKey = await subtle.importKey('raw', macRaw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
const grant = 'R1JBTlQtZXhhbXBsZQ==';
v.vectors.grant_mac = { rsa_d: hex(d), account_mac_key: hex(macRaw), grant_b64: grant, message: `boxed-own-grant-v1|${grant}`,
    mac_b64: bc.toBase64(new Uint8Array(await subtle.sign('HMAC', macKey, enc.encode(`boxed-own-grant-v1|${grant}`)))),
    notes: 'account_mac_key = HKDF-SHA256(d without leading zero bytes, salt=32 zero bytes, info="boxed-account-mac-v1", 32 bytes)' };

// 6. Delivery proof of an upload-only token: its delivery key and the MAC it sends with a grant
const deliveryKey = await subtle.importKey('raw', parsed.deliveryKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
v.vectors.delivery = { token, delivery_key: hex(parsed.deliveryKey), grant_b64: grant, message: `boxed-api-delivery-v1|${grant}`,
    mac_b64: bc.toBase64(new Uint8Array(await subtle.sign('HMAC', deliveryKey, enc.encode(`boxed-api-delivery-v1|${grant}`)))),
    notes: 'delivery_key = HKDF-SHA256(secret, salt=32 zero bytes, info="boxed-api-delivery-v1|"+public_id, 32 bytes); mac = HMAC-SHA256(delivery_key, message)' };

// 7. Folder download link (website): an item and a file key sealed with the link key (httpdocs/js/folder-link-keys.js)
const linkKey = fill(32, 0x40);
const flLink = 7;
const flItem = 'f12';
const itemIv = fill(12, 0xc0);
const itemPlain = JSON.stringify({ name: 'Report.pdf', parent: 'd3', stored_name: 'a1b2c3d4e5f60718293a4b5c6d7e8f90' });
const itemAad = `boxed-folder-link-v1|${flLink}|${flItem}`;
const flFileKey = fill(32, 0x80);
const flKeyIv = fill(12, 0xd0);
const flKeyAad = `boxed-folder-link-key-v1|${flLink}|${flItem}`;
v.vectors.folder_link = { link_key: hex(linkKey), fragment: `k=${bc.toBase64Url(linkKey)}`, link_id: flLink, item_id: flItem,
    item: { iv: hex(itemIv), aad: itemAad, plaintext: itemPlain, sealed_b64: bc.toBase64(await gcm(linkKey, itemIv, enc.encode(itemPlain), itemAad)) },
    file_key: { raw: hex(flFileKey), iv: hex(flKeyIv), aad: flKeyAad, sealed_b64: bc.toBase64(await gcm(linkKey, flKeyIv, flFileKey, flKeyAad)) },
    notes: 'The link key is the 32 bytes after #k= (base64url, no padding). sealed_b64 = base64(iv || AES-256-GCM ciphertext and tag) with the UTF-8 aad. An item\'s plaintext is JSON {name, parent ("d<folder id>" or null for the linked folder), stored_name (files only)}; item ids are "f<file id>" or "d<folder id>".' };

writeFileSync(new URL('./test-vectors.json', import.meta.url), JSON.stringify(v, null, 2) + '\n');
console.log('written');
