// Verify that a Boxed web site serves exactly the signed, published files. Node 18+, no dependencies, needs ssh-keygen.
// Usage: node verify.mjs [--site URL] [--tag TAG] [--signers FILE] [--manifest-url URL] [--sig-url URL]
// Exit 0 = all match, 1 = differences, 3 = bad signature, 2 = other error.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const die = (m, c = 2) => { console.error(m); process.exit(c); };
const o = { site: 'https://boxed.one', signers: join(dirname(fileURLToPath(import.meta.url)), 'allowed_signers') };
const names = { '--site': 'site', '--tag': 'tag', '--signers': 'signers', '--manifest-url': 'murl', '--sig-url': 'surl' };
for (let i = 2; i < process.argv.length; i += 2) {
  const k = names[process.argv[i]];
  if (!k || process.argv[i + 1] === undefined) die(`bad option ${process.argv[i]}`);
  o[k] = process.argv[i + 1];
}
const site = o.site.replace(/\/+$/, '');
const repo = process.env.BOXED_PUBLIC_REPO || 'https://github.com/boxed-one/boxed-web-crypto';
const get = async (url) => {
  const r = await fetch(url, { signal: AbortSignal.timeout(30000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return Buffer.from(await r.arrayBuffer());
};

if (!o.tag) {
  try { o.tag = JSON.parse((await get(`${site}/version.json`)).toString()).tag; } catch { die(`cannot read ${site}/version.json`); }
  if (!o.tag) die('no tag in version.json');
}
const murl = o.murl || `${repo}/releases/download/${o.tag}/manifest.txt`;
const surl = o.surl || `${murl}.sig`;
let manifest, sig;
try { manifest = await get(murl); sig = await get(surl); } catch (e) { die(`cannot fetch manifest or signature: ${e.message}`); }

// Signature first: nothing from the site is requested unless the manifest is signed by the release key.
const tmp = mkdtempSync(join(tmpdir(), 'boxed-verify-'));
writeFileSync(join(tmp, 'manifest.txt.sig'), sig);
const v = spawnSync('ssh-keygen', ['-Y', 'verify', '-f', o.signers, '-I', 'releases@boxed.one', '-n', 'boxed-web-release', '-s', join(tmp, 'manifest.txt.sig')], { input: manifest });
rmSync(tmp, { recursive: true, force: true });
if (v.error || v.status !== 0) die('SIGNATURE INVALID', 3);

const lines = manifest.toString('utf8').split('\n');
if (lines[0] !== `boxed-web-manifest-v1 ${o.tag}`) die(`manifest header does not match tag ${o.tag}`);
console.log(`signature ok for ${o.tag}`);

// Same masking as the release tool (and the sed rules in verify.sh): per-request nonce and CSRF values only.
const normalize = (s) => s.replace(/nonce="[A-Za-z0-9+/=]+"/g, 'nonce="N"').replace(/(name="csrf_token" value=)"[^"]*"/g, '$1"C"').replace(/(data-csrf=)"[^"]*"/g, '$1"C"');
let n = 0, bad = 0;
for (const line of lines.slice(1)) {
  if (!line) continue;
  const i = line.indexOf('  ');
  const want = line.slice(0, i), path = line.slice(i + 2);
  n++;
  let got = '';
  try {
    let body = await get(site + path);
    if (path === '/' || path.endsWith('.php')) body = Buffer.from(normalize(body.toString('latin1')), 'latin1');
    got = createHash('sha256').update(body).digest('hex');
  } catch { /* 404, timeout, network error: counted as a difference */ }
  if (got === want) console.log(`ok ${path}`); else { console.log(`DIFF ${path}`); bad++; }
}
if (bad === 0 && n > 0) { console.log(`OK ${n}/${n} match ${o.tag}`); process.exit(0); }
console.log(`FAILED ${bad}/${n} ${o.tag}`);
process.exit(1);
