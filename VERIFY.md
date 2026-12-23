# Check it yourself

You don't have to trust Boxed. This page shows you how to check three things:

1. What leaves your browser.
2. What the code does with your keys.
3. That the code boxed.one serves is the code published here.

There are three levels. Take as much as you want.

| Level | Time | You need | You learn |
|---|---|---|---|
| 1 | 1 minute | A browser | Your file and its name are not in what the browser sends |
| 2 | 10 minutes | A browser or editor | Where each key is made and used, and what a backdoor would look like |
| 3 | An afternoon | A terminal | The live site matches a signed release, and you can decrypt without the website |

A note on the website. A browser loads the code each time you open the page, so the website asks you to trust the code it serves right now. The checks below are how you can test that. The native apps give the strongest guarantee, because they are installed once and don't load code from the website. They aren't released yet. Once released, we recommend them for your most sensitive files.

Repository: https://github.com/boxed-one/boxed-web-crypto

## Level 1: one minute, no tools

1. Open https://boxed.one and sign in.
2. Open DevTools (F12, or Cmd+Option+I on a Mac). Go to the Network tab. Tick "Preserve log".
3. Make a text file named `platypus-hovercraft.txt`. Put the words `platypus hovercraft` inside it.
4. Upload it to Boxed.
5. In the Network tab, open the search (Cmd+F or Ctrl+F while the Network panel has focus, or the Search drawer). Search for `platypus`.

Expected result: zero hits in request URLs, headers and bodies. Search for `hovercraft` too. Same result.

If you want to see why, click the requests that were made. There are three kinds.

**1. Start the upload** (to boxed.one). The body is JSON. This is its shape. Values here are shortened and made up to show the layout:

```json
{
  "name": "",
  "encrypted_name": "n1.f.1.mTq3...Zp0=",
  "size": 47,
  "folder_id": null,
  "encryption_metadata": "{\"version\":3,\"algorithm\":\"AES-GCM\",\"model\":\"chunked-per-file-key\",\"chunkSize\":16777216,\"chunkCount\":1,\"originalSize\":19}",
  "owner_grant": "k8v1...(a long base64 string)...",
  "owner_grant_mac": "Qw9...="
}
```

**2. Upload the bytes** (to the storage host). One PUT per 16 MB piece. The body is binary. It starts with a random 12-byte value, then ciphertext, then a 16-byte check tag. It doesn't contain your words.

**3. Finish the upload** (to boxed.one). A list of part numbers and storage receipts.

What each visible field is, and why Boxed can see it:

| Field | What it is | Why it's visible |
|---|---|---|
| `name` | Empty. The real name is in `encrypted_name`. | It is only filled when a name can't be sealed. The website seals it. |
| `encrypted_name` | Your file name, padded and sealed with AES-256-GCM. The `n1.f.<key id>.` prefix says the format, that it is a file, and which key. | Boxed stores it. It can't open it. |
| `size` | Stored size in bytes. It is your file's size plus 28 bytes per 16 MB piece. | Storage needs it. This is a known limit: sizes are readable. |
| `folder_id` | Which folder it goes in. | Boxed keeps the shape of your folder tree. This is a known limit. |
| `encryption_metadata` | Piece size, piece count, original size. No name and no key. | Needed to download and check the pieces. |
| `owner_grant` | The file's random key, locked to your public key. | Only your private key opens it. Boxed can't. |
| `owner_grant_mac` | A stamp that your account made that grant. | Your browser checks it. Boxed can't forge it. |
| Cookies, CSRF token | Your session. | Normal sign-in. |
| Request times, IP address | When and from where. | Every website server sees this. |

Also try this: upload a file named `platypus-hovercraft.txt` and read the storage PUT. It's random-looking bytes. A text file of 19 bytes (no trailing newline) becomes 47 bytes (19 + 12 + 16).

What this test does not cover: it can't see what a different version of the code could do tomorrow. Level 3 covers that.

## Level 2: ten minutes, reading code

All of the browser code that handles keys and plaintext is in `web/js/`. These are the functions that decide everything. Open each one and read it. They're short.

| What it does | Where |
|---|---|
| Stretch your encryption password into a key (Argon2id, 64 MB, 3 passes, then HKDF) | `web/js/keys.js: deriveWrapKey()` |
| Stretch your login password into the sign-in code (same settings, its own salt) | `web/js/keys.js: deriveLoginSecret()` |
| Make the sign-in secret from your login password. Your encryption password never goes into it | `web/js/keys.js: deriveLoginSecret()` |
| Lock your private key before it's stored | `web/js/keys.js: encryptPrivateKeyForStorage()` |
| Open your private key on your device | `web/js/keys.js: decryptPrivateKeyFromStorage()` |
| Lock a file key to someone's public key (RSA-OAEP) | `web/js/keys.js: encryptFileKeyForRecipient()` |
| Open a file key, and refuse it without a valid account stamp | `web/js/keys.js: decryptFileKeyForCurrentUser()` |
| Check the stamp on a file key | `web/js/keys.js: checkOwnGrant()` |
| Encrypt one 16 MB piece of a file (fresh random IV, position bound in) | `web/js/chunked-crypto.js: encryptChunk()` |
| Decrypt one piece (a changed byte is refused) | `web/js/chunked-crypto.js: decryptChunk()` |
| Encrypt a whole file for a single request | `web/js/chunked-crypto.js: encryptToBlob()` |
| Download and decrypt a file as a stream | `web/js/chunked-crypto.js: decryptStream()` |
| Pad and seal a file or folder name | `web/js/names.js: seal()` |
| Open a sealed name | `web/js/names.js: open()` |
| Pad a name to a fixed length | `web/js/names.js: pad()` |
| Seal a name to someone's public key (Inbox) | `web/js/names.js: sealForRecipient()` |
| Derive the names, file-key and thumbnail keys from a share key | `web/js/shares.js: derive()` |
| Lock a key to one person's public key | `web/js/shares.js: wrapTo()` |
| Make a signed key letter for a person in a share | `web/js/shares.js: makeLetter()` |
| Open a key letter, after checking its signature | `web/js/shares.js: openLetter()` |
| Check the signed chain of member lists | `web/js/shares.js: verifiedList()` |
| Sign a member list | `web/js/shares.js: signList()` |
| Make a link's delivery key from its secret | `web/js/link-keys.js: deliveryKey()` |
| Seal a link's secret with your account key | `web/js/link-keys.js: seal()` |
| Open a link's secret | `web/js/link-keys.js: openSecret()` |
| Build a link address (the key goes after `#`) | `web/js/link-keys.js: address()` |
| Seal a key package for one computer | `web/js/device-seal.js: seal()` |
| Fingerprint the keys of a computer being approved | `web/js/device-seal.js: fingerprint()` |

The full key tree, with every label and size, is in `spec/` and in the [architecture](https://boxed.one/docs/architecture.html) and [encryption](https://boxed.one/docs/encryption.html) pages. `spec/test-vectors.json` has known answers you can run with `node spec/make-vectors.mjs`.

### What a backdoor would look like

Read the functions above with this list in mind. Each item would be visible in the code and in the Network tab.

- **A key sent somewhere.** A file key, private key, name key or password in a `fetch`, `XMLHttpRequest`, `sendBeacon`, WebSocket, image URL or form. Only locked keys and ciphertext should leave.
- **A second recipient.** A file key locked to a public key that isn't yours or a person you chose. Look at every call to `encryptFileKeyForRecipient()` and `wrapTo()`.
- **A reused or fixed IV.** A constant, a counter that restarts, or a value from `Math.random`. Every IV here comes from `crypto.getRandomValues`.
- **A weak or changed setting.** Argon2id below 64 MB and 3 passes, a short key, or a wrong mode. The browser refuses weaker settings than the ones it has seen your account use.
- **Plaintext on the wire.** A name, file content or search text in a request body, URL or header. Level 1 tests this.
- **A key derived from something the server picks.** The share and link keys come from random bytes made in your browser, not from a server value.
- **A grant without a proof.** A file key accepted without its account stamp, or a member list accepted without its signature chain.
- **New script from somewhere else.** Code loaded from a third-party host, `eval`, or `new Function`. The CSP forbids it, and the next section shows how to read the CSP.
- **A quiet change.** The live file is not the one published here. Level 3 tests this.

## Level 3: a deeper check

### Check the live site against the signed release

From the first release, every release has a manifest (a list of SHA-256 hashes of every file the site serves) and a signature. They're attached to the release on GitHub, and also served at https://boxed.one/.well-known/boxed-manifest.txt and https://boxed.one/version.json.

```sh
git clone https://github.com/boxed-one/boxed-web-crypto
cd boxed-web-crypto
sh verify.sh          # needs curl, shasum or sha256sum, and ssh-keygen
node verify.mjs       # same check in Node, no dependencies
```

Success looks like this:

```text
signature ok for web-YYYY.MM.DD
...
OK n/n match web-YYYY.MM.DD
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Every file matches the signed manifest |
| 1 | At least one file differs, is missing or timed out. The names are printed as `DIFF <path>` |
| 3 | The signature is not valid. Nothing was fetched from the site |
| 2 | Something else went wrong (no network, bad option) |

The manifest is signed with the key `releases@boxed.one`, namespace `boxed-web-release`. Its fingerprint is `SHA256:hd8jfDLXAojOVqNSH3heSSRbWarhiYRq1mWZ3CUNrmc`. The file `allowed_signers` holds the public key. Compare the fingerprint with the one on https://boxed.one/docs/security.html#signed-releases before you trust it.

The check first verifies the signature, and fetches nothing from the site if that fails. A file that is missing, times out or differs by even one byte (including line endings) counts as a failure. It isn't skipped.

### What is on each release

Each release has a tag in the form `web-YYYY.MM.DD[.N]` (the `.N` is added when there is more than one on a day). Two files are attached to the release for that tag:

- `manifest.txt`: a header line, then one line per file with its SHA-256 hash and path.
- `manifest.txt.sig`: the signature of `manifest.txt`.

To check a manifest without cloning anything, download both files and `allowed_signers` (from this repository), then run:

```sh
ssh-keygen -Y verify -f allowed_signers -I releases@boxed.one -n boxed-web-release -s manifest.txt.sig < manifest.txt
```

It prints `Good "boxed-web-release" signature for releases@boxed.one` when the signature is genuine. The public key in `allowed_signers` is this line:

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK2W58Hmk/fCZT3NzXFx5saYSeq2pFHiyUtfXeSntQRQ Boxed release signing key
```

The same key signs Boxed's command-line and SDK packages, under a different namespace. Compare its fingerprint with the one above.

### A quick look for a known label

This is a quick extra check, not a replacement for `verify.sh`. Every key in Boxed is made with a fixed label. The login secret's label is `boxed-login-v1`:

```sh
curl -s https://boxed.one/js/keys.js | grep -c 'boxed-login-v1'
```

It prints `1`. The same search on `web/js/keys.js` here prints the same number.

What it proves: the live file still contains that label, so the code that makes the login secret wasn't swapped for something that doesn't use it. What it doesn't prove: anything about the rest of the file. A change elsewhere, such as sending a key somewhere, would still print `1`. Only `sh verify.sh`, which compares every byte of every file, catches that.

### Run the known-answer check

`spec/test-vectors.json` holds fixed inputs and the exact outputs a Boxed client must produce. Rebuild it from `sdk/crypto.js` and compare:

```sh
node spec/make-vectors.mjs
git diff --exit-code spec/test-vectors.json
```

Expected output of the first command:

```text
written
```

The second command prints nothing and exits 0: the rebuilt file is identical to the committed one. If it prints a diff, something has changed, and you should say so (see the last section). The IVs and keys in the vectors are fixed, so the result doesn't vary between runs. The RSA-OAEP vector is a known ciphertext to decrypt, because RSA-OAEP is randomised by design.

This runs on GitHub on every push (`.github/workflows/test-vectors.yml`), together with `node --check` on every file in `web/js/`.

An hourly check also runs on GitHub. See `badge.md`.

### Decrypt without the website

Boxed's command line decrypts on your computer and doesn't use the website's code. Install it from a signed package (see https://boxed.one/docs/cli.html#signed-releases), then:

```sh
boxed login
boxed download "Documents/platypus-hovercraft.txt" ./out/
boxed zip "Documents" ./documents.zip
```

`sdk/crypto.js` in this repository is a plain reference implementation of the same format. `spec/test-vectors.json` lets you check it, or one you write yourself, against known answers. If your own code can open a file that the website wrote, the format is what the docs say it is.

### Compare the files with the repository

`web/js/` is served unmodified. Fetch a file and compare:

```sh
curl -s https://boxed.one/js/keys.js | shasum -a 256
shasum -a 256 web/js/keys.js
```

The two lines should match. `verify.sh` does this for every file against the signed manifest. The manifest also lists some files that stay closed (see below), so you can see that they didn't change.

## Every outside connection

The browser pages talk to three hosts, and no others. There are no analytics, no error reporters and no third-party scripts.

<!-- hosts:start -->
| Host | What for |
|---|---|
| `https://boxed.one` | The website, the API and the code. |
| The storage host | Encrypted file pieces go straight to it and come straight back. Your files are ciphertext there. Its address is in the page's `connect-src` (see the `curl -sI` command below); it may appear under two addresses for the same storage service. |
| `https://api.pwnedpasswords.com` | Breached-password check when you choose an encryption password. Only the first 5 characters of a SHA-1 hash are sent, never the password. |
<!-- hosts:end -->

Read the policy your browser is given:

```sh
curl -sI https://boxed.one/ | grep -i '^content-security-policy' | tr ';' '\n'
curl -sI https://boxed.one/login.php | grep -i '^content-security-policy' | tr ';' '\n'
```

What to look for:

- `script-src 'self' 'nonce-...' 'wasm-unsafe-eval'`: scripts only from boxed.one. No third-party script. `wasm-unsafe-eval` lets the page compile WebAssembly for Argon2id. It does not allow running text as JavaScript.
- `connect-src`: the list of places the page may send data. It matches the table above.
- `frame-ancestors 'none'`: no other site can embed Boxed.
- `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`.

The nonce changes with every request. That's expected.

## What's published and what's closed

| | Published here | Closed |
|---|---|---|
| Browser crypto code (`web/js/`) | Yes | |
| Argon2id WebAssembly (MIT, third party) | Yes | |
| Test vectors and the vector generator | Yes | |
| Reference crypto implementation | Yes | |
| Hash manifest and signature for every release | Yes | |
| Server code and database layout | | Closed |
| Other pages and styles | Hashed in the manifest | Closed |

The reason for the closed part is simple: the hosted service funds the product. The published part is what decides whether your data can be read, and you can check that it is what the site serves. The server-side code can't read your files, because it never has the keys. The checks above and the [threat model](THREAT_MODEL.md) show what that rests on.

## What each check proves, and what it doesn't

| Check | It proves | It doesn't prove |
|---|---|---|
| Level 1 (DevTools search) | Your words and names weren't in the traffic for that upload, in that session | The same for other code, other users or a later visit |
| Level 2 (reading code) | The published code handles keys the way the docs say | That the site serves this code |
| `sh verify.sh` | The files boxed.one serves right now match a release signed by the Boxed key | That the signed code is bug-free. It also can't show what happens on the server |
| Hourly check on GitHub | The same, once an hour, from outside Boxed, with a public log | A visit between two checks |
| Decrypting with the CLI | The stored format is the documented one, and your data opens without the website | Anything about metadata. See below |
| Independent audit | Would add an outside view | None yet; we're reaching out to firms such as Cure53 |

Nothing here shows more than this:

- **Metadata.** Boxed can see file sizes, times, folder structure, who shares with whom, and your email address. See the [threat model](THREAT_MODEL.md).
- **Availability.** Boxed, or anyone who controls the server, can delete data or refuse to serve it. Encryption doesn't prevent that. Keep your own backup.
- **The website versus the apps.** A browser trusts the code it's given each visit. The checks above shrink that risk. The native apps give the strongest guarantee, because the code doesn't come from the website each time. Once released, they're the best choice for your most sensitive files.

## Found something? We want the report.

If something here doesn't match what the site does, or you think you've found a weakness, tell us. See `SECURITY.md` and https://boxed.one/.well-known/security.txt. We'll answer, and we won't take legal action against good-faith research that follows the rules in `SECURITY.md`.
