# Changelog

Security-relevant changes to the code in this repository, newest first. Each release has a tag like `web-YYYY.MM.DD` and a signed manifest on its GitHub release. Changes that don't touch security (layout, wording, colours) aren't listed. Dates are written YYYY-MM-DD. Each release links its signed manifest (`manifest.txt` and `manifest.txt.sig` on the GitHub release for its tag). The manifest covers every file, so `sh verify.sh` shows any change.

## web-2027.01.02.4 (2027-01-02)

- The guide pages cover folder sizes in the API, the SDKs, the command line and the tools for AI apps. A token limited to one folder is told only about that folder.
- No changes to how files are encrypted.

## web-2027.01.02.3 (2027-01-02)

- My Files shows how big each folder is. The server adds up the sizes of the encrypted files, which it already has, and learns nothing new: names and contents stay encrypted.
- No changes to how files are encrypted.

## web-2027.01.02.2 (2027-01-02)

- Small files are fetched side by side for ZIPs, Compress and the viewers, and the next picture is made ready before it is opened. Pictures made ready are kept in memory only, and are dropped when the viewer closes or the account locks.
- Each file is still checked and decrypted on its own, as before.
- No changes to how files are encrypted.

## web-2027.01.02 (2027-01-02)

- A download fetches each encrypted 16 MB piece in up to 4 parts at the same time, and folders fetch more files at once. The parts are joined first, then the whole piece is checked and decrypted as before, so a part that is missing, changed or out of order is refused.
- Each part has an address of its own that works for exactly those bytes and for seconds only.
- No changes to how files are encrypted.

## web-2027.01.01.7 (2027-01-01)

- A file of up to 16 MB is stored in its final place as soon as the browser sends it, instead of being copied there afterwards. The address it's sent to takes one upload and refuses a second, so nobody can change the file with it. If the connection breaks, the browser sends the same encrypted file again and is told when it had already arrived.
- No changes to how files are encrypted.

## web-2027.01.01.6 (2027-01-01)

- An upload of a folder with many folders in it makes up to 50 of them in one request. The browser still makes a proof of place for each folder by itself, and a folder whose parent can't be proven still gets none for its place.
- No changes to how files are encrypted.

## web-2026.12.31.3 (2026-12-31)

- A folder link now opens files that a request link put straight into that folder. The page checks that it was given the exact file sealed into the link. It compared only the last part of the file's stored name, so names with more than one part were refused. It now compares the whole name.
- No changes to how files are encrypted.

## web-2026.12.31.2 (2026-12-31)

- The homepage has a strip that links to r/boxedstorage on Reddit. It's a plain link: nothing is loaded from Reddit. Closing it is remembered in your browser only, and the cookies page says so.
- No changes to how files are encrypted.

## web-2026.12.31 (2026-12-31)

- After 30 days over the storage limit, the oldest earlier versions of files are deleted before any file moves to Trash. The storage page, the homepage and the guides say so.
- No changes to how files are encrypted.

## web-2026.12.30.2 (2026-12-30)

- The website's footer and phone menu link to the status page, status.boxed.one. It's a separate site and isn't covered by this manifest.
- The homepage gives the right length for the free 100 GB on a new account: 30 days.
- The guide says that approving sign-ins turns off on a phone when it signs out.
- No changes to how files are encrypted.

## web-2026.12.30 (2026-12-30)

- The plans and prices have their own page, Upgrade your storage. Nothing can be bought yet; it offers a support ticket instead.
- No changes to how files are encrypted.

## web-2026.12.29.7 (2026-12-29)

- A download link's page has "Report". The form sends the reason and the link, never the key after "#".
- A text with a link no longer carries a note, and an email does only once the account is a week old.
- Copying many files waits its turn instead of failing.
- No changes to how files are encrypted.

## web-2026.12.29.6 (2026-12-29)

- Settings, Notifications has a choice for emails about support replies, and the Contact support page can show a conversation Boxed started.
- The guide's Account page covers both. The policies name who runs Boxed.
- No changes to how files are encrypted.

## web-2026.12.29.5 (2026-12-29)

- Approving a computer, and making an API token, has one more choice: letting it have Boxed email or text the owner's links. It's off unless ticked, and only for a computer or token that may manage links.
- The guides cover the new command line, SDK and API versions.
- No changes to how files are encrypted.

## web-2026.12.29.4 (2026-12-29)

- The buttons for the Mac and iPhone apps, at the top of Boxed, open a small panel: contact support for the Mac app, and a QR code for the iPhone test version. The code is drawn in the browser.
- No changes to how files are encrypted.

## web-2026.12.29.3 (2026-12-29)

- The guide's Account page says what happens to free accounts nobody uses. No script or style sheet changed.
- No changes to how files are encrypted.

## web-2026.12.29.2 (2026-12-29)

- A file opened from Favorites or the folder tree said "Not encrypted" in its details when the page didn't know yet. The files were encrypted; only the label was wrong. The page now asks first, and says nothing about encryption until it knows.
- `web/js/names.js`: a folder made in the last half minute is found when the page works out where a file is.
- No changes to how files are encrypted.

## web-2026.12.29 (2026-12-29)

- Someone who lost both their encryption password and their recovery key can keep their account and start over with an empty drive. The browser makes new keys and a new recovery key, the same way as for a new account. Nobody can open the old files without the old password or old recovery key, including us. The old drive stays locked with its old keys, and is deleted after 72 hours unless its owner opens it or chooses to keep it.
- It takes the login password, two-factor if it's on, and a link sent to the account's email. Shares and download links from the old drive stop, and every device is signed out.
- `web/js/shares.js`: folders that were shared from an old drive are read with the account id their keys were signed for, so their names can still be opened by their owner.
- No changes to how files are encrypted.

## web-2026.12.28.6 (2026-12-28)

- One download link can hold several picked files and folders. New `web/js/set-links.js` and `web/js/set-link-page.js`. It works like a folder link: the owner's browser makes a random 32-byte link key, seals each name and file key with it, and the key is only in the part of the address after `#`, which browsers don't send. The browser checks that the server's answer holds only what was picked.
- Several files can be shared with people at once. Each file still gets its own share and its own keys; a random code only groups them on the page.
- Before a photo or video gets its first link or share, the browser checks whether it says where it was taken, and offers to send a copy without that. The check and the copy are made in the browser.
- No changes to how files are encrypted.

## web-2026.12.25 (2026-12-25)

- New design for the homepage and all public pages: sign-in, sign-up, account setup, resets, download links, folder links, request links, contact and policies. How they encrypt is unchanged.
- Setting up an account: **Add a passkey** works again. It called a function that had been renamed, and showed an error.
- Sign-in and sign-up: the login password's fields no longer have a form name. The browser already turned the password into a code before sending, but with JavaScript turned off, or if the page's scripts didn't load, the plain form would have sent the typed login password to us over HTTPS. Now nothing typed there can be sent that way.
- `web/js/folder-link-landing.js`: when a folder link needs a Boxed account, its address (key included) is kept in that browser tab while the person signs in, for up to 30 minutes, and then removed. File links already did this. It isn't sent anywhere.
- `web/js/folder-link-landing.js`, `web/js/link-preview.js`: markup and wording for the new design.
- No changes to how files are encrypted.

## web-2026.12.24.6 (2026-12-24)

- The website sends its requests a few at a time, and sends one again when the server was too busy to take it. Files going to and from storage aren't part of this.
- `web/js/names.js`: paths and folder checks read only the list of folders, and a list that's still loading is shared instead of loaded twice. Sealing and opening names is unchanged.
- `web/js/shares.js`: after uploads, shares are checked at most once a minute instead of after every batch. `web/js/folder-links.js`: shared folders are checked one after another. `web/js/html-safe.js`: one more named click action, for "Try again".
- When My Files can't be loaded it says so, instead of looking like an empty folder.
- No changes to how files are encrypted.

## web-2026.12.24.5 (2026-12-24)

- A folder upload that was cut off can be carried on: after choosing the folder again, only what's missing is uploaded. For this the browser stores the folder's number in Boxed, counts of files and bytes, and SHA-256 hashes of the account and of the folder's name on the computer. No names are stored. The website compares names and sizes in the browser.
- `web/js/names.js`: a new function lists what's inside a folder, from the names the browser has already opened. Sealing and opening names is unchanged.
- Big files get their upload links several at a time. Each link still works for one part of one upload, with its exact size, for 30 minutes.
- Canceling an upload that has partly arrived asks whether to keep those files or move them to the Trash.
- No changes to how files are encrypted.

## web-2026.12.24.4 (2026-12-24)

- The website has a new Uploads page, and several uploads can run side by side. Files are encrypted in the browser as before, each with its own key. The list of uploads is kept only in the open page. The browser stores just its settings and the number of the folder used last.
- `web/js/inactivity-lock.js`: when Boxed locks while files are still uploading, the page is no longer reloaded. The uploads stop, the keys are cleared and everything on the page is hidden, as it already was during a folder download. The list of waiting files stays in that page's memory, so uploads can carry on after unlocking.
- No changes to how files are encrypted.

## web-2026.12.24.3 (2026-12-24)

- Making a request link (an upload link others use to send files) from a folder now happens in the website's side panel, and new download links have the same layout. Both call the same code as before to make links and their keys. An email or text sent from the request link's panel still carries the address without its secret part.
- Files and folders can be hidden from the My Files list. This only tidies the view: the server is told which items are hidden, as it is for favorites. Nothing about their encryption changes.
- `web/js/html-safe.js`: three more named click actions, for hiding. `web/js/folder-links.js`: wording only.
- No changes to how files are encrypted.

## web-2026.12.24.2 (2026-12-24)

- The website can replace a file's contents with a new version. The new contents are encrypted in the browser with the file's own key, so its download link and shares keep working, and the old contents stay in Version history.
- `web/js/html-safe.js`: one more named click action, for that menu item.
- No changes to how files are encrypted.

## web-2026.12.24 (2026-12-24)

- A small layout change to the website's styles. No file in this repository changed, and neither did the encryption.

## web-2026.12.23.6 (2026-12-23)

- `web/js/inactivity-lock.js`: locking now also forgets the list on the Documents page. The Photos and Documents pages show the last-seen list again while a new one loads: it is kept only in that tab's memory, never in the browser's storage, and is gone once Boxed locks. A list still on its way when Boxed locks is dropped.
- No changes to the encryption.

## web-2026.12.23.5 (2026-12-23)

- The website's panel for a download link can now send the link by email or text itself. It asks first every time, as before: a link sent that way takes its key through Boxed's server and the email or text provider. The panel says so next to the link.
- No file in this repository changed, and neither did the encryption.

## web-2026.12.23.4 (2026-12-23)

- The website has a new panel for a file or folder's download link, its settings and the people it's shared with. It calls the same code as before to make links and shares: no file in this repository changed, and neither did the encryption.
- Looking at who can get an item no longer makes a share with nobody in it. The share and its key are made when you invite someone.

## web-2026.12.23.3 (2026-12-23)

- `web/js/folder-links.js`: the owner can take single items out of a folder's download link. Their sealed names and keys are deleted from the server, and visitors lose them at once. Adding files automatically never brings back an item the owner removed or left out.
- `web/js/folder-links.js`: the question about adding to a link now also comes after a move, paste or copy, not only an upload. Its new switch turns on adding automatically; items kept out before stay out.
- `web/js/shares.js`: remembers which items in a shared folder wait for the owner's yes, so My Files can mark them. What is shared, and when, hasn't changed.
- `web/js/html-safe.js`: four more named click actions for the menus above.
- No changes to the encryption.

## web-2026.12.23.2 (2026-12-23)

- New `web/js/places.js` and `web/js/place-review.js`: **place proofs**. Your browser stamps, with your account's own secret, which file key, name and folder go with each file, folder and version. Shares and folder links take in by themselves only what is proven all the way up to the item you shared. Anything else is listed by name and waits for your yes. Before, a server that moved a private file into a shared folder could have had your browser share it.
- `web/js/shares.js`: the owner's copy of a share's key is tied to that one share. An older copy opens only for a share your account already knew at that key version, and is then replaced.
- `web/js/keys.js`, `web/js/link-keys.js`: the owner's copy of a download link's key carries your account's stamp. A note's pictures are added to a link only if the link's key has it, so a key made up by the server is refused.
- `web/js/inbox-link-secret.js`: the owner's key on a request link is proven to senders by the secret in the link's address.
- `web/js/device-seal.js`: approving a computer shows 8 words to compare instead of 4.
- `web/js/inactivity-lock.js`: a locked browser is no longer sent your password-locked key. After your PIN or login password, it asks for your encryption password.
- Command line and JavaScript SDK 1.15.0 and Python SDK 1.13.0 make and check the same proofs. Older versions can't open the new share key copies.

## web-2026.12.23.1 (2026-12-23)

- Locking Boxed in one tab now locks every open tab of that browser at once.
- Setting up a new account asks for your encryption password when a step needs it. Before, the recovery key and two-factor steps could be refused during setup.
- Key derivation is Argon2id only: the older PBKDF2 code for accounts made before it is removed, as no account uses it any more. Settings below the minimum are refused.
- Sharing: more of what the server sends is checked in your browser before new keys are made. The keys of people you share with are remembered by email address as well as by account, so a different key offered for the same address is refused until you check it. An older share key than one already seen is refused too.
- Folder links: the link's own copy of its key is tied to the link and its folder, so it can't be moved to another one.
- Names are never sent unsealed: saving a name stops if the name key isn't ready.
- Opening a file checks that its size and number of parts match what was sealed with it.
- Office files, books and archives that unpack to far more than their size are refused in the preview.
- Signing out also clears this browser's notes about your spaces and a waiting "Save to Boxed".
- Not security-relevant, also in this release: the docs pages. The manifest has new hashes for those files.

## web-2026.12.22.3 (2026-12-22)

- Not security-relevant: shorter file and folder menus in My Files, a Manage request entry for folders with an active request link, and the docs pages. The manifest has new hashes for those files.
- No change to the encryption code.

## web-2026.12.22.2 (2026-12-22)

- Moving a Team Folder, or a folder shared with people, to Trash now ends the sharing for good, whichever way it's done: a restored folder is a normal, unshared folder. Your browser finishes the change to new keys, as it does for Stop sharing. An existing folder can also be made a Team Folder, or turned back into a normal one, in place.
- The question before a link's key is emailed or texted now also says how to end the link afterwards. Sending from a request link's window works again.
- Not security-relevant, also in this release: a "Request Active" tag on folders and Documents as a system folder in My Files, layout fixes, and the docs pages. The manifest has new hashes for those files.
- No change to the encryption code.

## web-2026.12.22.1 (2026-12-22)

- Not security-relevant: the activity window of an API token or computer is a wider table with search and filters (new file `js/token-activity.js`, in the manifest). Entries are still opened in your browser, and searching happens there: nothing you type is sent to Boxed. The docs pages changed too.
- No change to the encryption code.

## web-2026.12.21.11 (2026-12-21)

- Moving a file to Trash, by itself or with its folder, now ends its download link for good, as Revoke does. Before, the link was refused while the file was in Trash but worked again once the file was restored. This is a server change; no file in this repository changes.
- Not security-relevant, also in this release: sharing marks and quick actions on the Documents page, more quick actions in My Files, a people mark on Team Folders, and the docs pages. The manifest has new hashes for those files.
- No change to the encryption code.

## web-2026.12.21.10 (2026-12-21)

- A finished download link can be sent by email from the site, as it already could by text. A link's key then passes through Boxed and the email provider, so the page asks first every time. A request link is sent without its secret.
- `web/js/inactivity-lock.js`: locking the page also hides the names in the list of running uploads and downloads.
- Not security-relevant, also in this release: an upload queue, one row per transfer, windows that glide between steps, and the docs pages. The manifest has new hashes for those files.
- No change to the encryption code.

## web-2026.12.21.9 (2026-12-21)

- SECURITY.md: security reports can also be sent to security@boxed.one. The docs list the address too, and say that a new account starts once its email address is confirmed.
- No change to the encryption code.

## web-2026.12.21.8 (2026-12-21)

- THREAT_MODEL.md: boxed.one is now reached through Cloudflare. Added what Cloudflare can and can't see.
- No change to the encryption code.

## web-2026.12.21.7 (2026-12-21)

- Not security-relevant: My Files shows an Added column again, beside Modified, and the docs say so. No published file changes; the manifest has new hashes for those files.

## web-2026.12.21.6 (2026-12-21)

- `web/js/html-safe.js`: the list of page actions a button may call adds the My Files row quick actions (share, download link, favorite, download, move to trash), which run the same actions as the item's menu; nothing else changes.
- `web/js/folder-links.js`: tells the page when the list of folder links changes, and says whether a folder has a turned-on link, so My Files can show a Link tag. No change to keys or sealing.
- Not security-relevant, also in this release: a Modified column and hover quick actions in My Files, "Share within Boxed" wording, a tighter sidebar, a new Notes icon, dialogs fading out once on close, and the docs pages. The manifest has new hashes for those files.

## web-2026.12.21.5 (2026-12-21)

- `web/js/html-safe.js`: the list of page actions a menu button may call adds the folder menu's Create download link and Manage download link, which web-2026.12.21.4 left off, so those items did nothing.

## web-2026.12.21.4 (2026-12-21)

- New `web/js/folder-link-keys.js`, `web/js/folder-links.js`, `web/js/folder-link-landing.js`: folder download links. The owner's browser makes a random 32-byte link key and seals each folder and file (name, parent, and for a file its stored object) with AES-GCM under it, bound to the link and item (`boxed-folder-link-v1|<link>|<item>`), and locks each file key the same way (`boxed-folder-link-key-v1|…`). The key travels only after `#`. The owner keeps a copy sealed with the account's name key, bound to the folder, so the server can't swap in a key of its own for later additions. Files whose key the browser can't confirm as the account's own aren't added. The visitor's browser builds the folder from the sealed parents, not the server's list, and refuses a file whose storage address isn't the sealed object; contents are checked as they're decrypted. Test vector: `folder_link` in `sdk/spec/test-vectors.json`.
- `web/js/shares.js`: catch-up also adds changes to folder links set to add automatically (never files someone else added).
- `web/js/bulk-download.js` (not published): Download all for a folder link's page.
- New `web/js/link-preview.js`: a download link's page shows documents, PDFs and pictures. The file is decrypted in the visitor's browser by the link page as before, then handed once by postMessage to a new `preview-sandbox` frame (`sandbox="allow-scripts"`, no network); only a fixed list of messages from the frame reaches the page. A link with no download limit previews without counting a download.
- `web/js/html-safe.js`: the list of page actions a menu button may call adds the Photos right-click menu's own action; nothing else changes.
- Not security-relevant, also in this release: the Photos right-click menu, text boxes at 16px on phones (no zoom on focus), folder link pages in My Files and Shared, and the docs pages. The manifest has new hashes for those files.

## web-2026.12.21.3 (2026-12-21)

- `web/js/shares.js`: sharing a folder that holds this account's own empty shares (left by opening the sharing dialog) stops those first and then shares the folder. The browser stops one only if it's one of its own plain shares with nobody in it, both by the server's counts and by the member list the owner signed, so a server can't use this to get a share with people stopped. Anything with people, a Team Folder or a computer inside still blocks the folder share.

## web-2026.12.21 (2026-12-21)

- `web/js/shares.js`, new `web/js/share-unshare.js`: **Stop sharing** removes a share entirely. The owner's browser re-locks every name the share's key locked (including items moved out of it) with the owner's own name key, then the share is deleted; a closed tab finishes on the next visit. A name that can't be opened becomes "Unnamed file" or "Unnamed folder".
- `web/js/shares.js`, `web/js/keys.js`: catch-up (and any run other than the owner's own first share of an item) never wraps a file key only the owner's key opens for a share unless the key carries the owner's stamp or a proof the browser checks (`grantConfirmed`). Others are listed as waiting for the owner to check them.
- `web/js/shares.js`: the owner's first share of an item wraps the files already in it only while the share's key is the one that browser just made (checked by its SHA-256), so a server can't pass off an existing share as new to get unchecked keys shared. Thumbnails are offered for a share only once their file is shared.
- Request links, Inbox Accept and Save to can put files into the owner's shared folders; such a file is hidden from members until the owner's browser has shared its key under the share key.
- `web/js/names.js`: a share-locked name that can't be opened shows as "A shared item".
- Not security-relevant, also in this release: Documents and My Files fixes (Show in My Files, Favorites, labels and markers). The manifest has new hashes for those files and the docs pages.

## web-2026.12.20.5 (2026-12-20)

- `web/js/passkeys.js`: a passkey sign-in now sends whether **Keep me signed in** is ticked (a yes/no). Nothing else changed in the passkey code; staying signed in never opens files, which still need the encryption password, PIN or Stay unlocked.
- No other changes to `web/js/`. Settings shows each browser once in Active Sessions, with "Kept signed in until" and the date for a kept browser. SECURITY.md and THREAT_MODEL.md mention Keep me signed in. The manifest has new hashes for Settings, the passkey file and the account docs page.

## web-2026.12.20.4 (2026-12-20)

- No changes to `web/js/`. The Documents editor shows pages as separate sheets with gaps, its Pages panel can add, go to and delete pages, and the formatting toolbar floats over the page. The bundled editor library now also exposes its decoration helpers (no new code from outside; same versions and licences). The manifest has new hashes for the Documents files.

## web-2026.12.20.3 (2026-12-20)

- No changes to `web/js/`. SECURITY.md and THREAT_MODEL.md now cover Documents: documents are encrypted Word files written, imported and exported in the browser, and the name on a comment or suggestion is a label, not proof of who wrote it. The homepage gains a Documents card.

## web-2026.12.20.2 (2026-12-20)

- No changes to `web/js/`. The Documents editor gains styles, paragraph spacing, smart quotes, code blocks, picture size, position and captions, table cell colours and borders, links to headings, a selection toolbar and focus mode. Pasted content now has its internal markers (heading anchors, suggestion and formatting-change marks) removed, and the only new kind of link allowed is one to a heading in the same document (`#h` plus 8 hex characters). A document saved by a newer version opens read-only until the page is reloaded. The manifest has new hashes for the Documents files.

## web-2026.12.19.7 (2026-12-20)

- `web/js/html-safe.js`: adds `bxMoveToSpace` to the list of click actions pages may run, so "Move to another space…" in the My Files menus opens its dialog (the click was blocked before). The list still only runs named functions; no other actions were added.
- No other changes to `web/js/`. The Documents editor has a new header, and the dashboard shows upload and download progress in the tab title (percentages only, never file names) from a new file, `/js/title-progress.js`. These aren't crypto code; like every file the site serves, they're covered by the signed manifest.

## web-2026.12.19.5 (2026-12-19)

- No changes to `web/js/`. The Documents page lists Markdown, text and web page files too and opens documents full screen, and the editor gains menus, a right-click menu, tooltips, fonts and sizes, line spacing, indents, page breaks and more. The manifest has new hashes for those files and a new one, `/js/documents/doc-ui.js`.

## web-2026.12.19.4 (2026-12-19)

- `web/js/keys.js`: new `documentMac`, an HMAC-SHA256 under the account's existing MAC key with its own label (`boxed-document-v1|`). The new Documents editor uses it to mark the `.docx` files the account wrote. A document whose mark is missing or doesn't match its Word parts opens read-only, so a file can't show one text in Boxed and another in Word. No new keys are made, and nothing new is sent to the server.
- The Documents editor itself isn't crypto code and isn't in `web/js/`. Like every file the site serves, it's covered by the signed manifest.

## web-2026.12.19.3 (2026-12-19)

- No changes to `web/js/`. New About page and updated wording about security reviews and the planned independent audit, so the manifest has new hashes for those pages.

## web-2026.12.19.2 (2026-12-19)

- `verify.sh` follows the redirect GitHub uses for release downloads, for the manifest and its signature only. Both are checked against the release key, so where they come from doesn't matter. Site files are still fetched without following redirects.
- No changes to `web/js/`. The site's pages now link to this repository, so the manifest has new hashes for those pages.

## web-2026.12.19 (2026-12-19), first release

First public release of the browser crypto code (`web/js/`, 19 files, plus the Argon2id WebAssembly build in `web/js/vendor/`).

What it includes:

- Key derivation: Argon2id (64 MB, 3 passes) and HKDF-SHA256, with a separate login secret so the encryption password never leaves the device.
- File encryption: AES-256-GCM in 16 MB pieces, a fresh random IV per piece, and each piece's position, the piece count and the file size bound in as additional data.
- Names: padded to fixed lengths and sealed with AES-256-GCM.
- Keys: RSA-OAEP 4096-bit grants for file keys, with a stamp from the account that the browser checks before it opens a key.
- Sharing: signed member lists (Ed25519), signed key letters and safety codes. The browser refuses an older list than the newest one it has seen.
- Links: download-link keys and request-link secrets kept after `#`, which browsers don't send to a server.
- Known-answer test vectors (`spec/`), a reference implementation (`sdk/crypto.js`), and the check `verify.sh` / `verify.mjs`.
- A signed manifest of every file the site serves, and an hourly public check on GitHub.

Known limits are listed in [THREAT_MODEL.md](THREAT_MODEL.md).
