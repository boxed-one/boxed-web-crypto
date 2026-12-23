// Seals the account keys to a computer that asked to sign in with `boxed login` (Settings → device approval).
// The computer sent two P-256 public keys: "seal" (ECDH) and "sign" (ECDSA). Here, in the unlocked browser, a fresh
// ephemeral key meets the seal key, so only that computer's private seal key (kept in its secure store) can open the
// package, and Boxed, which stores it, can't. Matches the SDK (sdk/js/src/device.js):
//
//     "d1." + b64(ephemeral SPKI) + "." + b64(iv || AES-256-GCM ciphertext)
//     key = HKDF-SHA256(ECDH(ephemeral, seal), salt = 32 zero bytes, info = "boxed-device-package-v1|<public id>")
//     AAD = "boxed-device-package-v1|<public id>|<user id>|<kind>"
//
// fingerprint() gives the 8 words the computer also shows, so the person can check they approve their own computer.
(function (root) {
    'use strict';

    const subtle = root.crypto.subtle;
    const enc = new TextEncoder();
    const ZERO_SALT = new Uint8Array(32);
    const ECDH = { name: 'ECDH', namedCurve: 'P-256' };

    // Same list, same order, as sdk/js/src/wordlist.js (a test checks). Never reorder.
    const WORDS = Object.freeze([
        'acorn', 'actor', 'album', 'amber', 'anchor', 'angle', 'apple', 'apron',
        'arch', 'arrow', 'atlas', 'attic', 'autumn', 'award', 'bacon', 'badge',
        'bagel', 'baker', 'banjo', 'barn', 'basin', 'beach', 'beard', 'bell',
        'bench', 'berry', 'bike', 'bird', 'blanket', 'bloom', 'board', 'boat',
        'book', 'boot', 'bottle', 'brain', 'bread', 'brick', 'bridge', 'brook',
        'brush', 'bucket', 'button', 'cabin', 'cable', 'cactus', 'camel', 'camera',
        'canal', 'candy', 'canoe', 'canvas', 'cargo', 'carpet', 'castle', 'cedar',
        'chair', 'chalk', 'cheese', 'cherry', 'chess', 'cider', 'circle', 'city',
        'clay', 'cliff', 'clock', 'cloud', 'clover', 'coach', 'coast', 'cocoa',
        'comet', 'coral', 'cotton', 'crane', 'crayon', 'creek', 'crown', 'cube',
        'daisy', 'dance', 'desert', 'desk', 'diary', 'dinner', 'dolphin', 'donkey',
        'door', 'dragon', 'drawer', 'dream', 'drum', 'eagle', 'earth', 'easel',
        'echo', 'engine', 'falcon', 'fence', 'fern', 'ferry', 'field', 'finch',
        'flag', 'flute', 'forest', 'fossil', 'fudge', 'fox', 'frog', 'garden',
        'garlic', 'gate', 'giant', 'ginger', 'glacier', 'glove', 'goat', 'grape',
        'guitar', 'hammer', 'harbor', 'hat', 'hazel', 'helmet', 'heron', 'hill',
        'honey', 'horse', 'island', 'ivory', 'jacket', 'jelly', 'jungle', 'kettle',
        'kite', 'kitten', 'ladder', 'lake', 'lamp', 'lantern', 'lemon', 'library',
        'lily', 'lion', 'lobster', 'magnet', 'mango', 'maple', 'marble', 'meadow',
        'melon', 'mirror', 'mitten', 'monkey', 'moon', 'mosaic', 'motor', 'muffin',
        'museum', 'napkin', 'needle', 'nest', 'noodle', 'oasis', 'ocean', 'olive',
        'onion', 'orange', 'orbit', 'orchid', 'otter', 'owl', 'paddle', 'palace',
        'panda', 'paper', 'parrot', 'peach', 'pebble', 'pencil', 'pepper', 'piano',
        'pickle', 'pillow', 'pilot', 'planet', 'plum', 'pocket', 'pony', 'puzzle',
        'quilt', 'rabbit', 'radio', 'rain', 'raven', 'ribbon', 'river', 'robin',
        'rocket', 'rose', 'saddle', 'salad', 'sandal', 'saturn', 'scarf', 'shell',
        'silver', 'sketch', 'sled', 'snow', 'sofa', 'spoon', 'spring', 'stamp',
        'star', 'statue', 'stone', 'sugar', 'summer', 'sunset', 'swan', 'table',
        'teapot', 'tennis', 'tiger', 'timber', 'toast', 'tomato', 'tower', 'tractor',
        'train', 'tulip', 'tunnel', 'turtle', 'unicorn', 'valley', 'velvet', 'violin',
        'wagon', 'walnut', 'walrus', 'water', 'whale', 'wheat', 'willow', 'window',
        'winter', 'wizard', 'wolf', 'wool', 'yacht', 'yogurt', 'zebra', 'zipper',
    ]);

    function toBase64(bytes) {
        let text = '';
        for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
        return root.btoa(text);
    }

    function fromBase64(text) {
        if (typeof text !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(text)) throw new Error('That key isn\'t valid.');
        return Uint8Array.from(root.atob(text), (c) => c.charCodeAt(0));
    }

    /** Seals pkg (an object) for the device. Returns the key_package string Boxed stores. */
    async function seal(pkg, sealPublicKeyB64, publicId, userId, kind) {
        const sealPublic = await subtle.importKey('spki', fromBase64(sealPublicKeyB64), ECDH, false, []);
        const ephemeral = await subtle.generateKey(ECDH, false, ['deriveBits']);
        const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: sealPublic }, ephemeral.privateKey, 256));
        const material = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
        shared.fill(0);
        const raw = new Uint8Array(await subtle.deriveBits(
            { name: 'HKDF', hash: 'SHA-256', salt: ZERO_SALT, info: enc.encode('boxed-device-package-v1|' + publicId) }, material, 256));
        const key = await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
        raw.fill(0);
        const iv = root.crypto.getRandomValues(new Uint8Array(12));
        const plain = enc.encode(JSON.stringify(pkg));
        const sealed = new Uint8Array(await subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: enc.encode('boxed-device-package-v1|' + publicId + '|' + userId + '|' + kind) }, key, plain));
        plain.fill(0);
        const out = new Uint8Array(12 + sealed.length);
        out.set(iv);
        out.set(sealed, 12);
        const ephemeralSpki = new Uint8Array(await subtle.exportKey('spki', ephemeral.publicKey));
        return 'd1.' + toBase64(ephemeralSpki) + '.' + toBase64(out);
    }

    /**
     * The 8 words for this pair of public keys: first 8 bytes of sha256(seal SPKI || sign SPKI). Both must be real keys:
     * bytes that aren't could be varied freely by someone looking for another pair with the same words.
     */
    async function fingerprint(sealPublicKeyB64, signPublicKeyB64) {
        const a = fromBase64(sealPublicKeyB64);
        const b = fromBase64(signPublicKeyB64);
        await subtle.importKey('spki', a, ECDH, false, []);
        await subtle.importKey('spki', b, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
        const both = new Uint8Array(a.length + b.length);
        both.set(a);
        both.set(b, a.length);
        const digest = new Uint8Array(await subtle.digest('SHA-256', both));
        return Array.from(digest.subarray(0, 8), (i) => WORDS[i]);
    }

    root.BoxedDeviceSeal = { seal, fingerprint, words: WORDS };
})(typeof window !== 'undefined' ? window : globalThis);
