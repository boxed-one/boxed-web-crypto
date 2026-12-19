// Password checks that run in the browser, for the encryption password above all.
// The encryption password is the last thing protecting files if Boxed's servers are ever fully taken, so it must not
// be guessable: long enough, not built from the email or name, not a pattern, and not in a known breach.
//
// The breach check uses Have I Been Pwned's range API (k-anonymity): only the first 5 hex characters of the
// password's SHA-1 leave the browser, padded so the reply's size gives nothing away. The password itself, and the
// rest of its hash, never do. If that service can't be reached, the local checks still apply.
(function () {
    'use strict';

    const COMMON = ['password', 'passw0rd', 'qwerty', 'letmein', 'welcome', 'admin', 'iloveyou', 'monkey', 'dragon',
        'football', 'baseball', 'sunshine', 'princess', 'master', 'shadow', 'trustno1', 'boxed', 'secret', 'summer',
        'winter', 'spring', 'autumn', 'changeme', 'abc123', '123456', 'qazwsx', 'asdfgh', 'zxcvbn'];
    const ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890', 'abcdefghijklmnopqrstuvwxyz'];

    function normalise(value) {
        // Common swaps (p@ssw0rd) count as the word they stand for
        return value.toLowerCase().replace(/[@4]/g, 'a').replace(/3/g, 'e').replace(/[1!|]/g, 'i').replace(/0/g, 'o')
            .replace(/[$5]/g, 's').replace(/7/g, 't');
    }

    // Removes runs a guesser tries first: repeats (aaaa), sequences (abcd, 1234, qwer) and the given words
    function strip(value, words) {
        // Years, repeats and keyboard or number runs first, on the characters as typed; then words, allowing swaps
        let out = value.toLowerCase().replace(/(19|20)\d\d/g, '');
        out = out.replace(/(.)\1{2,}/g, '$1');
        ROWS.forEach((row) => {
            for (let n = row.length; n >= 4; n--) {
                for (let i = 0; i + n <= row.length; i++) {
                    const piece = row.slice(i, i + n);
                    out = out.split(piece).join('').split(piece.split('').reverse().join('')).join('');
                }
            }
        });
        out = normalise(out);
        words.filter((w) => w && w.length >= 3).forEach((w) => { out = out.split(normalise(w)).join(''); });
        return out;
    }

    // A rough count of the guesses needed, in bits: what's left after removing patterns, times its character pool
    function estimateBits(value, words) {
        const rest = strip(value, words);
        let pool = 0;
        if (/[a-z]/.test(rest)) pool += 26;
        if (/[A-Z]/.test(value) && /[a-z]/i.test(rest)) pool += 10; // capitals mostly add a little, at the start
        if (/[0-9]/.test(rest)) pool += 10;
        if (/[^a-z0-9]/i.test(rest)) pool += 20;
        return rest.length * Math.log2(Math.max(pool, 1));
    }

    async function sha1Hex(text) {
        const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
        return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    }

    // How many times this password appears in known breaches, or null if the check couldn't run
    async function breachCount(value) {
        try {
            const hash = await sha1Hex(value);
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), 5000);
            const response = await fetch('https://api.pwnedpasswords.com/range/' + hash.slice(0, 5), {
                headers: { 'Add-Padding': 'true' }, signal: controller.signal, credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store'
            });
            clearTimeout(timer);
            if (!response.ok) return null;
            const suffix = hash.slice(5);
            for (const line of (await response.text()).split('\n')) {
                const [rest, count] = line.trim().split(':');
                if (rest === suffix) return parseInt(count, 10) || 0;
            }
            return 0;
        } catch (error) {
            return null;
        }
    }

    const MIN_BITS = 60;

    /**
     * Checks a password. context: { email, name } (parts of them don't count towards strength).
     * Resolves { ok, message, bits, breached } — message says what to change when ok is false.
     */
    async function check(value, context) {
        const ctx = context || {};
        const words = COMMON.concat(String(ctx.email || '').split(/[@._+-]/), String(ctx.name || '').split(/\s+/));
        if (value.length < 12) {
            return { ok: false, message: 'Use at least 12 characters. A few random words, or a generated password, is easiest.' };
        }
        const bits = estimateBits(value, words);
        if (bits < MIN_BITS) {
            return { ok: false, bits, message: 'This password is too easy to guess: it leans on common words, your name or email, or patterns like 1234 or a year. Add more random words, or use a generated password.' };
        }
        const breached = await breachCount(value);
        if (breached) {
            return { ok: false, bits, breached, message: 'This password has appeared in a data breach, so attackers try it early. Choose a different one.' };
        }
        return { ok: true, bits, breached };
    }

    /** A random password: 5 groups of 5 from an easy-to-read alphabet (about 120 bits) */
    function generate() {
        for (;;) {
            const value = generateOnce();
            // Every kind of character the older rules ask for, so a generated one is never refused
            if (/[a-z]/.test(value) && /[A-Z]/.test(value) && /[0-9]/.test(value)) return value;
        }
    }

    function generateOnce() {
        const alphabet = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
        const groups = [];
        const limit = 256 - (256 % alphabet.length);
        while (groups.length < 5) {
            let group = '';
            while (group.length < 5) {
                const byte = crypto.getRandomValues(new Uint8Array(1))[0];
                if (byte < limit) group += alphabet[byte % alphabet.length];
            }
            groups.push(group);
        }
        return groups.join('-');
    }

    window.BoxedPasswordCheck = { check, generate, estimateBits };
})();
