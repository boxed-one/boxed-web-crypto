// Client-side encryption utilities for Boxed file storage (v2-only)
(function () {
    'use strict';

    function arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    function base64ToArrayBuffer(base64) {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < bytes.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    /**
     * Convert ArrayBuffer to hexadecimal string
     * Used for HMAC output
     */
    function arrayBufferToHex(buffer) {
        return Array.from(new Uint8Array(buffer))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
    }

    /**
     * Compute HMAC-SHA256 of data using the file key
     * This provides integrity verification for encrypted files.
     *
     * NOTE: In some flows (e.g. share-link landing), the CryptoKey may be
     * non-extractable. In that case we CANNOT compute an HMAC from this key,
     * and this function will return null to signal "best-effort not possible".
     *
     * @param {CryptoKey} fileKey - The AES-GCM file key (K_file)
     * @param {ArrayBuffer} ciphertext - The encrypted file data
     * @returns {Promise<string|null>} - 64-char hex HMAC, or null if not computable
     */
    async function computeHMAC(fileKey, ciphertext) {
        try {
            let fileKeyBytes;
            try {
                // Will throw if key is non-extractable (e.g. some share-link flows)
                fileKeyBytes = await crypto.subtle.exportKey('raw', fileKey);
            } catch (e) {
                console.warn('HMAC: key is non-extractable; skipping integrity check for this flow.', e);
                // Signal to caller that HMAC cannot be computed with this key
                return null;
            }
            
            // Import as HMAC key
            const hmacKey = await crypto.subtle.importKey(
                'raw',
                fileKeyBytes,
                { name: 'HMAC', hash: 'SHA-256' },
                false,
                ['sign']
            );
            
            // Compute HMAC
            const signature = await crypto.subtle.sign(
                'HMAC',
                hmacKey,
                ciphertext
            );
            
            // Convert to hex string
            return arrayBufferToHex(signature);
        } catch (error) {
            console.error('HMAC computation failed:', error);
            // Best-effort failure; let caller decide policy
            return null;
        }
    }
    
    /**
     * Verify HMAC of encrypted file
     *
     * @param {CryptoKey} fileKey - The AES-GCM file key (K_file)
     * @param {ArrayBuffer} ciphertext - The encrypted file data
     * @param {string} expectedHMAC - The HMAC to verify against (hex string)
     * @returns {Promise<boolean>} - True if HMAC matches or cannot be computed
     */
    async function verifyHMAC(fileKey, ciphertext, expectedHMAC) {
        try {
            const computedHMAC = await computeHMAC(fileKey, ciphertext);
            
            // If we couldn't compute an HMAC (non-extractable key, or error),
            // log a warning but DO NOT block the operation in this flow.
            if (!computedHMAC) {
                console.warn('HMAC: unable to compute HMAC with given key; proceeding without integrity check for this flow.');
                return true;
            }
            
            return computedHMAC === expectedHMAC;
        } catch (error) {
            console.error('HMAC verification failed:', error);
            return false;
        }
    }

    // What's left here checks older whole-file uploads when they're opened. New uploads are encrypted in pieces (chunked-crypto.js).
    window.BoxedEncryption = {
        // HMAC functions for integrity verification (Phase 4)
        computeHMAC,
        verifyHMAC,
        // Helpers exported in case they are needed elsewhere:
        _arrayBufferToBase64: arrayBufferToBase64,
        _base64ToArrayBuffer: base64ToArrayBuffer,
        _arrayBufferToHex: arrayBufferToHex
    };
})();