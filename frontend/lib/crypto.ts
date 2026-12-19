import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

const te = new TextEncoder();
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const kdf = (secret: Uint8Array) =>
    hkdf(sha256, secret, undefined, te.encode('QShare v1 key-wrap'), 32);

export const toB64 = (u: Uint8Array) => {
    let s = '';
    for (let i = 0; i < u.length; i += 0x8000)
        s += String.fromCharCode(...u.subarray(i, i + 0x8000));
    return btoa(s);
};
export const fromB64 = (b: string) => Uint8Array.from(atob(b), (c) => c.charCodeAt(0));

export function generateKeys() {
    const k = ml_kem768.keygen();
    return { publicKey: toB64(k.publicKey), secretKey: toB64(k.secretKey) };
}

// short readable fingerprint so users can compare public keys out of band
export function fingerprint(publicKeyB64: string) {
    const h = sha256(fromB64(publicKeyB64));
    const hex = Array.from(h.slice(0, 8)).map((b) => b.toString(16).padStart(2, '0')).join('');
    return hex.match(/.{4}/g)!.join('-');
}

export function encryptForRecipient(file: Uint8Array, filename: string, recipientPub: string) {
    const t: Record<string, number> = {};
    const aad = JSON.stringify({ name: filename, v: 1 });
    const aadBytes = te.encode(aad);

    let s = performance.now();
    const fileKey = rand(32);
    const fileNonce = rand(12);
    const encryptedFile = chacha20poly1305(fileKey, fileNonce, aadBytes).encrypt(file);
    t.encrypt = performance.now() - s;

    s = performance.now();
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(fromB64(recipientPub));
    t.kem = performance.now() - s;

    s = performance.now();
    const kek = kdf(sharedSecret);
    const wrapNonce = rand(12);
    const wrappedKey = chacha20poly1305(kek, wrapNonce, aadBytes).encrypt(fileKey);
    t.wrap = performance.now() - s;

    const pkg = {
        v: 1,
        aad,
        encryptedFile: toB64(encryptedFile),
        fileNonce: toB64(fileNonce),
        wrappedKey: toB64(wrappedKey),
        wrapNonce: toB64(wrapNonce),
        kemCiphertext: toB64(cipherText),
    };
    return { pkg, t };
}

// throws an error if anything was modified or the key is wrong
export function decryptPackage(pkg: any, secretKeyB64: string) {
    const t: Record<string, number> = {};
    const aadBytes = te.encode(pkg.aad);

    let s = performance.now();
    const ss = ml_kem768.decapsulate(fromB64(pkg.kemCiphertext), fromB64(secretKeyB64));
    t.kem = performance.now() - s;

    s = performance.now();
    const fileKey = chacha20poly1305(kdf(ss), fromB64(pkg.wrapNonce), aadBytes).decrypt(fromB64(pkg.wrappedKey));
    t.unwrap = performance.now() - s;

    s = performance.now();
    const bytes = chacha20poly1305(fileKey, fromB64(pkg.fileNonce), aadBytes).decrypt(fromB64(pkg.encryptedFile));
    t.decrypt = performance.now() - s;

    return { bytes, name: JSON.parse(pkg.aad).name as string, t };
}