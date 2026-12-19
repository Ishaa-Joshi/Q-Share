import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const enc = new TextEncoder();
const dec = new TextDecoder();
const kdf = (secret: Uint8Array) =>
    hkdf(sha256, secret, undefined, enc.encode('QShare v1 key-wrap'), 32);

// ---------- Recipient (Bob) registers: makes a keypair ----------
const bob = ml_kem768.keygen();
console.log('Bob public key size:', bob.publicKey.length, 'bytes');

// ---------- Sender (Alice) encrypts a file ----------
const plaintext = enc.encode('Top secret project report: QShare works!');
const aad = enc.encode(JSON.stringify({ name: 'report.txt', v: 1 })); // metadata, also protected

const fileKey = rand(32);                       // 1. random key for this file
const fileNonce = rand(12);
const encryptedFile = chacha20poly1305(fileKey, fileNonce, aad).encrypt(plaintext); // 2. encrypt file

const { cipherText, sharedSecret } = ml_kem768.encapsulate(bob.publicKey); // 3. ML-KEM with Bob's public key
const kek = kdf(sharedSecret);                  // 4. derive key-encryption key
const wrapNonce = rand(12);
const wrappedKey = chacha20poly1305(kek, wrapNonce, aad).encrypt(fileKey); // 5. protect file key

console.log('KEM ciphertext size:', cipherText.length, 'bytes');
console.log('Encrypted file (hex):', Buffer.from(encryptedFile).toString('hex'));

// ---------- Recipient (Bob) decrypts ----------
function receive(secretKey: Uint8Array, file: Uint8Array) {
    const ss = ml_kem768.decapsulate(cipherText, secretKey);
    const k = kdf(ss);
    const fk = chacha20poly1305(k, wrapNonce, aad).decrypt(wrappedKey);
    return chacha20poly1305(fk, fileNonce, aad).decrypt(file);
}

console.log('\n--- TEST 1: correct recipient ---');
console.log('Decrypted:', dec.decode(receive(bob.secretKey, encryptedFile)));

console.log('\n--- TEST 2: tampered ciphertext ---');
const tampered = encryptedFile.slice();
tampered[0] ^= 1; // flip one bit
try {
    receive(bob.secretKey, tampered);
    console.log('FAIL: tampering was not detected');
} catch {
    console.log('PASS: modified file rejected');
}

console.log('\n--- TEST 3: wrong recipient (Charlie) ---');
const charlie = ml_kem768.keygen();
try {
    receive(charlie.secretKey, encryptedFile);
    console.log('FAIL: Charlie decrypted the file');
} catch {
    console.log('PASS: Charlie cannot decrypt');
}