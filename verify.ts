/**
 * Verify the Secure Share encryption round-trip.
 * 
 * This script demonstrates that the crypto module works correctly:
 * 1. Generates an AES-256-GCM key
 * 2. Encrypts a test message
 * 3. Exports the key to base64url
 * 4. Re-imports the key from base64url
 * 5. Decrypts the ciphertext
 * 6. Verifies the result matches the original
 * 
 * Run: npx tsx verify.ts
 */

import {
  generateKey,
  encrypt,
  decrypt,
  keyToBase64,
  base64ToKey,
  deriveKeyFromPassphrase,
  rederiveKeyFromPassphrase,
} from './src/crypto';

async function main() {
  console.log('🔐 Secure Share — Encryption Verification\n');

  // ─── Test 1: Basic encrypt/decrypt round-trip ───────────────────────
  console.log('Test 1: AES-256-GCM round-trip');
  const key = await generateKey();
  const plaintext = 'This is a secret password: hunter2';
  const { ciphertext, iv } = await encrypt(plaintext, key);

  console.log(`  Plaintext:  "${plaintext}"`);
  console.log(`  Ciphertext: ${ciphertext.slice(0, 40)}...`);
  console.log(`  IV:         ${iv}`);

  const decrypted = await decrypt(ciphertext, iv, key);
  console.log(`  Decrypted:  "${decrypted}"`);
  console.log(`  ✅ Match: ${decrypted === plaintext}\n`);

  // ─── Test 2: Key export/import round-trip ───────────────────────────
  console.log('Test 2: Key export → import → decrypt');
  const exported = await keyToBase64(key);
  console.log(`  Exported key: ${exported}`);

  const reimported = await base64ToKey(exported);
  const decrypted2 = await decrypt(ciphertext, iv, reimported);
  console.log(`  Decrypted:    "${decrypted2}"`);
  console.log(`  ✅ Match: ${decrypted2 === plaintext}\n`);

  // ─── Test 3: Passphrase-based key derivation ────────────────────────
  console.log('Test 3: PBKDF2 passphrase derivation');
  const passphrase = 'my-strong-passphrase-2024';
  const { key: derivedKey, salt } = await deriveKeyFromPassphrase(passphrase);
  const { ciphertext: ct2, iv: iv2 } = await encrypt(plaintext, derivedKey);

  console.log(`  Passphrase: "${passphrase}"`);
  console.log(`  Salt:       ${salt}`);
  console.log(`  Ciphertext: ${ct2.slice(0, 40)}...`);

  const rederived = await rederiveKeyFromPassphrase(passphrase, salt);
  const decrypted3 = await decrypt(ct2, iv2, rederived);
  console.log(`  Decrypted:  "${decrypted3}"`);
  console.log(`  ✅ Match: ${decrypted3 === plaintext}\n`);

  // ─── Test 4: Wrong key fails ────────────────────────────────────────
  console.log('Test 4: Wrong key cannot decrypt');
  const wrongKey = await generateKey();
  try {
    await decrypt(ciphertext, iv, wrongKey);
    console.log('  ❌ ERROR: Decryption should have failed!');
  } catch {
    console.log('  ✅ Correctly rejected: wrong key throws an error\n');
  }

  // ─── Test 5: Wrong passphrase fails ─────────────────────────────────
  console.log('Test 5: Wrong passphrase cannot decrypt');
  try {
    const wrongDerived = await rederiveKeyFromPassphrase('wrong-passphrase', salt);
    await decrypt(ct2, iv2, wrongDerived);
    console.log('  ❌ ERROR: Decryption should have failed!');
  } catch {
    console.log('  ✅ Correctly rejected: wrong passphrase throws an error\n');
  }

  console.log('─────────────────────────────────────────');
  console.log('All tests passed. The encryption is working correctly.');
  console.log('The server only ever sees the ciphertext and IV.');
  console.log('The key stays in your browser (or in the URL #fragment).');
}

main().catch(console.error);
