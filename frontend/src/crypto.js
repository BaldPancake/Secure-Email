
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const toBase64 = (data) => {
  const bytes = new Uint8Array(data);
  const chunkSize = 8192;
  let binary = "";

  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, chunk);
  }

  return btoa(binary);
};

const fromBase64 = (value) =>
  Uint8Array.from(atob(value), (char) => char.charCodeAt(0));

const recordMetric = (callback, name, start) => {
  if (typeof callback === "function") {
    callback({ [name]: performance.now() - start });
  }
};

// Measured RSA-2048 key generation
export async function generateRSAKeyPairMeasured() {
  const start = performance.now();

  const keyPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"]
  );

  return {
    keyPair,
    keyGenerationMs: performance.now() - start,
  };
}

// Measured ML-KEM-768 key generation
export async function generateMLKEMKeyPairMeasured() {
  const start = performance.now();

  const keyPair = await crypto.subtle.generateKey(
    "ML-KEM-768",
    true,
    ["encapsulateBits", "decapsulateBits"]
  );

  return {
    keyPair,
    keyGenerationMs: performance.now() - start,
  };
}

async function encryptAES(key, plaintext, nonce, onMetrics) {
  const start = performance.now();

  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      tagLength: 128,
    },
    key,
    encoder.encode(plaintext)
  );

  recordMetric(onMetrics, "encryption_ms", start);

  return toBase64(encrypted);
}

async function decryptAES(key, ciphertext, nonce, onMetrics) {
  const start = performance.now();

  const decrypted = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      tagLength: 128,
    },
    key,
    fromBase64(ciphertext)
  );

  recordMetric(onMetrics, "decryption_ms", start);

  return decoder.decode(decrypted);
}

// RSA-2048-OAEP + AES-256-GCM
export async function encryptRSA(publicKeyBase64, plaintext, onMetrics) {
  const totalStart = performance.now();

  let start = performance.now();

  const publicKey = await crypto.subtle.importKey(
    "spki",
    fromBase64(publicKeyBase64),
    {
      name: "RSA-OAEP",
      hash: "SHA-256",
    },
    false,
    ["encrypt"]
  );

  recordMetric(onMetrics, "public_key_import_ms", start);

  start = performance.now();

  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );

  const rawAESKey = await crypto.subtle.exportKey("raw", aesKey);

  recordMetric(onMetrics, "symmetric_key_setup_ms", start);

  start = performance.now();

  const wrappedKey = await crypto.subtle.encrypt(
    { name: "RSA-OAEP" },
    publicKey,
    rawAESKey
  );

  recordMetric(onMetrics, "key_wrapping_ms", start);

  const nonce = crypto.getRandomValues(new Uint8Array(12));

  const ciphertext = await encryptAES(
    aesKey,
    plaintext,
    nonce,
    onMetrics
  );

  const result = {
    crypto_config: "RSA",
    wrapped_key: toBase64(wrappedKey),
    nonce: toBase64(nonce),
    ciphertext,
  };

  recordMetric(onMetrics, "total_encryption_ms", totalStart);

  return result;
}

export async function decryptRSA(privateKey, packageData, onMetrics) {
  const totalStart = performance.now();

  let start = performance.now();

  const rawAESKey = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    fromBase64(packageData.wrapped_key)
  );

  recordMetric(onMetrics, "key_recovery_ms", start);

  start = performance.now();

  const aesKey = await crypto.subtle.importKey(
    "raw",
    rawAESKey,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );

  recordMetric(onMetrics, "symmetric_key_import_ms", start);

  const plaintext = await decryptAES(
    aesKey,
    packageData.ciphertext,
    fromBase64(packageData.nonce),
    onMetrics
  );

  recordMetric(onMetrics, "total_decryption_ms", totalStart);

  return plaintext;
}

// ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM
export async function encryptMLKEM(publicKeyBase64, plaintext, onMetrics) {
  const totalStart = performance.now();

  let start = performance.now();

  const publicKey = await crypto.subtle.importKey(
    "raw-public",
    fromBase64(publicKeyBase64),
    "ML-KEM-768",
    true,
    ["encapsulateBits"]
  );

  recordMetric(onMetrics, "public_key_import_ms", start);

  start = performance.now();

  const { sharedKey, ciphertext: encapsulatedCiphertext } =
    await crypto.subtle.encapsulateBits("ML-KEM-768", publicKey);

  recordMetric(onMetrics, "key_encapsulation_ms", start);

  const hkdfSalt = crypto.getRandomValues(new Uint8Array(16));

  start = performance.now();

  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    sharedKey,
    "HKDF",
    false,
    ["deriveKey"]
  );

  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: hkdfSalt,
      info: encoder.encode("SecureEmail-v1"),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );

  recordMetric(onMetrics, "encryption_key_derivation_ms", start);

  const nonce = crypto.getRandomValues(new Uint8Array(12));

  const ciphertext = await encryptAES(
    aesKey,
    plaintext,
    nonce,
    onMetrics
  );

  const result = {
    crypto_config: "ML-KEM",
    encapsulated_key: toBase64(encapsulatedCiphertext),
    hkdf_salt: toBase64(hkdfSalt),
    nonce: toBase64(nonce),
    ciphertext,
  };

  recordMetric(onMetrics, "total_encryption_ms", totalStart);

  return result;
}

export async function decryptMLKEM(privateKey, packageData, onMetrics) {
  const totalStart = performance.now();

  let start = performance.now();

  const sharedKey = await crypto.subtle.decapsulateBits(
    "ML-KEM-768",
    privateKey,
    fromBase64(packageData.encapsulated_key)
  );

  recordMetric(onMetrics, "key_decapsulation_ms", start);

  start = performance.now();

  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    sharedKey,
    "HKDF",
    false,
    ["deriveKey"]
  );

  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: fromBase64(packageData.hkdf_salt),
      info: encoder.encode("SecureEmail-v1"),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  recordMetric(onMetrics, "decryption_key_derivation_ms", start);

  const plaintext = await decryptAES(
    aesKey,
    packageData.ciphertext,
    fromBase64(packageData.nonce),
    onMetrics
  );

  recordMetric(onMetrics, "total_decryption_ms", totalStart);

  return plaintext;
}

export async function testCryptoFunctions() {
  const message = "This is a test secure email from Alice to Bob.";

  // Test RSA
  const rsaPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"]
  );

  const rsaPublicBuffer = await crypto.subtle.exportKey(
    "spki",
    rsaPair.publicKey
  );

  const rsaPackage = await encryptRSA(
    toBase64(rsaPublicBuffer),
    message
  );

  const rsaResult = await decryptRSA(
    rsaPair.privateKey,
    rsaPackage
  );

  if (rsaResult !== message) {
    throw new Error("RSA encryption/decryption test failed.");
  }

  // Test ML-KEM-768
  const mlkemPair = await crypto.subtle.generateKey(
    "ML-KEM-768",
    true,
    ["encapsulateBits", "decapsulateBits"]
  );

  const mlkemPublicBuffer = await crypto.subtle.exportKey(
    "raw-public",
    mlkemPair.publicKey
  );

  const mlkemPackage = await encryptMLKEM(
    toBase64(mlkemPublicBuffer),
    message
  );

  const mlkemResult = await decryptMLKEM(
    mlkemPair.privateKey,
    mlkemPackage
  );

  if (mlkemResult !== message) {
    throw new Error("ML-KEM encryption/decryption test failed.");
  }

  return "Both RSA and ML-KEM encryption/decryption tests passed!";
}
