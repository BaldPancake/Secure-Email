
import { useState, useEffect } from "react";
import "./App.css";
import {
  testCryptoFunctions,
  encryptRSA,
  encryptMLKEM,
  decryptRSA,
  decryptMLKEM,
  generateRSAKeyPairMeasured,
  generateMLKEMKeyPairMeasured,
} from "./crypto";

const MAX_ATTACHMENT_SIZE = 10 * 1024 * 1024;
const MAX_BODY_SIZE = 100 * 1024;

const allowedMimeTypes = {
  ".pdf": "application/pdf",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".docx":
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
};

function getMimeType(filename) {
  const extension = filename.substring(filename.lastIndexOf(".")).toLowerCase();
  return allowedMimeTypes[extension] || null;
}


function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 8192;
  let binary = "";

  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, chunk);
  }

  return btoa(binary);
}


function App() {
  const [page, setPage] = useState("login");
  const [message, setMessage] = useState("");
  const [token, setToken] = useState("");
  const [user, setUser] = useState(null);
  const [imapPassword, setImapPassword] = useState("");
  const [activeView, setActiveView] = useState("inbox");
  const [keyMessage, setKeyMessage] = useState("");
  const [privateKey, setPrivateKey] = useState(null);
  const [mlkemPrivateKey, setMlkemPrivateKey] = useState(null);
  const [rsaPrivateKeys, setRsaPrivateKeys] = useState({});
  const [mlkemPrivateKeys, setMlkemPrivateKeys] = useState({});
  const [sending, setSending] = useState(false);
  const [inboxMessages, setInboxMessages] = useState([]);
  const [inboxMessage, setInboxMessage] = useState("");
  const [loadingInbox, setLoadingInbox] = useState(false);
  const [decryptedEmails, setDecryptedEmails] = useState({});
  const [decryptingMessageId, setDecryptingMessageId] = useState("");
  const [deletingMessageUid, setDeletingMessageUid] = useState("");
  const [evaluationResults, setEvaluationResults] = useState([]);
  const [evaluationProgress, setEvaluationProgress] = useState("");
  const [runningEvaluation, setRunningEvaluation] = useState(false);
  const [restoringSession, setRestoringSession] = useState(true);
  const [sentEmails, setSentEmails] = useState([]);
  const [sentMessage, setSentMessage] = useState("");

  useEffect(() => {
    const savedToken = sessionStorage.getItem("secureEmailToken");

    if (!savedToken) {
      setRestoringSession(false);
      return;
    }

    const restoreSession = async () => {
      try {
        const response = await fetch("http://localhost:8000/api/me", {
          headers: {
            Authorization: `Bearer ${savedToken}`,
          },
        });

        const profile = await response.json();

        if (!response.ok) {
          throw new Error("Session expired.");
        }

        setToken(savedToken);
        setUser(profile);
        setActiveView("inbox");
      } catch (error) {
        sessionStorage.removeItem("secureEmailToken");
        setToken("");
        setUser(null);
      } finally {
        setRestoringSession(false);
      }
    };

    restoreSession();
  }, []);

  const recoverPrivateKeyById = async (
    cryptoConfig,
    keyId,
    password
  ) => {
    const backupResponse = await fetch(
      `http://localhost:8000/api/keys/${keyId}/backup`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
        },
      }
    );

    const backup = await backupResponse.json();

    if (!backupResponse.ok) {
      throw new Error(
        backup.detail || "Could not retrieve private-key backup."
      );
    }

    if (backup.kdf_algorithm !== "PBKDF2-HMAC-SHA-256") {
      throw new Error("Unsupported key derivation algorithm.");
    }

    const fromBase64 = (value) =>
      Uint8Array.from(atob(value), (char) => char.charCodeAt(0));

    const encryptedData = fromBase64(backup.encrypted_backup);
    const salt = fromBase64(backup.salt);
    const nonce = fromBase64(backup.nonce);

    const passwordKey = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );

    const aesKey = await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt,
        iterations: backup.kdf_iterations,
        hash: "SHA-256",
      },
      passwordKey,
      {
        name: "AES-GCM",
        length: 256,
      },
      false,
      ["decrypt"]
    );

    const privateKeyData = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        tagLength: 128,
      },
      aesKey,
      encryptedData
    );

    if (cryptoConfig === "RSA") {
      return await crypto.subtle.importKey(
        "pkcs8",
        privateKeyData,
        {
          name: "RSA-OAEP",
          hash: "SHA-256",
        },
        true,
        ["decrypt"]
      );
    }

    if (cryptoConfig === "ML-KEM") {
      return await crypto.subtle.importKey(
        "raw-seed",
        privateKeyData,
        "ML-KEM-768",
        true,
        ["decapsulateBits"]
      );
    }

    throw new Error("Unsupported encryption method.");
  };

  const handleCryptoTest = async () => {
    try {
      setKeyMessage("Testing encryption and decryption...");

      const result = await testCryptoFunctions();

      setKeyMessage(result);
    } catch (error) {
      setKeyMessage("Test failed: " + error.message);
    }
  };

  
  async function handleRunEvaluation() {
    if (runningEvaluation) return;

    setRunningEvaluation(true);
    setEvaluationResults([]);
    setEvaluationProgress("Preparing evaluation...");

    let memoryInterval = null;

    try {
      const payloadSizes = [
        { label: "Text Only", size: 0 },
        { label: "1 MB", size: 1024 * 1024 },
        { label: "5 MB", size: 5 * 1024 * 1024 },
        { label: "10 MB", size: 10 * 1024 * 1024 },
      ];

      const configurations = ["RSA", "ML-KEM"];
      const warmupRuns = 3;
      const measuredRuns = 10;
      const totalTests = configurations.length * payloadSizes.length *
        (warmupRuns + measuredRuns);

      let completedTests = 0;

      // Get current JavaScript heap usage in MB
      function getMemoryUsageMB() {
        if (performance.memory) {
          return performance.memory.usedJSHeapSize / (1024 * 1024);
        }

        return null;
      }

      // Convert binary data to Base64
      function convertToBase64(bytes) {
        let binary = "";
        const chunkSize = 8192;

        for (let i = 0; i < bytes.length; i += chunkSize) {
          const chunk = bytes.subarray(i, i + chunkSize);
          binary += String.fromCharCode(...chunk);
        }

        return btoa(binary);
      }

      // Generate test attachment data
      function generatePayload(size) {
        if (size === 0) {
          return JSON.stringify({
            subject: "Performance Test",
            body: "This is a text-only performance evaluation email.",
            attachments: [],
          });
        }

        const bytes = new Uint8Array(size);

        // Fill in chunks because getRandomValues has a size limit
        for (let i = 0; i < size; i += 65536) {
          crypto.getRandomValues(
            bytes.subarray(i, Math.min(i + 65536, size))
          );
        }

        const attachment = convertToBase64(bytes);

        return JSON.stringify({
          subject: "Performance Test",
          body: "This is a performance evaluation email.",
          attachments: [
            {
              filename: `test-${size}.bin`,
              content: attachment,
            },
          ],
        });
      }

      for (const config of configurations) {
        for (const payload of payloadSizes) {
          const plaintext = generatePayload(payload.size);

          for (
            let run = 1;
            run <= warmupRuns + measuredRuns;
            run++
          ) {
            setEvaluationProgress(
              `${config} | ${payload.label} | Run ${run} of ${
                warmupRuns + measuredRuns
              } | ${completedTests + 1} of ${totalTests}`
            );

            let keyPair;
            let publicKeyBase64;
            let keyGenerationMs;
            let peakMemoryMB = getMemoryUsageMB();

            // Sample JavaScript heap usage every 10 milliseconds
            memoryInterval = setInterval(() => {
              const currentMemoryMB = getMemoryUsageMB();

              if (currentMemoryMB !== null) {
                peakMemoryMB = peakMemoryMB === null
                  ? currentMemoryMB
                  : Math.max(peakMemoryMB, currentMemoryMB);
              }
            }, 10);

            const processingStartTime = performance.now();

            // Generate asymmetric key pair
            if (config === "RSA") {
              const generated = await generateRSAKeyPairMeasured();
              keyPair = generated.keyPair;
              keyGenerationMs = generated.keyGenerationMs;

              const publicKeyBuffer = await crypto.subtle.exportKey(
                "spki",
                keyPair.publicKey
              );

              publicKeyBase64 = convertToBase64(
                new Uint8Array(publicKeyBuffer)
              );
            } else {
              const generated = await generateMLKEMKeyPairMeasured();
              keyPair = generated.keyPair;
              keyGenerationMs = generated.keyGenerationMs;

              const publicKeyBuffer = await crypto.subtle.exportKey(
                "raw-public",
                keyPair.publicKey
              );

              publicKeyBase64 = convertToBase64(
                new Uint8Array(publicKeyBuffer)
              );
            }

            const encryptionMetrics = {};
            const decryptionMetrics = {};

            const encryptionCallback = (data) => {
              Object.assign(encryptionMetrics, data);
            };

            const decryptionCallback = (data) => {
              Object.assign(decryptionMetrics, data);
            };

            // Encrypt test message
            let encryptedPackage;

            if (config === "RSA") {
              encryptedPackage = await encryptRSA(
                publicKeyBase64,
                plaintext,
                encryptionCallback
              );
            } else {
              encryptedPackage = await encryptMLKEM(
                publicKeyBase64,
                plaintext,
                encryptionCallback
              );
            }

            // Measure encrypted package size
            const encryptedSizeBytes = new Blob([
              JSON.stringify(encryptedPackage),
            ]).size;

            // Decrypt test message
            let decryptedText;

            if (config === "RSA") {
              decryptedText = await decryptRSA(
                keyPair.privateKey,
                encryptedPackage,
                decryptionCallback
              );
            } else {
              decryptedText = await decryptMLKEM(
                keyPair.privateKey,
                encryptedPackage,
                decryptionCallback
              );
            }

            // Verify the decrypted content
            if (decryptedText !== plaintext) {
              throw new Error(
                `${config} decryption verification failed.`
              );
            }

            const processingTimeMs =
              performance.now() - processingStartTime;

            // Stop sampling after this run
            if (memoryInterval) {
              clearInterval(memoryInterval);
              memoryInterval = null;
            }

            // Allow the interface to update, then take one final sample
            await new Promise((resolve) => setTimeout(resolve, 0));

            const currentMemoryMB = getMemoryUsageMB();

            if (currentMemoryMB !== null) {
              peakMemoryMB = peakMemoryMB === null
                ? currentMemoryMB
                : Math.max(peakMemoryMB, currentMemoryMB);
            }

            completedTests++;

            // Exclude warm-up runs from recorded results
            if (run > warmupRuns) {
              const result = {
                configuration: config,
                payload: payload.label,
                run: run - warmupRuns,
                key_generation_ms: keyGenerationMs,
                approx_peak_memory_mb: peakMemoryMB,
                processing_time_ms: processingTimeMs,
                ...encryptionMetrics,
                ...decryptionMetrics,
                total_crypto_processing_ms:
                  (encryptionMetrics.total_encryption_ms || 0) +
                  (decryptionMetrics.total_decryption_ms || 0),
                encrypted_size_bytes: encryptedSizeBytes,
              };

              setEvaluationResults((previous) => [
                ...previous,
                result,
              ]);
            }
          }
        }
      }

      setEvaluationProgress(
        "Evaluation completed successfully. 80 measured runs recorded."
      );
    } catch (error) {
      console.error("Performance evaluation failed:", error);

      setEvaluationProgress(
        `Evaluation failed: ${error.message}`
      );
    } finally {
      if (memoryInterval) {
        clearInterval(memoryInterval);
        memoryInterval = null;
      }

      setRunningEvaluation(false);
    }
  }


  const evaluationSummary = ["RSA", "ML-KEM"].flatMap((config) => {
    return ["Text Only", "1 MB", "5 MB", "10 MB"].map((payload) => {
      const results = evaluationResults.filter(
        (item) =>
          item.configuration === config &&
          item.payload === payload
      );

      const calculateStats = (values) => {
        if (values.length === 0) {
          return { mean: 0, median: 0, stdDev: 0 };
        }

        const sorted = [...values].sort((a, b) => a - b);

        const mean =
          values.reduce((sum, value) => sum + value, 0) /
          values.length;

        const median =
          sorted.length % 2 === 0
            ? (sorted[sorted.length / 2 - 1] +
                sorted[sorted.length / 2]) / 2
            : sorted[Math.floor(sorted.length / 2)];

        const variance =
          values.reduce((sum, value) => sum + (value - mean) ** 2, 0) /
          (values.length > 1 ? values.length - 1 : 1);

        return {
          mean,
          median,
          stdDev: Math.sqrt(variance),
        };
      };

      return {
        configuration: config,
        payload,
        count: results.length,

        encryption: calculateStats(
          results.map((item) => item.total_encryption_ms)
        ),
        decryption: calculateStats(
          results.map((item) => item.total_decryption_ms)
        ),
        total: calculateStats(
          results.map((item) => item.total_crypto_processing_ms)
        ),
        keyGeneration: calculateStats(
          results.map((item) => item.key_generation_ms)
        ),
        memory: calculateStats(
          results
            .map((item) => item.approx_peak_memory_mb)
            .filter((value) => value !== null && value !== undefined)
        ),
        processingTime: calculateStats(
          results.map((item) => item.processing_time_ms)
        ),

        keyWrapping: calculateStats(
          results.map((item) => item.key_wrapping_ms ?? 0)
        ),
        keyEncapsulation: calculateStats(
          results.map((item) => item.key_encapsulation_ms ?? 0)
        ),
        keyRecovery: calculateStats(
          results.map((item) => item.key_recovery_ms ?? 0)
        ),
        keyDecapsulation: calculateStats(
          results.map((item) => item.key_decapsulation_ms ?? 0)
        ),
        encryptionKeyDerivation: calculateStats(
          results.map((item) => item.encryption_key_derivation_ms ?? 0)
        ),
        decryptionKeyDerivation: calculateStats(
          results.map((item) => item.decryption_key_derivation_ms ?? 0)
        ),
      };
    });
  });


  const handleRegister = async (event) => {
    event.preventDefault();
    setMessage("");

    const formData = new FormData(event.target);

    try {
      const response = await fetch("http://localhost:8000/api/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: formData.get("username"),
          email: formData.get("email"),
          password: formData.get("password"),
        }),
      });

      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || "Registration failed");

      setMessage("Registration successful! You can now log in.");
      event.target.reset();
    } catch (error) {
      setMessage(error.message);
    }
  };

  const handleLogin = async (event) => {
    event.preventDefault();
    setMessage("");

    const formData = new FormData(event.target);

    try {
      const response = await fetch("http://localhost:8000/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          identifier: formData.get("identifier"),
          password: formData.get("password"),
        }),
      });

      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || "Login failed");

      const profileResponse = await fetch("http://localhost:8000/api/me", {
        headers: {
          Authorization: `Bearer ${result.access_token}`,
        },
      });

      const profile = await profileResponse.json();
      if (!profileResponse.ok) {
        throw new Error(profile.detail || "Failed to retrieve profile");
      }

      const password = formData.get("password");

      sessionStorage.setItem("secureEmailToken", result.access_token);

      setToken(result.access_token);
      setUser(profile);
      setImapPassword(password);
      setActiveView("inbox");
      setMessage("");

      await handleLoadInbox(password, result.access_token);
    } catch (error) {
      setMessage(error.message);
    }
  };

  
  const handleGenerateRSA = async () => {
    try {
      const password = window.prompt(
        "Enter your account password to protect your private-key backup:"
      );

      if (!password) {
        setKeyMessage("Key generation cancelled.");
        return;
      }

      setKeyMessage("Generating RSA key pair...");

      // Generate RSA-2048 key pair
      const keyPair = await window.crypto.subtle.generateKey(
        {
          name: "RSA-OAEP",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        },
        true,
        ["encrypt", "decrypt"]
      );

      // Keep private key in browser memory
      setPrivateKey(keyPair.privateKey);

      // Export public key
      const publicKeyBuffer = await window.crypto.subtle.exportKey(
        "spki",
        keyPair.publicKey
      );

      const publicKeyBase64 = btoa(
        String.fromCharCode(...new Uint8Array(publicKeyBuffer))
      );

      // Generate random salt and AES-GCM nonce
      const salt = window.crypto.getRandomValues(new Uint8Array(16));
      const nonce = window.crypto.getRandomValues(new Uint8Array(12));

      const iterations = 600000;

      // Export private key for local encryption
      const privateKeyBuffer = await window.crypto.subtle.exportKey(
        "pkcs8",
        keyPair.privateKey
      );

      // Derive AES-256 key using PBKDF2
      const passwordKey = await window.crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
      );

      const aesKey = await window.crypto.subtle.deriveKey(
        {
          name: "PBKDF2",
          salt,
          iterations,
          hash: "SHA-256",
        },
        passwordKey,
        {
          name: "AES-GCM",
          length: 256,
        },
        false,
        ["encrypt"]
      );

      // Encrypt private key using AES-256-GCM
      const encryptedBackup = await window.crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          tagLength: 128,
        },
        aesKey,
        privateKeyBuffer
      );

      // Convert binary data to Base64
      const toBase64 = (data) =>
        btoa(String.fromCharCode(...new Uint8Array(data)));

      // Register public key
      const keyResponse = await fetch("http://localhost:8000/api/keys", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          crypto_config: "RSA",
          public_key: publicKeyBase64,
        }),
      });

      const keyResult = await keyResponse.json();

      if (!keyResponse.ok) {
        throw new Error(keyResult.detail || "Public key registration failed.");
      }

      // Save encrypted private-key backup
      const backupResponse = await fetch(
        `http://localhost:8000/api/keys/${keyResult.key_id}/backup`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({
            encrypted_backup: toBase64(encryptedBackup),
            salt: toBase64(salt),
            nonce: toBase64(nonce),
            kdf_algorithm: "PBKDF2-HMAC-SHA-256",
            kdf_iterations: iterations,
          }),
        }
      );

      const backupResult = await backupResponse.json();

      if (!backupResponse.ok) {
        throw new Error(
          backupResult.detail || "Private-key backup failed."
        );
      }

      setRsaPrivateKeys((previous) => ({
        ...previous,
        [keyResult.key_id]: keyPair.privateKey,
      }));

      setKeyMessage(
        "RSA key generated, registered, and encrypted backup saved successfully."
      );
    } catch (error) {
      setKeyMessage(error.message);
    }
  };


  const handleRecoverRSA = async () => {
    try {
      const password = window.prompt(
        "Enter your account password to recover your RSA private key:"
      );

      if (!password) {
        setKeyMessage("Recovery cancelled.");
        return;
      }

      setKeyMessage("Retrieving encrypted private-key backup...");

      // Retrieve this user's registered RSA public keys
      const keysResponse = await fetch(
        `http://localhost:8000/api/keys/${encodeURIComponent(user.email)}`,
        {
          headers: {
            Authorization: `Bearer ${token}`,
          },
        }
      );

      const keys = await keysResponse.json();

      if (!keysResponse.ok) {
        throw new Error(keys.detail || "Could not retrieve public keys.");
      }

      const rsaKeys = keys
        .filter((key) => key.crypto_config === "RSA")
        .sort((a, b) => b.key_version - a.key_version);

      if (rsaKeys.length === 0) {
        throw new Error("No RSA key is registered for this account.");
      }

      // Use the latest RSA key version
      const selectedKey = rsaKeys[0];

      const backupResponse = await fetch(
        `http://localhost:8000/api/keys/${selectedKey.key_id}/backup`,
        {
          headers: {
            Authorization: `Bearer ${token}`,
          },
        }
      );

      const backup = await backupResponse.json();

      if (!backupResponse.ok) {
        throw new Error(backup.detail || "Could not retrieve backup.");
      }

      if (backup.kdf_algorithm !== "PBKDF2-HMAC-SHA-256") {
        throw new Error("Unsupported key derivation algorithm.");
      }

      // Convert Base64 values back to binary
      const fromBase64 = (value) =>
        Uint8Array.from(atob(value), (char) => char.charCodeAt(0));

      const encryptedData = fromBase64(backup.encrypted_backup);
      const salt = fromBase64(backup.salt);
      const nonce = fromBase64(backup.nonce);

      setKeyMessage("Decrypting private-key backup...");

      // Derive AES-256 key using the saved PBKDF2 settings
      const passwordKey = await window.crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
      );

      const aesKey = await window.crypto.subtle.deriveKey(
        {
          name: "PBKDF2",
          salt,
          iterations: backup.kdf_iterations,
          hash: "SHA-256",
        },
        passwordKey,
        {
          name: "AES-GCM",
          length: 256,
        },
        false,
        ["decrypt"]
      );

      // Decrypt private key locally
      const privateKeyBuffer = await window.crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          tagLength: 128,
        },
        aesKey,
        encryptedData
      );

      // Restore RSA private key in browser memory
      const restoredPrivateKey = await window.crypto.subtle.importKey(
        "pkcs8",
        privateKeyBuffer,
        {
          name: "RSA-OAEP",
          hash: "SHA-256",
        },
        true,
        ["decrypt"]
      );

      setPrivateKey(restoredPrivateKey);

      setRsaPrivateKeys((previous) => ({
        ...previous,
        [selectedKey.key_id]: restoredPrivateKey,
      }));

      setKeyMessage("RSA private key recovered successfully.");

    } catch (error) {
      if (error.name === "OperationError") {
        setKeyMessage("Recovery failed. Incorrect password or corrupted backup.");
      } else {
        setKeyMessage(error.message);
      }
    }
  };


  const handleGenerateMLKEM = async () => {
    try {
      const password = window.prompt(
        "Enter your account password to protect your ML-KEM private-key backup:"
      );

      if (!password) {
        setKeyMessage("ML-KEM generation cancelled.");
        return;
      }

      setKeyMessage("Generating ML-KEM-768 key pair...");

      // Generate ML-KEM-768 key pair
      const keyPair = await crypto.subtle.generateKey(
        "ML-KEM-768",
        true,
        ["encapsulateBits", "decapsulateBits"]
      );

      // Export public key and private seed
      const publicKeyBuffer = await crypto.subtle.exportKey(
        "raw-public",
        keyPair.publicKey
      );

      const privateSeed = await crypto.subtle.exportKey(
        "raw-seed",
        keyPair.privateKey
      );

      const toBase64 = (data) =>
        btoa(String.fromCharCode(...new Uint8Array(data)));

      const publicKeyBase64 = toBase64(publicKeyBuffer);

      // Generate salt and nonce
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const iterations = 600000;

      // Derive AES-256 key using PBKDF2
      const passwordKey = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
      );

      const aesKey = await crypto.subtle.deriveKey(
        {
          name: "PBKDF2",
          salt,
          iterations,
          hash: "SHA-256",
        },
        passwordKey,
        {
          name: "AES-GCM",
          length: 256,
        },
        false,
        ["encrypt"]
      );

      // Encrypt ML-KEM private seed
      const encryptedBackup = await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          tagLength: 128,
        },
        aesKey,
        privateSeed
      );

      // Register public key
      const keyResponse = await fetch("http://localhost:8000/api/keys", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          crypto_config: "ML-KEM",
          public_key: publicKeyBase64,
        }),
      });

      const keyResult = await keyResponse.json();

      if (!keyResponse.ok) {
        throw new Error(
          typeof keyResult.detail === "string"
            ? keyResult.detail
            : JSON.stringify(keyResult.detail || keyResult)
        );
      }

      // Save encrypted private-key backup
      const backupResponse = await fetch(
        `http://localhost:8000/api/keys/${keyResult.key_id}/backup`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({
            encrypted_backup: toBase64(encryptedBackup),
            salt: toBase64(salt),
            nonce: toBase64(nonce),
            kdf_algorithm: "PBKDF2-HMAC-SHA-256",
            kdf_iterations: iterations,
          }),
        }
      );

      const backupResult = await backupResponse.json();

      if (!backupResponse.ok) {
        throw new Error(
          typeof backupResult.detail === "string"
            ? backupResult.detail
            : JSON.stringify(backupResult.detail || backupResult)
        );
      }

      setMlkemPrivateKey(keyPair.privateKey);

      setMlkemPrivateKeys((previous) => ({
        ...previous,
        [keyResult.key_id]: keyPair.privateKey,
      }));

      setKeyMessage(
        "ML-KEM-768 key generated, registered, and encrypted backup saved successfully."
      );
    } catch (error) {
      setKeyMessage(error.message);
    }
  };


  const handleRecoverMLKEM = async () => {
    try {
      const password = window.prompt(
        "Enter your account password to recover your ML-KEM private key:"
      );

      if (!password) {
        setKeyMessage("ML-KEM recovery cancelled.");
        return;
      }

      setKeyMessage("Retrieving encrypted ML-KEM private-key backup...");

      // Retrieve this user's registered ML-KEM public keys
      const keysResponse = await fetch(
        `http://localhost:8000/api/keys/${encodeURIComponent(user.email)}`,
        {
          headers: {
            Authorization: `Bearer ${token}`,
          },
        }
      );

      const keys = await keysResponse.json();

      if (!keysResponse.ok) {
        throw new Error(keys.detail || "Could not retrieve public keys.");
      }

      const mlkemKeys = keys
        .filter((key) => key.crypto_config === "ML-KEM")
        .sort((a, b) => b.key_version - a.key_version);

      if (mlkemKeys.length === 0) {
        throw new Error("No ML-KEM key is registered for this account.");
      }

      // Select the latest ML-KEM key version
      const selectedKey = mlkemKeys[0];

      // Retrieve encrypted private-key backup
      const backupResponse = await fetch(
        `http://localhost:8000/api/keys/${selectedKey.key_id}/backup`,
        {
          headers: {
            Authorization: `Bearer ${token}`,
          },
        }
      );

      const backup = await backupResponse.json();

      if (!backupResponse.ok) {
        throw new Error(backup.detail || "Could not retrieve backup.");
      }

      if (backup.kdf_algorithm !== "PBKDF2-HMAC-SHA-256") {
        throw new Error("Unsupported key derivation algorithm.");
      }

      // Convert Base64 values back to binary
      const fromBase64 = (value) =>
        Uint8Array.from(atob(value), (char) => char.charCodeAt(0));

      const encryptedData = fromBase64(backup.encrypted_backup);
      const salt = fromBase64(backup.salt);
      const nonce = fromBase64(backup.nonce);

      setKeyMessage("Decrypting ML-KEM private-key backup...");

      // Derive AES-256 key using saved PBKDF2 settings
      const passwordKey = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
      );

      const aesKey = await crypto.subtle.deriveKey(
        {
          name: "PBKDF2",
          salt,
          iterations: backup.kdf_iterations,
          hash: "SHA-256",
        },
        passwordKey,
        {
          name: "AES-GCM",
          length: 256,
        },
        false,
        ["decrypt"]
      );

      // Decrypt private seed locally
      const privateSeed = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          tagLength: 128,
        },
        aesKey,
        encryptedData
      );

      // Restore ML-KEM-768 private key
      const restoredPrivateKey = await crypto.subtle.importKey(
        "raw-seed",
        privateSeed,
        "ML-KEM-768",
        true,
        ["decapsulateBits"]
      );

      setMlkemPrivateKey(restoredPrivateKey);

      setMlkemPrivateKeys((previous) => ({
        ...previous,
        [selectedKey.key_id]: restoredPrivateKey,
      }));

      setKeyMessage("ML-KEM-768 private key recovered successfully.");

    } catch (error) {
      if (error.name === "OperationError") {
        setKeyMessage(
          "Recovery failed. Incorrect password or corrupted backup."
        );
      } else {
        setKeyMessage(error.message);
      }
    }
  };

  
  const handleSendEmail = async (event) => {
    event.preventDefault();
    setMessage("");

    const formData = new FormData(event.target);

    const recipientEmail = formData.get("recipient");
    const subject = formData.get("subject");
    const body = formData.get("body");
    const cryptoConfig = formData.get("crypto_config");

    try {
      setSending(true);

      // Validate email body size
      if (new TextEncoder().encode(body).length > MAX_BODY_SIZE) {
        throw new Error("Email body cannot exceed 100 KB.");
      }

      // Get selected attachments
      const files = formData.getAll("attachments").filter(
        (file) => file instanceof File && file.size > 0
      );

      // Validate attachment types and total size
      const totalSize = files.reduce((sum, file) => sum + file.size, 0);

      if (totalSize > MAX_ATTACHMENT_SIZE) {
        throw new Error("Total attachment size cannot exceed 10 MB.");
      }

      const attachments = [];

      for (const file of files) {
        const mimeType = getMimeType(file.name);

        if (!mimeType) {
          throw new Error(`Unsupported attachment: ${file.name}`);
        }

        attachments.push({
          filename: file.name,
          mime_type: mimeType,
          file_size_bytes: file.size,
          content_base64: arrayBufferToBase64(
            await file.arrayBuffer()
          ),
        });
      }

      setMessage("Retrieving recipient's public key...");

      // Retrieve recipient's registered public keys
      const keysResponse = await fetch(
        `http://localhost:8000/api/keys/${encodeURIComponent(recipientEmail)}`,
        {
          headers: {
            Authorization: `Bearer ${token}`,
          },
        }
      );

      const keys = await keysResponse.json();

      if (!keysResponse.ok) {
        throw new Error(keys.detail || "Could not retrieve recipient's keys.");
      }

      // Select the latest matching public key
      const matchingKeys = keys
        .filter((key) => key.crypto_config === cryptoConfig)
        .sort((a, b) => b.key_version - a.key_version);

      if (matchingKeys.length === 0) {
        throw new Error(
          `The recipient has no registered ${cryptoConfig} public key.`
        );
      }

      const recipientKey = matchingKeys[0];

      // Include attachments inside the encrypted plaintext
      setMessage("Encrypting email and attachments...");

      const plaintext = JSON.stringify({
        subject,
        body,
        attachments,
      });

      let encryptedPackage;

      if (cryptoConfig === "RSA") {
        encryptedPackage = await encryptRSA(
          recipientKey.public_key,
          plaintext
        );
      } else {
        encryptedPackage = await encryptMLKEM(
          recipientKey.public_key,
          plaintext
        );
      }

      // Prepare metadata separately for MySQL
      const attachmentMetadata = files.map((file) => ({
        filename: file.name,
        mime_type: getMimeType(file.name),
        file_size_bytes: file.size,
      }));

      // Submit encrypted email
      setMessage("Submitting encrypted email...");

      const sendResponse = await fetch(
        "http://localhost:8000/api/emails/send",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({
            recipient_email: recipientEmail,
            recipient_key_id: recipientKey.key_id,
            crypto_config: cryptoConfig,
            encrypted_package: encryptedPackage,
            attachments: attachmentMetadata,
          }),
        }
      );

      const result = await sendResponse.json();

      if (!sendResponse.ok) {
        throw new Error(result.detail || "Email sending failed.");
      }

      setMessage("Encrypted email submitted successfully.");
      event.target.reset();

    } catch (error) {
      setMessage(error.message);
    } finally {
      setSending(false);
    }
  };



  const handleLoadInbox = async (
    password = imapPassword,
    accessToken = token
  ) => {
    if (!password) {
      const enteredPassword = window.prompt(
        "Enter your account password to access your inbox:"
      );

      if (!enteredPassword) {
        setInboxMessage("Inbox access cancelled.");
        return;
      }

      password = enteredPassword;
      setImapPassword(enteredPassword);
    }

    try {
      setLoadingInbox(true);
      setInboxMessage("Retrieving emails...");

      const response = await fetch(
        "http://localhost:8000/api/emails/inbox",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${accessToken}`,
          },
          body: JSON.stringify({
            imap_password: password,
          }),
        }
      );

      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.detail || "Failed to retrieve inbox.");
      }

      setInboxMessages(result.messages || []);

      setInboxMessage(
        result.count === 0
          ? "Your inbox is currently empty."
          : `Successfully retrieved ${result.count} email(s).`
      );
    } catch (error) {
      setInboxMessage(error.message);
    } finally {
      setLoadingInbox(false);
    }
  };


  const handleLoadSent = async () => {
    try {
      setSentMessage("Loading sent emails...");

      const response = await fetch("http://localhost:8000/api/emails/sent", {
        headers: {
          Authorization: `Bearer ${token}`,
        },
      });

      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.detail || "Failed to load sent emails.");
      }

      setSentEmails(result);
      setSentMessage("");
    } catch (error) {
      setSentMessage(error.message);
    }
  };


  const handleDeleteEmail = async (email) => {
    if (!window.confirm("Are you sure you want to delete this email?")) {
      return;
    }

    try {
      setDeletingMessageUid(email.uid);

      const response = await fetch(
        `http://localhost:8000/api/emails/inbox/${encodeURIComponent(email.uid)}`,
        {
          method: "DELETE",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({
            imap_password: imapPassword,
          }),
        }
      );

      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.detail || "Failed to delete email.");
      }

      setInboxMessages((previous) =>
        previous.filter((item) => item.uid !== email.uid)
      );

      setDecryptedEmails((previous) => {
        const updated = { ...previous };
        delete updated[email.message_id];
        return updated;
      });

      setInboxMessage("Email deleted successfully.");
    } catch (error) {
      setInboxMessage(error.message);
    } finally {
      setDeletingMessageUid("");
    }
  };


  const handleDecryptEmail = async (email) => {
    try {
      const cryptoConfig = email.encrypted_package.crypto_config;
      const messageId = email.message_id;
      const keyId = email.recipient_key_id;

      setDecryptingMessageId(messageId);

      if (!keyId) {
        throw new Error(
          "This email does not contain a recipient key ID."
        );
      }

      let selectedPrivateKey;

      if (cryptoConfig === "RSA") {
        selectedPrivateKey = rsaPrivateKeys[keyId];

        if (!selectedPrivateKey) {
          const password = window.prompt(
            "Enter your account password to recover the RSA private key for this email:"
          );

          if (!password) {
            throw new Error("Private-key recovery cancelled.");
          }

          setInboxMessage("Recovering the required RSA private key...");

          selectedPrivateKey = await recoverPrivateKeyById(
            "RSA",
            keyId,
            password
          );

          setRsaPrivateKeys((previous) => ({
            ...previous,
            [keyId]: selectedPrivateKey,
          }));

          setPrivateKey(selectedPrivateKey);
        }

      } else if (cryptoConfig === "ML-KEM") {
        selectedPrivateKey = mlkemPrivateKeys[keyId];

        if (!selectedPrivateKey) {
          const password = window.prompt(
            "Enter your account password to recover the ML-KEM private key for this email:"
          );

          if (!password) {
            throw new Error("Private-key recovery cancelled.");
          }

          setInboxMessage("Recovering the required ML-KEM private key...");

          selectedPrivateKey = await recoverPrivateKeyById(
            "ML-KEM",
            keyId,
            password
          );

          setMlkemPrivateKeys((previous) => ({
            ...previous,
            [keyId]: selectedPrivateKey,
          }));

          setMlkemPrivateKey(selectedPrivateKey);
        }

      } else {
        throw new Error("Unsupported encryption method.");
      }

      setInboxMessage("Decrypting email...");

      let plaintext;

      if (cryptoConfig === "RSA") {
        plaintext = await decryptRSA(
          selectedPrivateKey,
          email.encrypted_package
        );
      } else {
        plaintext = await decryptMLKEM(
          selectedPrivateKey,
          email.encrypted_package
        );
      }

      const contents = JSON.parse(plaintext);

      setDecryptedEmails((previous) => ({
        ...previous,
        [messageId]: contents,
      }));

      setInboxMessage("Email decrypted successfully.");

    } catch (error) {
      if (error.name === "OperationError") {
        setInboxMessage(
          "Decryption failed. Incorrect password, corrupted backup, or mismatched private key."
        );
      } else {
        setInboxMessage("Decryption failed: " + error.message);
      }
    } finally {
      setDecryptingMessageId("");
    }
  };

  const handleLogout = () => {
    sessionStorage.removeItem("secureEmailToken");

    // Clear authentication
    setUser(null);
    setToken("");
    setPage("login");
    setImapPassword("");

    // Clear private keys from application state
    setRsaPrivateKeys({});
    setMlkemPrivateKeys({});

    // Clear inbox and decrypted email contents
    setInboxMessages([]);
    setDecryptedEmails({});
    setInboxMessage("");

    // Reset application messages and loading states
    setMessage("");
    setKeyMessage("");
    setActiveView("inbox");
    setSending(false);
    setLoadingInbox(false);
    setDecryptingMessageId("");
    setDeletingMessageUid("");
  };

  if (restoringSession) {
    return <div className="auth-container">Restoring session...</div>;
  }

  if (!user) {
    return (
      <div className="auth-container">
        <div className="auth-card">
          <h1>Secure Email</h1>
          <p>Secure communication through hybrid cryptography.</p>

          <div className="auth-tabs">
            <button type="button" onClick={() => { setPage("login"); setMessage(""); }}>
              Login
            </button>
            <button type="button" onClick={() => { setPage("register"); setMessage(""); }}>
              Register
            </button>
          </div>

          {page === "login" ? (
            <form onSubmit={handleLogin}>
              <h2>Welcome Back</h2>
              <input name="identifier" placeholder="Username or Email" required />
              <input name="password" type="password" placeholder="Password" required />
              <button type="submit">Login</button>
            </form>
          ) : (
            <form onSubmit={handleRegister}>
              <h2>Create Account</h2>
              <input name="username" placeholder="Username" minLength={3} maxLength={50} required />
              <input name="email" type="email" placeholder="Email" required />
              <input name="password" type="password" placeholder="Password (minimum 8 characters)" minLength={8} maxLength={128} required />
              <button type="submit">Register</button>
            </form>
          )}

          {message && <p>{message}</p>}
        </div>
      </div>
    );
  }

  return (
    <div className="mail-layout">
      <aside className="mail-sidebar">
        <h2>Secure Email</h2>
        <button onClick={() => setActiveView("compose")}>+ Compose</button>
        <button onClick={() => setActiveView("inbox")}>Inbox</button>
        <button onClick={() => {setActiveView("sent");handleLoadSent();}}>Sent</button>
        <button onClick={handleGenerateRSA}>Generate RSA Key</button>
        <button onClick={handleRecoverRSA}>Recover RSA Key</button>
        <button onClick={handleGenerateMLKEM}>Generate ML-KEM Key</button>
        <button onClick={handleRecoverMLKEM}>Recover ML-KEM Key</button>
        <button onClick={() => setActiveView("evaluation")}>Performance Evaluation</button>
        <button onClick={handleCryptoTest}>Test Encryption</button>
        <div className="sidebar-user">
          <p>{user.username}</p>
          <button onClick={handleLogout}>Logout</button>
        </div>
      </aside>

      <p>{keyMessage}</p>

      <main className="mail-main">
        {activeView === "inbox" && (
          <>
            <h1>Inbox</h1>
            <p>Your received encrypted emails.</p>

            <button type="button" onClick={() => handleLoadInbox()}>
              Refresh Inbox
            </button>

            {inboxMessage && <p>{inboxMessage}</p>}

            
            {inboxMessages.map((email, index) => (
              <div className="email-item" key={email.uid || email.message_id || index}>
                <p><strong>From:</strong> {email.sender}</p>
                <p><strong>Date:</strong> {email.date || "Not available"}</p>
                <p>
                  <strong>Encryption:</strong>{" "}
                  {email.encrypted_package.crypto_config}
                </p>

                {!decryptedEmails[email.message_id] ? (
                  <button
                    onClick={() => handleDecryptEmail(email)}
                    disabled={decryptingMessageId === email.message_id}
                  >
                    {decryptingMessageId === email.message_id
                      ? "Decrypting..."
                      : "Open Email"}
                  </button>
                ) : (
                  <div>
                    <h3>{decryptedEmails[email.message_id].subject}</h3>
                    <p>{decryptedEmails[email.message_id].body}</p>

                    {decryptedEmails[email.message_id].attachments?.length > 0 && (
                      <div className="email-attachments">
                        <h4>Attachments</h4>

                        {decryptedEmails[email.message_id].attachments.map(
                          (attachment, attachmentIndex) => (
                            <div key={attachmentIndex}>
                              <span>{attachment.filename}</span>

                              {["image/png", "image/jpeg"].includes(attachment.mime_type) && (
                                <div style={{ textAlign: "center" }}>
                                  <img
                                    src={`data:${attachment.mime_type};base64,${attachment.content_base64}`}
                                    alt={attachment.filename}
                                    style={{
                                      display: "block",
                                      maxWidth: "300px",
                                      maxHeight: "300px",
                                      margin: "10px auto",
                                      objectFit: "contain",
                                    }}
                                  />
                                </div>
                              )}

                              <button
                                type="button"
                                onClick={() => {
                                  const binary = atob(attachment.content_base64);
                                  const bytes = new Uint8Array(binary.length);

                                  for (let i = 0; i < binary.length; i++) {
                                    bytes[i] = binary.charCodeAt(i);
                                  }

                                  const blob = new Blob([bytes], {
                                    type: attachment.mime_type,
                                  });

                                  const url = URL.createObjectURL(blob);
                                  const link = document.createElement("a");

                                  link.href = url;
                                  link.download = attachment.filename;
                                  link.click();

                                  URL.revokeObjectURL(url);
                                }}
                              >
                                Download
                              </button>
                            </div>
                          )
                        )}
                      </div>
                    )}
                  </div>
                )}

                <button
                  type="button"
                  onClick={() => handleDeleteEmail(email)}
                  disabled={deletingMessageUid === email.uid}
                >
                  {deletingMessageUid === email.uid ? "Deleting..." : "Delete"}
                </button>
              </div>
            ))}
          </>
        )}

        {activeView === "sent" && (
          <>
            <h1>Sent</h1>

            {sentMessage && <p>{sentMessage}</p>}

            {!sentMessage && sentEmails.length === 0 && (
              <p className="empty-state">No sent emails yet.</p>
            )}

            {sentEmails.map((email) => (
              <div className="email-item" key={email.email_id}>
                <p><strong>To:</strong> {email.recipient}</p>

                <p>
                  <strong>Encryption:</strong> {email.crypto_config}
                </p>

                <p>
                  <strong>Sent:</strong>{" "}
                  {new Date(email.sent_at).toLocaleString()}
                </p>

                {email.attachments.length > 0 && (
                  <div>
                    <strong>Attachments:</strong>
                    {email.attachments.map((attachment, index) => (
                      <p key={index}>
                        {attachment.filename} (
                        {(attachment.file_size_bytes / 1024).toFixed(2)} KB)
                      </p>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </>
        )}

        {activeView === "evaluation" && (
          <>
            <h1>Performance Evaluation</h1>

            <p>
              Compare RSA-2048 and ML-KEM-768 encryption performance.
            </p>

            <button
              type="button"
              onClick={handleRunEvaluation}
              disabled={runningEvaluation}
            >
              {runningEvaluation ? "Evaluation Running..." : "Start Evaluation"}
            </button>

            {evaluationProgress && (
              <p>{evaluationProgress}</p>
            )}

            <p>
              Measured Results: {evaluationResults.length} / 80
            </p>

            {evaluationResults.length > 0 && (
              <div className="evaluation-table-container">
                <h2>Evaluation Summary</h2>

                <table>
                  <thead>
                    <tr>
                      <th>Configuration</th>
                      <th>Payload</th>
                      <th>Metric</th>
                      <th>Runs</th>
                      <th>Mean (ms)</th>
                      <th>Median (ms)</th>
                      <th>Std. Dev. (ms)</th>
                    </tr>
                  </thead>

                  <tbody>
                    {evaluationSummary.map((item, index) => {
                      const metrics = [
                        ["Key Generation", item.keyGeneration],
                        ["Encryption", item.encryption],
                        ["Decryption", item.decryption],
                        ["Total Processing", item.total],
                        ["Processing Time", item.processingTime],
                        ["Approx. Peak Memory (MB)", item.memory],
                      ];

                      if (item.configuration === "RSA") {
                        metrics.push(
                          ["Key Wrapping", item.keyWrapping],
                          ["Key Recovery", item.keyRecovery]
                        );
                      } else {
                        metrics.push(
                          ["Key Encapsulation", item.keyEncapsulation],
                          ["Key Decapsulation", item.keyDecapsulation],
                          ["Encryption Key Derivation", item.encryptionKeyDerivation],
                          ["Decryption Key Derivation", item.decryptionKeyDerivation],
                        );
                      }

                      return metrics.map(([name, stats]) => (
                        <tr key={`${index}-${name}`}>
                          <td>{item.configuration}</td>
                          <td>{item.payload}</td>
                          <td>{name}</td>
                          <td>{item.count}</td>
                          <td>{stats.mean.toFixed(2)}</td>
                          <td>{stats.median.toFixed(2)}</td>
                          <td>{stats.stdDev.toFixed(2)}</td>
                        </tr>
                      ));
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {evaluationResults.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  const headers = Object.keys(evaluationResults[0]);

                  const csvRows = [
                    headers.join(","),
                    ...evaluationResults.map((result) =>
                      headers.map((header) => {
                        const value = result[header];
                        return `"${String(value ?? "").replace(/"/g, '""')}"`;
                      }).join(",")
                    ),
                  ];

                  const csvContent = csvRows.join("\n");
                  const blob = new Blob([csvContent], {
                    type: "text/csv;charset=utf-8;",
                  });

                  const url = URL.createObjectURL(blob);
                  const link = document.createElement("a");
                  link.href = url;
                  link.download = "fyp_performance_results.csv";
                  link.click();
                  URL.revokeObjectURL(url);
                }}
              >
                Export Raw Results (CSV)
              </button>
            )}
          </>
        )}

        {activeView === "compose" && (
          <>
            <h1>Compose Email</h1>

            <form className="compose-form" onSubmit={handleSendEmail}>
              <input
                type="email"
                name="recipient"
                placeholder="Recipient email address"
                required
              />

              <input
                type="text"
                name="subject"
                placeholder="Subject"
                required
              />

              <textarea
                name="body"
                placeholder="Write your message..."
                required
              />

              <label>Attachments (Maximum 10 MB)</label>
              <input
                type="file"
                name="attachments"
                multiple
                accept=".pdf,.png,.jpg,.jpeg,.docx"
              />

              <label>Encryption Method</label>

              <select name="crypto_config" required>
                <option value="RSA">RSA-2048 + AES-256-GCM</option>
                <option value="ML-KEM">ML-KEM-768 + HKDF + AES-256-GCM</option>
              </select>

              <button type="submit" disabled={sending}>
                {sending ? "Sending..." : "Send"}
              </button>

              {message && <p>{message}</p>}
            </form>
          </>
        )}
      </main>
    </div>
  );
}

export default App;
