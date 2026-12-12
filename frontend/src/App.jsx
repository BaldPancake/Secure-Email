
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
  const [selectedEmail, setSelectedEmail] = useState(null);
  const [emailDetailMessage, setEmailDetailMessage] = useState("");
  const [invalidKeyDemoResult, setInvalidKeyDemoResult] = useState("");
  const [selectedInvalidDemoEmailId, setSelectedInvalidDemoEmailId] = useState("");
  const [invalidDemoKeys, setInvalidDemoKeys] = useState({});
  const [loadingInbox, setLoadingInbox] = useState(false);
  const [decryptedEmails, setDecryptedEmails] = useState({});
  const [decryptingMessageId, setDecryptingMessageId] = useState("");
  const [deletingMessageUid, setDeletingMessageUid] = useState("");
  const [evaluationResults, setEvaluationResults] = useState([]);
  const [emailDeliveryResults, setEmailDeliveryResults] = useState([]);
  const [evaluationProgress, setEvaluationProgress] = useState("");
  const [runningEvaluation, setRunningEvaluation] = useState(false);
  const [selectedEvaluationPayload, setSelectedEvaluationPayload] = useState("Text Only");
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
        const response = await fetch("https://192.168.56.1:8000/api/me", {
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
      `https://192.168.56.1:8000/api/keys/${keyId}/backup`,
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
    let activeCpuControl = null;
    let activeCpuSamplerPromise = null;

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

      async function sampleCpuUsage(samples, control) {
        while (control.active) {
          try {
            const response = await fetch(
              "https://192.168.56.1:8000/api/evaluation/cpu",
              {
                headers: {
                  Authorization: `Bearer ${token}`,
                },
              }
            );

            if (response.ok) {
              const result = await response.json();

              if (Number.isFinite(result.cpu_usage_percent)) {
                samples.push(result.cpu_usage_percent);
              }
            }
          } catch (error) {
            console.error("CPU measurement failed:", error);
          }

          await new Promise((resolve) => setTimeout(resolve, 250));
        }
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

            const cpuSamples = [];

            activeCpuControl = { active: run > warmupRuns };

            activeCpuSamplerPromise = run > warmupRuns
              ? sampleCpuUsage(cpuSamples, activeCpuControl)
              : null;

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

            let averageCpuUsage = null;

            if (activeCpuControl) {
              activeCpuControl.active = false;
            }

            if (activeCpuSamplerPromise) {
              await activeCpuSamplerPromise;
              activeCpuSamplerPromise = null;
            }

            if (cpuSamples.length > 0) {
              averageCpuUsage =
                cpuSamples.reduce((sum, value) => sum + value, 0) /
                cpuSamples.length;
            }

            activeCpuControl = null;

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
                cpu_usage_percent: averageCpuUsage,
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

      if (activeCpuControl) {
        activeCpuControl.active = false;
      }

      if (activeCpuSamplerPromise) {
        await activeCpuSamplerPromise;
        activeCpuSamplerPromise = null;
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
        const validValues = values.filter(
          (value) => Number.isFinite(value)
        );

        if (validValues.length === 0) {
          return null;
        }

        const sorted = [...validValues].sort((a, b) => a - b);

        const mean =
          validValues.reduce((sum, value) => sum + value, 0) /
          validValues.length;

        const median =
          sorted.length % 2 === 0
            ? (sorted[sorted.length / 2 - 1] +
                sorted[sorted.length / 2]) / 2
            : sorted[Math.floor(sorted.length / 2)];

        const variance =
          validValues.reduce(
            (sum, value) => sum + (value - mean) ** 2,
            0
          ) / (validValues.length > 1 ? validValues.length - 1 : 1);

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

        emailDelivery: calculateStats(
          emailDeliveryResults
            .filter(
              (item) =>
                item.configuration === config &&
                item.payload === payload
            )
            .map((item) => item.email_delivery_time_ms)
        ),

        keyGeneration: calculateStats(
          results.map((item) => item.key_generation_ms)
        ),

        keyWrapping: calculateStats(
          results.map((item) => item.key_wrapping_ms)
        ),

        keyEncapsulation: calculateStats(
          results.map((item) => item.key_encapsulation_ms)
        ),

        keyRecovery: calculateStats(
          results.map((item) => item.key_recovery_ms)
        ),

        keyDecapsulation: calculateStats(
          results.map((item) => item.key_decapsulation_ms)
        ),

        encryption: calculateStats(
          results.map((item) => item.total_encryption_ms)
        ),

        decryption: calculateStats(
          results.map((item) => item.total_decryption_ms)
        ),

        processingTime: calculateStats(
          results.map((item) => item.processing_time_ms)
        ),

        memory: calculateStats(
          results.map((item) => item.approx_peak_memory_mb)
        ),

        cpuUsage: calculateStats(
          results.map((item) => item.cpu_usage_percent)
        ),

        encryptedSize: calculateStats(
          results.map((item) => item.encrypted_size_bytes)
        ),
      };
    });
  });

  const selectedRSA = evaluationSummary.find(
    (item) =>
      item.configuration === "RSA" &&
      item.payload === selectedEvaluationPayload
  );

  const selectedMLKEM = evaluationSummary.find(
    (item) =>
      item.configuration === "ML-KEM" &&
      item.payload === selectedEvaluationPayload
  );

  const formatMetric = (stats, digits = 2) =>
    stats ? stats.mean.toFixed(digits) : "Not measured";

  const comparisonMetrics = [
    {
      name: "Key Generation Time",
      rsa: selectedRSA?.keyGeneration,
      mlkem: selectedMLKEM?.keyGeneration,
      unit: "ms",
    },
    {
      name: "Key Wrapping / Encapsulation",
      rsa: selectedRSA?.keyWrapping,
      mlkem: selectedMLKEM?.keyEncapsulation,
      unit: "ms",
    },
    {
      name: "Key Recovery / Decapsulation",
      rsa: selectedRSA?.keyRecovery,
      mlkem: selectedMLKEM?.keyDecapsulation,
      unit: "ms",
    },
    {
      name: "Encryption Time",
      rsa: selectedRSA?.encryption,
      mlkem: selectedMLKEM?.encryption,
      unit: "ms",
    },
    {
      name: "Decryption Time",
      rsa: selectedRSA?.decryption,
      mlkem: selectedMLKEM?.decryption,
      unit: "ms",
    },
    {
      name: "Total Processing Time",
      rsa: selectedRSA?.processingTime,
      mlkem: selectedMLKEM?.processingTime,
      unit: "ms",
    },
    {
      name: "System CPU Usage",
      rsa: selectedRSA?.cpuUsage,
      mlkem: selectedMLKEM?.cpuUsage,
      unit: "%",
    },
    {
      name: "Approx. Peak Memory Usage",
      rsa: selectedRSA?.memory,
      mlkem: selectedMLKEM?.memory,
      unit: "MB",
    },
    {
      name: "Encrypted Package Size",
      rsa: selectedRSA?.encryptedSize,
      mlkem: selectedMLKEM?.encryptedSize,
      unit: "bytes",
    },
    {
      name: "Email Delivery Time (SMTP)",
      rsa: selectedRSA?.emailDelivery,
      mlkem: selectedMLKEM?.emailDelivery,
      unit: "ms",
    },
  ];

  const chartMetrics = [
    {
      name: "Key Generation",
      rsa: selectedRSA?.keyGeneration,
      mlkem: selectedMLKEM?.keyGeneration,
    },
    {
      name: "Encryption",
      rsa: selectedRSA?.encryption,
      mlkem: selectedMLKEM?.encryption,
    },
    {
      name: "Decryption",
      rsa: selectedRSA?.decryption,
      mlkem: selectedMLKEM?.decryption,
    },
    {
      name: "Total Processing",
      rsa: selectedRSA?.processingTime,
      mlkem: selectedMLKEM?.processingTime,
    },
  ];


  const handleRegister = async (event) => {
    event.preventDefault();
    setMessage("");

    const formData = new FormData(event.target);

    try {
      const response = await fetch("https://192.168.56.1:8000/api/register", {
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
      const response = await fetch("https://192.168.56.1:8000/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          identifier: formData.get("identifier"),
          password: formData.get("password"),
        }),
      });

      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || "Login failed");

      const profileResponse = await fetch("https://192.168.56.1:8000/api/me", {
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
      const keyResponse = await fetch("https://192.168.56.1:8000/api/keys", {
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
        `https://192.168.56.1:8000/api/keys/${keyResult.key_id}/backup`,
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

      const selectedEmail = inboxMessages.find(
        (email) => email.message_id === selectedInvalidDemoEmailId
      );

      if (
        selectedEmail &&
        selectedEmail.encrypted_package?.crypto_config === "RSA"
      ) {
        setKeyMessage("Recovering the RSA key for the selected email...");

        const restoredPrivateKey = await recoverPrivateKeyById(
          "RSA",
          selectedEmail.recipient_key_id,
          password
        );

        const actualPrivateKeyBuffer = await crypto.subtle.exportKey(
          "pkcs8",
          restoredPrivateKey
        );

        console.group("ACTUAL RSA PRIVATE KEY");
        console.log("Recipient Key ID:", selectedEmail.recipient_key_id);
        console.log("Private Key Format: PKCS8");
        console.log(
          "Actual Private Key (Base64):",
          arrayBufferToBase64(actualPrivateKeyBuffer)
        );
        console.groupEnd();

        setRsaPrivateKeys((previous) => ({
          ...previous,
          [selectedEmail.recipient_key_id]: restoredPrivateKey,
        }));

        setPrivateKey(restoredPrivateKey);

        setInvalidDemoKeys((previous) => {
          const updated = { ...previous };
          delete updated[selectedEmail.message_id];
          return updated;
        });

        setKeyMessage("RSA private key recovered successfully. You can now open the email again.");
        return;
      }

      setKeyMessage("Retrieving encrypted private-key backup...");

      // Retrieve this user's registered RSA public keys
      const keysResponse = await fetch(
        `https://192.168.56.1:8000/api/keys/${encodeURIComponent(user.email)}`,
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
        `https://192.168.56.1:8000/api/keys/${selectedKey.key_id}/backup`,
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
      const keyResponse = await fetch("https://192.168.56.1:8000/api/keys", {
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
        `https://192.168.56.1:8000/api/keys/${keyResult.key_id}/backup`,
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

      const selectedEmail = inboxMessages.find(
        (email) => email.message_id === selectedInvalidDemoEmailId
      );

      if (
        selectedEmail &&
        selectedEmail.encrypted_package?.crypto_config === "ML-KEM"
      ) {
        setKeyMessage("Recovering the ML-KEM key for the selected email...");

        const restoredPrivateKey = await recoverPrivateKeyById(
          "ML-KEM",
          selectedEmail.recipient_key_id,
          password
        );

        const actualPrivateKeyBuffer = await crypto.subtle.exportKey(
          "raw-seed",
          restoredPrivateKey
        );

        console.group("ACTUAL ML-KEM PRIVATE KEY");
        console.log("Recipient Key ID:", selectedEmail.recipient_key_id);
        console.log("Private Key Format: Raw Seed");
        console.log(
          "Actual Private Key (Base64):",
          arrayBufferToBase64(actualPrivateKeyBuffer)
        );
        console.groupEnd();

        setMlkemPrivateKeys((previous) => ({
          ...previous,
          [selectedEmail.recipient_key_id]: restoredPrivateKey,
        }));

        setMlkemPrivateKey(restoredPrivateKey);

        setInvalidDemoKeys((previous) => {
          const updated = { ...previous };
          delete updated[selectedEmail.message_id];
          return updated;
        });

        setKeyMessage("ML-KEM private key recovered successfully. You can now open the email again.");
        return;
      }

      setKeyMessage("Retrieving encrypted ML-KEM private-key backup...");

      // Retrieve this user's registered ML-KEM public keys
      const keysResponse = await fetch(
        `https://192.168.56.1:8000/api/keys/${encodeURIComponent(user.email)}`,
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
        `https://192.168.56.1:8000/api/keys/${selectedKey.key_id}/backup`,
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

      const deliveryPayload =
        totalSize === 0
          ? "Text Only"
          : totalSize <= 1024 * 1024
          ? "1 MB"
          : totalSize <= 5 * 1024 * 1024
          ? "5 MB"
          : "10 MB";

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
        `https://192.168.56.1:8000/api/keys/${encodeURIComponent(recipientEmail)}`,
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
        "https://192.168.56.1:8000/api/emails/send",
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

      setEmailDeliveryResults((previous) => [
        ...previous,
        {
          configuration: cryptoConfig,
          payload: deliveryPayload,
          email_delivery_time_ms: result.email_delivery_time_ms,
        },
      ]);

      setMessage(
        `Encrypted email sent successfully. SMTP sending time: ${result.email_delivery_time_ms} ms`
      );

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
        "https://192.168.56.1:8000/api/emails/inbox",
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
      console.log("Inbox API messages:", result.messages);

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

      const response = await fetch("https://192.168.56.1:8000/api/emails/sent", {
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
        `https://192.168.56.1:8000/api/emails/inbox/${encodeURIComponent(email.uid)}`,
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

      
      if (invalidDemoKeys[messageId]) {
        selectedPrivateKey = invalidDemoKeys[messageId];

        console.group("INVALID KEY DECRYPTION TEST");
        console.log("Email ID:", messageId);
        console.log("Recipient Key ID:", keyId);
        console.log("Encryption Method:", cryptoConfig);
        console.log("Private Key Source:", "Temporary unrelated key");
        console.log("Using actual recipient private key:", false);
        console.log("Using temporary incorrect private key:", true);
        console.groupEnd();
      } else if (cryptoConfig === "RSA") {
        selectedPrivateKey = rsaPrivateKeys[keyId];

        if (!selectedPrivateKey) {
          const password = window.prompt(
            "Enter your account password to recover the RSA private key for this email:"
          );

          if (!password) {
            throw new Error("Private-key recovery cancelled.");
          }

          setEmailDetailMessage("Recovering the required RSA private key...");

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

          setEmailDetailMessage("Recovering the required ML-KEM private key...");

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

      setEmailDetailMessage("Decrypting email...");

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

      setEmailDetailMessage("Email decrypted successfully.");

    } catch (error) {
      if (error.name === "OperationError") {
        setEmailDetailMessage(
          "Decryption failed. Incorrect password, corrupted backup, or mismatched private key."
        );
      } else {
        setEmailDetailMessage("Decryption failed: " + error.message);
      }
    } finally {
      setDecryptingMessageId("");
    }
  };

  const handleOpenEmail = async (email) => {
    setSelectedEmail(email);
    setEmailDetailMessage("");

    if (!decryptedEmails[email.message_id]) {
      await handleDecryptEmail(email);
    }
  };

  
  const handleTestInvalidKey = async () => {
    const email = inboxMessages.find(
      (item) => item.message_id === selectedInvalidDemoEmailId
    );

    if (!email) {
      setInvalidKeyDemoResult("Please select an email first.");
      return;
    }

    const cryptoConfig = email.encrypted_package?.crypto_config;

    try {
      setInvalidKeyDemoResult("Generating an incorrect temporary key...");

      let wrongKeyPair;

      if (cryptoConfig === "RSA") {
        wrongKeyPair = await crypto.subtle.generateKey(
          {
            name: "RSA-OAEP",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256",
          },
          true,
          ["encrypt", "decrypt"]
        );
      } else if (cryptoConfig === "ML-KEM") {
        const generated = await generateMLKEMKeyPairMeasured();
        wrongKeyPair = generated.keyPair;
      } else {
        throw new Error("Unsupported encryption method.");
      }

      // Export temporary private key for demonstration
      let temporaryPrivateKeyBuffer;

      if (cryptoConfig === "RSA") {
        temporaryPrivateKeyBuffer = await crypto.subtle.exportKey(
          "pkcs8",
          wrongKeyPair.privateKey
        );
      } else {
        temporaryPrivateKeyBuffer = await crypto.subtle.exportKey(
          "raw-seed",
          wrongKeyPair.privateKey
        );
      }

      const temporaryPrivateKeyBase64 = arrayBufferToBase64(
        temporaryPrivateKeyBuffer
      );

      // Store the incorrect key separately
      setInvalidDemoKeys((previous) => ({
        ...previous,
        [email.message_id]: wrongKeyPair.privateKey,
      }));

      console.group("TEMPORARY INVALID PRIVATE KEY");
      console.log("Email ID:", email.message_id);
      console.log("Recipient Key ID:", email.recipient_key_id);
      console.log("Encryption:", cryptoConfig);
      console.log("Private Key Format:", cryptoConfig === "RSA" ? "PKCS8" : "Raw Seed");
      console.log("Temporary Private Key (Base64):");
      console.log(temporaryPrivateKeyBase64);
      console.groupEnd();

      // Remove previously decrypted content so Open Email appears again.
      setDecryptedEmails((previous) => {
        const updated = { ...previous };
        delete updated[email.message_id];
        return updated;
      });

      console.group("Invalid Private Key Demonstration");
      console.log("Target email:", email.message_id);
      console.log("Recipient key ID:", email.recipient_key_id);
      console.log("Encryption:", cryptoConfig);
      console.log("Temporary incorrect private key generated:", true);
      console.log("Ready to attempt decryption with incorrect key.");
      console.groupEnd();

      setInvalidKeyDemoResult(
        `Incorrect ${cryptoConfig} key generated. Open the selected email to demonstrate decryption failure.`
      );
    } catch (error) {
      console.error("Invalid-key demonstration failed:", error);
      setInvalidKeyDemoResult(
        "Demonstration failed: " + error.message
      );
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

    setInvalidDemoKeys({});
    setSelectedInvalidDemoEmailId("");
    setInvalidKeyDemoResult("");

    setSelectedEmail(null);
    setEmailDetailMessage("");

    // Clear inbox and decrypted email contents
    setInboxMessages([]);
    setDecryptedEmails({});
    setInboxMessage("");

    setEvaluationResults([]);
    setEmailDeliveryResults([]);
    setSentEmails([]);
    setSentMessage("");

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
        <select value={selectedInvalidDemoEmailId} onChange={(event) => setSelectedInvalidDemoEmailId(event.target.value)}
        >
          <option value="">Select an email for invalid-key test</option>

          {inboxMessages.map((email) => (
            <option key={email.message_id} value={email.message_id}>
              {email.sender} — {email.encrypted_package?.crypto_config}
            </option>
          ))}
        </select>

        <button
          type="button"
          onClick={handleTestInvalidKey}
          disabled={!inboxMessages.some(
            (email) => email.message_id === selectedInvalidDemoEmailId
          )}
        >
          Demonstrate Invalid Key
        </button>

        {invalidKeyDemoResult && (
          <p>{invalidKeyDemoResult}</p>
        )}
        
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
            <div className="inbox-header">
              <div>
                <h1>Inbox</h1>
                <p>Your received encrypted emails.</p>
              </div>

              <button
                type="button"
                onClick={() => handleLoadInbox()}
                disabled={loadingInbox}
              >
                {loadingInbox ? "Refreshing..." : "Refresh"}
              </button>
            </div>

            {inboxMessage && <p>{inboxMessage}</p>}

            <div className="inbox-list">
              {inboxMessages.length === 0 ? (
                <p className="empty-state">Your inbox is empty.</p>
              ) : (
                inboxMessages.map((email, index) => {
                  const contents = decryptedEmails[email.message_id];

                  return (
                    <div
                      className="email-row"
                      key={email.uid || email.message_id || index}
                    >
                      <button
                        type="button"
                        className="email-row-main"
                        onClick={() => handleOpenEmail(email)}
                      >
                        <span className="email-sender">
                          {email.sender}
                        </span>

                        <span className="email-subject">
                          {contents?.subject || "Encrypted message"}
                        </span>

                        <span className="email-encryption">
                          {email.encrypted_package?.crypto_config || "Unknown"}
                        </span>

                      </button>

                      <button
                        type="button"
                        className="email-delete-button"
                        onClick={() => handleDeleteEmail(email)}
                        disabled={deletingMessageUid === email.uid}
                        title="Delete email"
                      >
                        {deletingMessageUid === email.uid ? "..." : "Delete"}
                      </button>
                    </div>
                  );
                })
              )}
            </div>

            {selectedEmail && (
              <div
                className="email-modal-overlay"
                onClick={() => setSelectedEmail(null)}
              >
                <div
                  className="email-modal"
                  onClick={(event) => event.stopPropagation()}
                >
                  <div className="email-modal-header">
                    <h2>Email Details</h2>

                    <button
                      type="button"
                      className="email-modal-close"
                      onClick={() => setSelectedEmail(null)}
                    >
                      ×
                    </button>
                  </div>

                  <div className="email-modal-info">
                    <p>
                      <strong>From:</strong> {selectedEmail.sender}
                    </p>

                    <p>
                      <strong>Encryption:</strong>{" "}
                      {selectedEmail.encrypted_package?.crypto_config || "Unknown"}
                    </p>
                  </div>

                  <div className="email-modal-content">
                    {decryptedEmails[selectedEmail.message_id] ? (
                      <>
                        <h3>
                          {decryptedEmails[selectedEmail.message_id].subject}
                        </h3>

                        <p className="email-body">
                          {decryptedEmails[selectedEmail.message_id].body}
                        </p>

                        {decryptedEmails[selectedEmail.message_id].attachments?.length > 0 && (
                          <div className="email-attachments">
                            <h4>Attachments</h4>

                            {decryptedEmails[selectedEmail.message_id].attachments.map(
                              (attachment, attachmentIndex) => (
                                <div
                                  className="attachment-item"
                                  key={attachmentIndex}
                                >
                                  <span>{attachment.filename}</span>

                                  {["image/png", "image/jpeg"].includes(
                                    attachment.mime_type
                                  ) && (
                                    <img
                                      src={`data:${attachment.mime_type};base64,${attachment.content_base64}`}
                                      alt={attachment.filename}
                                    />
                                  )}

                                  <button
                                    type="button"
                                    onClick={() => {
                                      const binary = atob(
                                        attachment.content_base64
                                      );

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
                      </>
                    ) : (
                      <p className="email-detail-status">
                        {emailDetailMessage || "Opening encrypted email..."}
                      </p>
                    )}
                  </div>
                </div>
              </div>
            )}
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
              <>
                <div className="evaluation-panel">
                  <h2 className="comparison-title">Performance Comparison</h2>

                  <label htmlFor="evaluation-payload">
                    Select Payload:
                  </label>

                  <select
                    id="evaluation-payload"
                    value={selectedEvaluationPayload}
                    onChange={(event) =>
                      setSelectedEvaluationPayload(event.target.value)
                    }
                  >
                    <option value="Text Only">Text Only</option>
                    <option value="1 MB">1 MB</option>
                    <option value="5 MB">5 MB</option>
                    <option value="10 MB">10 MB</option>
                  </select>

                  <p>
                    Results below show the mean values from{" "}
                    {selectedRSA?.count || 0} RSA runs and{" "}
                    {selectedMLKEM?.count || 0} ML-KEM runs.
                  </p>

                  <div className="evaluation-table-container">
                    <table>
                      <thead>
                        <tr>
                          <th>Performance Metric</th>
                          <th>RSA-2048</th>
                          <th>ML-KEM-768</th>
                        </tr>
                      </thead>

                      <tbody>
                        {comparisonMetrics.map((metric) => {
                          const formatValue = (stats) => {
                            if (!stats) return "Not measured";

                            if (metric.unit === "bytes") {
                              return `${(stats.mean / 1024).toFixed(2)} KB`;
                            }

                            return `${stats.mean.toFixed(2)} ${metric.unit}`;
                          };

                          return (
                            <tr key={metric.name}>
                              <td>{metric.name}</td>
                              <td>{formatValue(metric.rsa)}</td>
                              <td>{formatValue(metric.mlkem)}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="evaluation-panel">
                  <h2 className="comparison-title">Processing Time Comparison</h2>

                  <p>
                    Mean processing time for {selectedEvaluationPayload}.
                    Each pair of bars uses its own scale for easier comparison.
                  </p>

                  {chartMetrics.map((metric) => {
                    const rsaValue = metric.rsa?.mean ?? 0;
                    const mlkemValue = metric.mlkem?.mean ?? 0;
                    const maximum = Math.max(rsaValue, mlkemValue, 0.001);

                    return (
                      <div className="chart-metric" key={metric.name}>
                        <h3>{metric.name}</h3>

                        <div className="chart-bar-row">
                          <span>RSA</span>
                          <div className="chart-bar-track">
                            <div
                              className="chart-bar rsa-bar"
                              style={{
                                width: `${(rsaValue / maximum) * 100}%`,
                              }}
                            />
                          </div>
                          <span>{metric.rsa ? `${rsaValue.toFixed(2)} ms` : "N/A"}</span>
                        </div>

                        <div className="chart-bar-row">
                          <span>ML-KEM</span>
                          <div className="chart-bar-track">
                            <div
                              className="chart-bar mlkem-bar"
                              style={{
                                width: `${(mlkemValue / maximum) * 100}%`,
                              }}
                            />
                          </div>
                          <span>
                            {metric.mlkem ? `${mlkemValue.toFixed(2)} ms` : "N/A"}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div className="evaluation-panel">
                  <h2 className="comparison-title">Memory and Encrypted Package Size</h2>

                  {[
                    {
                      name: "Approx. Peak Memory",
                      rsa: selectedRSA?.memory,
                      mlkem: selectedMLKEM?.memory,
                      unit: "MB",
                    },
                    {
                      name: "Encrypted Package Size",
                      rsa: selectedRSA?.encryptedSize,
                      mlkem: selectedMLKEM?.encryptedSize,
                      unit: "KB",
                      divisor: 1024,
                    },
                  ].map((metric) => {
                    const rsaValue = metric.rsa?.mean;
                    const mlkemValue = metric.mlkem?.mean;
                    const maximum = Math.max(rsaValue || 0, mlkemValue || 0, 0.001);

                    return (
                      <div className="chart-metric" key={metric.name}>
                        <h3>{metric.name}</h3>

                        {[
                          { name: "RSA", value: rsaValue, className: "rsa-bar" },
                          { name: "ML-KEM", value: mlkemValue, className: "mlkem-bar" },
                        ].map((item) => (
                          <div className="chart-bar-row" key={item.name}>
                            <span>{item.name}</span>

                            <div className="chart-bar-track">
                              <div
                                className={`chart-bar ${item.className}`}
                                style={{
                                  width: item.value
                                    ? `${(item.value / maximum) * 100}%`
                                    : "0%",
                                }}
                              />
                            </div>

                            <span>
                              {item.value !== null && item.value !== undefined
                                ? `${(item.value / (metric.divisor || 1)).toFixed(2)} ${metric.unit}`
                                : "N/A"}
                            </span>
                          </div>
                        ))}
                      </div>
                    );
                  })}
                </div>
              </>
            )}


            {(evaluationResults.length > 0 ||
              emailDeliveryResults.length > 0) && (
              <button
                type="button"
                onClick={() => {
                  const csvEscape = (value) =>
                    `"${String(value ?? "").replace(/"/g, '""')}"`;

                  const csvRows = [];

                  // Section 1: Cryptographic evaluation results
                  if (evaluationResults.length > 0) {
                    const cryptoHeaders = Object.keys(evaluationResults[0]);

                    csvRows.push(["Cryptographic Evaluation Results"]);
                    csvRows.push(cryptoHeaders);

                    evaluationResults.forEach((result) => {
                      csvRows.push(
                        cryptoHeaders.map((header) => result[header] ?? "")
                      );
                    });
                  }

                  // Section 2: SMTP sending-time results
                  if (emailDeliveryResults.length > 0) {
                    csvRows.push([]);
                    csvRows.push(["SMTP Sending Time Results"]);

                    const smtpHeaders = [
                      "run",
                      "configuration",
                      "payload",
                      "email_delivery_time_ms",
                    ];

                    csvRows.push(smtpHeaders);

                    emailDeliveryResults.forEach((result, index) => {
                      csvRows.push([
                        index + 1,
                        result.configuration,
                        result.payload,
                        result.email_delivery_time_ms,
                      ]);
                    });
                  }

                  const csvContent = csvRows
                    .map((row) => row.map(csvEscape).join(","))
                    .join("\n");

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
