
import { useState } from "react";
import "./App.css";

function App() {
  const [page, setPage] = useState("login");
  const [message, setMessage] = useState("");
  const [token, setToken] = useState("");
  const [user, setUser] = useState(null);
  const [activeView, setActiveView] = useState("inbox");
  const [keyMessage, setKeyMessage] = useState("");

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

      setToken(result.access_token);
      setUser(profile);
      setActiveView("inbox");
      setMessage("");
    } catch (error) {
      setMessage(error.message);
    }
  };

  const handleGenerateRSA = async () => {
    try {
      setKeyMessage("Generating RSA key pair...");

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

      const publicKeyBuffer = await window.crypto.subtle.exportKey(
        "spki",
        keyPair.publicKey
      );

      const publicKeyBase64 = btoa(
        String.fromCharCode(...new Uint8Array(publicKeyBuffer))
      );

      const response = await fetch("http://localhost:8000/api/keys", {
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

      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.detail || "Key registration failed");
      }

      setKeyMessage("RSA key pair generated and public key registered successfully.");
    } catch (error) {
      setKeyMessage(error.message);
    }
  };


  const handleLogout = () => {
    setUser(null);
    setToken("");
    setPage("login");
    setMessage("");
  };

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
        <button onClick={() => setActiveView("sent")}>Sent</button>
        <button onClick={handleGenerateRSA}>Generate RSA Key</button>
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
            <p>Your received emails will appear here.</p>
            <p className="empty-state">Your inbox is currently empty.</p>
          </>
        )}

        {activeView === "sent" && (
          <>
            <h1>Sent</h1>
            <p>Your sent emails will appear here.</p>
            <p className="empty-state">No sent emails yet.</p>
          </>
        )}

        {activeView === "compose" && (
          <>
            <h1>Compose Email</h1>
            <form className="compose-form" onSubmit={(event) => {
              event.preventDefault();
              setMessage("Email sending will be implemented in a later stage.");
            }}>
              <input type="email" placeholder="Recipient email address" required />
              <input type="text" placeholder="Subject" required />
              <textarea placeholder="Write your message..." required />
              <button type="submit">Send</button>
              {message && <p>{message}</p>}
            </form>
          </>
        )}
      </main>
    </div>
  );
}

export default App;
