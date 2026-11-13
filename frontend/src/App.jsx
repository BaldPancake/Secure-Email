
import { useEffect, useState } from "react";

function App() {
  const [status, setStatus] = useState("Connecting to backend...");

  useEffect(() => {
    fetch("http://127.0.0.1:8000/api/health")
      .then((response) => {
        if (!response.ok) {
          throw new Error("Backend request failed");
        }
        return response.json();
      })
      .then((data) => {
        setStatus(data.status);
      })
      .catch(() => {
        setStatus("Backend connection failed");
      });
  }, []);

  return (
    <div>
      <h1>Secure Email System</h1>
      <p>Backend Status: {status}</p>
    </div>
  );
}

export default App;
