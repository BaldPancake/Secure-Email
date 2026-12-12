import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'
import { readFileSync } from "node:fs";

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
  host: "0.0.0.0",
  port: 5173,
  https: {
    cert: readFileSync("C:/secure-email-certs/secure-email.pem"),
    key: readFileSync("C:/secure-email-certs/secure-email-key.pem"),
  },
},
})
