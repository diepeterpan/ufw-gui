import { defineConfig } from "vite"
import react from "@vitejs/plugin-react"
import { readFileSync } from "fs"

const packageJson = JSON.parse(readFileSync("./package.json", "utf-8"))
let appVersion = packageJson.version
try {
  appVersion = readFileSync("../VERSION", "utf-8").trim() || appVersion
} catch {
  // Fallback to package.json version if ../VERSION is unavailable
}

export default defineConfig({
  plugins: [react()],
  define: {
    __APP_VERSION__: JSON.stringify(appVersion),
  },
  server: {
    allowedHosts: ["_all_"],
    proxy: {
      "/api": "http://localhost:8000"
    }
  },
  preview: {
    allowedHosts: ["_all_"],
    proxy: {
      "/api": "http://localhost:8000"
    }
  }
})
