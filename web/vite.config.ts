import { defineConfig } from 'vite'

// `npm run dev` proxies the API to a locally running `go run .` (DROP_ORIGIN=http://localhost:5173).
export default defineConfig({
  server: { proxy: { '/api': 'http://localhost:8080', '/p': 'http://localhost:8080' } },
})
