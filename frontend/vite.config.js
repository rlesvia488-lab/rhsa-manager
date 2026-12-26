import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The build goes straight into the Spring Boot jar's static folder.
export default defineConfig({
  plugins: [react()],
  build: { outDir: '../target/classes/static', emptyOutDir: true },
  server: {
    proxy: {
      '/api': 'http://localhost:8080',
      '/login': 'http://localhost:8080',
      '/logout': 'http://localhost:8080',
    },
  },
})
