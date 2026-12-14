import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/login': 'http://127.0.0.1:3000',
      '/risk': 'http://127.0.0.1:3000',
      '/tasks': 'http://127.0.0.1:3000',
    },
  },
});
