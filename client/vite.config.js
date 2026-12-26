import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const target = 'http://127.0.0.1:3000';

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/login': target,
      '/logout': target,
      '/mfa': target,
      '/session': target,
      '/password': target,
      '/vault': target,
      '/scan': target,
      '/jobs': target,
      '/risk': target,
      '/tasks': target,
      '/blast-radius': target,
      '/compliance': target,
      '/graph': target,
      '/rag': target,
      '/audit': target,
      '/health': target,
      '/metrics': target,
      '/agent': target,
    },
  },
});
