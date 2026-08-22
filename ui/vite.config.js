import { defineConfig } from 'vite'
import { svelte } from '@sveltejs/vite-plugin-svelte'
import { viteSingleFile } from 'vite-plugin-singlefile'

export default defineConfig(({ command }) => ({
  plugins: [svelte(), ...(command === 'build' ? [viteSingleFile()] : [])],
  build: {
    // Inline every asset as a data URI so `dist/index.html` stays a single
    // file for Zig's @embedFile. Without this the favicon and logo are
    // emitted as separate files and the embed breaks.
    assetsInlineLimit: 10_000_000
  },
  server: {
    proxy: { '/api': { target: 'http://127.0.0.1:7777', changeOrigin: true, ws: false } }
  }
}))
