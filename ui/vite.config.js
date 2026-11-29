import { defineConfig } from 'vite'
import { svelte } from '@sveltejs/vite-plugin-svelte'
import { viteSingleFile } from 'vite-plugin-singlefile'

// The daemon listens on loopback at this port; see `protocol`, Channels.
const DAEMON = 'http://127.0.0.1:7878'

// Only /api/policies sits under a prefix. The halt path — the stream, the
// pending poll, and the two operator actions — is at the root, so each route
// is proxied by name rather than by one prefix.
const routes = ['/api', '/events', '/pending', '/sessions', '/decision', '/analyze', '/health']

export default defineConfig(({ command }) => ({
  plugins: [svelte(), ...(command === 'build' ? [viteSingleFile()] : [])],
  build: {
    // Inline every asset as a data URI so `dist/index.html` stays a single
    // file for Zig's @embedFile. Without this the favicon and logo are
    // emitted as separate files and the embed breaks.
    assetsInlineLimit: 10_000_000
  },
  server: {
    proxy: Object.fromEntries(routes.map((path) => [
      path,
      {
        target: DAEMON,
        changeOrigin: true,
        ws: false,
        // SSE must reach the browser as it is written. Anything that buffers
        // or compresses the stream delivers halts in clumps, and a halt
        // arriving late is a process frozen with nobody told.
        configure: (proxy) => {
          proxy.on('proxyReq', (req) => req.setHeader('accept-encoding', 'identity'))
        }
      }
    ]))
  }
}))
