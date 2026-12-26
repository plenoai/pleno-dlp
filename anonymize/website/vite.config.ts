import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import path from 'path'

// Every path in src/App.tsx except "/". GitHub Pages has no rewrite rule, so a
// path without its own index.html returns 404 when it is opened directly.
const routes = ['docs', 'playground', 'benchmark', 'privacy', 'terms']

const routePages = (): Plugin => ({
  name: 'route-pages',
  enforce: 'post',
  generateBundle(_, bundle) {
    const page = bundle['index.html']
    if (page?.type !== 'asset') this.error('index.html is not in the bundle')
    for (const route of routes) {
      this.emitFile({ type: 'asset', fileName: `${route}/index.html`, source: page.source })
    }
  },
})

export default defineConfig({
  plugins: [react(), tailwindcss(), routePages()],
  // website.yml publishes the build in the pleno-dlp Pages site.
  base: '/pleno-dlp/anonymize/',
  resolve: {
    alias: {
      '@scores': path.resolve(__dirname, '../packages/training/output/scores.json'),
      '@scores-en': path.resolve(__dirname, '../packages/training/output/en-transformer/scores.json'),
      '@scores-en-cnn': path.resolve(__dirname, '../packages/training/output/en/scores.json'),
      '@external-scores-ja': path.resolve(__dirname, '../packages/training/output/ja/external_scores.json'),
      '@external-scores-en': path.resolve(__dirname, '../packages/training/output/en/external_scores.json'),
    },
  },
  server: {
    proxy: {
      '/api': {
        target: 'https://anonymize.plenoai.com',
        changeOrigin: true,
      },
    },
  },
})
