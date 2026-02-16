import { defineConfig } from 'astro/config';
import svelte from '@astrojs/svelte';
import tailwind from '@astrojs/tailwind';
import cloudflare from '@astrojs/cloudflare';

export default defineConfig({
  site: 'https://vet.coey.dev',
  output: 'server',
  adapter: cloudflare({ mode: 'advanced' }),
  integrations: [
    svelte(),
    tailwind(),
  ],
});
