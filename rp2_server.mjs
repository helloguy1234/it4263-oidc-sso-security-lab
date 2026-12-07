import { buildRpRuntimeConfig } from './lab_config.mjs';
import { createRpServer } from './rp_core.mjs';

const config = buildRpRuntimeConfig('rp2-docs');

createRpServer(config)
  .then(({ shutdown }) => {
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  })
  .catch((err) => {
    console.error('[rp2_server] Fatal startup error:', err);
    process.exit(1);
  });
