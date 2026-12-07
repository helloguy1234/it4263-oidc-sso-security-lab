import { buildRpRuntimeConfig } from './lab_config.mjs';
import { createRpServer } from './rp_core.mjs';

const config = buildRpRuntimeConfig('rp1-portal');

createRpServer(config)
  .then(({ shutdown }) => {
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  })
  .catch((err) => {
    console.error('[rp1_server] Fatal startup error:', err);
    process.exit(1);
  });
