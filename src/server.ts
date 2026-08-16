import { createApp } from './app.js';
import { log } from './util/log.js';

const PORT = Number(process.env.PORT ?? 4200);

const app = createApp();
app.listen(PORT, () => {
  log(`AcmeDocs polygon listening on http://127.0.0.1:${PORT}`);
  log('This target intentionally contains planted access-control bugs (see src/app.ts VULN-F1..F5).');
});
