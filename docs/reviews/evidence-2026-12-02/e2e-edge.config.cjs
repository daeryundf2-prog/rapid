// Isolated QA override for the installed Microsoft Edge; not product configuration.
const { join } = require('node:path');
const { QC } = process.env;
if (!QC) throw new Error('QC must point to the Windows QA scratch directory.');
const e2e = join(QC, 'native-repo', 'frontend', 'e2e');
const { default: base } = require(join(e2e, 'playwright.config.ts'));
module.exports = {
  ...base,
  testDir: e2e,
  outputDir: join(QC, 'tmp', 'playwright-edge-output'),
  webServer: { ...base.webServer, cwd: e2e, reuseExistingServer: false },
  use: { ...base.use, channel: 'msedge' },
};
