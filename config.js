// Centralized configuration loader.
// Never commit real secrets. Use .env (ignored) or host environment vars.
// For local development you can create a .env file in the project root and load with a bundler or add optional dotenv below.

let loaded = false;
try {
  // Optional: if dotenv is installed in a serverless build pipeline.
  // Comment out if provider already injects env vars.
  if (!loaded) {
    require('dotenv').config();
    loaded = true;
  }
} catch (_) {
  // dotenv not available; ignore.
}

function getConfig() {
  return {
    gsbApiKey: process.env.GSB_API_KEY || '',
    urlhausEnabled: process.env.URLHAUS_ENABLED === '1',
    phishTankApiKey: process.env.PHISHTANK_API_KEY || ''
  };
}

module.exports = { getConfig };