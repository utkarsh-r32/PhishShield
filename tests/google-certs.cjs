// Replace only the certificate network request in the integration-test child process.
const { OAuth2Client } = require('google-auth-library');
OAuth2Client.prototype.getFederatedSignonCertsAsync = async () => ({
  certs: { fixture: process.env.TEST_GOOGLE_PUBLIC_KEY }
});
