const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

test('Gmail retains the saved token during interruptions and clears a confirmed rejection', () => {
  let token = 'test-token';
  let response;
  const props = {
    getProperty: () => token,
    deleteProperty: () => { token = null; }
  };
  const context = vm.createContext({
    PropertiesService: { getUserProperties: () => props },
    UrlFetchApp: { fetch: () => response }
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../gmail-addon/Code.gs'), 'utf8'), context);
  context.createErrorCard = () => 'retry';
  context.buildConnectCard = () => 'connect';
  context.buildConnectedCard = () => 'connected';
  for (const [status, body] of [[503, 'unavailable'], [429, 'busy'], [401, '<html>'], [401, '{}']]) {
    response = { getResponseCode: () => status, getContentText: () => body };
    assert.equal(context.buildHomeCard(), 'retry');
    assert.equal(context.buildGmailCard(), 'retry');
    assert.equal(token, 'test-token');
  }
  response = { getResponseCode: () => 200, getContentText: () => '{"connected":true}' };
  assert.equal(context.buildHomeCard(), 'connected');
  response = { getResponseCode: () => 401, getContentText: () => '{"code":"GMAIL_TOKEN_REJECTED"}' };
  assert.equal(context.buildHomeCard(), 'connect');
  assert.equal(token, null);
});
