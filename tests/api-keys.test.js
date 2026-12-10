'use strict';

/**
 * Unit tests for the normalisation of the threat intelligence API keys.
 *
 * Run with: node --test tests/api-keys.test.js
 */

const test = require('node:test');
const assert = require('node:assert');
const { normalizeApiKey } = require('../lib/api-keys.js');

test('a pasted key keeps its value but loses the surrounding whitespace', () => {
  const uuid = '3f6c1c2a-9b1d-4a7e-8f21-7c5d0e9a4b33';

  assert.equal(normalizeApiKey(uuid), uuid);
  assert.equal(normalizeApiKey(uuid + '\n'), uuid);
  assert.equal(normalizeApiKey(uuid + '\r\n'), uuid);
  assert.equal(normalizeApiKey('  ' + uuid), uuid);
  assert.equal(normalizeApiKey('\t' + uuid + '  \n'), uuid);
});

test('a key that is only whitespace is no key at all', () => {
  assert.equal(normalizeApiKey('   '), '');
  assert.equal(normalizeApiKey('\n'), '');
  assert.equal(normalizeApiKey('\r\n\t '), '');
});

test('a missing key is no key at all', () => {
  assert.equal(normalizeApiKey(undefined), '');
  assert.equal(normalizeApiKey(null), '');
  assert.equal(normalizeApiKey(''), '');
});

test('the key keeps its case and its inner characters', () => {
  const hex = 'A1b2C3d4E5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

  assert.equal(normalizeApiKey(' ' + hex + ' '), hex);
  assert.equal(normalizeApiKey(hex).length, 64);
});
