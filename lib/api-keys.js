'use strict';

/**
 * Normalisation of the API keys that the threat intelligence providers get
 * from the environment.
 *
 * A key is usually pasted by hand into a dashboard form (Render, a .env file,
 * a secret store). That paste brings along a trailing newline, a leading
 * space or a stray carriage return more often than not.
 *
 * The two providers treat that differently:
 *
 *   - VirusTotal tolerates the surrounding whitespace and still answers.
 *   - urlscan validates the key strictly and answers
 *     "Invalid API key format" for anything that is not exactly a UUID -
 *     including a UUID with a newline behind it.
 *
 * So the keys are trimmed once, here, and a value that consists only of
 * whitespace counts as "no key at all" rather than as a broken key.
 */
function normalizeApiKey(value) {
  if (value === undefined || value === null) return '';
  return String(value).trim();
}

module.exports = { normalizeApiKey };
