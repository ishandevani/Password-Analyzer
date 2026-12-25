/**
 * SecurePass - Cryptographically Secure Password Generator Engine
 * Uses browser's native Web Crypto API (crypto.getRandomValues).
 * Guarantees at least one character from every active set.
 * Unbiased Fisher-Yates cryptographically secure shuffle.
 */

(function (window) {
  'use strict';

  // Base character sets
  const CHAR_SETS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?'
  };

  // Ambiguous characters to filter when requested
  // 0, O, o, I, l, 1, |, `
  const AMBIGUOUS_CHARS = new Set(['0', 'O', 'o', 'I', 'l', '1', '|', '`', '\'']);

  // Curated list of friendly diceware words for Memorable Passphrase mode
  const PASSPHRASE_WORDS = [
    'anchor', 'beacon', 'breeze', 'bridge', 'cabin', 'canyon', 'castle', 'cedar',
    'comet', 'copper', 'cosmic', 'crater', 'crystal', 'delta', 'drift', 'eagle',
    'echo', 'ember', 'falcon', 'fathom', 'flame', 'forest', 'frost', 'galaxy',
    'glacier', 'granite', 'harbor', 'hawk', 'hazel', 'horizon', 'island', 'jasper',
    'lagoon', 'lantern', 'laser', 'matrix', 'meadow', 'meteor', 'monarch', 'nebula',
    'nexus', 'ocean', 'oasis', 'orbit', 'pebble', 'phoenix', 'pillar', 'planet',
    'prism', 'pulsar', 'quantum', 'quartz', 'radar', 'radiant', 'ravine', 'realm',
    'ridge', 'river', 'rocket', 'sable', 'safari', 'shadow', 'shield', 'sierra',
    'silver', 'solar', 'spark', 'sphinx', 'spire', 'star', 'strata', 'stream',
    'summit', 'sunset', 'swift', 'tempest', 'timber', 'topaz', 'torrent', 'tower',
    'tracker', 'trail', 'tropic', 'tundra', 'valley', 'vector', 'velvet', 'vessel',
    'vortex', 'voyage', 'wave', 'wild', 'willow', 'zenith', 'zephyr', 'zero'
  ];

  /**
   * Generates a cryptographically secure random 32-bit unsigned integer
   */
  function getSecureRandomUint32() {
    const array = new Uint32Array(1);
    window.crypto.getRandomValues(array);
    return array[0];
  }

  /**
   * Generates a cryptographically secure random integer in range [0, max - 1]
   * Uses rejection sampling to eliminate modulo bias.
   */
  function getSecureRandomInt(max) {
    if (max <= 1) return 0;
    const maxUint32 = 0xffffffff;
    const limit = maxUint32 - (maxUint32 % max);
    let rand;
    do {
      rand = getSecureRandomUint32();
    } while (rand >= limit);
    return rand % max;
  }

  /**
   * Cryptographically secure Fisher-Yates array shuffle in place
   */
  function secureShuffle(array) {
    for (let i = array.length - 1; i > 0; i--) {
      const j = getSecureRandomInt(i + 1);
      const temp = array[i];
      array[i] = array[j];
      array[j] = temp;
    }
    return array;
  }

  /**
   * Filters ambiguous characters from a string
   */
  function filterAmbiguous(str) {
    let result = '';
    for (let i = 0; i < str.length; i++) {
      if (!AMBIGUOUS_CHARS.has(str[i])) {
        result += str[i];
      }
    }
    return result;
  }

  /**
   * Generates a random secure password based on provided options
   *
   * @param {Object} options
   * @param {number} options.length (8 - 64)
   * @param {boolean} options.uppercase
   * @param {boolean} options.lowercase
   * @param {boolean} options.numbers
   * @param {boolean} options.symbols
   * @param {boolean} options.excludeAmbiguous
   * @returns {string} Generated password
   */
  function generatePassword(options) {
    const config = Object.assign(
      {
        length: 16,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
        excludeAmbiguous: false
      },
      options
    );

    const length = Math.max(8, Math.min(64, parseInt(config.length, 10) || 16));

    // Prepare active character pools
    const activePools = [];

    if (config.uppercase) {
      let chars = CHAR_SETS.uppercase;
      if (config.excludeAmbiguous) chars = filterAmbiguous(chars);
      if (chars.length > 0) activePools.push(chars);
    }

    if (config.lowercase) {
      let chars = CHAR_SETS.lowercase;
      if (config.excludeAmbiguous) chars = filterAmbiguous(chars);
      if (chars.length > 0) activePools.push(chars);
    }

    if (config.numbers) {
      let chars = CHAR_SETS.numbers;
      if (config.excludeAmbiguous) chars = filterAmbiguous(chars);
      if (chars.length > 0) activePools.push(chars);
    }

    if (config.symbols) {
      let chars = CHAR_SETS.symbols;
      if (config.excludeAmbiguous) chars = filterAmbiguous(chars);
      if (chars.length > 0) activePools.push(chars);
    }

    // Fallback if user unchecks everything: default to lowercase + numbers
    if (activePools.length === 0) {
      activePools.push(CHAR_SETS.lowercase);
      activePools.push(CHAR_SETS.numbers);
    }

    const passwordChars = [];

    // 1. Guarantee at least one character from every selected category
    for (const pool of activePools) {
      const idx = getSecureRandomInt(pool.length);
      passwordChars.push(pool[idx]);
    }

    // 2. Combine all active pools for remaining slots
    const combinedPool = activePools.join('');

    // 3. Fill the remaining length
    while (passwordChars.length < length) {
      const idx = getSecureRandomInt(combinedPool.length);
      passwordChars.push(combinedPool[idx]);
    }

    // 4. Securely shuffle the password characters to eliminate predictable positions
    secureShuffle(passwordChars);

    return passwordChars.join('');
  }

  /**
   * Generates a secure multi-word passphrase (e.g., "radiant-comet-valley-beacon")
   */
  function generatePassphrase(wordCount = 4, separator = '-', includeNumber = true) {
    const count = Math.max(3, Math.min(8, wordCount));
    const words = [];
    for (let i = 0; i < count; i++) {
      const idx = getSecureRandomInt(PASSPHRASE_WORDS.length);
      words.push(PASSPHRASE_WORDS[idx]);
    }

    if (includeNumber) {
      const num = getSecureRandomInt(100);
      words[words.length - 1] += num;
    }

    return words.join(separator);
  }

  /**
   * Generates a secure numeric PIN
   */
  function generatePIN(digits = 6) {
    const length = Math.max(4, Math.min(16, digits));
    let pin = '';
    for (let i = 0; i < length; i++) {
      pin += getSecureRandomInt(10).toString();
    }
    return pin;
  }

  // Export to window
  window.SecurePassGenerator = {
    generatePassword,
    generatePassphrase,
    generatePIN,
    CHAR_SETS,
    AMBIGUOUS_CHARS: Array.from(AMBIGUOUS_CHARS).join('')
  };

})(window);
