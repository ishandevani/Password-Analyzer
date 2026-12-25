/**
 * SecurePass - Common Passwords & Dictionary Dataset
 * 100% Client-side detection of top compromised passwords, keyboard walks, and pattern recognition.
 * No data is ever sent externally.
 */

(function (window) {
  'use strict';

  // Curated list of top 300+ most frequent breached passwords & common dictionary patterns
  const COMMON_PASSWORDS_LIST = [
    '123456', 'password', '123456789', '12345', '12345678', 'qwerty', '1234567', '111111',
    '123123', '1234', '1234567890', 'admin', 'password1', 'iloveyou', 'root', 'welcome',
    'monkey', 'dragon', 'sunshine', 'princess', 'football', 'baseball', 'charlie', 'donald',
    'shadow', 'master', 'superman', 'batman', 'trustno1', 'starwars', 'pokemon', 'secret',
    'default', 'hunter2', 'changeme', 'guest', 'killer', 'matrix', 'solo', 'system', 'pass123',
    'apple', 'orange', 'computer', 'freedom', 'internet', 'letmein', 'access', 'login', 'testing',
    'hello', 'wizard', 'michael', 'jessica', 'ashley', 'daniel', 'thomas', 'jennifer', 'william',
    'andrew', 'anthony', 'nicole', 'amanda', 'matthew', 'melissa', 'robert', 'stephanie',
    'super', 'ninja', 'pepper', 'ginger', 'buster', 'harley', 'bailey', 'marley', 'diesel',
    'george', 'cookie', 'coffee', 'cheese', 'peanuts', 'chocolate', 'butter', 'winner', 'champion',
    'forever', 'always', 'whatever', 'everything', 'something', 'nothing', 'nobody', 'anyone',
    'qazwsx', 'wsxedc', 'edcrfv', 'rfvtgb', 'tgbyhn', 'yhnujm', 'ujmik', 'zaq1xsw2', 'zaqwsx',
    '1q2w3e4r', '1qaz2wsx', 'admin123', 'admin@123', 'root123', 'toor', 'p@ssword', 'p@ssw0rd',
    'pass@123', 'user@123', 'login123', 'test1234', 'test@123', 'guest123', 'qwerty123',
    'qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'poiuytrewq', 'lkjhgfdsa', 'mnbvcxz', '0987654321',
    '654321', '7777777', '88888888', '999999999', '000000', '112233', '121212', '123321',
    '666666', '55555', '444444', '333333', '222222', '102030', '123400', '123454321',
    'passcode', 'security', 'database', 'network', 'server', 'account', 'profile', 'desktop',
    'windows', 'ubuntu', 'linux', 'android', 'iphone', 'google', 'amazon', 'facebook', 'twitter',
    'youtube', 'netflix', 'spotify', 'tiktok', 'discord', 'telegram', 'github', 'reddit',
    'summer', 'winter', 'autumn', 'spring', 'january', 'february', 'march', 'april', 'may',
    'june', 'july', 'august', 'september', 'october', 'november', 'december', 'monday',
    'friday', 'sunday', 'weekend', 'holiday', 'birthday', 'america', 'london', 'france',
    'spain', 'brazil', 'canada', 'germany', 'australia', 'japan', 'china', 'india',
    'arsenal', 'chelsea', 'liverpool', 'barcelona', 'madrid', 'juventus', 'manchester',
    'lakers', 'warriors', 'bulls', 'celtics', 'yankees', 'cowboys', 'patriots', 'ferrari',
    'porsche', 'mustang', 'camaro', 'corvette', 'lamborghini', 'mercedes', 'bmw', 'audi',
    'godbless', 'jesus', 'church', 'prayer', 'blessed', 'heaven', 'angel', 'destiny',
    'miracle', 'diamond', 'golden', 'silver', 'bronze', 'platinum', 'crystal', 'emerald',
    'welcome1', 'welcome2020', 'welcome2021', 'welcome2022', 'welcome2023', 'welcome2024',
    'welcome2025', 'welcome2026', 'password2024', 'password2025', 'password2026',
    'summer2023', 'summer2024', 'summer2025', 'summer2026', 'winter2024', 'winter2025'
  ];

  const COMMON_SET = new Set(COMMON_PASSWORDS_LIST.map(p => p.toLowerCase()));

  // Leetspeak substitution mapping for normalization
  const LEET_MAP = {
    '@': 'a',
    '4': 'a',
    '8': 'b',
    '(': 'c',
    '3': 'e',
    '€': 'e',
    '!': 'i',
    '1': 'i',
    '|': 'l',
    '0': 'o',
    '$': 's',
    '5': 's',
    '7': 't',
    '+': 't',
    '2': 'z'
  };

  /**
   * Normalizes leetspeak string to plain lower-case english
   */
  function normalizeLeet(str) {
    if (!str) return '';
    let result = '';
    const lower = str.toLowerCase();
    for (let i = 0; i < lower.length; i++) {
      const char = lower[i];
      result += LEET_MAP[char] || char;
    }
    return result;
  }

  /**
   * Check if password or its leetspeak normalized version is in the common password dataset
   */
  function checkCommonPassword(password) {
    if (!password) return { isCommon: false, matchedWord: null, matchType: null };
    const lower = password.toLowerCase().trim();
    if (COMMON_SET.has(lower)) {
      return { isCommon: true, matchedWord: lower, matchType: 'exact' };
    }

    const normalized = normalizeLeet(lower);
    if (COMMON_SET.has(normalized)) {
      return { isCommon: true, matchedWord: normalized, matchType: 'leetspeak' };
    }

    // Check for common words embedded inside the password (length >= 4)
    for (const common of COMMON_SET) {
      if (common.length >= 4) {
        if (lower.includes(common)) {
          return { isCommon: true, matchedWord: common, matchType: 'substring' };
        }
        if (normalized.includes(common)) {
          return { isCommon: true, matchedWord: common, matchType: 'normalized_substring' };
        }
      }
    }

    return { isCommon: false, matchedWord: null, matchType: null };
  }

  /**
   * Detects sequential characters (e.g., "12345", "54321", "abcdef", "fedcba")
   * Returns details about found sequences of 3 or more chars.
   */
  function detectSequences(password) {
    if (!password || password.length < 3) {
      return { hasSequences: false, sequenceFound: null };
    }

    const lower = password.toLowerCase();

    // Check numerical & alphabetical sequences
    for (let i = 0; i <= lower.length - 3; i++) {
      const c1 = lower.charCodeAt(i);
      const c2 = lower.charCodeAt(i + 1);
      const c3 = lower.charCodeAt(i + 2);

      // Ascending sequence
      if (c2 === c1 + 1 && c3 === c2 + 1) {
        // Only consider alphanumeric characters
        if (
          ((c1 >= 48 && c3 <= 57) || (c1 >= 97 && c3 <= 122))
        ) {
          return {
            hasSequences: true,
            sequenceFound: password.substring(i, i + 3),
            type: 'ascending'
          };
        }
      }

      // Descending sequence
      if (c2 === c1 - 1 && c3 === c2 - 1) {
        if (
          ((c3 >= 48 && c1 <= 57) || (c3 >= 97 && c1 <= 122))
        ) {
          return {
            hasSequences: true,
            sequenceFound: password.substring(i, i + 3),
            type: 'descending'
          };
        }
      }
    }

    // Check keyboard rows (QWERTY layout)
    const KEYBOARD_ROWS = [
      '1234567890-=',
      'qwertyuiop[]\\',
      'asdfghjkl;\'',
      'zxcvbnm,./'
    ];

    for (const row of KEYBOARD_ROWS) {
      for (let i = 0; i <= row.length - 3; i++) {
        const seq = row.substring(i, i + 3);
        const rev = seq.split('').reverse().join('');
        if (lower.includes(seq)) {
          return { hasSequences: true, sequenceFound: seq, type: 'keyboard_walk' };
        }
        if (lower.includes(rev)) {
          return { hasSequences: true, sequenceFound: rev, type: 'keyboard_walk_reverse' };
        }
      }
    }

    return { hasSequences: false, sequenceFound: null };
  }

  /**
   * Detects repeated characters (e.g., "aaa", "111") or repeated pattern chunks ("abcabc", "xyzxyz")
   */
  function detectRepeatedPatterns(password) {
    if (!password || password.length < 3) {
      return { hasRepeats: false, pattern: null };
    }

    // 1. Triple or more identical consecutive characters: e.g. "aaa", "111", "!!!"
    for (let i = 0; i <= password.length - 3; i++) {
      if (password[i] === password[i + 1] && password[i] === password[i + 2]) {
        return {
          hasRepeats: true,
          pattern: password.substring(i, i + 3),
          type: 'consecutive_identical'
        };
      }
    }

    // 2. Repeating chunks of length 2, 3, or 4 (e.g. "abcabc", "1212")
    for (let len = 2; len <= Math.floor(password.length / 2); len++) {
      for (let i = 0; i <= password.length - len * 2; i++) {
        const chunk1 = password.substring(i, i + len);
        const chunk2 = password.substring(i + len, i + len * 2);
        if (chunk1 === chunk2 && chunk1.length >= 2) {
          return {
            hasRepeats: true,
            pattern: chunk1 + chunk2,
            type: 'repeated_chunk'
          };
        }
      }
    }

    // 3. High ratio of duplicate characters (e.g., 8-char password with only 2 unique chars)
    const uniqueChars = new Set(password).size;
    const uniquenessRatio = uniqueChars / password.length;
    if (password.length >= 6 && uniquenessRatio < 0.4) {
      return {
        hasRepeats: true,
        pattern: 'Low character diversity',
        type: 'low_diversity'
      };
    }

    return { hasRepeats: false, pattern: null };
  }

  // Export to window
  window.SecurePassDict = {
    checkCommonPassword,
    detectSequences,
    detectRepeatedPatterns,
    normalizeLeet,
    COMMON_PASSWORDS_COUNT: COMMON_PASSWORDS_LIST.length
  };

})(window);
