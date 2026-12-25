/**
 * SecurePass - Advanced Password Strength Analyzer Engine
 * Evaluates password entropy, NIST guidelines, character diversity,
 * sequential patterns, dictionary attacks, and crack-time models.
 * 100% Client-Side. No network transmission.
 */

(function (window) {
  'use strict';

  // Threat Model Speeds (guesses per second)
  const ATTACK_SPEEDS = {
    // High-end offline GPU rig (e.g., 8x RTX 4090 cracking fast NTLM/MD5 hashes)
    fastOffline: 1e11, // 100 Billion guesses/sec
    // Slow offline hash with key derivation (e.g., bcrypt cost 12 or Argon2id)
    slowOffline: 1e4,  // 10,000 guesses/sec
    // Online rate-limited throttled web portal (10 attempts/sec)
    onlineThrottled: 10 // 10 guesses/sec
  };

  /**
   * Formats raw seconds into human-readable duration strings
   */
  function formatCrackTime(seconds) {
    if (!isFinite(seconds) || seconds <= 0) return 'Instantly';
    if (seconds < 0.001) return 'Instantly (< 1 ms)';
    if (seconds < 1) return `${Math.round(seconds * 1000)} milliseconds`;
    if (seconds < 60) return `${Math.round(seconds)} seconds`;
    if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
    if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
    if (seconds < 2592000) return `${Math.round(seconds / 86400)} days`;
    if (seconds < 31536000) return `${Math.round(seconds / 2592000)} months`;

    const years = seconds / 31536000;
    if (years < 100) return `${Math.round(years)} years`;
    if (years < 1000) return `${Math.round(years / 100) * 100} centuries`;
    if (years < 1e6) return `${(years / 1000).toFixed(1)} thousand years`;
    if (years < 1e9) return `${(years / 1e6).toFixed(1)} million years`;
    if (years < 1e12) return `${(years / 1e9).toFixed(1)} billion years`;
    if (years < 1e15) return `${(years / 1e12).toFixed(1)} trillion years`;
    return 'Centuries upon centuries (> 1 quadrillion years)';
  }

  /**
   * Analyzes password and returns comprehensive security metrics
   */
  function analyzePassword(password) {
    if (typeof password !== 'string') {
      password = '';
    }

    const length = password.length;

    // Default empty state
    if (length === 0) {
      return {
        length: 0,
        score: 0,
        percent: 0,
        level: 'Empty',
        levelClass: 'level-empty',
        entropy: 0,
        poolSize: 0,
        crackTimes: {
          fastOffline: 'Instantly',
          slowOffline: 'Instantly',
          onlineThrottled: 'Instantly'
        },
        criteria: {
          hasLower: false,
          hasUpper: false,
          hasNumber: false,
          hasSymbol: false,
          lengthMin: false,
          lengthGood: false,
          noSequences: true,
          noRepeats: true,
          notCommon: true
        },
        suggestions: ['Enter a password to begin real-time security analysis.'],
        threatAssumption: 'Assumes offline GPU cluster calculating 100 billion NTLM hashes/sec.'
      };
    }

    // 1. Character class checks
    const hasLower = /[a-z]/.test(password);
    const hasUpper = /[A-Z]/.test(password);
    const hasNumber = /[0-9]/.test(password);
    const hasSymbol = /[^a-zA-Z0-9\s]/.test(password);
    const hasSpace = /\s/.test(password);

    // 2. Character pool size (R)
    let poolSize = 0;
    if (hasLower) poolSize += 26;
    if (hasUpper) poolSize += 26;
    if (hasNumber) poolSize += 10;
    if (hasSymbol) poolSize += 33;
    if (hasSpace) poolSize += 1;
    if (poolSize === 0) poolSize = 10;

    // 3. Raw Entropy calculation: E = L * log2(R)
    let rawEntropy = length * (Math.log2(poolSize) || 1);

    // 4. Pattern & Dictionary checks using SecurePassDict
    let isCommon = false;
    let commonDetails = null;
    let sequenceDetails = { hasSequences: false };
    let repeatDetails = { hasRepeats: false };

    if (window.SecurePassDict) {
      commonDetails = window.SecurePassDict.checkCommonPassword(password);
      isCommon = commonDetails.isCommon;
      sequenceDetails = window.SecurePassDict.detectSequences(password);
      repeatDetails = window.SecurePassDict.detectRepeatedPatterns(password);
    }

    // 5. Effective Entropy deductions
    let effectiveEntropy = rawEntropy;

    // Penalty for common breached passwords or dictionary hits
    if (isCommon) {
      if (commonDetails.matchType === 'exact') {
        effectiveEntropy = Math.min(effectiveEntropy, 8); // Known breach word = trivially small
      } else if (commonDetails.matchType === 'leetspeak') {
        effectiveEntropy = Math.min(effectiveEntropy, 14);
      } else {
        effectiveEntropy = Math.max(12, effectiveEntropy - 24);
      }
    }

    // Penalty for sequential patterns
    if (sequenceDetails.hasSequences) {
      effectiveEntropy = Math.max(8, effectiveEntropy - 14);
    }

    // Penalty for repeating characters or low diversity
    if (repeatDetails.hasRepeats) {
      effectiveEntropy = Math.max(8, effectiveEntropy - 12);
    }

    // Penalty for short length
    if (length < 8) {
      effectiveEntropy = Math.min(effectiveEntropy, 26);
    }

    // Ensure non-negative
    effectiveEntropy = Math.max(0, Math.round(effectiveEntropy * 10) / 10);

    // 6. Security Checklist
    const criteria = {
      lengthMin: length >= 8,
      lengthGood: length >= 12,
      lengthStrong: length >= 16,
      hasLower: hasLower,
      hasUpper: hasUpper,
      hasNumber: hasNumber,
      hasSymbol: hasSymbol,
      noSequences: !sequenceDetails.hasSequences,
      noRepeats: !repeatDetails.hasRepeats,
      notCommon: !isCommon
    };

    // 7. Scoring Algorithm (0 to 100)
    let score = 0;

    // Length score (up to 35 pts)
    if (length >= 16) score += 35;
    else if (length >= 12) score += 28;
    else if (length >= 10) score += 20;
    else if (length >= 8) score += 12;
    else score += Math.max(2, length * 2);

    // Variety score (up to 30 pts)
    let charTypes = 0;
    if (hasLower) charTypes++;
    if (hasUpper) charTypes++;
    if (hasNumber) charTypes++;
    if (hasSymbol) charTypes++;

    if (charTypes === 4) score += 30;
    else if (charTypes === 3) score += 20;
    else if (charTypes === 2) score += 10;
    else score += 4;

    // Pattern penalties & bonuses
    if (!sequenceDetails.hasSequences) score += 10;
    else score -= 15;

    if (!repeatDetails.hasRepeats) score += 10;
    else score -= 15;

    if (!isCommon) score += 15;
    else score -= 35;

    // Normalize score to 0 - 100 bounds
    score = Math.max(5, Math.min(100, score));

    // Severe override if in common breach list or under 6 characters
    if (isCommon && commonDetails.matchType === 'exact') {
      score = Math.min(score, 18);
    }
    if (length < 6) {
      score = Math.min(score, 15);
    }

    // 8. Determine Strength Level
    let level = 'Very Weak';
    let levelClass = 'level-very-weak';
    let percent = score;

    if (score < 28) {
      level = 'Very Weak';
      levelClass = 'level-very-weak';
    } else if (score < 50) {
      level = 'Weak';
      levelClass = 'level-weak';
    } else if (score < 72) {
      level = 'Medium';
      levelClass = 'level-medium';
    } else if (score < 90) {
      level = 'Strong';
      levelClass = 'level-strong';
    } else {
      level = 'Very Strong';
      levelClass = 'level-very-strong';
    }

    // 9. Crack Time Calculations (Threat Modeling)
    // Total brute-force combinations S = 2^entropy
    // Average attempts to crack = S / 2
    // Time = (2^entropy / 2) / speed = 2^(entropy - 1) / speed
    const crackCombinations = Math.pow(2, effectiveEntropy);
    const avgAttempts = crackCombinations / 2;

    const fastOfflineSeconds = avgAttempts / ATTACK_SPEEDS.fastOffline;
    const slowOfflineSeconds = avgAttempts / ATTACK_SPEEDS.slowOffline;
    const onlineSeconds = avgAttempts / ATTACK_SPEEDS.onlineThrottled;

    const crackTimes = {
      fastOffline: formatCrackTime(fastOfflineSeconds),
      slowOffline: formatCrackTime(slowOfflineSeconds),
      onlineThrottled: formatCrackTime(onlineSeconds)
    };

    // 10. Actionable Suggestions
    const suggestions = [];

    if (isCommon) {
      suggestions.push(
        `Critical: This password or a common variation ("${commonDetails.matchedWord}") appears in known breached databases. Avoid dictionary words entirely.`
      );
    }

    if (length < 12) {
      suggestions.push(
        `Increase length to at least 12–16 characters. Length exponentially multiplies resistance against brute-force attacks.`
      );
    }

    if (!hasSymbol) {
      suggestions.push(
        'Add special symbols (e.g. #, $, %, &, *, ?) to expand your character set.'
      );
    }

    if (!hasUpper || !hasLower) {
      suggestions.push(
        'Mix both uppercase (A-Z) and lowercase (a-z) letters throughout the password.'
      );
    }

    if (!hasNumber) {
      suggestions.push(
        'Insert numbers (0-9) inside the middle of the password rather than only at the end.'
      );
    }

    if (sequenceDetails.hasSequences) {
      suggestions.push(
        `Remove sequential pattern "${sequenceDetails.sequenceFound}" — cracking rigs prioritize alphabetical, numerical, and keyboard walk patterns.`
      );
    }

    if (repeatDetails.hasRepeats) {
      suggestions.push(
        `Avoid repetitive characters (${repeatDetails.pattern}) which substantially lower your password's entropy.`
      );
    }

    if (suggestions.length === 0) {
      suggestions.push(
        'Excellent security profile! Your password exhibits high cryptographic entropy and resists dictionary attacks.'
      );
    }

    return {
      length,
      score,
      percent,
      level,
      levelClass,
      entropy: effectiveEntropy,
      rawEntropy: Math.round(rawEntropy * 10) / 10,
      poolSize,
      crackTimes,
      criteria,
      sequenceDetails,
      repeatDetails,
      commonDetails,
      suggestions,
      threatAssumption: 'Assumes high-performance offline GPU cluster calculating 100 billion NTLM/MD5 hashes per second.'
    };
  }

  // Export to window
  window.SecurePassAnalyzer = {
    analyzePassword,
    ATTACK_SPEEDS
  };

})(window);
