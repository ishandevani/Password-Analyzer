/**
 * SecurePass - Main Application Controller
 * Handles UI events, real-time strength analysis, secure generation,
 * clipboard copy, responsive navigation, and security toasts.
 * 100% Client-Side. No telemetry or server communication.
 */

(function () {
  'use strict';

  // DOM Elements - Analyzer
  const passwordInput = document.getElementById('passwordInput');
  const togglePasswordBtn = document.getElementById('togglePasswordBtn');
  const eyeIcon = document.getElementById('eyeIcon');
  const clearInputBtn = document.getElementById('clearInputBtn');
  const copyAnalyzerBtn = document.getElementById('copyAnalyzerBtn');
  const strengthLevelText = document.getElementById('strengthLevelText');
  const scoreValue = document.getElementById('scoreValue');
  const metricLength = document.getElementById('metricLength');
  const metricEntropy = document.getElementById('metricEntropy');
  const metricPoolSize = document.getElementById('metricPoolSize');
  const metricCrackTime = document.getElementById('metricCrackTime');
  const segments = document.querySelectorAll('.strength-bar-segment');
  const suggestionsList = document.getElementById('suggestionsList');

  // Threat Matrix Elements
  const timeFastOffline = document.getElementById('timeFastOffline');
  const timeSlowOffline = document.getElementById('timeSlowOffline');
  const timeOnline = document.getElementById('timeOnline');

  // Checklist Items
  const chkMap = {
    lengthMin: document.getElementById('chk-length-min'),
    lengthGood: document.getElementById('chk-length-good'),
    hasLower: document.getElementById('chk-lowercase'),
    hasUpper: document.getElementById('chk-uppercase'),
    hasNumber: document.getElementById('chk-numbers'),
    hasSymbol: document.getElementById('chk-symbols'),
    noSequences: document.getElementById('chk-no-sequences'),
    noRepeats: document.getElementById('chk-no-repeats'),
    notCommon: document.getElementById('chk-not-common')
  };

  // DOM Elements - Generator
  const modeTabs = document.querySelectorAll('.mode-tab');
  const randomControls = document.getElementById('randomControls');
  const passphraseControls = document.getElementById('passphraseControls');
  const pinControls = document.getElementById('pinControls');
  const generatedPasswordDisplay = document.getElementById('generatedPasswordDisplay');
  const regenerateBtn = document.getElementById('regenerateBtn');
  const copyGeneratedBtn = document.getElementById('copyGeneratedBtn');
  const sendToAnalyzerBtn = document.getElementById('sendToAnalyzerBtn');
  const mainGenerateBtn = document.getElementById('mainGenerateBtn');
  const genStrengthBadge = document.getElementById('genStrengthBadge');
  const genEntropyValue = document.getElementById('genEntropyValue');

  // Generator Controls - Random Mode
  const lengthSlider = document.getElementById('lengthSlider');
  const lengthValueDisplay = document.getElementById('lengthValueDisplay');
  const presetBtns = document.querySelectorAll('.preset-btn');
  const optUppercase = document.getElementById('optUppercase');
  const optLowercase = document.getElementById('optLowercase');
  const optNumbers = document.getElementById('optNumbers');
  const optSymbols = document.getElementById('optSymbols');
  const optExcludeAmbiguous = document.getElementById('optExcludeAmbiguous');

  // Generator Controls - Passphrase Mode
  const wordsSlider = document.getElementById('wordsSlider');
  const wordsValueDisplay = document.getElementById('wordsValueDisplay');
  const optIncludeNumberInPassphrase = document.getElementById('optIncludeNumberInPassphrase');
  const passphraseSeparator = document.getElementById('passphraseSeparator');

  // Generator Controls - PIN Mode
  const pinSlider = document.getElementById('pinSlider');
  const pinValueDisplay = document.getElementById('pinValueDisplay');

  // Navigation & Toast
  const mobileMenuBtn = document.getElementById('mobileMenuBtn');
  const mainNav = document.getElementById('mainNav');
  const menuOpenIcon = document.getElementById('menuOpenIcon');
  const menuCloseIcon = document.getElementById('menuCloseIcon');
  const toastContainer = document.getElementById('toastContainer');
  const currentYear = document.getElementById('currentYear');

  // Application State
  let currentGeneratorMode = 'random';
  let latestGeneratedRawPassword = '';

  /* ==========================================================================
     Toast Notifications
     ========================================================================== */

  function showToast(message, type = 'success', duration = 3000) {
    if (!toastContainer) return;

    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;

    let iconName = 'check-circle';
    if (type === 'warning') iconName = 'alert-triangle';
    if (type === 'info') iconName = 'info';

    toast.innerHTML = `
      <i data-lucide="${iconName}"></i>
      <span class="toast-message">${escapeHtml(message)}</span>
    `;

    toastContainer.appendChild(toast);
    if (window.lucide) {
      window.lucide.createIcons({ root: toast });
    }

    setTimeout(() => {
      toast.classList.add('hiding');
      setTimeout(() => {
        if (toast.parentNode) {
          toast.parentNode.removeChild(toast);
        }
      }, 350);
    }, duration);
  }

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  /* ==========================================================================
     Clipboard Helper
     ========================================================================== */

  async function copyToClipboard(text, successMessage = 'Password copied to clipboard!') {
    if (!text) {
      showToast('No password to copy!', 'warning');
      return;
    }

    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        // Fallback for non-https or restricted contexts
        const textArea = document.createElement('textarea');
        textArea.value = text;
        textArea.style.position = 'fixed';
        textArea.style.opacity = '0';
        document.body.appendChild(textArea);
        textArea.focus();
        textArea.select();
        document.execCommand('copy');
        document.body.removeChild(textArea);
      }
      showToast(successMessage, 'success');
    } catch (err) {
      showToast('Failed to copy to clipboard', 'warning');
    }
  }

  /* ==========================================================================
     Real-Time Password Strength Analyzer Logic
     ========================================================================== */

  function updateChecklistItem(itemEl, state) {
    if (!itemEl) return;
    itemEl.classList.remove('pass', 'fail', 'pending');

    const iconSlot = itemEl.querySelector('.check-icon');
    const badge = itemEl.querySelector('.check-status-badge');

    if (state === 'pending') {
      itemEl.classList.add('pending');
      badge.textContent = 'Pending';
      iconSlot.innerHTML = '<i data-lucide="circle-dashed"></i>';
    } else if (state === 'pass') {
      itemEl.classList.add('pass');
      badge.textContent = 'PASS';
      iconSlot.innerHTML = '<i data-lucide="check-circle-2"></i>';
    } else {
      itemEl.classList.add('fail');
      badge.textContent = 'FAIL';
      iconSlot.innerHTML = '<i data-lucide="x-circle"></i>';
    }
  }

  function renderSuggestions(suggestions, isSuccess) {
    suggestionsList.innerHTML = '';

    if (!suggestions || suggestions.length === 0) return;

    suggestions.forEach(s => {
      const li = document.createElement('li');
      let typeClass = 'info';
      let iconName = 'info';

      if (s.startsWith('Critical:')) {
        typeClass = 'danger';
        iconName = 'alert-octagon';
      } else if (s.startsWith('Increase') || s.startsWith('Remove') || s.startsWith('Avoid')) {
        typeClass = 'warning';
        iconName = 'alert-triangle';
      } else if (isSuccess || s.startsWith('Excellent')) {
        typeClass = 'success';
        iconName = 'shield-check';
      }

      li.className = `suggestion-item ${typeClass}`;
      li.innerHTML = `
        <i data-lucide="${iconName}"></i>
        <span>${escapeHtml(s)}</span>
      `;
      suggestionsList.appendChild(li);
    });

    if (window.lucide) {
      window.lucide.createIcons({ root: suggestionsList });
    }
  }

  function updateStrengthBar(levelClass, percent) {
    // Reset segment backgrounds
    segments.forEach(seg => {
      seg.style.background = 'rgba(255, 255, 255, 0.08)';
      seg.style.boxShadow = 'none';
    });

    if (levelClass === 'level-empty') return;

    let activeSegments = 1;
    let color = 'var(--cyber-red)';
    let glow = 'rgba(239, 68, 68, 0.5)';

    if (levelClass === 'level-very-weak') {
      activeSegments = 1;
      color = 'var(--cyber-red)';
      glow = 'rgba(239, 68, 68, 0.5)';
    } else if (levelClass === 'level-weak') {
      activeSegments = 2;
      color = 'var(--cyber-amber)';
      glow = 'rgba(245, 158, 11, 0.5)';
    } else if (levelClass === 'level-medium') {
      activeSegments = 3;
      color = '#eab308';
      glow = 'rgba(234, 179, 8, 0.5)';
    } else if (levelClass === 'level-strong') {
      activeSegments = 4;
      color = 'var(--cyber-cyan)';
      glow = 'rgba(6, 182, 212, 0.5)';
    } else if (levelClass === 'level-very-strong') {
      activeSegments = 5;
      color = 'var(--cyber-green)';
      glow = 'rgba(16, 185, 129, 0.5)';
    }

    for (let i = 0; i < activeSegments; i++) {
      if (segments[i]) {
        segments[i].style.background = color;
        segments[i].style.boxShadow = `0 0 10px ${glow}`;
      }
    }
  }

  function runPasswordAnalysis() {
    const password = passwordInput.value;
    const analysis = window.SecurePassAnalyzer.analyzePassword(password);

    // Update Status HUD
    strengthLevelText.className = `strength-level-tag ${analysis.levelClass}`;
    strengthLevelText.textContent = analysis.level;
    scoreValue.textContent = analysis.score;

    // Update Strength Bar
    updateStrengthBar(analysis.levelClass, analysis.percent);

    // Update Quick Metric Tiles
    metricLength.textContent = analysis.length;
    metricEntropy.innerHTML = `${analysis.entropy} <small>bits</small>`;
    metricPoolSize.textContent = analysis.poolSize;
    metricCrackTime.textContent = analysis.crackTimes.fastOffline;

    // Update Threat Matrix Times
    timeFastOffline.textContent = analysis.crackTimes.fastOffline;
    timeSlowOffline.textContent = analysis.crackTimes.slowOffline;
    timeOnline.textContent = analysis.crackTimes.onlineThrottled;

    // Update Security Checklist
    if (analysis.length === 0) {
      Object.values(chkMap).forEach(el => updateChecklistItem(el, 'pending'));
    } else {
      updateChecklistItem(chkMap.lengthMin, analysis.criteria.lengthMin ? 'pass' : 'fail');
      updateChecklistItem(chkMap.lengthGood, analysis.criteria.lengthGood ? 'pass' : 'fail');
      updateChecklistItem(chkMap.hasLower, analysis.criteria.hasLower ? 'pass' : 'fail');
      updateChecklistItem(chkMap.hasUpper, analysis.criteria.hasUpper ? 'pass' : 'fail');
      updateChecklistItem(chkMap.hasNumber, analysis.criteria.hasNumber ? 'pass' : 'fail');
      updateChecklistItem(chkMap.hasSymbol, analysis.criteria.hasSymbol ? 'pass' : 'fail');
      updateChecklistItem(chkMap.noSequences, analysis.criteria.noSequences ? 'pass' : 'fail');
      updateChecklistItem(chkMap.noRepeats, analysis.criteria.noRepeats ? 'pass' : 'fail');
      updateChecklistItem(chkMap.notCommon, analysis.criteria.notCommon ? 'pass' : 'fail');
    }

    // Refresh Icons in Checklist
    if (window.lucide) {
      window.lucide.createIcons({ root: document.getElementById('securityChecklist') });
    }

    // Dynamic Suggestions
    const isSuccess = analysis.score >= 85;
    renderSuggestions(analysis.suggestions, isSuccess);
  }

  /* ==========================================================================
     Password Generator Logic
     ========================================================================== */

  function formatColoredPassword(pwd) {
    if (!pwd) return '<span class="placeholder-gen">Generating...</span>';
    let html = '';
    for (let i = 0; i < pwd.length; i++) {
      const char = pwd[i];
      if (/[0-9]/.test(char)) {
        html += `<span class="char-num">${escapeHtml(char)}</span>`;
      } else if (/[^a-zA-Z0-9\s]/.test(char)) {
        html += `<span class="char-sym">${escapeHtml(char)}</span>`;
      } else {
        html += `<span class="char-alpha">${escapeHtml(char)}</span>`;
      }
    }
    return html;
  }

  function generateNewPassword() {
    let generated = '';

    if (currentGeneratorMode === 'random') {
      const length = parseInt(lengthSlider.value, 10) || 16;
      generated = window.SecurePassGenerator.generatePassword({
        length: length,
        uppercase: optUppercase.checked,
        lowercase: optLowercase.checked,
        numbers: optNumbers.checked,
        symbols: optSymbols.checked,
        excludeAmbiguous: optExcludeAmbiguous.checked
      });
    } else if (currentGeneratorMode === 'passphrase') {
      const wordCount = parseInt(wordsSlider.value, 10) || 4;
      const separator = passphraseSeparator.value || '-';
      const includeNumber = optIncludeNumberInPassphrase.checked;
      generated = window.SecurePassGenerator.generatePassphrase(wordCount, separator, includeNumber);
    } else if (currentGeneratorMode === 'pin') {
      const digits = parseInt(pinSlider.value, 10) || 6;
      generated = window.SecurePassGenerator.generatePIN(digits);
    }

    latestGeneratedRawPassword = generated;
    generatedPasswordDisplay.innerHTML = formatColoredPassword(generated);

    // Evaluate strength of generated password
    const genAnalysis = window.SecurePassAnalyzer.analyzePassword(generated);
    genStrengthBadge.className = `badge-pill ${genAnalysis.levelClass}`;
    genStrengthBadge.textContent = genAnalysis.level;
    genEntropyValue.textContent = `${genAnalysis.entropy} bits`;

    // Micro-animation for refresh button
    const refreshIcon = document.getElementById('refreshIcon');
    if (refreshIcon) {
      refreshIcon.style.transform = 'rotate(180deg)';
      setTimeout(() => {
        refreshIcon.style.transform = 'none';
      }, 300);
    }
  }

  function validateCheckboxes(changedInput) {
    const checkboxes = [optUppercase, optLowercase, optNumbers, optSymbols];
    const anyChecked = checkboxes.some(cb => cb.checked);
    if (!anyChecked) {
      // Revert the uncheck: user must select at least one character type
      changedInput.checked = true;
      showToast('At least one character class must remain enabled!', 'warning');
    }
  }

  /* ==========================================================================
     Event Listeners Setup
     ========================================================================== */

  function setupEventListeners() {
    // Real-time analysis listener
    passwordInput.addEventListener('input', runPasswordAnalysis);

    // Password visibility toggle
    togglePasswordBtn.addEventListener('click', () => {
      const isPassword = passwordInput.getAttribute('type') === 'password';
      passwordInput.setAttribute('type', isPassword ? 'text' : 'password');
      eyeIcon.setAttribute('data-lucide', isPassword ? 'eye-off' : 'eye');
      togglePasswordBtn.setAttribute('title', isPassword ? 'Hide password' : 'Show password');
      if (window.lucide) {
        window.lucide.createIcons({ root: togglePasswordBtn });
      }
    });

    // Clear input
    clearInputBtn.addEventListener('click', () => {
      passwordInput.value = '';
      passwordInput.focus();
      runPasswordAnalysis();
    });

    // Copy Analyzer Input
    copyAnalyzerBtn.addEventListener('click', () => {
      copyToClipboard(passwordInput.value, 'Analyzer password copied!');
    });

    // Sample testing buttons
    const sampleBtns = document.querySelectorAll('.sample-btn');
    sampleBtns.forEach(btn => {
      btn.addEventListener('click', () => {
        const sample = btn.getAttribute('data-sample');
        passwordInput.value = sample;
        // Make sure user can see the sample clearly
        passwordInput.setAttribute('type', 'text');
        eyeIcon.setAttribute('data-lucide', 'eye-off');
        if (window.lucide) {
          window.lucide.createIcons({ root: togglePasswordBtn });
        }
        runPasswordAnalysis();
        showToast(`Loaded sample: "${sample.substring(0, 16)}..."`, 'info');
      });
    });

    // Generator Mode Tabs
    modeTabs.forEach(tab => {
      tab.addEventListener('click', () => {
        modeTabs.forEach(t => {
          t.classList.remove('active');
          t.setAttribute('aria-selected', 'false');
        });
        tab.classList.add('active');
        tab.setAttribute('aria-selected', 'true');

        currentGeneratorMode = tab.getAttribute('data-mode');

        // Toggle control panels
        randomControls.classList.toggle('hidden', currentGeneratorMode !== 'random');
        passphraseControls.classList.toggle('hidden', currentGeneratorMode !== 'passphrase');
        pinControls.classList.toggle('hidden', currentGeneratorMode !== 'pin');

        generateNewPassword();
      });
    });

    // Slider inputs
    lengthSlider.addEventListener('input', () => {
      const val = lengthSlider.value;
      lengthValueDisplay.textContent = val;

      // Update preset buttons active state
      presetBtns.forEach(btn => {
        btn.classList.toggle('active', btn.getAttribute('data-length') === val);
      });

      generateNewPassword();
    });

    wordsSlider.addEventListener('input', () => {
      wordsValueDisplay.textContent = wordsSlider.value;
      generateNewPassword();
    });

    pinSlider.addEventListener('input', () => {
      pinValueDisplay.textContent = pinSlider.value;
      generateNewPassword();
    });

    // Preset buttons
    presetBtns.forEach(btn => {
      btn.addEventListener('click', () => {
        presetBtns.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        const length = btn.getAttribute('data-length');
        lengthSlider.value = length;
        lengthValueDisplay.textContent = length;
        generateNewPassword();
      });
    });

    // Options checkboxes
    [optUppercase, optLowercase, optNumbers, optSymbols].forEach(cb => {
      cb.addEventListener('change', () => {
        validateCheckboxes(cb);
        generateNewPassword();
      });
    });

    optExcludeAmbiguous.addEventListener('change', generateNewPassword);
    optIncludeNumberInPassphrase.addEventListener('change', generateNewPassword);
    passphraseSeparator.addEventListener('change', generateNewPassword);

    // Generator buttons
    mainGenerateBtn.addEventListener('click', generateNewPassword);
    regenerateBtn.addEventListener('click', generateNewPassword);

    // Copy Generated Password
    copyGeneratedBtn.addEventListener('click', () => {
      copyToClipboard(latestGeneratedRawPassword);
    });

    generatedPasswordDisplay.addEventListener('click', () => {
      copyToClipboard(latestGeneratedRawPassword);
    });

    // Send to Analyzer button
    sendToAnalyzerBtn.addEventListener('click', () => {
      if (!latestGeneratedRawPassword) return;
      passwordInput.value = latestGeneratedRawPassword;
      passwordInput.setAttribute('type', 'text');
      eyeIcon.setAttribute('data-lucide', 'eye-off');
      if (window.lucide) {
        window.lucide.createIcons({ root: togglePasswordBtn });
      }

      runPasswordAnalysis();
      showToast('Transferred to Password Analyzer!', 'success');

      // Smooth scroll to analyzer
      const analyzerEl = document.getElementById('analyzer');
      if (analyzerEl) {
        analyzerEl.scrollIntoView({ behavior: 'smooth' });
      }
    });

    // Mobile menu toggle
    mobileMenuBtn.addEventListener('click', () => {
      const isOpen = mainNav.classList.toggle('open');
      mobileMenuBtn.setAttribute('aria-expanded', isOpen);
      menuOpenIcon.classList.toggle('hidden', isOpen);
      menuCloseIcon.classList.toggle('hidden', !isOpen);
    });

    // Close mobile nav on link click
    const navLinks = document.querySelectorAll('.nav-link');
    navLinks.forEach(link => {
      link.addEventListener('click', () => {
        mainNav.classList.remove('open');
        mobileMenuBtn.setAttribute('aria-expanded', 'false');
        menuOpenIcon.classList.remove('hidden');
        menuCloseIcon.classList.add('hidden');
      });
    });

    // Active nav scroll highlight
    window.addEventListener('scroll', () => {
      const scrollPos = window.scrollY + 200;
      const sections = ['analyzer', 'generator', 'detailed-analysis', 'security-tips', 'privacy'];

      sections.forEach(secId => {
        const sec = document.getElementById(secId);
        if (sec) {
          const top = sec.offsetTop;
          const height = sec.offsetHeight;
          if (scrollPos >= top && scrollPos < top + height) {
            navLinks.forEach(link => {
              link.classList.toggle('active', link.getAttribute('href') === `#${secId}`);
            });
          }
        }
      });
    }, { passive: true });

    // Dynamic Year
    if (currentYear) {
      currentYear.textContent = new Date().getFullYear();
    }
  }

  /* ==========================================================================
     Initialization
     ========================================================================== */

  document.addEventListener('DOMContentLoaded', () => {
    // Initialize Lucide Icons
    if (window.lucide) {
      window.lucide.createIcons();
    }

    // Set initial states
    setupEventListeners();
    runPasswordAnalysis();
    generateNewPassword();
  });

})();
