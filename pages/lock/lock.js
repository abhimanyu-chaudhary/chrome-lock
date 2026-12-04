/**
 * Chrome Lock — Lock Screen Logic
 * 100% Local & Offline Authentication
 */

import { Messages, formatTimeRemaining } from '../shared/utils.js';

let statusData = null;
let countdownInterval = null;

// DOM Elements
const lockCard = document.getElementById('lockCard');
const lockSubtitle = document.getElementById('lockSubtitle');
const viewPassword = document.getElementById('viewPassword');
const viewTotp = document.getElementById('viewTotp');
const viewSecurityQuestion = document.getElementById('viewSecurityQuestion');
const viewResetPassword = document.getElementById('viewResetPassword');

const unlockForm = document.getElementById('unlockForm');
const passwordInput = document.getElementById('passwordInput');
const togglePasswordBtn = document.getElementById('togglePasswordBtn');
const eyeIcon = document.getElementById('eyeIcon');
const errorMessage = document.getElementById('errorMessage');
const unlockBtn = document.getElementById('unlockBtn');
const btnForgotPassword = document.getElementById('btnForgotPassword');

const displayQuestionText = document.getElementById('displayQuestionText');
const questionForm = document.getElementById('questionForm');
const answerInput = document.getElementById('answerInput');
const questionError = document.getElementById('questionError');
const btnBackToPassword = document.getElementById('btnBackToPassword');
const autoResetSection = document.getElementById('autoResetSection');
const countdownTimer = document.getElementById('countdownTimer');

const resetPasswordForm = document.getElementById('resetPasswordForm');
const newPasswordInput = document.getElementById('newPasswordInput');
const confirmPasswordInput = document.getElementById('confirmPasswordInput');
const resetError = document.getElementById('resetError');

// Initialize Status
async function init() {
  statusData = await Messages.send({ type: 'CHECK_STATUS' });

  // Update subtitle based on lock reason + stashed tabs count
  if (statusData.lockReason) {
    const reasons = {
      manual: 'Browser locked manually',
      startup: 'Auto-locked on browser startup',
      idle: 'Auto-locked after inactivity',
      os_lock: 'Auto-locked when device slept or locked',
      context_menu: 'Locked via right-click menu',
      shortcut: 'Locked via keyboard shortcut'
    };
    const baseText = reasons[statusData.lockReason] || 'Enter your password to continue';
    const tabNote =
      statusData.savedTabsCount > 0
        ? ` · ${statusData.savedTabsCount} ${statusData.savedTabsCount === 1 ? 'tab' : 'tabs'} safely stashed`
        : '';
    lockSubtitle.textContent = `${baseText}${tabNote}`;
  }

  const customNoteEl = document.getElementById('customNote');
  if (customNoteEl && statusData.settings?.customMessage) {
    customNoteEl.textContent = statusData.settings.customMessage;
    customNoteEl.style.display = 'inline-block';
  }

  // Show active lockout cooldown or failed attempts
  if (statusData.lockoutUntil && Date.now() < statusData.lockoutUntil) {
    const sec = Math.ceil((statusData.lockoutUntil - Date.now()) / 1000);
    showError(errorMessage, `Too many failed attempts. Try again in ${sec}s.`);
  } else if (statusData.failedAttempts > 0) {
    showError(errorMessage, `Wrong password (${statusData.failedAttempts} failed attempts)`);
  }

  // Setup Password Show/Hide
  togglePasswordBtn.addEventListener('click', () => {
    const isPassword = passwordInput.type === 'password';
    passwordInput.type = isPassword ? 'text' : 'password';
    eyeIcon.innerHTML = isPassword
      ? `<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24" stroke-linecap="round" stroke-linejoin="round"/><line x1="1" y1="1" x2="23" y2="23" stroke-linecap="round" stroke-linejoin="round"/>`
      : `<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" /><circle cx="12" cy="12" r="3" />`;
  });

  // Handle Unlock Submit
  unlockForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const password = passwordInput.value;
    if (!password) return;

    unlockBtn.disabled = true;
    unlockBtn.querySelector('span').textContent = 'Verifying...';

    const res = await Messages.send({ type: 'VERIFY_PASSWORD', password });

    if (res.success) {
      unlockBtn.querySelector('span').textContent = 'Unlocked!';
      document.getElementById('iconBubble').style.borderColor = '#34d399';
      document.getElementById('shackle').setAttribute('d', 'M7 11V5a5 5 0 0 1 10 0v2');
      // Background worker will restore windows and close this popup window
    } else {
      unlockBtn.disabled = false;
      unlockBtn.querySelector('span').textContent = 'Unlock Browser';
      triggerShake();
      if (res.lockedOut && res.remainingSec) {
        showError(errorMessage, `Too many failed attempts. Try again in ${res.remainingSec}s.`);
      } else {
        const count = res.failedAttempts || 1;
        showError(errorMessage, `Incorrect password (${count} failed ${count === 1 ? 'attempt' : 'attempts'})`);
      }
      passwordInput.value = '';
      passwordInput.focus();
    }
  });

  // Google Authenticator Unlock
  const btnUseTotp = document.getElementById('btnUseTotp');
  const totpUnlockForm = document.getElementById('totpUnlockForm');
  const totpCodeInput = document.getElementById('totpCodeInput');
  const totpUnlockError = document.getElementById('totpUnlockError');
  const btnTotpBack = document.getElementById('btnTotpBack');

  if (statusData.hasTotp && btnUseTotp) {
    btnUseTotp.style.display = 'inline-block';
    btnUseTotp.addEventListener('click', () => {
      switchView(viewTotp);
      totpCodeInput.focus();
    });
  }
  if (btnTotpBack) {
    btnTotpBack.addEventListener('click', () => {
      switchView(viewPassword);
      passwordInput.focus();
    });
  }
  if (totpUnlockForm) {
    totpUnlockForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      totpUnlockError.style.display = 'none';
      const res = await Messages.send({
        type: 'VERIFY_TOTP_UNLOCK',
        code: totpCodeInput.value.trim()
      });
      if (res.success) {
        document.getElementById('btnTotpUnlock').textContent = 'Unlocked!';
      } else {
        triggerShake();
        showError(
          totpUnlockError,
          res.lockedOut && res.remainingSec
            ? `Too many failed attempts. Try again in ${res.remainingSec}s.`
            : res.error || 'Invalid 6-digit code'
        );
        totpCodeInput.select();
      }
    });
  }

  // Offline Recovery Key Verification
  const recoveryKeyUnlockForm = document.getElementById('recoveryKeyUnlockForm');
  const recoveryKeyInput = document.getElementById('recoveryKeyInput');
  const recoveryKeyError = document.getElementById('recoveryKeyError');
  if (recoveryKeyUnlockForm) {
    recoveryKeyUnlockForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      recoveryKeyError.style.display = 'none';
      const res = await Messages.send({
        type: 'VERIFY_RECOVERY_KEY',
        recoveryKey: recoveryKeyInput.value.trim()
      });
      if (res.success) {
        if (countdownInterval) clearInterval(countdownInterval);
        switchView(viewResetPassword);
        newPasswordInput.focus();
      } else {
        triggerShake();
        showError(recoveryKeyError, res.error || 'Invalid recovery key');
        recoveryKeyInput.select();
      }
    });
  }

  // Switch to Forgot Password View
  btnForgotPassword.addEventListener('click', () => {
    switchView(viewSecurityQuestion);
    setupRecoveryView();
  });

  // Back to Password
  btnBackToPassword.addEventListener('click', () => {
    switchView(viewPassword);
    passwordInput.focus();
  });

  // Verify Security Question Answer
  questionForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const answer = answerInput.value.trim();
    if (!answer) return;

    const res = await Messages.send({ type: 'VERIFY_SECURITY_ANSWER', answer });
    if (res.success) {
      if (countdownInterval) clearInterval(countdownInterval);
      switchView(viewResetPassword);
      newPasswordInput.focus();
    } else {
      triggerShake();
      showError(questionError, 'Incorrect answer, please try again.');
      answerInput.select();
    }
  });

  // Handle Password Reset
  resetPasswordForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const newPass = newPasswordInput.value;
    const confirmPass = confirmPasswordInput.value;

    if (newPass.length < 4) {
      showError(resetError, 'Password must be at least 4 characters');
      return;
    }

    if (newPass !== confirmPass) {
      showError(resetError, 'Passwords do not match');
      return;
    }

    const res = await Messages.send({
      type: 'RESET_PASSWORD_AFTER_VERIFICATION',
      newPassword: newPass
    });

    if (res.success) {
      document.getElementById('btnSaveNewPassword').textContent = 'Unlocked!';
      // Background worker restores windows and closes popup
    } else {
      showError(resetError, res.error || 'Failed to reset password');
    }
  });
}

function switchView(targetPanel) {
  [viewPassword, viewTotp, viewSecurityQuestion, viewResetPassword]
    .filter(Boolean)
    .forEach(p => p.classList.remove('active'));
  targetPanel.classList.add('active');
}

function setupRecoveryView() {
  if (statusData.hasSecurityQuestion && statusData.securityQuestion) {
    displayQuestionText.textContent = statusData.securityQuestion;
    questionForm.style.display = 'block';
  } else {
    displayQuestionText.textContent = 'No security question was configured.';
    questionForm.style.display = 'none';
  }

  const rkSection = document.getElementById('recoveryKeySection');
  if (rkSection) {
    rkSection.style.display = statusData.hasRecoveryKey ? 'block' : 'none';
  }

  // Setup auto-reset countdown if configured
  const resetDays = statusData.settings?.autoResetDays || 0;
  if (resetDays > 0 && statusData.lockedAt) {
    autoResetSection.style.display = 'block';
    const targetTime = statusData.lockedAt + (resetDays * 86400 * 1000);

    const updateTimer = () => {
      const remaining = targetTime - Date.now();
      if (remaining <= 0) {
        countdownTimer.textContent = 'Expired - Resetting...';
        clearInterval(countdownInterval);
        // Trigger auto reset
        Messages.send({
          type: 'RESET_PASSWORD_AFTER_VERIFICATION',
          newPassword: ''
        });
      } else {
        countdownTimer.textContent = formatTimeRemaining(remaining);
      }
    };

    updateTimer();
    countdownInterval = setInterval(updateTimer, 1000);
  } else {
    autoResetSection.style.display = 'none';
  }
}

function triggerShake() {
  lockCard.classList.remove('shake');
  void lockCard.offsetWidth; // trigger reflow
  lockCard.classList.add('shake');
}

function showError(element, text) {
  element.textContent = text;
  element.style.display = 'block';
}

document.addEventListener('DOMContentLoaded', init);
