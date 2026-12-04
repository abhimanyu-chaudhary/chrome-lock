/**
 * Chrome Lock — Popup Controller
 * Manages extension status, settings, and local security configurations.
 */

import { Messages } from '../shared/utils.js';
import QRCode from '../shared/qrcode.js';

// DOM Elements
const statusBadge = document.getElementById('statusBadge');
const sectionSetup = document.getElementById('sectionSetup');
const sectionDashboard = document.getElementById('sectionDashboard');

// Setup form
const setupForm = document.getElementById('setupForm');
const setupPass = document.getElementById('setupPass');
const setupPassConfirm = document.getElementById('setupPassConfirm');
const setupQuestion = document.getElementById('setupQuestion');
const setupAnswer = document.getElementById('setupAnswer');
const setupError = document.getElementById('setupError');

// Dashboard controls
const btnLockNow = document.getElementById('btnLockNow');
const shortcutHint = document.getElementById('shortcutHint');
const toggleStartup = document.getElementById('toggleStartup');
const toggleOsLock = document.getElementById('toggleOsLock');
const toggleFullscreen = document.getElementById('toggleFullscreen');
const selectIdle = document.getElementById('selectIdle');
const selectAutoReset = document.getElementById('selectAutoReset');
const inputCustomMessage = document.getElementById('inputCustomMessage');
const inputWhitelist = document.getElementById('inputWhitelist');

// Modals
const modalChangePass = document.getElementById('modalChangePass');
const modalSecurityQ = document.getElementById('modalSecurityQ');
const btnOpenChangePass = document.getElementById('btnOpenChangePass');
const btnOpenSecurityQ = document.getElementById('btnOpenSecurityQ');
const modalTotp = document.getElementById('modalTotp');
const modalRecoveryKey = document.getElementById('modalRecoveryKey');
const btnOpenTotp = document.getElementById('btnOpenTotp');
const btnOpenRecoveryKey = document.getElementById('btnOpenRecoveryKey');
const attemptLogSection = document.getElementById('attemptLogSection');
const attemptLogList = document.getElementById('attemptLogList');
const btnClearLog = document.getElementById('btnClearLog');

// Modal forms
const changePassForm = document.getElementById('changePassForm');
const currPass = document.getElementById('currPass');
const newPass = document.getElementById('newPass');
const confirmNewPass = document.getElementById('confirmNewPass');
const changePassError = document.getElementById('changePassError');

const securityQForm = document.getElementById('securityQForm');
const qAuthPass = document.getElementById('qAuthPass');
const qSelect = document.getElementById('qSelect');
const qAnswer = document.getElementById('qAnswer');
const securityQError = document.getElementById('securityQError');

const toast = document.getElementById('toast');

async function init() {
  // Detect OS for shortcut display
  const isMac = navigator.platform.toUpperCase().indexOf('MAC') >= 0;
  if (shortcutHint) {
    shortcutHint.textContent = isMac ? '⌘ + Shift + L' : 'Alt + Shift + L';
  }

  // Load status
  await refreshStatus();

  // Setup form submission
  setupForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const p1 = setupPass.value;
    const p2 = setupPassConfirm.value;

    if (p1.length < 4) {
      showError(setupError, 'Password must be at least 4 characters');
      return;
    }

    if (p1 !== p2) {
      showError(setupError, 'Passwords do not match');
      return;
    }

    const res = await Messages.send({
      type: 'SET_INITIAL_PASSWORD',
      password: p1,
      securityQuestion: setupQuestion.value,
      securityAnswer: setupAnswer.value
    });

    if (res.success) {
      showToast('Master password created!');
      await refreshStatus();
    } else {
      showError(setupError, res.error || 'Failed to set password');
    }
  });

  // Lock Now button
  btnLockNow.addEventListener('click', async () => {
    await Messages.send({ type: 'LOCK_NOW' });
    window.close(); // Close popup so user sees the lock window
  });

  // Settings change listeners
  toggleStartup.addEventListener('change', async () => {
    await Messages.send({
      type: 'UPDATE_SETTINGS',
      settings: { autoLockStartup: toggleStartup.checked }
    });
    showToast('Auto-lock on startup updated');
  });

  selectIdle.addEventListener('change', async () => {
    await Messages.send({
      type: 'UPDATE_SETTINGS',
      settings: { idleMinutes: parseInt(selectIdle.value, 10) }
    });
    showToast('Idle auto-lock updated');
  });

  selectAutoReset.addEventListener('change', async () => {
    await Messages.send({
      type: 'UPDATE_SETTINGS',
      settings: { autoResetDays: parseInt(selectAutoReset.value, 10) }
    });
    showToast('Auto-reset timer updated');
  });

  if (toggleOsLock) {
    toggleOsLock.addEventListener('change', async () => {
      await Messages.send({
        type: 'UPDATE_SETTINGS',
        settings: { lockOnOsLock: toggleOsLock.checked }
      });
      showToast('OS screen-lock setting updated');
    });
  }

  if (toggleFullscreen) {
    toggleFullscreen.addEventListener('change', async () => {
      await Messages.send({
        type: 'UPDATE_SETTINGS',
        settings: { fullscreenLock: toggleFullscreen.checked }
      });
      showToast('Full-screen lock mode updated');
    });
  }

  let noteTimer = null;
  if (inputCustomMessage) {
    inputCustomMessage.addEventListener('input', () => {
      clearTimeout(noteTimer);
      noteTimer = setTimeout(async () => {
        await Messages.send({
          type: 'UPDATE_SETTINGS',
          settings: { customMessage: inputCustomMessage.value.trim() }
        });
        showToast('Custom lock note saved');
      }, 500);
    });
  }

  let wlTimer = null;
  if (inputWhitelist) {
    inputWhitelist.addEventListener('input', () => {
      clearTimeout(wlTimer);
      wlTimer = setTimeout(async () => {
        await Messages.send({
          type: 'UPDATE_SETTINGS',
          settings: { whitelistDomains: inputWhitelist.value.trim() }
        });
        showToast('Safe domains updated');
      }, 500);
    });
  }

  // Modal handlers
  btnOpenChangePass.addEventListener('click', () => {
    changePassError.style.display = 'none';
    changePassForm.reset();
    modalChangePass.style.display = 'flex';
    currPass.focus();
  });

  btnOpenSecurityQ.addEventListener('click', () => {
    securityQError.style.display = 'none';
    securityQForm.reset();
    modalSecurityQ.style.display = 'flex';
    qAuthPass.focus();
  });

  if (btnOpenTotp) {
    btnOpenTotp.addEventListener('click', async () => {
      const totpError = document.getElementById('totpError');
      const totpLinkedBox = document.getElementById('totpLinkedBox');
      const totpSetupBox = document.getElementById('totpSetupBox');
      const totpQrStep = document.getElementById('totpQrStep');
      totpError.style.display = 'none';
      totpQrStep.style.display = 'none';
      const st = await Messages.send({ type: 'CHECK_STATUS' });
      totpLinkedBox.style.display = st.hasTotp ? 'block' : 'none';
      totpSetupBox.style.display = st.hasTotp ? 'none' : 'block';
      modalTotp.style.display = 'flex';
    });
  }

  if (btnOpenRecoveryKey) {
    btnOpenRecoveryKey.addEventListener('click', () => {
      document.getElementById('rkError').style.display = 'none';
      document.getElementById('rkResultBox').style.display = 'none';
      document.getElementById('recoveryKeyForm').reset();
      modalRecoveryKey.style.display = 'flex';
    });
  }

  if (btnClearLog) {
    btnClearLog.addEventListener('click', async () => {
      await Messages.send({ type: 'CLEAR_ATTEMPT_LOG' });
      attemptLogSection.style.display = 'none';
      showToast('Attempt log cleared');
    });
  }

  // TOTP Setup & Verification
  const totpInitForm = document.getElementById('totpInitForm');
  const totpVerifyForm = document.getElementById('totpVerifyForm');
  const totpDisableForm = document.getElementById('totpDisableForm');
  const totpError = document.getElementById('totpError');

  if (totpInitForm) {
    totpInitForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      totpError.style.display = 'none';
      const res = await Messages.send({
        type: 'SETUP_TOTP_INIT',
        currentPassword: document.getElementById('totpAuthPass').value
      });
      if (res.success) {
        document.getElementById('totpManualSecret').textContent = res.secret;
        const dataUrl = await QRCode.toDataURL(res.otpauthUri, { width: 176, margin: 1 });
        document.getElementById('totpQrImg').src = dataUrl;
        document.getElementById('totpQrStep').style.display = 'block';
      } else {
        showError(totpError, res.error || 'Failed to start 2FA setup');
      }
    });
  }

  if (totpVerifyForm) {
    totpVerifyForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      totpError.style.display = 'none';
      const res = await Messages.send({
        type: 'VERIFY_AND_ENABLE_TOTP',
        code: document.getElementById('totpVerifyCode').value
      });
      if (res.success) {
        modalTotp.style.display = 'none';
        showToast('Google Authenticator linked!');
        await refreshStatus();
      } else {
        showError(totpError, res.error || 'Invalid code');
      }
    });
  }

  if (totpDisableForm) {
    totpDisableForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      totpError.style.display = 'none';
      const res = await Messages.send({
        type: 'DISABLE_TOTP',
        currentPassword: document.getElementById('totpDisablePass').value
      });
      if (res.success) {
        modalTotp.style.display = 'none';
        showToast('Google Authenticator unlinked');
        await refreshStatus();
      } else {
        showError(totpError, res.error || 'Failed to unlink');
      }
    });
  }

  // Offline Recovery Key Generation
  const recoveryKeyForm = document.getElementById('recoveryKeyForm');
  let latestRk = '';
  if (recoveryKeyForm) {
    recoveryKeyForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const rkError = document.getElementById('rkError');
      rkError.style.display = 'none';
      const res = await Messages.send({
        type: 'GENERATE_RECOVERY_KEY',
        currentPassword: document.getElementById('rkAuthPass').value
      });
      if (res.success) {
        latestRk = res.recoveryKey;
        document.getElementById('rkDisplay').textContent = latestRk;
        document.getElementById('rkResultBox').style.display = 'block';
      } else {
        showError(rkError, res.error || 'Failed to generate recovery key');
      }
    });

    document.getElementById('btnCopyRk')?.addEventListener('click', async () => {
      if (!latestRk) return;
      await navigator.clipboard.writeText(latestRk);
      showToast('Recovery key copied!');
    });

    document.getElementById('btnDownloadRk')?.addEventListener('click', () => {
      if (!latestRk) return;
      const blob = new Blob([`Chrome Lock Offline Recovery Key\n\nKey: ${latestRk}\n\nKeep this file safe. Anyone with this key can unlock your browser.\n`], { type: 'text/plain' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'chrome-lock-recovery-key.txt';
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  // Close modal buttons
  document.querySelectorAll('[data-close]').forEach(btn => {
    btn.addEventListener('click', () => {
      const modalId = btn.getAttribute('data-close');
      document.getElementById(modalId).style.display = 'none';
    });
  });

  // Change Password Form
  changePassForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (newPass.value.length < 4) {
      showError(changePassError, 'New password must be at least 4 characters');
      return;
    }
    if (newPass.value !== confirmNewPass.value) {
      showError(changePassError, 'New passwords do not match');
      return;
    }

    const res = await Messages.send({
      type: 'CHANGE_PASSWORD',
      currentPassword: currPass.value,
      newPassword: newPass.value
    });

    if (res.success) {
      modalChangePass.style.display = 'none';
      showToast('Password changed successfully!');
    } else {
      showError(changePassError, res.error || 'Failed to change password');
    }
  });

  // Security Question Form
  securityQForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!qAnswer.value.trim()) {
      showError(securityQError, 'Please enter a security answer');
      return;
    }
    const res = await Messages.send({
      type: 'SET_SECURITY_QUESTION',
      currentPassword: qAuthPass.value,
      securityQuestion: qSelect.value,
      securityAnswer: qAnswer.value
    });

    if (res.success) {
      modalSecurityQ.style.display = 'none';
      showToast('Security question saved!');
    } else {
      showError(securityQError, res.error || 'Failed to set question');
    }
  });
}

async function refreshStatus() {
  const status = await Messages.send({ type: 'CHECK_STATUS' });

  if (!status.hasPassword) {
    sectionSetup.style.display = 'block';
    sectionDashboard.style.display = 'none';
    statusBadge.className = 'badge badge-warning';
    statusBadge.querySelector('span:last-child').textContent = 'Setup Needed';
  } else {
    sectionSetup.style.display = 'none';
    sectionDashboard.style.display = 'block';
    statusBadge.className = 'badge badge-success';
    statusBadge.querySelector('span:last-child').textContent = 'Protected';

    // Populate current settings
    if (status.settings) {
      toggleStartup.checked = !!status.settings.autoLockStartup;
      if (toggleOsLock) toggleOsLock.checked = !!status.settings.lockOnOsLock;
      if (toggleFullscreen) toggleFullscreen.checked = !!status.settings.fullscreenLock;
      selectIdle.value = (status.settings.idleMinutes || 0).toString();
      selectAutoReset.value = (status.settings.autoResetDays || 0).toString();
      if (inputCustomMessage) inputCustomMessage.value = status.settings.customMessage || '';
      if (inputWhitelist) inputWhitelist.value = status.settings.whitelistDomains || '';
    }

    if (attemptLogSection && attemptLogList) {
      const log = status.failedAttemptsLog || [];
      if (log.length > 0) {
        attemptLogList.innerHTML = log.slice(0, 5).map(entry => {
          const dt = new Date(entry.at).toLocaleString();
          return `<li>• ${dt} — <strong>${entry.method}</strong></li>`;
        }).join('');
        attemptLogSection.style.display = 'block';
      } else {
        attemptLogSection.style.display = 'none';
      }
    }
  }
}

function showToast(text) {
  toast.textContent = text;
  toast.style.display = 'block';
  setTimeout(() => {
    toast.style.display = 'none';
  }, 2500);
}

function showError(element, text) {
  element.textContent = text;
  element.style.display = 'block';
}

document.addEventListener('DOMContentLoaded', init);
