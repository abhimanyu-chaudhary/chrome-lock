/**
 * Chrome Lock Service Worker (Manifest V3)
 * Handles background lifecycle and local secure messaging.
 * 100% Offline, zero external network traffic.
 */

import { LockManager } from './lock-manager.js';
import { hashWithSalt, verifyHash, generateSaltHex, normalizeAnswer } from './crypto-service.js';
import {
  buildOtpAuthUri,
  generateBase32Secret,
  generateRecoveryKey,
  verifyTotpCode
} from './totp-service.js';

const lockManager = new LockManager();
lockManager.init();

async function recordFailedAttempt(method) {
  const data = await chrome.storage.local.get(['failedAttempts', 'failedAttemptsLog']);
  const attempts = (data.failedAttempts || 0) + 1;
  let lockoutUntil = 0;
  if (attempts >= 5) {
    const cooldownMs = Math.min(300000, 30000 * Math.pow(2, attempts - 5));
    lockoutUntil = Date.now() + cooldownMs;
  }
  const prevLog = Array.isArray(data.failedAttemptsLog) ? data.failedAttemptsLog : [];
  const nextLog = [{ at: Date.now(), method }, ...prevLog].slice(0, 10);
  await chrome.storage.local.set({
    failedAttempts: attempts,
    lockoutUntil,
    failedAttemptsLog: nextLog
  });
  return {
    attempts,
    lockoutUntil,
    remainingSec: lockoutUntil ? Math.ceil((lockoutUntil - Date.now()) / 1000) : 0
  };
}

// Listen for messages from popup and lock pages
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const handler = async () => {
    switch (message.type) {
      case 'CHECK_STATUS': {
        const data = await chrome.storage.local.get([
          'hasPassword',
          'lockState',
          'settings',
          'securityQuestion',
          'failedAttempts',
          'lockoutUntil',
          'totpEnabled',
          'recoveryKeyHash',
          'failedAttemptsLog'
        ]);
        const snapshot = data.lockState?.snapshot || [];
        const savedTabsCount = snapshot.reduce((sum, w) => sum + (w.tabs?.length || 0), 0);
        return {
          hasPassword: !!data.hasPassword,
          isLocked: !!data.lockState?.isLocked,
          lockReason: data.lockState?.reason || null,
          lockedAt: data.lockState?.lockedAt || null,
          savedTabsCount,
          savedWindowsCount: snapshot.length,
          settings: data.settings || { autoLockStartup: false, idleMinutes: 0, autoResetDays: 0 },
          hasSecurityQuestion: !!data.securityQuestion,
          securityQuestion: data.securityQuestion || null,
          hasTotp: !!data.totpEnabled,
          hasRecoveryKey: !!data.recoveryKeyHash,
          failedAttempts: data.failedAttempts || 0,
          lockoutUntil: data.lockoutUntil || 0,
          failedAttemptsLog: Array.isArray(data.failedAttemptsLog) ? data.failedAttemptsLog : []
        };
      }

      case 'SET_INITIAL_PASSWORD': {
        const { password, securityQuestion, securityAnswer } = message;
        if (!password || password.length < 4) {
          return { error: 'Password must be at least 4 characters long' };
        }

        const passwordSalt = generateSaltHex();
        const passwordHash = await hashWithSalt(password, passwordSalt);

        const toSave = {
          hasPassword: true,
          passwordHash,
          passwordSalt,
          failedAttempts: 0
        };

        if (securityQuestion && securityAnswer) {
          const answerSalt = generateSaltHex();
          const normalized = normalizeAnswer(securityAnswer);
          const answerHash = await hashWithSalt(normalized, answerSalt);
          toSave.securityQuestion = securityQuestion;
          toSave.securityAnswerHash = answerHash;
          toSave.securityAnswerSalt = answerSalt;
        }

        await chrome.storage.local.set(toSave);
        return { success: true };
      }

      case 'CHANGE_PASSWORD': {
        const { currentPassword, newPassword } = message;
        const data = await chrome.storage.local.get(['passwordHash', 'passwordSalt']);
        const isValid = await verifyHash(currentPassword, data.passwordHash, data.passwordSalt);
        if (!isValid) {
          return { error: 'Current password is incorrect' };
        }

        if (!newPassword || newPassword.length < 4) {
          return { error: 'New password must be at least 4 characters long' };
        }

        const newSalt = generateSaltHex();
        const newHash = await hashWithSalt(newPassword, newSalt);
        await chrome.storage.local.set({
          passwordHash: newHash,
          passwordSalt: newSalt
        });
        return { success: true };
      }

      case 'SET_SECURITY_QUESTION': {
        const { currentPassword, securityQuestion, securityAnswer } = message;
        const data = await chrome.storage.local.get(['passwordHash', 'passwordSalt']);
        const isValid = await verifyHash(currentPassword, data.passwordHash, data.passwordSalt);
        if (!isValid) {
          return { error: 'Password is incorrect' };
        }

        const answerSalt = generateSaltHex();
        const normalized = normalizeAnswer(securityAnswer);
        const answerHash = await hashWithSalt(normalized, answerSalt);

        await chrome.storage.local.set({
          securityQuestion,
          securityAnswerHash: answerHash,
          securityAnswerSalt: answerSalt
        });
        return { success: true };
      }

      case 'LOCK_NOW': {
        await lockManager.lockBrowser('manual');
        return { success: true };
      }

      case 'VERIFY_PASSWORD': {
        const { password } = message;
        const data = await chrome.storage.local.get([
          'passwordHash',
          'passwordSalt',
          'failedAttempts',
          'lockoutUntil'
        ]);

        if (data.lockoutUntil && Date.now() < data.lockoutUntil) {
          const remainingSec = Math.ceil((data.lockoutUntil - Date.now()) / 1000);
          return {
            success: false,
            lockedOut: true,
            remainingSec,
            failedAttempts: data.failedAttempts || 0
          };
        }

        const isValid = await verifyHash(password, data.passwordHash, data.passwordSalt);
        if (isValid) {
          await chrome.storage.local.set({ failedAttempts: 0, lockoutUntil: 0 });
          await lockManager.unlockBrowser();
          return { success: true };
        } else {
          const rec = await recordFailedAttempt('Password');
          return {
            success: false,
            failedAttempts: rec.attempts,
            lockedOut: rec.lockoutUntil > 0,
            remainingSec: rec.remainingSec
          };
        }
      }

      case 'VERIFY_SECURITY_ANSWER': {
        const { answer } = message;
        const data = await chrome.storage.local.get(['securityAnswerHash', 'securityAnswerSalt']);
        if (!data.securityAnswerHash || !data.securityAnswerSalt) {
          return { error: 'No security question configured' };
        }

        const normalized = normalizeAnswer(answer);
        const isValid = await verifyHash(normalized, data.securityAnswerHash, data.securityAnswerSalt);
        if (isValid) {
          await chrome.storage.local.set({ recoveryVerifiedAt: Date.now() });
        } else {
          await recordFailedAttempt('Security Question');
        }
        return { success: isValid };
      }

      case 'SETUP_TOTP_INIT': {
        const { currentPassword } = message;
        const data = await chrome.storage.local.get(['passwordHash', 'passwordSalt']);
        const isValid = await verifyHash(currentPassword, data.passwordHash, data.passwordSalt);
        if (!isValid) {
          return { error: 'Current password is incorrect' };
        }

        const pendingSecret = generateBase32Secret();
        await chrome.storage.local.set({ pendingTotpSecret: pendingSecret });
        return {
          success: true,
          secret: pendingSecret,
          otpauthUri: buildOtpAuthUri(pendingSecret)
        };
      }

      case 'VERIFY_AND_ENABLE_TOTP': {
        const { code } = message;
        const data = await chrome.storage.local.get(['pendingTotpSecret']);
        if (!data.pendingTotpSecret) {
          return { error: 'No pending authenticator setup found' };
        }
        const ok = await verifyTotpCode(data.pendingTotpSecret, code);
        if (!ok) {
          return { error: 'Invalid 6-digit code. Check your device clock and try again.' };
        }
        await chrome.storage.local.set({
          totpEnabled: true,
          totpSecret: data.pendingTotpSecret,
          pendingTotpSecret: null
        });
        return { success: true };
      }

      case 'DISABLE_TOTP': {
        const { currentPassword } = message;
        const data = await chrome.storage.local.get(['passwordHash', 'passwordSalt']);
        const isValid = await verifyHash(currentPassword, data.passwordHash, data.passwordSalt);
        if (!isValid) {
          return { error: 'Current password is incorrect' };
        }
        await chrome.storage.local.set({
          totpEnabled: false,
          totpSecret: null,
          pendingTotpSecret: null
        });
        return { success: true };
      }

      case 'VERIFY_TOTP_UNLOCK': {
        const { code } = message;
        const data = await chrome.storage.local.get([
          'totpEnabled',
          'totpSecret',
          'lockoutUntil'
        ]);
        if (data.lockoutUntil && Date.now() < data.lockoutUntil) {
          const remainingSec = Math.ceil((data.lockoutUntil - Date.now()) / 1000);
          return { success: false, lockedOut: true, remainingSec };
        }
        if (!data.totpEnabled || !data.totpSecret) {
          return { error: 'Google Authenticator is not linked' };
        }
        const ok = await verifyTotpCode(data.totpSecret, code);
        if (ok) {
          await chrome.storage.local.set({ failedAttempts: 0, lockoutUntil: 0 });
          await lockManager.unlockBrowser();
          return { success: true };
        } else {
          const rec = await recordFailedAttempt('Google Authenticator');
          return {
            success: false,
            failedAttempts: rec.attempts,
            lockedOut: rec.lockoutUntil > 0,
            remainingSec: rec.remainingSec
          };
        }
      }

      case 'GENERATE_RECOVERY_KEY': {
        const { currentPassword } = message;
        const data = await chrome.storage.local.get(['passwordHash', 'passwordSalt']);
        const isValid = await verifyHash(currentPassword, data.passwordHash, data.passwordSalt);
        if (!isValid) {
          return { error: 'Current password is incorrect' };
        }
        const recoveryKey = generateRecoveryKey();
        const salt = generateSaltHex();
        const hash = await hashWithSalt(recoveryKey.replace(/-/g, ''), salt);
        await chrome.storage.local.set({
          recoveryKeyHash: hash,
          recoveryKeySalt: salt
        });
        return { success: true, recoveryKey };
      }

      case 'VERIFY_RECOVERY_KEY': {
        const { recoveryKey } = message;
        const data = await chrome.storage.local.get(['recoveryKeyHash', 'recoveryKeySalt']);
        if (!data.recoveryKeyHash || !data.recoveryKeySalt) {
          return { error: 'No recovery key configured' };
        }
        const cleaned = String(recoveryKey || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
        const isValid = await verifyHash(cleaned, data.recoveryKeyHash, data.recoveryKeySalt);
        if (isValid) {
          await chrome.storage.local.set({ recoveryVerifiedAt: Date.now() });
          return { success: true };
        } else {
          await recordFailedAttempt('Recovery Key');
          return { success: false };
        }
      }

      case 'CLEAR_ATTEMPT_LOG': {
        await chrome.storage.local.set({ failedAttemptsLog: [] });
        return { success: true };
      }

      case 'RESET_PASSWORD_AFTER_VERIFICATION': {
        const { newPassword } = message;
        const data = await chrome.storage.local.get(['recoveryVerifiedAt', 'lockState', 'settings']);
        const verifiedRecently =
          data.recoveryVerifiedAt && Date.now() - data.recoveryVerifiedAt < 5 * 60 * 1000;

        const resetDays = data.settings?.autoResetDays || 0;
        const autoResetExpired =
          resetDays > 0 &&
          data.lockState?.lockedAt &&
          Date.now() >= data.lockState.lockedAt + resetDays * 86400 * 1000;

        if (!verifiedRecently && !autoResetExpired) {
          return { error: 'Security verification required before resetting password' };
        }

        // If auto-reset expired without a new password, clear lock & password cleanly for fresh setup
        if (autoResetExpired && !newPassword) {
          await chrome.storage.local.set({
            hasPassword: false,
            passwordHash: null,
            passwordSalt: null,
            failedAttempts: 0,
            lockoutUntil: 0,
            recoveryVerifiedAt: 0
          });
          await lockManager.unlockBrowser();
          return { success: true, resetToSetup: true };
        }

        if (!newPassword || newPassword.length < 4) {
          return { error: 'New password must be at least 4 characters' };
        }

        const newSalt = generateSaltHex();
        const newHash = await hashWithSalt(newPassword, newSalt);

        await chrome.storage.local.set({
          passwordHash: newHash,
          passwordSalt: newSalt,
          failedAttempts: 0,
          lockoutUntil: 0,
          recoveryVerifiedAt: 0
        });

        await lockManager.unlockBrowser();
        return { success: true };
      }

      case 'UPDATE_SETTINGS': {
        const { settings } = message;
        const current = (await chrome.storage.local.get(['settings'])).settings || {};
        const updated = { ...current, ...settings };
        await chrome.storage.local.set({ settings: updated });

        // Update idle detection intervals if changed
        if (updated.idleMinutes > 0) {
          chrome.idle.setDetectionInterval(updated.idleMinutes * 60);
        }

        return { success: true, settings: updated };
      }

      default:
        return { error: 'Unknown message type' };
    }
  };

  handler()
    .then(sendResponse)
    .catch((err) => {
      console.error('[ServiceWorker] Error handling message:', err);
      sendResponse({ error: err.message });
    });

  return true; // Keep sendResponse open for async handler
});
