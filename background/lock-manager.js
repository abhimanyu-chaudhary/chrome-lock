/**
 * Chrome Lock Core Engine (LockManager)
 * Extracted & Re-architected via REA (Reverse Engineer Anything)
 * 100% Local, zero telemetry, local isolation model.
 */

import { verifyHash, hashWithSalt, generateSaltHex, normalizeAnswer } from './crypto-service.js';

export class LockManager {
  constructor() {
    this.lockWindowId = null;
    this.isRestoring = false;
    this.isCreatingLock = false;
  }

  async init() {
    // Initialize default settings on install
    chrome.runtime.onInstalled.addListener(async (details) => {
      const data = await chrome.storage.local.get(['settings', 'hasPassword']);
      if (!data.settings) {
        await chrome.storage.local.set({
          settings: {
            autoLockStartup: false,
            idleMinutes: 0, // 0 = disabled
            autoResetDays: 0, // 0 = disabled
            lockOnOsLock: false,
            fullscreenLock: false,
            customMessage: '',
            whitelistDomains: ''
          }
        });
      }
    });

    // Restore idle interval and startup lock state
    chrome.storage.local.get(['settings', 'hasPassword', 'lockState']).then(async (data) => {
      if (data.settings?.idleMinutes > 0) {
        chrome.idle.setDetectionInterval(data.settings.idleMinutes * 60);
      }
      if (data.lockState?.lockWindowId) {
        this.lockWindowId = data.lockState.lockWindowId;
      }
      if (data.lockState?.isLocked) {
        await this.ensureLockWindow('startup');
      }
      this.registerContextMenu();
    });

    // Handle right-click context menu lock
    if (chrome.contextMenus) {
      chrome.contextMenus.onClicked.addListener(async (info) => {
        if (info.menuItemId === 'chrome-lock-now') {
          const data = await chrome.storage.local.get(['hasPassword']);
          if (data.hasPassword) {
            await this.lockBrowser('context_menu');
          }
        }
      });
    }

    // Handle browser startup auto-lock
    chrome.runtime.onStartup.addListener(async () => {
      const data = await chrome.storage.local.get(['settings', 'hasPassword', 'lockState']);
      if (data.settings?.idleMinutes > 0) {
        chrome.idle.setDetectionInterval(data.settings.idleMinutes * 60);
      }
      if (data.hasPassword && data.settings?.autoLockStartup) {
        await this.lockBrowser('startup');
      } else if (data.lockState?.isLocked) {
        // If it was already locked before closing, restore lock screen
        await this.ensureLockWindow('startup');
      }
    });

    // Handle Idle & OS Screen-Lock detection
    chrome.idle.onStateChanged.addListener(async (state) => {
      const data = await chrome.storage.local.get(['settings', 'hasPassword', 'lockState']);
      if (!data.hasPassword || data.lockState?.isLocked) return;

      if (state === 'locked' && data.settings?.lockOnOsLock) {
        await this.lockBrowser('os_lock');
      } else if (state === 'idle' && data.settings?.idleMinutes > 0) {
        await this.lockBrowser('idle');
      }
    });

    // Handle Keyboard Shortcuts
    chrome.commands.onCommand.addListener(async (command) => {
      if (command === 'lock_browser') {
        const data = await chrome.storage.local.get(['hasPassword']);
        if (data.hasPassword) {
          await this.lockBrowser('shortcut');
        }
      }
    });

    // Guard against newly created windows while locked
    chrome.windows.onCreated.addListener(async (win) => {
      await this.handleNewWindow(win);
    });

    // Guard against newly created tabs while locked
    chrome.tabs.onCreated.addListener(async (tab) => {
      await this.handleNewTab(tab);
    });

    // Clean up when lock window is closed manually by user
    chrome.windows.onRemoved.addListener(async (winId) => {
      const storedLockWinId = await this.getLockWindowId();
      if (winId === storedLockWinId) {
        this.lockWindowId = null;
        const data = await chrome.storage.local.get(['lockState']);
        // If still locked and user closed the window, spawn it back!
        if (data.lockState?.isLocked && !this.isRestoring) {
          setTimeout(() => {
            this.ensureLockWindow('reopen');
          }, 400);
        }
      }
    });
  }

  async getLockWindowId() {
    if (this.lockWindowId) return this.lockWindowId;
    const data = await chrome.storage.local.get(['lockState']);
    if (data.lockState?.lockWindowId) {
      this.lockWindowId = data.lockState.lockWindowId;
      return this.lockWindowId;
    }
    const tabs = await chrome.tabs.query({ url: chrome.runtime.getURL('pages/lock/lock.html') });
    if (tabs.length > 0 && tabs[0].windowId) {
      this.lockWindowId = tabs[0].windowId;
      return this.lockWindowId;
    }
    return null;
  }

  isWhitelistedUrl(url, whitelistCsv) {
    if (!url || !whitelistCsv) return false;
    const domains = String(whitelistCsv)
      .split(',')
      .map(d => d.trim().toLowerCase())
      .filter(Boolean);
    if (domains.length === 0) return false;
    try {
      const host = new URL(url).hostname.toLowerCase();
      return domains.some(d => host === d || host.endsWith('.' + d));
    } catch {
      return false;
    }
  }

  /**
   * Captures the snapshot of all current normal windows and tabs.
   */
  async captureCurrentState() {
    try {
      const { settings } = await chrome.storage.local.get(['settings']);
      const whitelist = settings?.whitelistDomains || '';
      const windows = await chrome.windows.getAll({ populate: true, windowTypes: ['normal'] });
      const snapshot = [];

      for (const win of windows) {
        if (win.id === this.lockWindowId) continue;

        const validTabs = (win.tabs || [])
          .filter(t => {
            if (!t.url) return false;
            if (t.url.startsWith('chrome-extension://') || t.url.startsWith('chrome://')) {
              return false;
            }
            // Whitelisted tabs stay open, so don't duplicate them in snapshot
            if (this.isWhitelistedUrl(t.url, whitelist)) return false;
            return true;
          })
          .map(t => ({
            url: t.url,
            pinned: t.pinned || false,
            active: t.active || false
          }));

        if (validTabs.length > 0) {
          snapshot.push({
            left: win.left,
            top: win.top,
            width: win.width,
            height: win.height,
            state: win.state,
            tabs: validTabs
          });
        }
      }

      return snapshot;
    } catch (err) {
      console.error('[LockManager] captureCurrentState failed:', err);
      return [];
    }
  }

  /**
   * Locks the browser, stashes open windows, and opens dedicated lock window.
   */
  async lockBrowser(reason = 'manual') {
    if (this.isCreatingLock || this.isRestoring) return;
    this.isCreatingLock = true;

    try {
      // 1. Check if already locked
      const exists = await this.isLockWindowExists();
      if (exists) {
        await chrome.windows.update(this.lockWindowId, { focused: true });
        this.isCreatingLock = false;
        return;
      }

      // 2. Capture and persist state
      const snapshot = await this.captureCurrentState();
      await chrome.storage.local.set({
        lockState: {
          isLocked: true,
          lockedAt: Date.now(),
          reason,
          snapshot
        }
      });

      // 3. Create lock popup window
      await this.createLockWindow(true);
      await chrome.action.setBadgeText({ text: 'LOCK' }).catch(() => {});
      await chrome.action.setBadgeBackgroundColor({ color: '#EF4444' }).catch(() => {});

      // 4. Close user windows to isolate browser
      await this.closeNonLockWindows();
    } catch (err) {
      console.error('[LockManager] lockBrowser failed:', err);
    } finally {
      this.isCreatingLock = false;
    }
  }

  registerContextMenu() {
    if (!chrome.contextMenus) return;
    try {
      chrome.contextMenus.removeAll(() => {
        chrome.contextMenus.create({
          id: 'chrome-lock-now',
          title: 'Lock Browser Now',
          contexts: ['all']
        }, () => { void chrome.runtime.lastError; });
      });
    } catch {}
  }

  /**
   * Spawns centered or maximized lock window
   */
  async createLockWindow(focused = true) {
    const { settings } = await chrome.storage.local.get(['settings']);
    const useFullscreen = !!settings?.fullscreenLock;

    let createOpts;
    if (useFullscreen) {
      createOpts = {
        url: chrome.runtime.getURL('pages/lock/lock.html'),
        type: 'popup',
        state: 'maximized',
        focused
      };
    } else {
      const width = 480;
      const height = 700;
      let left = 100;
      let top = 100;

      try {
        const currentWin = await chrome.windows.getCurrent();
        if (currentWin && currentWin.width && currentWin.height) {
          left = Math.max(0, Math.round((currentWin.left || 0) + (currentWin.width - width) / 2));
          top = Math.max(0, Math.round((currentWin.top || 0) + (currentWin.height - height) / 2));
        }
      } catch (e) {}

      createOpts = {
        url: chrome.runtime.getURL('pages/lock/lock.html'),
        type: 'popup',
        width,
        height,
        left,
        top,
        focused
      };
    }

    const lockWin = await chrome.windows.create(createOpts);

    this.lockWindowId = lockWin.id;
    const { lockState } = await chrome.storage.local.get(['lockState']);
    if (lockState) {
      await chrome.storage.local.set({
        lockState: { ...lockState, lockWindowId: lockWin.id }
      });
    }
    return lockWin;
  }

  async ensureLockWindow(reason = 'startup') {
    const exists = await this.isLockWindowExists();
    if (!exists) {
      await this.createLockWindow(true);
      await this.closeNonLockWindows();
    }
  }

  async isLockWindowExists() {
    const winId = await this.getLockWindowId();
    if (!winId) return false;
    try {
      await chrome.windows.get(winId);
      return true;
    } catch (err) {
      this.lockWindowId = null;
      return false;
    }
  }

  /**
   * Closes non-whitelisted tabs and windows other than the lock window
   */
  async closeNonLockWindows() {
    try {
      const lockWinId = await this.getLockWindowId();
      const { settings } = await chrome.storage.local.get(['settings']);
      const whitelist = settings?.whitelistDomains || '';
      const windows = await chrome.windows.getAll({ populate: true });
      for (const win of windows) {
        if (win.id === lockWinId) continue;
        const tabs = win.tabs || [];
        const safeTabs = tabs.filter(t => this.isWhitelistedUrl(t.url, whitelist));

        if (safeTabs.length > 0 && safeTabs.length < tabs.length) {
          for (const t of tabs) {
            if (!this.isWhitelistedUrl(t.url, whitelist)) {
              try { await chrome.tabs.remove(t.id); } catch (e) {}
            }
          }
        } else if (safeTabs.length === 0) {
          try {
            await chrome.windows.remove(win.id);
          } catch (e) {}
        }
      }
    } catch (err) {
      console.error('[LockManager] closeNonLockWindows error:', err);
    }
  }

  /**
   * Intercept new windows opened while locked
   */
  async handleNewWindow(win) {
    if (this.isRestoring || this.isCreatingLock) return;

    const data = await chrome.storage.local.get(['lockState', 'settings']);
    if (!data.lockState?.isLocked) return;

    if (tab.url && this.isWhitelistedUrl(tab.url, data.settings?.whitelistDomains)) {
      return;
    }

    try {
      const tabs = await chrome.tabs.query({ windowId: win.id });
      const isLockWin = tabs.some(t => t.url && t.url.includes('pages/lock/lock.html'));

      if (isLockWin) {
        this.lockWindowId = win.id;
        return;
      }

      // Unauthorized window opened while locked -> kill it and refocus lock window
      try {
        await chrome.windows.remove(win.id);
      } catch (e) {}

      if (this.lockWindowId) {
        try {
          await chrome.windows.update(this.lockWindowId, { focused: true });
        } catch (e) {
          await this.createLockWindow(true);
        }
      } else {
        await this.createLockWindow(true);
      }
    } catch (err) {
      console.error('[LockManager] handleNewWindow error:', err);
    }
  }

  /**
   * Intercept new tabs opened while locked
   */
  async handleNewTab(tab) {
    if (this.isRestoring || this.isCreatingLock) return;

    const data = await chrome.storage.local.get(['lockState', 'settings']);
    if (!data.lockState?.isLocked) return;

    if (tab.url && this.isWhitelistedUrl(tab.url, data.settings?.whitelistDomains)) {
      return;
    }

    if (tab.url && tab.url.includes('pages/lock/lock.html')) {
      this.lockWindowId = tab.windowId;
      return;
    }

    if (tab.windowId === this.lockWindowId) return;

    // Remove tab created in normal window
    try {
      await chrome.tabs.remove(tab.id);
    } catch (e) {}

    if (this.lockWindowId) {
      try {
        await chrome.windows.update(this.lockWindowId, { focused: true });
      } catch (e) {
        await this.createLockWindow(true);
      }
    } else {
      await this.createLockWindow(true);
    }
  }

  /**
   * Restores windows and tabs after successful unlock
   */
  async unlockBrowser() {
    this.isRestoring = true;

    try {
      const data = await chrome.storage.local.get(['lockState']);
      const snapshot = data.lockState?.snapshot || [];

      // Update lock state in storage
      await chrome.storage.local.set({
        lockState: {
          isLocked: false,
          unlockedAt: Date.now(),
          snapshot: []
        },
        failedAttempts: 0
      });

      // Restore windows and tabs
      if (snapshot.length > 0) {
        for (const winData of snapshot) {
          const tabUrls = winData.tabs.map(t => t.url);
          const winState = winData.state || 'normal';
          const createOpts = {
            url: tabUrls,
            state: winState,
            focused: true
          };
          // Chrome throws if bounds are passed alongside maximized/minimized/fullscreen
          if (winState === 'normal') {
            if (typeof winData.left === 'number') createOpts.left = winData.left;
            if (typeof winData.top === 'number') createOpts.top = winData.top;
            if (typeof winData.width === 'number') createOpts.width = winData.width;
            if (typeof winData.height === 'number') createOpts.height = winData.height;
          }
          const newWin = await chrome.windows.create(createOpts);

          // Pin appropriate tabs
          if (newWin && newWin.tabs) {
            for (let i = 0; i < winData.tabs.length; i++) {
              if (winData.tabs[i].pinned && newWin.tabs[i]) {
                try {
                  await chrome.tabs.update(newWin.tabs[i].id, { pinned: true });
                } catch (e) {}
              }
            }
          }
        }
      } else {
        // If snapshot was empty, open a clean normal browser window
        await chrome.windows.create({ focused: true });
      }

      await chrome.action.setBadgeText({ text: '' }).catch(() => {});

      // Close the lock popup window
      const lockWinId = await this.getLockWindowId();
      if (lockWinId) {
        try {
          await chrome.windows.remove(lockWinId);
        } catch (e) {}
        this.lockWindowId = null;
      }
    } catch (err) {
      console.error('[LockManager] unlockBrowser failed:', err);
    } finally {
      this.isRestoring = false;
    }
  }
}
