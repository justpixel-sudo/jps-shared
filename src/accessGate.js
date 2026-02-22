/**
 * Access gate service factory.
 * Validates Supabase access codes with a 7-day offline grace period.
 *
 * @param {object} config
 * @param {string} config.storageKey  - localStorage key (e.g. 'lv_access' or 'atoll_access')
 * @param {string} config.dbName      - primary IndexedDB name to wipe on selfDestruct
 * @param {object} config.supabase    - initialised Supabase client
 */
export function createAccessGateService({ storageKey, dbName, supabase }) {
  const GRACE_DAYS = 7;
  const ONE_HOUR_MS = 60 * 60 * 1000;
  const ONE_MONTH_MS = 30 * 24 * 60 * 60 * 1000;

  return {
    async checkAccess() {
      const cached = localStorage.getItem(storageKey);
      if (!cached) return { valid: false, reason: 'no_code' };

      const parsed = JSON.parse(cached);
      const expiryResult = this.checkExpiry(parsed);
      if (!expiryResult.valid) {
        this.revokeAccess();
        return expiryResult;
      }

      try {
        const result = await this.validateOnline(parsed.code);
        if (result.valid) {
          this._cacheAccess(parsed.code, {
            isVip: result.is_vip,
            isApproved: result.is_approved,
            ndaSignedAt: parsed.ndaSignedAt,
          });
          return result;
        }
        this.revokeAccess();
        return result;
      } catch {
        const daysSinceValidation = (Date.now() - parsed.validatedAt) / (1000 * 60 * 60 * 24);
        if (daysSinceValidation <= GRACE_DAYS) {
          return { valid: true, offline: true, daysRemaining: Math.ceil(GRACE_DAYS - daysSinceValidation) };
        }
        this.revokeAccess();
        return { valid: false, reason: 'grace_expired' };
      }
    },

    checkExpiry(cachedData) {
      const { isVip, isApproved, ndaSignedAt, validatedAt } = cachedData;
      const now = Date.now();

      if (isVip) return { valid: true };

      if (isApproved) {
        if (now > validatedAt + ONE_MONTH_MS) return { valid: false, reason: 'session_expired' };
        return { valid: true };
      }

      if (ndaSignedAt) {
        const expiry = ndaSignedAt + ONE_HOUR_MS;
        if (now > expiry) return { valid: false, reason: 'session_expired' };
        return { valid: true, expiresIn: expiry - now };
      }

      return { valid: true };
    },

    getTimeRemaining() {
      const cached = localStorage.getItem(storageKey);
      if (!cached) return null;
      const { isVip, isApproved, ndaSignedAt, validatedAt } = JSON.parse(cached);
      const now = Date.now();
      if (isVip) return { ms: Infinity, type: 'permanent' };
      if (isApproved) return { ms: (validatedAt + ONE_MONTH_MS) - now, type: 'approved' };
      if (ndaSignedAt) return { ms: (ndaSignedAt + ONE_HOUR_MS) - now, type: 'temporary' };
      return null;
    },

    async validateOnline(code) {
      const { data, error } = await supabase.rpc('validate_access_code', {
        input_code: code.trim().toUpperCase(),
      });
      if (error) throw error;
      return data;
    },

    async enterCode(code) {
      const result = await this.validateOnline(code);
      if (result.valid) {
        this._cacheAccess(code.trim().toUpperCase(), {
          isVip: result.is_vip || false,
          isApproved: result.is_approved || false,
        });
      }
      return result;
    },

    setNdaSigned() {
      const cached = localStorage.getItem(storageKey);
      if (!cached) return;
      const parsed = JSON.parse(cached);
      parsed.ndaSignedAt = Date.now();
      localStorage.setItem(storageKey, JSON.stringify(parsed));
    },

    _cacheAccess(code, extra = {}) {
      const existing = localStorage.getItem(storageKey);
      const prev = existing ? JSON.parse(existing) : {};
      localStorage.setItem(storageKey, JSON.stringify({
        code,
        validatedAt: Date.now(),
        isVip: extra.isVip || false,
        isApproved: extra.isApproved || false,
        ndaSignedAt: extra.ndaSignedAt || prev.ndaSignedAt || null,
      }));
    },

    revokeAccess() {
      localStorage.removeItem(storageKey);
      sessionStorage.clear();
    },

    async selfDestruct() {
      localStorage.clear();
      sessionStorage.clear();

      // Delete all IndexedDB databases
      const dbs = await indexedDB.databases?.() || [];
      for (const db of dbs) {
        if (db.name) indexedDB.deleteDatabase(db.name);
      }
      indexedDB.deleteDatabase(dbName);

      // OPFS
      try {
        const root = await navigator.storage.getDirectory();
        for await (const [name] of root.entries()) {
          await root.removeEntry(name, { recursive: true });
        }
      } catch { /* not available */ }

      // Cache API
      try {
        for (const name of await caches.keys()) {
          await caches.delete(name);
        }
      } catch { /* not available */ }

      // Service workers
      try {
        for (const reg of await navigator.serviceWorker.getRegistrations()) {
          await reg.unregister();
        }
      } catch { /* not available */ }
    },

    clearAccess() {
      localStorage.removeItem(storageKey);
    },
  };
}
