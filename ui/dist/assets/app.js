function app() {
  return {
    view: 'dashboard',
    needLogin: true,
    tokenInput: '',
    token: sessionStorage.getItem('dwg_control_token') || '',
    error: '',
    status: null,
    metrics: null,
    zones: [],
    zoneDetail: null,
    apiKeys: [],
    privileges: [],
    features: { api_keys: false, pause_resign: true },
    user: null,
    proxyAuthEnabled: false,
    mintedSecret: '',
    newKeyName: '',
    newKeyRead: true,
    newKeyOps: false,
    get canOps() { return this.privileges.includes('operator') || this.privileges.includes('admin'); },
    userLabel() {
      if (this.user) return this.user.email || this.user.id;
      if (this.token) return 'break-glass';
      return '';
    },
    async init() {
      const q = new URLSearchParams(location.search);
      this.view = q.get('view') || 'dashboard';
      await this.loadConfig();
      if (!this.needLogin) {
        await this.refreshDash();
        if (this.view === 'zones') await this.loadZones();
        if (this.view === 'apikeys') await this.loadKeys();
      }
    },
    go(v) {
      this.view = v;
      this.zoneDetail = null;
      history.replaceState(null, '', '?view=' + v);
      if (v === 'zones') this.loadZones();
      if (v === 'apikeys') this.loadKeys();
      if (v === 'dashboard') this.refreshDash();
    },
    async loadConfig() {
      try {
        const r = await fetch('/ui/config', { credentials: 'include' });
        const c = await r.json();
        this.proxyAuthEnabled = !!c.proxy_auth_enabled;
        this.features = c.features || this.features;
        this.privileges = c.privileges || [];
        this.user = c.user || null;
        if (c.user) {
          this.needLogin = false;
        } else if (this.token) {
          this.needLogin = false;
          this.privileges = ['read', 'operator', 'admin'];
        } else {
          this.needLogin = !this.proxyAuthEnabled;
        }
      } catch (e) {
        this.error = String(e);
      }
    },
    saveToken() {
      this.token = this.tokenInput.trim();
      sessionStorage.setItem('dwg_control_token', this.token);
      this.needLogin = false;
      this.privileges = ['read', 'operator', 'admin'];
      this.refreshDash();
    },
    headers() {
      const h = { 'Content-Type': 'application/json' };
      if (this.token) h['Authorization'] = 'Bearer ' + this.token;
      return h;
    },
    async api(path, opts = {}) {
      this.error = '';
      const r = await fetch(path, {
        credentials: 'include',
        ...opts,
        headers: { ...this.headers(), ...(opts.headers || {}) },
      });
      if (r.status === 401) {
        this.needLogin = true;
        throw new Error('unauthorized');
      }
      if (r.status === 204) return null;
      const text = await r.text();
      let body = null;
      try { body = text ? JSON.parse(text) : null; } catch { body = { error: text }; }
      if (!r.ok) throw new Error((body && (body.detail || body.error)) || r.statusText);
      return body;
    },
    async refreshDash() {
      try {
        this.status = await this.api('/v1/status');
        this.metrics = await this.api('/v1/metrics/snapshot');
      } catch (e) { this.error = String(e.message || e); }
    },
    async loadZones() {
      try {
        const r = await this.api('/v1/zones');
        this.zones = (r && r.zones) || [];
      } catch (e) { this.error = String(e.message || e); }
    },
    async openZone(apex) {
      try {
        this.zoneDetail = await this.api('/v1/zones/' + encodeURIComponent(apex));
        this.view = 'zones';
      } catch (e) { this.error = String(e.message || e); }
    },
    async zoneAction(action, body) {
      const apex = this.zoneDetail.apex;
      const path = '/v1/zones/' + encodeURIComponent(apex) + '/' + action;
      try {
        await this.api(path, { method: 'POST', body: body ? JSON.stringify(body) : undefined });
        await this.openZone(apex);
      } catch (e) { this.error = String(e.message || e); }
    },
    async post(path) {
      try { await this.api(path, { method: 'POST' }); }
      catch (e) { this.error = String(e.message || e); }
    },
    async daemonReload() {
      try { await this.api('/v1/reload', { method: 'POST' }); }
      catch (e) { this.error = String(e.message || e); }
    },
    async setLevel(level) {
      try { await this.api('/v1/log-level', { method: 'PUT', body: JSON.stringify({ level }) }); }
      catch (e) { this.error = String(e.message || e); }
    },
    async loadKeys() {
      try {
        const r = await this.api('/v1/api-keys');
        this.apiKeys = (r && r.keys) || [];
      } catch (e) { this.error = String(e.message || e); }
    },
    async mintKey() {
      const privileges = [];
      if (this.newKeyRead) privileges.push('read');
      if (this.newKeyOps) privileges.push('operator');
      try {
        const r = await this.api('/v1/api-keys', {
          method: 'POST',
          body: JSON.stringify({ name: this.newKeyName, privileges }),
        });
        this.mintedSecret = r.secret;
        this.newKeyName = '';
        await this.loadKeys();
      } catch (e) { this.error = String(e.message || e); }
    },
    async revokeKey(id) {
      try {
        await this.api('/v1/api-keys/' + encodeURIComponent(id), { method: 'DELETE' });
        await this.loadKeys();
      } catch (e) { this.error = String(e.message || e); }
    },
    copySecret() {
      navigator.clipboard.writeText(this.mintedSecret);
    },
    fmtBytes(n) {
      if (n == null) return '—';
      const u = ['B','KB','MB','GB'];
      let i = 0; let v = Number(n);
      while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
      return v.toFixed(i ? 1 : 0) + ' ' + u[i];
    },
  };
}
