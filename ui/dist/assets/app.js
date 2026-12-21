function app() {
  return {
    view: 'zones',
    /** Mount prefix when served under a reverse-proxy path (e.g. `/dual0`). */
    basePath: '',
    needLogin: true,
    tokenInput: '',
    token: sessionStorage.getItem('dwg_control_token') || '',
    error: '',
    okMsg: '',
    busyKey: '',
    _lastOkKey: '',
    confirm: null,
    status: null,
    metrics: null,
    logLevel: 'info',
    zones: [],
    zoneFilter: '',
    zoneDetail: null,
    showDeletedKeys: false,
    peerKeyPath: '',
    peerKeyPres: '',
    peerKeyProvider: '',
    csyncStatus: '',
    zoneLive: false,
    _zoneAbort: null,
    transferList: null,
    transferLive: false,
    transferPaused: false,
    _transferAbort: null,
    transferDetail: null,
    transferId: '',
    transferMissing: false,
    sparkPinned: '',
    sparkFull: '',
    sparkHoverLabel: '',
    sparkTipLeft: 0,
    sparkTipTop: 0,
    sparkTipFlip: false,
    sparkTipBelow: false,
    sparkCrossX: 0,
    sparkCrossY: 0,
    transferType: 'all',
    transferLiveOnly: null,
    transferDir: '',
    transferZone: '',
    zoneTransferFacts: null,
    zonesFetchedAt: 0,
    nowMs: Date.now(),
    _tick: null,
    _okTimer: null,
    apiKeys: [],
    privileges: [],
    features: {
      api_keys: false,
      pause_resign: true,
      zone_block: true,
      zone_freeze: true,
      key_rollover: true,
      multi_signer: true,
      key_mint: true,
      review_hold: true,
    },
    rollStatus: null,
    rollError: '',
    rollApex: '',
    rollLive: false,
    rollMethod: '',
    rollAlgorithm: '',
    rollSuccessor: '',
    rollBits: '',
    rollAlgorithmCsk: false,
    _rollAbort: null,
    rollMethods: [
      'zsk_pre_publication', 'zsk_double_signature', 'ksk_double_ds', 'ksk_double_ksk',
      'ksk_double_rrset', 'csk', 'algorithm', 'emergency_revoke', 'go_insecure',
    ],
    jfdiReason: '',
    strategyView: null,
    strategyPresets: ['manual', 'supervised', 'automatic', 'lab_fast'],
    strategyPreset: '',
    strategyAuto: '',
    strategyZsk: null,
    strategyKsk: null,
    strategyReason: '',
    mint: { algorithm: '13', role: 'zsk', engine: 'disk', hsm_server: '', size: null },
    reviews: [],
    user: null,
    proxyAuthEnabled: false,
    controlTokenFile: null,
    controlTokenAutoMinted: false,
    mintedSecret: '',
    cfgDump: '',
    cfgKind: '',
    newKeyName: '',
    newKeyRead: true,
    newKeyOps: false,
    mintOpen: false,
    zoneMoreOpen: false,
    tenantGroups: [],
    tenantMode: false,
    get canOps() {
      return this.privileges.includes('operator') || this.privileges.includes('admin')
        || this.privileges.includes('operate');
    },
    get canKeyroll() {
      return this.privileges.includes('operator') || this.privileges.includes('admin')
        || this.privileges.includes('keyroll');
    },
    get canKeys() {
      return this.privileges.includes('operator') || this.privileges.includes('admin')
        || this.privileges.includes('keys');
    },
    get canPlatformOps() {
      return this.privileges.includes('operator') || this.privileges.includes('admin');
    },
    get canAdmin() { return this.privileges.includes('admin'); },
    get canTenantAdmin() {
      return this.canAdmin || this.privileges.includes('tenant_admin');
    },
    get canMintKeys() {
      if (this.tenantMode && !this.canAdmin && !this.canPlatformOps) {
        return this.canTenantAdmin;
      }
      return this.canOps || this.privileges.includes('read') || this.canTenantAdmin || this.hasAnyView();
    },
    hasAnyView() {
      return this.privileges.includes('read') || this.privileges.includes('view')
        || this.privileges.includes('operator') || this.privileges.includes('admin');
    },
    userLabel() {
      if (this.user) return this.user.email || this.user.id;
      if (this.token) return 'break-glass';
      return '';
    },
    /** Map legacy deep links (dashboard / daemon / apikeys) onto the thinner nav. */
    normalizeView(v) {
      if (v === 'dashboard') return 'zones';
      if (v === 'daemon' || v === 'apikeys') return 'settings';
      return v || 'zones';
    },
    async copyText(text) {
      const s = String(text || '');
      if (!s) return;
      try {
        await navigator.clipboard.writeText(s);
        this.flashOk('Copied', 'copy');
      } catch (_) {
        this.error = 'Clipboard unavailable';
      }
    },
    phaseLabel(phase) {
      const map = {
        prepublish: 'Pre-publish DNSKEY',
        cds_publish: 'Publish CDS',
        wait_parent_ds: 'Wait for parent DS',
        activate_new: 'Activate new key',
        cds_remove_old: 'Update CDS (drop old)',
        wait_parent_ds_remove: 'Wait for old DS removal',
        retire_old: 'Retire old key',
        remove_old: 'Remove old key',
        done: 'Done',
        aborted: 'Aborted',
        diverged: 'Diverged',
        revoking: 'Revoking',
        wait_trust_anchor: 'Wait for trust anchor',
      };
      return map[phase] || phase || '—';
    },
    methodLabel(method) {
      const map = {
        zsk_pre_publication: 'ZSK pre-publication',
        zsk_double_signature: 'ZSK double signature',
        ksk_double_ds: 'KSK double DS',
        ksk_double_ksk: 'KSK double KSK',
        ksk_double_rrset: 'KSK double RRset',
        csk: 'CSK',
        algorithm: 'Algorithm roll',
        emergency_revoke: 'Emergency revoke',
        go_insecure: 'Go insecure (unsign)',
      };
      return map[method] || method || '—';
    },
    gateLabel(id) {
      const map = {
        start: 'Start',
        propagation: 'Propagation',
        resign: 'Resign',
        parent_ds: 'Parent DS add',
        parent_ds_remove: 'Parent DS remove',
        trust_anchor: 'Trust anchor',
        remove_old: 'Remove old',
      };
      return map[id] || id || '—';
    },
    truncDs(line) {
      const s = String(line || '');
      if (s.length <= 72) return s;
      return s.slice(0, 36) + '…' + s.slice(-24);
    },
    serialsLabel(z) {
      if (!z) return '—';
      const u = z.unsigned_serial != null ? z.unsigned_serial : '—';
      const s = z.published_serial != null ? z.published_serial : '—';
      return u + ' → ' + s;
    },
    serialsTip(z) {
      if (!z) return '';
      return 'Unsigned (inbound) ' + (z.unsigned_serial ?? '—')
        + ' · signed/published ' + (z.published_serial ?? '—')
        + (z.working_serial != null ? (' · working ' + z.working_serial) : '');
    },
    zoneRowTip(z) {
      if (!z) return '';
      const parts = [];
      const src = this.zoneSourceLabel(z);
      if (src && src !== '—') parts.push('Source: ' + src);
      const prim = this.primaryLabel(z);
      if (prim && prim !== '—') parts.push('Primary: ' + prim);
      parts.push(z.resign_paused ? 'Resign paused' : 'Resign on');
      return parts.join(' · ');
    },
    isBusy(key) { return this.busyKey === key; },
    btnClass(key) {
      return {
        busy: this.busyKey === key,
        done: this.okMsg && this._lastOkKey === key,
      };
    },
    flashOk(msg, key) {
      this.okMsg = msg;
      this._lastOkKey = key || '';
      if (this._okTimer) clearTimeout(this._okTimer);
      this._okTimer = setTimeout(() => {
        this.okMsg = '';
        this._lastOkKey = '';
      }, 2500);
    },
    askConfirm({ title, detail, confirmLabel, danger, run }) {
      this.confirm = {
        title: title || 'Confirm',
        detail: detail || '',
        confirmLabel: confirmLabel || 'Confirm',
        danger: !!danger,
        run,
      };
    },
    async confirmYes() {
      const c = this.confirm;
      this.confirm = null;
      if (c && c.run) await c.run();
    },
    confirmNo() { this.confirm = null; },
    async withBusy(key, fn, okMsg) {
      if (this.busyKey) return;
      this.busyKey = key;
      this.error = '';
      try {
        await fn();
        if (okMsg) this.flashOk(okMsg, key);
      } catch (e) {
        this.error = String(e.message || e);
      } finally {
        this.busyKey = '';
      }
    },
    /** Infer reverse-proxy mount (lab: `/dual0`, `/dual1`); empty at site root. */
    inferMountPrefix() {
      const m = (location.pathname || '/').match(/^(\/dual[01])(?=\/|$)/);
      return m ? m[1] : '';
    },
    /** Prefix an absolute control path with `basePath` when mounted under a subpath. */
    url(path) {
      if (!path) return this.basePath || '/';
      if (!path.startsWith('/')) path = '/' + path;
      return (this.basePath || '') + path;
    },
    async init() {
      this.basePath = this.inferMountPrefix();
      const q = new URLSearchParams(location.search);
      this.view = this.normalizeView(q.get('view') || 'zones');
      this.zoneFilter = q.get('q') || '';
      if (this.view === 'transfers') {
        this.transferZone = q.get('apex') || '';
        this.transferId = q.get('id') || '';
      }
      await this.loadConfig();
      if (!this.needLogin) {
        await this.refreshDash();
        if (this.view === 'zones') {
          await this.loadZones();
          const apex = q.get('apex') || '';
          if (apex) await this.openZone(apex);
        }
        if (this.view === 'settings') await this.loadKeys();
        if (this.view === 'reviews') await this.loadReviews();
        if (this.view === 'transfers') {
          this.transferZone = q.get('apex') || '';
          await this.loadTransfers();
          const tid = q.get('id') || '';
          if (tid) await this.openTransfer(tid);
          this.startTransferWatch();
        }
        if (this.view === 'roll') {
          await this.loadZones();
          const apex = q.get('apex') || '';
          if (apex) await this.openRoll(apex);
          else this.startRollIndexWatch();
        }
        this.syncUrl(this.currentUrlExtra());
      }
      this._tick = setInterval(() => { this.nowMs = Date.now(); }, 1000);
    },
    currentUrlExtra() {
      const extra = {};
      if (this.view === 'zones' && this.zoneDetail) extra.apex = this.zoneDetail.apex;
      if (this.view === 'roll' && this.rollApex) extra.apex = this.rollApex;
      if (this.view === 'transfers') Object.assign(extra, this.transferUrlExtra());
      return extra;
    },
    transferUrlExtra() {
      const extra = {};
      if (this.transferZone) extra.apex = this.transferZone;
      if (this.transferId) extra.id = this.transferId;
      return extra;
    },
    syncUrl(extra = {}) {
      const params = { view: this.view };
      if (this.view === 'zones' && this.zoneFilter) params.q = this.zoneFilter;
      Object.assign(params, extra);
      const qs = new URLSearchParams(params);
      // Drop empty values so share links stay tidy.
      for (const [k, v] of [...qs.entries()]) {
        if (v === '' || v == null) qs.delete(k);
      }
      // Keep path-prefix mounts (e.g. /dual0/) when rewriting the query string.
      const path = (this.basePath || '') + '/';
      history.replaceState(null, '', path + '?' + qs.toString());
    },
    go(v) {
      const next = this.normalizeView(v);
      this.view = next;
      this.zoneMoreOpen = false;
      this.mintOpen = false;
      if (next !== 'zones') {
        this.stopZoneStream();
        this.zoneDetail = null;
      }
      if (next !== 'roll') this.stopRollStream();
      if (next !== 'transfers') {
        this.stopTransferStream();
        this.transferPaused = false;
        this.transferDetail = null;
        this.transferId = '';
        this.transferMissing = false;
      }
      // Key roll nav lands on the active-rolls index; deep links keep ?apex=.
      if (next === 'roll') {
        this.rollApex = '';
        this.rollStatus = null;
        this.strategyView = null;
        this.rollError = '';
      }
      this.syncUrl();
      this.refreshDash();
      if (next === 'zones') this.loadZones();
      if (next === 'settings') this.loadKeys();
      if (next === 'reviews') this.loadReviews();
      if (next === 'transfers') {
        this.transferDetail = null;
        this.transferId = '';
        this.transferMissing = false;
        this.loadTransfers().then(() => this.startTransferWatch());
      }
      if (next === 'roll') {
        this.loadZones().then(() => this.startRollIndexWatch());
      }
    },
    async loadConfig() {
      try {
        const r = await fetch(this.url('/ui/config'), { credentials: 'include' });
        const c = await r.json();
        this.proxyAuthEnabled = !!c.proxy_auth_enabled;
        this.controlTokenFile = c.control_token_file || null;
        this.controlTokenAutoMinted = !!c.control_token_auto_minted;
        this.features = c.features || this.features;
        this.privileges = c.privileges || [];
        this.user = c.user || null;
        this.tenantGroups = c.tenant_groups || [];
        this.tenantMode = !!c.tenant_mode;
        if (c.user) {
          this.needLogin = false;
        } else if (this.token) {
          this.needLogin = false;
          await this.refreshIdentity();
        } else {
          this.needLogin = !this.proxyAuthEnabled;
        }
      } catch (e) {
        this.error = String(e);
      }
    },
    async refreshIdentity() {
      try {
        const r = await fetch(this.url('/ui/config'), {
          credentials: 'include',
          headers: this.headers(),
        });
        const c = await r.json();
        this.privileges = c.privileges || [];
        this.user = c.user || this.user;
        this.tenantGroups = c.tenant_groups || [];
        this.tenantMode = !!c.tenant_mode;
      } catch (e) {
        this.error = String(e);
      }
    },
    saveToken() {
      this.token = this.tokenInput.trim();
      sessionStorage.setItem('dwg_control_token', this.token);
      this.needLogin = false;
      this.refreshIdentity();
      this.refreshDash();
      if (this.view === 'zones') this.loadZones();
      if (this.view === 'roll') this.loadZones().then(() => this.startRollIndexWatch());
      if (this.view === 'reviews') this.loadReviews();
      if (this.view === 'settings') this.loadKeys();
      if (this.view === 'transfers') {
        const q = new URLSearchParams(location.search);
        this.transferZone = q.get('apex') || this.transferZone;
        const tid = q.get('id') || this.transferId;
        this.loadTransfers().then(async () => {
          if (tid) await this.openTransfer(tid);
          this.startTransferWatch();
        });
      }
    },
    filteredZones() {
      const q = (this.zoneFilter || '').trim().toLowerCase();
      if (!q) return this.zones || [];
      return (this.zones || []).filter((z) => {
        const apex = (z.apex || '').toLowerCase();
        const catalog = (z.catalog || '').toLowerCase();
        const template = (z.template || '').toLowerCase();
        return apex.includes(q) || catalog.includes(q) || template.includes(q);
      });
    },
    onZoneFilter() {
      const extra = { q: this.zoneFilter };
      if (this.zoneDetail) extra.apex = this.zoneDetail.apex;
      this.syncUrl(extra);
    },
    headers() {
      const h = { 'Content-Type': 'application/json' };
      if (this.token) h['Authorization'] = 'Bearer ' + this.token;
      return h;
    },
    async api(path, opts = {}) {
      this.error = '';
      const r = await fetch(this.url(path), {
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
        if (this.status && this.status.log_level) {
          this.logLevel = String(this.status.log_level).toLowerCase();
        }
        try {
          if (!(this.view === 'transfers' && this.transferPaused)) {
            this.transferList = await this.api('/v1/transfers');
          }
        } catch (_) {}
      } catch (e) { this.error = String(e.message || e); }
    },
    async loadZones() {
      try {
        const r = await this.api('/v1/zones');
        this.zones = (r && r.zones) || [];
        this.zonesFetchedAt = Date.now();
      } catch (e) { this.error = String(e.message || e); }
    },
    async openZone(apex) {
      try {
        this.stopRollStream();
        this.zoneDetail = await this.api('/v1/zones/' + encodeURIComponent(apex));
        this.zonesFetchedAt = Date.now();
        this.view = 'zones';
        this.syncUrl({ apex });
        this.startZoneDetailWatch(apex);
        this.loadZoneTransfers(apex);
      } catch (e) { this.error = String(e.message || e); }
    },
    closeZone() {
      this.stopZoneStream();
      this.zoneDetail = null;
      this.zoneTransferFacts = null;
      this.zoneMoreOpen = false;
      this.mintOpen = false;
      this.view = 'zones';
      this.syncUrl();
    },
    async openRoll(apex) {
      this.stopZoneStream();
      if (!apex) {
        this.rollApex = '';
        this.rollStatus = null;
        this.strategyView = null;
        this.rollError = '';
        this.syncUrl();
        this.startRollIndexWatch();
        return;
      }
      this.rollApex = apex;
      this.view = 'roll';
      this.syncUrl({ apex });
      if (!this.zones.length) await this.loadZones();
      await this.loadRollover(apex);
      this.startZoneRollWatch(apex);
    },
    rollPath(apex, suffix) {
      return '/v1/zones/' + encodeURIComponent(apex) + '/rollover' + (suffix || '');
    },
    stopSse(abortKey, liveKey) {
      const ac = this[abortKey];
      if (ac) {
        try { ac.abort(); } catch (_) {}
        this[abortKey] = null;
      }
      this[liveKey] = false;
    },
    stopRollStream() {
      this.stopSse('_rollAbort', 'rollLive');
    },
    stopZoneStream() {
      this.stopSse('_zoneAbort', 'zoneLive');
    },
    /** Fetch-based SSE (supports Bearer + proxy credentials). */
    async pumpSse(url, eventName, onData, opts = {}) {
      const abortKey = opts.abortKey || '_rollAbort';
      const liveKey = opts.liveKey || 'rollLive';
      this.stopSse(abortKey, liveKey);
      const ac = new AbortController();
      this[abortKey] = ac;
      this[liveKey] = true;
      try {
        const r = await fetch(this.url(url), {
          credentials: 'include',
          headers: this.headers(),
          signal: ac.signal,
        });
        if (r.status === 401) {
          this.needLogin = true;
          this[liveKey] = false;
          return;
        }
        if (!r.ok || !r.body) {
          this[liveKey] = false;
          return;
        }
        const reader = r.body.getReader();
        const dec = new TextDecoder();
        let buf = '';
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let sep;
          while ((sep = buf.indexOf('\n\n')) >= 0) {
            const block = buf.slice(0, sep);
            buf = buf.slice(sep + 2);
            let ev = 'message';
            let data = '';
            for (const line of block.split('\n')) {
              if (line.startsWith(':')) continue;
              if (line.startsWith('event:')) ev = line.slice(6).trim();
              else if (line.startsWith('data:')) data += (data ? '\n' : '') + line.slice(5).trimStart();
            }
            if (ev === eventName && data) {
              try { onData(JSON.parse(data)); } catch (_) {}
            }
          }
        }
      } catch (e) {
        if (e && e.name === 'AbortError') return;
      } finally {
        if (this[abortKey] === ac) {
          this[abortKey] = null;
          this[liveKey] = false;
        }
      }
    },
    startZoneDetailWatch(apex) {
      if (!apex) return;
      this.pumpSse(
        '/v1/zones/' + encodeURIComponent(apex) + '/stream',
        'zone',
        (body) => {
          if (!body || !body.apex) return;
          // Keep viewing this apex only.
          if (this.zoneDetail && this.zoneDetail.apex && body.apex !== this.zoneDetail.apex) return;
          this.zoneDetail = body;
          this.zonesFetchedAt = Date.now();
        },
        { abortKey: '_zoneAbort', liveKey: 'zoneLive' },
      );
    },
    startZoneRollWatch(apex) {
      if (!apex) return;
      this.pumpSse(this.rollPath(apex, '/stream'), 'rollover', (body) => {
        this.rollStatus = body;
        this.rollError = '';
      }, { abortKey: '_rollAbort', liveKey: 'rollLive' });
    },
    transferQuery() {
      const qs = new URLSearchParams();
      if (this.transferType === 'axfr' || this.transferType === 'ixfr') qs.set('type', this.transferType);
      if (this.transferLiveOnly === true) qs.set('live', 'true');
      if (this.transferLiveOnly === false) qs.set('live', 'false');
      if (this.transferDir) qs.set('direction', this.transferDir);
      if (this.transferZone) qs.set('zone', this.transferZone);
      const s = qs.toString();
      return s ? ('?' + s) : '';
    },
    async loadTransfers() {
      try {
        const path = this.transferZone
          ? ('/v1/zones/' + encodeURIComponent(this.transferZone) + '/transfers' + this.transferQuery())
          : ('/v1/transfers' + this.transferQuery());
        this.transferList = await this.api(path);
      } catch (e) { this.error = String(e.message || e); }
    },
    startTransferWatch() {
      if (this.transferPaused) return;
      const qs = this.transferQuery();
      const join = qs ? (qs + '&interval_ms=1000') : '?interval_ms=1000';
      this.pumpSse('/v1/transfers/stream' + join, 'transfers', (body) => {
        if (this.transferPaused) return;
        if (this.transferZone && body && Array.isArray(body.transfers)) {
          const apex = this.transferZone;
          body.transfers = body.transfers.filter((t) => (t.zone || '').replace(/\.$/, '') === apex.replace(/\.$/, ''));
          body.zones = (body.zones || []).filter((z) => (z.zone || '').replace(/\.$/, '') === apex.replace(/\.$/, ''));
        }
        this.transferList = body;
        if (this.transferId && !this.transferMissing) this.openTransfer(this.transferId, true);
      }, { abortKey: '_transferAbort', liveKey: 'transferLive' });
    },
    stopTransferStream() {
      this.stopSse('_transferAbort', 'transferLive');
    },
    toggleTransferPause() {
      if (this.transferPaused) {
        this.transferPaused = false;
        this.loadTransfers().then(() => {
          this.startTransferWatch();
          if (this.transferId) this.openTransfer(this.transferId, true);
        });
        return;
      }
      this.transferPaused = true;
      this.stopTransferStream();
    },
    setTransferType(t) {
      this.transferType = t;
      this.loadTransfers().then(() => this.startTransferWatch());
    },
    setTransferLiveOnly(v) {
      this.transferLiveOnly = v;
      this.loadTransfers().then(() => this.startTransferWatch());
    },
    setTransferDir(d) {
      this.transferDir = d;
      this.loadTransfers().then(() => this.startTransferWatch());
    },
    openTransfers(apex) {
      this.transferZone = apex || '';
      this.transferDetail = null;
      this.transferId = '';
      this.transferMissing = false;
      this.go('transfers');
      if (apex) this.syncUrl({ apex });
    },
    async openTransfer(id, quiet) {
      if (!id) return;
      this.view = 'transfers';
      const nextId = String(id);
      const switched = this.transferId !== nextId;
      this.transferId = nextId;
      if (switched) {
        this.sparkPinned = '';
        this.sparkFull = '';
      }
      if (!quiet) {
        if (switched) {
          this.transferDetail = null;
          this.transferMissing = false;
        }
        this.syncUrl(this.transferUrlExtra());
      }
      try {
        const body = await this.api('/v1/transfers/' + encodeURIComponent(nextId));
        if (this.transferId === nextId) {
          this.transferDetail = body;
          this.transferMissing = false;
        }
      } catch (e) {
        if (this.transferId !== nextId) return;
        if (!quiet || !this.transferDetail) {
          this.transferDetail = null;
          this.transferMissing = true;
        }
        if (!quiet) this.error = String(e.message || e);
      }
    },
    requestCancelTransfer(id, ev) {
      if (!id) return;
      if (ev && ev.shiftKey) {
        this.cancelTransfer(id);
        return;
      }
      this.askConfirm({
        title: 'Cancel this transfer?',
        detail: 'This aborts the live outbound send and shuts down the peer socket. Shift-click Cancel to skip this confirmation.',
        confirmLabel: 'Cancel transfer',
        danger: true,
        run: () => this.cancelTransfer(id),
      });
    },
    async cancelTransfer(id) {
      if (!id) return;
      try {
        await this.api('/v1/transfers/' + encodeURIComponent(id) + '/cancel', { method: 'POST' });
        this.loadTransfers();
        if (this.transferId === String(id)) this.openTransfer(id, true);
      } catch (e) { this.error = String(e.message || e); }
    },
    closeTransfer() {
      this.transferDetail = null;
      this.transferId = '';
      this.transferMissing = false;
      this.sparkPinned = '';
      this.sparkFull = '';
      this.view = 'transfers';
      this.syncUrl(this.transferUrlExtra());
      this.loadTransfers().then(() => this.startTransferWatch());
    },
    async loadZoneTransfers(apex) {
      try {
        const body = await this.api('/v1/zones/' + encodeURIComponent(apex) + '/transfers');
        this.zoneTransferFacts = ((body && body.zones) || [])[0] || null;
        if (this.zoneTransferFacts && body.transfers) {
          this.zoneTransferFacts.live = (body.transfers || []).filter((t) => t.live);
        }
      } catch (_) {
        this.zoneTransferFacts = null;
      }
    },
    zoneXfrFacts() {
      return this.zoneTransferFacts;
    },
    transferProgress(t) {
      if (!t) return '—';
      const rec = (t.records || 0).toLocaleString() + ' records';
      const bytes = this.fmtBytes(t.bytes || 0);
      const applied = t.applied != null ? (' · ' + t.applied.toLocaleString() + ' applied') : '';
      const owner = t.current_owner ? (' · ' + t.current_owner) : '';
      return rec + ' · ' + bytes + applied + owner;
    },
    fmtMs(ms) {
      const n = Number(ms || 0);
      if (n < 1000) return n + ' ms';
      return (n / 1000).toFixed(1) + ' s';
    },
    /** Path RTT samples arrive in microseconds; show milliseconds. */
    fmtRttMs(us) {
      if (us == null || us === '') return '—';
      const ms = Number(us) / 1000;
      if (!Number.isFinite(ms)) return '—';
      return ms.toFixed(3).replace(/\.?0+$/, '');
    },
    fmtXfrTime(ms) {
      if (ms == null || ms === '') return '';
      return this.fmtTs(Number(ms) / 1000);
    },
    transferPeerLine(t) {
      if (!t) return '—';
      const parts = [t.peer || '—'];
      if (t.transport) parts.push(t.transport);
      if (t.congestion_control) parts.push(t.congestion_control);
      if (t.tsig_key) parts.push('TSIG ' + t.tsig_key);
      if (t.tls_id) parts.push(t.tls_id);
      if (t.phase) parts.push(t.phase);
      return parts.join(' · ');
    },
    transferShowsSparks(detail) {
      return !!(detail && Number(detail.elapsed_ms || 0) >= 10000);
    },
    sparkPoints(samples, field, w, h) {
      const rows = samples || [];
      if (rows.length < 2) return '';
      const vals = rows.map((s) => Number(s[field] || 0));
      const max = Math.max(1, ...vals);
      w = w || 240;
      h = h || 36;
      return vals.map((v, i) => {
        const x = (i / (vals.length - 1)) * w;
        const y = h - (v / max) * (h - 4) - 2;
        return x.toFixed(1) + ',' + y.toFixed(1);
      }).join(' ');
    },
    sparkPathPoints(samples, field, w, h) {
      const rows = samples || [];
      if (rows.length < 2) return '';
      const vals = rows.map((s) => Number((s.path && s.path[field]) || 0));
      const max = Math.max(1, ...vals);
      w = w || 240;
      h = h || 36;
      return vals.map((v, i) => {
        const x = (i / (vals.length - 1)) * w;
        const y = h - (v / max) * (h - 4) - 2;
        return x.toFixed(1) + ',' + y.toFixed(1);
      }).join(' ');
    },
    hasPathField(detail, field) {
      if (!detail) return false;
      if (detail.path && detail.path[field] != null) return true;
      return (detail.samples || []).some((s) => s.path && s.path[field] != null);
    },
    sparkSampleLabel(sample, kind, detail) {
      if (!sample) return '';
      const t = ((Number(sample.t_ms) || 0) / 1000).toFixed(1) + ' s';
      if (kind === 'bytes') return t + ' · ' + this.fmtBytes(sample.bytes_per_sec || 0) + '/s';
      if (kind === 'rtt') {
        const us = sample.path && sample.path.rtt_us;
        return t + ' · ' + (us == null ? '—' : this.fmtRttMs(us) + ' ms');
      }
      const quic = detail && detail.path && detail.path.source === 'quic';
      const field = quic ? 'lost_packets' : 'total_retrans';
      const n = sample.path && sample.path[field];
      return t + ' · ' + (n == null ? '—' : n) + (quic ? ' lost' : ' retransmits');
    },
    sparkSampleIndexAt(ev, samples) {
      const rows = samples || [];
      if (!rows.length) return -1;
      const host = ev.currentTarget;
      const svg = host.querySelector('svg') || host;
      const rect = svg.getBoundingClientRect();
      const x = Math.min(Math.max(ev.clientX - rect.left, 0), rect.width || 1);
      return rows.length === 1 ? 0 : Math.round((x / (rect.width || 1)) * (rows.length - 1));
    },
    sparkInspect(ev, kind, pin) {
      const host = ev.currentTarget;
      const samples = this.transferDetail && this.transferDetail.samples;
      const idx = this.sparkSampleIndexAt(ev, samples);
      const sample = idx >= 0 ? samples[idx] : null;
      const label = this.sparkSampleLabel(sample, kind, this.transferDetail);
      if (label) host.setAttribute('data-tip', label);
      if (this.sparkFull) {
        this.sparkHoverLabel = label;
        this.sparkFocusSample(ev, idx);
      }
      if (pin) {
        const unpin = this.sparkPinned === kind;
        document.querySelectorAll('.spark-wrap.pinned').forEach((el) => {
          el.classList.remove('pinned');
          const base = el.getAttribute('data-tip-base');
          if (base) el.setAttribute('data-tip', base);
        });
        this.sparkPinned = unpin ? '' : kind;
        if (this.sparkPinned) {
          host.classList.add('pinned');
          if (label) host.setAttribute('data-tip', label);
        } else {
          this.sparkReset(ev, kind);
        }
      }
    },
    sparkReset(ev, kind) {
      if (this.sparkPinned === kind) return;
      const host = ev.currentTarget;
      const base = host.getAttribute('data-tip-base');
      if (base) host.setAttribute('data-tip', base);
      host.classList.remove('pinned');
      if (this.sparkFull) this.sparkHoverLabel = '';
    },
    openSparkFull(kind) {
      if (!kind) return;
      this.sparkPinned = '';
      this.sparkHoverLabel = '';
      this.sparkTipLeft = 0;
      this.sparkTipTop = 0;
      this.sparkCrossX = 0;
      this.sparkCrossY = 0;
      this.sparkFull = kind;
    },
    closeSparkFull() {
      this.sparkFull = '';
      this.sparkPinned = '';
      this.sparkHoverLabel = '';
      this.sparkTipLeft = 0;
      this.sparkTipTop = 0;
      this.sparkCrossX = 0;
      this.sparkCrossY = 0;
    },
    sparkFullSampleValue(sample) {
      if (!sample) return 0;
      if (this.sparkFull === 'bytes') return Number(sample.bytes_per_sec || 0);
      if (this.sparkFull === 'rtt') return Number((sample.path && sample.path.rtt_us) || 0);
      const field = this.transferDetail?.path?.source === 'quic' ? 'lost_packets' : 'total_retrans';
      return Number((sample.path && sample.path[field]) || 0);
    },
    sparkFocusSample(ev, idx) {
      const host = ev.currentTarget;
      const rows = (this.transferDetail && this.transferDetail.samples) || [];
      if (!host || idx < 0 || !rows[idx]) return;
      const svg = host.querySelector('svg') || host;
      const hostRect = host.getBoundingClientRect();
      const rect = svg.getBoundingClientRect();
      const x = (rows.length === 1 ? 0 : (idx / (rows.length - 1)) * rect.width) + (rect.left - hostRect.left);
      const max = Math.max(1, this.sparkFullRawMax());
      const value = this.sparkFullSampleValue(rows[idx]);
      const svgY = 400 - (value / max) * (400 - 4) - 2;
      const y = (svgY / 400) * rect.height + (rect.top - hostRect.top);
      this.sparkCrossX = x;
      this.sparkCrossY = y;
      this.sparkTipFlip = x > hostRect.width * 0.62;
      this.sparkTipBelow = y < 72;
      this.sparkTipLeft = this.sparkTipFlip ? x - 14 : x + 14;
      this.sparkTipTop = this.sparkTipBelow ? y + 16 : y - 12;
    },
    sparkCrossHStyle() {
      return 'top:' + this.sparkCrossY + 'px;width:' + this.sparkCrossX + 'px';
    },
    sparkCrossVStyle() {
      return 'left:' + this.sparkCrossX + 'px;top:' + this.sparkCrossY + 'px';
    },
    sparkDotStyle() {
      return 'left:' + this.sparkCrossX + 'px;top:' + this.sparkCrossY + 'px';
    },
    sparkTipStyle() {
      const tx = this.sparkTipFlip ? '-100%' : '0';
      const ty = this.sparkTipBelow ? '0' : '-100%';
      return 'left:' + this.sparkTipLeft + 'px;top:' + this.sparkTipTop + 'px;transform:translate(' + tx + ', ' + ty + ')';
    },
    sparkFullTitle() {
      if (this.sparkFull === 'rtt') return 'RTT';
      if (this.sparkFull === 'loss') {
        return this.transferDetail?.path?.source === 'quic' ? 'Lost packets' : 'Retransmits / kernel-detected loss';
      }
      return 'Throughput';
    },
    sparkFullColor() {
      if (this.sparkFull === 'rtt') return '#6dce9a';
      if (this.sparkFull === 'loss') return '#f07178';
      return '#3d9cf0';
    },
    sparkFullPoints() {
      const samples = this.transferDetail && this.transferDetail.samples;
      if (this.sparkFull === 'bytes') return this.sparkPoints(samples, 'bytes_per_sec', 1000, 400);
      if (this.sparkFull === 'rtt') return this.sparkPathPoints(samples, 'rtt_us', 1000, 400);
      if (this.sparkFull === 'loss') {
        const field = this.transferDetail?.path?.source === 'quic' ? 'lost_packets' : 'total_retrans';
        return this.sparkPathPoints(samples, field, 1000, 400);
      }
      return '';
    },
    sparkFullRawMax() {
      const rows = (this.transferDetail && this.transferDetail.samples) || [];
      if (!rows.length) return 0;
      if (this.sparkFull === 'bytes') {
        return Math.max(0, ...rows.map((s) => Number(s.bytes_per_sec || 0)));
      }
      if (this.sparkFull === 'rtt') {
        return Math.max(0, ...rows.map((s) => Number((s.path && s.path.rtt_us) || 0)));
      }
      const field = this.transferDetail?.path?.source === 'quic' ? 'lost_packets' : 'total_retrans';
      return Math.max(0, ...rows.map((s) => Number((s.path && s.path[field]) || 0)));
    },
    sparkFullFormatY(value) {
      if (this.sparkFull === 'bytes') return this.fmtBytes(value) + '/s';
      if (this.sparkFull === 'rtt') return this.fmtRttMs(value) + ' ms';
      const n = Math.round(Number(value) || 0);
      const quic = this.transferDetail?.path?.source === 'quic';
      return n + (quic ? ' lost' : ' retransmits');
    },
    sparkFullYTicks() {
      const max = this.sparkFullRawMax();
      return [1, 0.75, 0.5, 0.25, 0].map((frac) => this.sparkFullFormatY(max * frac));
    },
    sparkFullXTicks() {
      const rows = (this.transferDetail && this.transferDetail.samples) || [];
      if (!rows.length) return ['0.0 s'];
      const t0 = (Number(rows[0].t_ms) || 0) / 1000;
      const t1 = (Number(rows[rows.length - 1].t_ms) || 0) / 1000;
      const n = Math.min(9, Math.max(5, rows.length));
      if (t1 <= t0) return [t0.toFixed(1) + ' s'];
      const ticks = [];
      for (let i = 0; i < n; i++) {
        ticks.push((t0 + ((t1 - t0) * i) / (n - 1)).toFixed(1) + ' s');
      }
      return ticks;
    },
    sparkFullPeak() {
      return this.sparkFullFormatY(this.sparkFullRawMax());
    },
    sparkFullSampleRate() {
      const rows = (this.transferDetail && this.transferDetail.samples) || [];
      if (rows.length < 2) return '—';
      const dt = ((Number(rows[rows.length - 1].t_ms) || 0) - (Number(rows[0].t_ms) || 0)) / 1000;
      if (!(dt > 0)) return '—';
      const rate = (rows.length - 1) / dt;
      return (rate >= 10 ? rate.toFixed(0) : rate.toFixed(1)) + ' samples/s';
    },
    sparkFullMeta() {
      const d = this.transferDetail;
      if (!d) return '';
      const n = (d.samples || []).length;
      const state = d.live ? 'Live' : (d.outcome || 'Finished');
      return state + ' · ' + n + ' samples · ' + this.sparkFullSampleRate() + ' · peak ' + this.sparkFullPeak();
    },
    transferDirectionTip(t) {
      if (!t) return '';
      if (t.direction === 'in') return 'Inbound: this signer is receiving the zone from an upstream.';
      if (t.direction === 'out') return 'Outbound: this signer is sending the zone to a peer.';
      return 'Whether this signer is receiving or sending the zone.';
    },
    transferKindTip(t) {
      if (!t) return '';
      if (t.kind === 'axfr') return 'AXFR: a full copy of the zone.';
      if (t.kind === 'ixfr') return 'IXFR: only the changes since a serial the peer already has.';
      return 'AXFR sends the whole zone. IXFR sends a delta.';
    },
    transferOutcomeTip(t) {
      if (!t) return '';
      if (t.live) return 'This session is still running.';
      const o = t.outcome || '';
      if (o === 'ok') return 'The session finished normally.';
      if (o === 'busy') return 'The signer refused or deferred this send because an AXFR slot or similar limit was already in use.';
      if (o === 'cancelled') return 'An operator cancelled this outbound transfer.';
      if (o) return 'How the session ended: ' + o + '.';
      return 'How the session ended.';
    },
    transferProgressTip(t) {
      if (!t) return '';
      if (t.direction === 'in') {
        return 'Records and bytes received so far. Applied is how many of those records were written into the working zone. Incoming transfers never show a percent, because the upstream size is unknown.';
      }
      return 'Records and bytes sent so far. Percent appears only when the signed record count is known.';
    },
    transferPhaseTip(t) {
      const phase = (t && t.phase) || '';
      const map = {
        authorize: 'Checking whether this peer is allowed to transfer the zone.',
        snapshot: 'Taking a consistent view of the signed zone to send.',
        streaming: 'Sending or receiving DNS messages on the wire.',
        soa_probe: 'Asking the upstream for its SOA serial before deciding whether a transfer is needed.',
        fetching: 'Pulling zone data from the upstream.',
        applying: 'Writing received records into the working zone.',
        signing: 'Signing the received zone before it can be served.',
        done: 'This session has finished.',
      };
      return map[phase] || 'Current step of this transfer.';
    },
    transferPeerTip(t) {
      const transport = (t && t.transport) || '';
      const how = {
        tcp: 'TCP is plain DNS over TCP, the usual AXFR/IXFR transport.',
        xot: 'XoT is DNS zone transfer over TLS.',
        doq: 'DoQ is DNS over QUIC.',
      };
      return 'Remote address of the other side, plus the transport. ' + (how[transport] || 'Transport is tcp, xot, or doq.');
    },
    transferCongestionTip(t) {
      const name = (t && (t.congestion_control || (t.path && t.path.congestion_control))) || '';
      return 'Linux TCP congestion-control algorithm for this socket'
        + (name ? ' (' + name + ')' : '')
        + '. It decides how aggressively TCP fills the path. Common values are cubic and bbr.';
    },
    pathFactRows(path, live) {
      if (!path) return [];
      const rows = [
        ['source', 'Source', 'Where these path numbers came from: Linux TCP socket stats, or QUIC connection stats for DoQ.'],
        ['congestion_control', 'TCP congestion control', 'Linux TCP algorithm that paces this socket, such as cubic or bbr.'],
        ['rtt_us', 'RTT ms', 'Latest round-trip time in milliseconds: how long a packet takes to the peer and back. The kernel and QUIC stack report microseconds; this view converts that sample.'],
        ['min_rtt_us', 'Min RTT ms', 'Lowest round-trip time seen on this connection, in milliseconds. Useful as the unloaded baseline.'],
        ['cwnd', 'cwnd', path.source === 'quic'
          ? 'Congestion window in bytes: how much data QUIC is currently willing to have in flight. It grows on a healthy path and shrinks after loss.'
          : 'Congestion window. Linux reports TCP cwnd in packets. MSS is the multiplier that turns that packet count into bytes (cwnd × MSS). It grows on a healthy path and shrinks after loss.'],
        ['snd_wscale', 'SND_WSCALE', 'Send window scale (Linux tcpi_snd_wscale). This is the TCP Window Scale shift for the peer’s advertised receive window. The shown multiplier is 2 to that power. Scale 7 means ×128, so a 16-bit window field can represent a much larger receive window. Scale 0 means window scaling was not used on this side.'],
        ['rcv_wscale', 'RCV_WSCALE', 'Receive window scale (Linux tcpi_rcv_wscale). This is the TCP Window Scale shift this signer uses when it advertises its own receive window. The shown multiplier is 2 to that power. Scale 7 means ×128. Scale 0 means this host advertised no window scaling.'],
        ['delivery_rate_bps', 'Delivery rate', 'Kernel estimate of how fast this connection is delivering data. Shown in bits per second; Linux reports the raw sample in bytes per second.'],
        ['total_retrans', 'Retransmits', 'TCP segments this socket has sent again because they were not acknowledged in time.'],
        ['bytes_retrans', 'Bytes retransmitted', 'How many bytes those TCP retransmits carried.'],
        ['lost', 'Kernel loss', 'Packets the Linux TCP stack currently considers lost on this connection.'],
        ['notsent_bytes', 'Not sent bytes', 'Bytes the signer already handed to the kernel, but TCP has not yet put on the wire. Shown only while the transfer is live. A large number means the sender is waiting on the network or the peer.'],
        ['rwnd_limited_us', 'rwnd limited µs', 'Microseconds this connection was held back by the peer’s receive window, meaning the other side was not reading fast enough.'],
        ['lost_packets', 'Lost packets', 'QUIC packets this connection counted as lost.'],
        ['sent_packets', 'Sent packets', 'QUIC packets sent on this connection.'],
        ['lost_bytes', 'Lost bytes', 'QUIC payload bytes counted as lost.'],
        ['congestion_events', 'Congestion events', 'Times the QUIC stack decided the path was congested and slowed down.'],
        ['current_mtu', 'MTU', 'Largest packet size QUIC is currently using on this path.'],
        ['udp_tx_bytes', 'UDP tx bytes', 'UDP bytes sent for this QUIC connection, including QUIC overhead.'],
        ['udp_rx_bytes', 'UDP rx bytes', 'UDP bytes received for this QUIC connection, including QUIC overhead.'],
      ];
      return rows.filter(([k]) => {
        if (path[k] == null) return false;
        // A finished socket can still snapshot leftover kernel queue bytes.
        if (k === 'notsent_bytes' && !live) return false;
        return true;
      }).map(([k, label, tip]) => ({
        k: label,
        v: k === 'delivery_rate_bps' ? this.fmtBitRateFromBytes(path[k])
          : k === 'cwnd' ? this.fmtCwnd(path)
          : (k === 'snd_wscale' || k === 'rcv_wscale') ? this.fmtWscale(path[k])
          : (k === 'rtt_us' || k === 'min_rtt_us') ? this.fmtRttMs(path[k])
          : path[k],
        tip,
      }));
    },
    notifyInLabel(z) {
      if (!z || !z.last_notify_in_unix_ms) return '—';
      return (z.last_notify_in_peer || 'peer') + ' · ' + new Date(z.last_notify_in_unix_ms).toISOString();
    },
    notifyOutLabel(z) {
      if (!z || !z.last_notify_out_unix_ms) return '—';
      return (z.last_notify_out_peer || 'peer') + ' · ' + (z.last_notify_out_outcome || '') + ' · ' + new Date(z.last_notify_out_unix_ms).toISOString();
    },
    peerLagLabel(z) {
      const peers = (z && z.peers) || [];
      if (!peers.length) return '—';
      return peers.map((p) => p.peer + ' ' + p.serial + '/' + p.published_serial).join(', ');
    },
    startRollIndexWatch() {
      this.pumpSse('/v1/rollover/stream', 'rollover_index', (body) => {
        this.applyRollIndex(body);
      }, { abortKey: '_rollAbort', liveKey: 'rollLive' });
    },
    applyRollIndex(body) {
      const list = (body && body.zones) || [];
      const by = {};
      for (const z of list) by[z.apex] = z;
      this.zones = (this.zones || []).map((z) => {
        const u = by[z.apex];
        if (u) {
          return {
            ...z,
            roll_phase: u.roll_phase,
            roll_method: u.roll_method,
            roll_strategy: u.roll_strategy || z.roll_strategy,
            strategy_overridden: !!u.strategy_overridden,
          };
        }
        if (z.roll_phase) {
          return { ...z, roll_phase: null, roll_method: null };
        }
        return z;
      });
      // Zones that appear only in the stream (should already be in list).
      for (const u of list) {
        if (!(this.zones || []).some((z) => z.apex === u.apex)) {
          this.zones.push({
            apex: u.apex,
            roll_phase: u.roll_phase,
            roll_method: u.roll_method,
            roll_strategy: u.roll_strategy,
            strategy_overridden: !!u.strategy_overridden,
          });
        }
      }
    },
    async loadRollover(apex) {
      this.rollStatus = null;
      this.strategyView = null;
      this.rollError = '';
      if (!this.features.key_rollover) return;
      try {
        this.rollStatus = await this.api(this.rollPath(apex));
        this.strategyView = await this.api(this.rollPath(apex, '/strategy'));
        this.suggestRollMethod();
      } catch (e) {
        this.rollError = String(e.message || e);
      }
    },
    /** True when no roll is running (idle, or last roll finished/aborted). */
    rollCanStart() {
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll) return true;
      return this.rollPhaseTerminal();
    },
    /** Pre-select strategy method for idle CSK/ZSK zones (avoids ZSK start on CSK-only). */
    suggestRollMethod() {
      if (this.rollMethod) return;
      const roll = this.rollStatus && this.rollStatus.roll;
      // Keep method locked while a roll is in progress; allow suggest after Done/Aborted.
      if (roll && !this.rollPhaseTerminal()) return;
      const eff = this.strategyView && this.strategyView.effective;
      if (!eff) return;
      const keys = (this.rollStatus && this.rollStatus.keys) || [];
      const active = keys.filter((k) => k.state === 'active' || k.state === 'published');
      const hasZsk = active.some((k) => k.role === 'zsk');
      const hasSep = active.some((k) => k.role === 'ksk' || k.role === 'csk' || k.role === 'ksk_or_csk');
      if (!hasZsk && hasSep && eff.method_ksk) this.rollMethod = eff.method_ksk;
      else if (hasZsk && eff.method_zsk) this.rollMethod = eff.method_zsk;
    },
    /** Human-readable instant in the browser's local timezone (with zone name). */
    fmtTs(t) {
      if (t == null) return '—';
      const d = new Date(Number(t) * 1000);
      if (Number.isNaN(d.getTime())) return String(t);
      try {
        return new Intl.DateTimeFormat(undefined, {
          year: 'numeric',
          month: 'short',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hour12: false,
          timeZoneName: 'short',
        }).format(d);
      } catch (_) {
        return d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
      }
    },
    fmtRelative(t) {
      if (t == null) return '—';
      void this.nowMs;
      const sec = Number(t) - Math.floor(this.nowMs / 1000);
      if (sec <= 0) return 'now (' + this.fmtTs(t) + ')';
      return 'in ' + this.fmtDuration(sec) + ' (' + this.fmtTs(t) + ')';
    },
    fmtInterval(s) {
      return s ? this.fmtDuration(s) : 'off';
    },
    strategyPresetBlurb(name) {
      switch (name) {
        case 'manual':
          return 'Daemon never advances; every gate waits for an operator.';
        case 'supervised':
          return 'You start the roll and ack parent DS / trust-anchor; propagation, resign, and remove-old auto-advance.';
        case 'automatic':
          return 'Daemon advances all gates except trust-anchor (always manual); no schedule unless intervals are set.';
        case 'lab_fast':
          return 'Like automatic: all gates auto except trust-anchor; tiny timing and short ZSK/KSK intervals (lab only).';
        default:
          return 'Configured or patched policy; gates and schedule shown below.';
      }
    },
    strategyPresetName(eff) {
      return (eff && eff.preset) || 'custom';
    },
    strategyLabelTitle(preset, overridden) {
      const name = preset || 'custom';
      let t = name + ' — ' + this.strategyPresetBlurb(name);
      if (overridden) t += ' (operator override)';
      return t;
    },
    /** trust_anchor gate is only live during an emergency_revoke roll. */
    strategyTrustAnchorActive() {
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll || this.rollPhaseTerminal()) return false;
      return roll.method === 'emergency_revoke';
    },
    strategyGateTooltip(id, policy, eff) {
      const preset = this.strategyPresetName(eff);
      const mode = policy === 'auto' ? 'Advances automatically.' : 'Waits for an operator.';
      const tips = {
        start: 'Gate before the roll leaves its first phase. ' + mode,
        propagation: 'Wait until signatures / DNSKEY have propagated (RFC 7583 timing). ' + mode,
        resign: 'Wait until zone resign progress reaches the threshold for this step. ' + mode,
        parent_ds: 'Parent must publish DS for the successor key (probe + ack / parent agent). ' + mode,
        parent_ds_remove: 'Parent must remove DS for the predecessor key. ' + mode,
        remove_old: 'Retire and unpublish the old DNSKEY from the child. ' + mode,
      };
      if (id === 'trust_anchor') {
        let tip =
          'Only applies to method emergency_revoke (phases revoking / wait_trust_anchor). '
          + 'Ordinary ZSK, KSK, CSK, and algorithm rolls never use this gate — those wait on '
          + 'parent_ds / parent_ds_remove (parent publishes or removes DS), not trust anchors. '
          + 'RFC 5011 is about resolvers that pin a DNSKEY as a trust anchor (e.g. the root); '
          + 'this signer cannot observe whether those validators have accepted a new TA, so an '
          + 'operator must ack trust_anchor_seen before the roll can leave that phase.';
        if (policy === 'manual' && (preset === 'automatic' || preset === 'lab_fast')) {
          tip += ' Kept manual even on ' + preset + ' for that reason (not a misconfiguration).';
        }
        if (!this.strategyTrustAnchorActive()) {
          tip += ' Greyed out until an emergency_revoke roll is in progress.';
        }
        return tip;
      }
      return tips[id] || mode;
    },
    strategyGateEntries(eff) {
      const gates = (eff && eff.gates) || {};
      const keys = [
        'start', 'propagation', 'resign', 'parent_ds',
        'parent_ds_remove', 'trust_anchor', 'remove_old',
      ];
      return keys.map((id) => {
        const policy = gates[id] || 'manual';
        const inactive = id === 'trust_anchor' && !this.strategyTrustAnchorActive();
        return {
          id,
          label: this.gateLabel(id),
          policy,
          inactive,
          tip: this.strategyGateTooltip(id, policy, eff),
        };
      });
    },
    strategySummaryLine() {
      const eff = this.strategyView && this.strategyView.effective;
      if (!eff && !this.strategyView) return '';
      const name = this.strategyPresetName(eff);
      const auto = eff && eff.auto_advance ? 'auto-advance on' : 'auto-advance off';
      const ov = this.strategyView && this.strategyView.overridden ? ' · override' : '';
      return name + ' · ' + auto + ov;
    },
    /**
     * Which logical gate the current roll step maps to (for matrix highlight + hints).
     * Same mapping as rollCurrentGatePolicy, but returns the gate id.
     */
    strategyCurrentGateName() {
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll || this.rollPhaseTerminal()) return '';
      const blockers = roll.blockers || [];
      const b = blockers.length ? String(blockers[0]) : '';
      if (b.startsWith('propagation')) return 'propagation';
      if (b.startsWith('resign_')) return 'resign';
      if (b === 'waiting_parent_ds') return 'parent_ds';
      if (b === 'waiting_parent_ds_remove') return 'parent_ds_remove';
      if (b === 'waiting_trust_anchor') return 'trust_anchor';
      if (b.startsWith('waiting_parent_ds_rollback') || b.startsWith('waiting_parent_ds_remove_rollback')) {
        return '';
      }
      if (b.startsWith('manual:') || b.startsWith('diverged:')) return '';
      const phase = roll.phase;
      if (phase === 'remove_old' || phase === 'retire_old') return 'remove_old';
      if (phase === 'wait_trust_anchor' || phase === 'revoking') return 'trust_anchor';
      if (phase === 'wait_parent_ds') return 'parent_ds';
      if (phase === 'wait_parent_ds_remove') return 'parent_ds_remove';
      return '';
    },
    rollBadgeTitle(z) {
      const parts = [];
      if (z.roll_method) parts.push(this.methodLabel(z.roll_method));
      if (z.roll_phase) parts.push(this.phaseLabel(z.roll_phase) + ' (' + z.roll_phase + ')');
      if (z.roll_strategy) {
        parts.push('strategy ' + z.roll_strategy + (z.strategy_overridden ? ' (override)' : ''));
      }
      return parts.join(' · ') || this.strategyLabelTitle(z.roll_strategy, z.strategy_overridden);
    },
    rollBadgeText(z) {
      if (!z || !z.roll_phase) return '';
      const prefix = (z.blocked || z.frozen) ? ' · ' : '';
      return prefix + 'ROLL ' + this.phaseLabel(z.roll_phase);
    },
    /** Zones with a non-terminal roll_phase (active key roll). */
    zonesInRoll() {
      const done = { done: 1, aborted: 1, diverged: 1 };
      return (this.zones || []).filter((z) => z.roll_phase && !done[z.roll_phase]);
    },
    rollAckKind() {
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll) return '';
      const w = roll.waiting_on_parent;
      if (w && w.ack_kind) return w.ack_kind;
      const cur = (roll.timeline || []).find((s) => s.status === 'current' && s.needs_approval);
      if (cur && cur.approval_kind && cur.approval_kind !== 'advance') return cur.approval_kind;
      return '';
    },
    rollPhaseTerminal() {
      const p = this.rollStatus && this.rollStatus.roll && this.rollStatus.roll.phase;
      return p === 'done' || p === 'aborted' || p === 'diverged';
    },
    /**
     * Mirror of RolloverStrategy::gate_for_state — 'manual' | 'auto'.
     * When auto_advance is off, every step is manual for the operator.
     */
    rollCurrentGatePolicy() {
      const eff = this.strategyView && this.strategyView.effective;
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll) return 'manual';
      if (!eff || !eff.auto_advance) return 'manual';
      const gates = eff.gates || {};
      const blockers = roll.blockers || [];
      const b = blockers.length ? String(blockers[0]) : '';
      if (b.startsWith('propagation')) return gates.propagation || 'manual';
      if (b.startsWith('resign_')) return gates.resign || 'manual';
      if (b === 'waiting_parent_ds') return gates.parent_ds || 'manual';
      if (b === 'waiting_parent_ds_remove') return gates.parent_ds_remove || 'manual';
      if (b === 'waiting_trust_anchor') return gates.trust_anchor || 'manual';
      if (b.startsWith('waiting_parent_ds_rollback') || b.startsWith('waiting_parent_ds_remove_rollback')) {
        return 'manual';
      }
      if (b.startsWith('manual:') || b.startsWith('diverged:')) return 'manual';
      const phase = roll.phase;
      if (phase === 'remove_old' || phase === 'retire_old') return gates.remove_old || 'manual';
      if (phase === 'wait_trust_anchor' || phase === 'revoking') return gates.trust_anchor || 'manual';
      if (phase === 'wait_parent_ds') return gates.parent_ds || 'manual';
      if (phase === 'wait_parent_ds_remove') return gates.parent_ds_remove || 'manual';
      return 'auto';
    },
    /** Operator must click Advance (daemon will not auto-advance this gate). */
    rollNeedsManualAdvance() {
      return this.rollCurrentGatePolicy() === 'manual';
    },
    rollShowAdvanceButton() {
      return !this.rollNeedsApproval()
        && this.rollCanAdvance()
        && this.rollNeedsManualAdvance();
    },
    /** Gates clear, but strategy will advance without a click. */
    rollShowAutoAdvanceHint() {
      return !this.rollNeedsApproval()
        && this.rollCanAdvance()
        && !this.rollNeedsManualAdvance();
    },
    /** Blocked + manual gate → show JFDI break-glass. Auto waits quietly. */
    rollShowJfdiPanel() {
      if (this.rollCanAdvance()) return false;
      if (this.rollNeedsApproval()) return true; // parent ack path + optional JFDI
      return this.rollNeedsManualAdvance();
    },
    rollCanAdvance() {
      void this.nowMs;
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll || this.rollPhaseTerminal()) return false;
      if (roll.waiting_on_parent) return false;
      const dkev = roll.dnskey_evidence;
      if (dkev && dkev.content_ok === false) return false;
      const now = Math.floor(this.nowMs / 1000);
      const at = roll.next_eligible_at != null ? Number(roll.next_eligible_at) : null;
      if (at != null && at > now) return false;
      const blockers = roll.blockers || [];
      if (blockers.some((b) => String(b).startsWith('resign_'))) return false;
      if (blockers.some((b) => String(b).startsWith('waiting_'))) return false;
      // Server said clear, or only a propagation blocker that has now elapsed.
      if (typeof roll.can_advance === 'boolean') {
        if (roll.can_advance) return true;
        // Stale can_advance=false from SSE while propagation timer has elapsed locally.
        if (at != null && at <= now && blockers.every((b) => String(b).startsWith('propagation'))) {
          // Still honor live DNSKEY evidence attached on the roll.
          if (dkev && dkev.content_ok === false) return false;
          return true;
        }
        return false;
      }
      return at == null || at <= now;
    },
    rollWaitExplain() {
      void this.nowMs;
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll || !roll.wait_explain) return null;
      const w = roll.wait_explain;
      // Refresh remaining locally so the countdown moves between SSE updates.
      if (w.eligible_at != null) {
        const now = Math.floor(this.nowMs / 1000);
        const left = Math.max(0, Number(w.eligible_at) - now);
        return Object.assign({}, w, { remaining_secs: left });
      }
      return w;
    },
    /** One-line countdown / cleared status for the wait card. */
    rollWaitRemainingLabel() {
      const w = this.rollWaitExplain();
      if (!w || w.remaining_secs == null) return '';
      if (w.remaining_secs > 0) {
        return 'Remaining ' + this.fmtDuration(w.remaining_secs)
          + (w.eligible_at ? (' · clears ' + this.fmtTs(w.eligible_at)) : '');
      }
      return w.eligible_at
        ? ('Timer cleared ' + this.fmtTs(w.eligible_at))
        : 'Timer cleared';
    },
    rollAdvanceBlockedReason() {
      void this.nowMs;
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll) return 'Advance is not available.';
      const now = Math.floor(this.nowMs / 1000);
      const blockers = roll.blockers || [];
      const at = roll.next_eligible_at != null ? Number(roll.next_eligible_at) : null;
      const wx = this.rollWaitExplain();

      // Prefer structured wait_explain when a timer is running.
      if (wx && wx.eligible_at != null && Number(wx.eligible_at) > now) {
        const left = Number(wx.remaining_secs != null ? wx.remaining_secs : (wx.eligible_at - now));
        const formula = wx.formula ? (' · ' + wx.formula) : '';
        return wx.title + ' until ' + this.fmtTs(wx.eligible_at)
          + ' (' + this.fmtDuration(left) + ' remaining)' + formula;
      }
      if (wx && (wx.kind === 'resign' || wx.kind === 'parent_ack' || wx.kind === 'trust_anchor' || wx.kind === 'manual')) {
        return wx.title + (wx.why ? (': ' + wx.why) : '');
      }

      // Live propagation / publish-safety countdown (prefer structured fields).
      let propUntil = at;
      for (const b of blockers) {
        const m = String(b).match(/^propagation\(until=(\d+)\)$/);
        if (m) propUntil = Number(m[1]);
      }
      if (propUntil == null && roll.advance_blocked_reason) {
        const raw = String(roll.advance_blocked_reason);
        const mUnix = raw.match(/until\s+(\d{9,})/);
        if (mUnix) {
          propUntil = Number(mUnix[1]);
        } else {
          const mIso = raw.match(/until\s+(\d{4}-\d{2}-\d{2}T[^\s(]+)/);
          if (mIso) {
            const ms = Date.parse(mIso[1]);
            if (!Number.isNaN(ms)) propUntil = Math.floor(ms / 1000);
          }
        }
      }
      if (propUntil != null && propUntil > now) {
        const left = propUntil - now;
        return 'Propagation / publish-safety wait until '
          + this.fmtTs(propUntil)
          + ' (' + this.fmtDuration(left) + ' remaining)';
      }

      const resign = blockers.find((b) => String(b).startsWith('resign_'));
      if (resign) {
        const m = String(resign).match(/resign_(\d+)%/);
        const pct = m ? m[1] : '?';
        return 'Keyset resign incomplete (' + pct + '% reported; need 100%)';
      }
      if (roll.waiting_on_parent) {
        const ev = roll.waiting_on_parent.evidence;
        if (ev && ev.content_ok && !ev.ok && ev.eligible_at != null) {
          const left = Math.max(0, Number(ev.eligible_at) - now);
          return 'Parent DS matches; wait DS TTL soak ('
            + this.fmtDuration(left) + ' remaining, TTL '
            + (ev.ttl_ds || '?') + 's) before ack';
        }
        if (ev && ev.ok === false) {
          return (ev.summary || 'DS parent checks fail.')
            + (ev.details && ev.details.length ? ' ' + ev.details.join(' ') : '');
        }
        return roll.advance_blocked_reason
          || ('Waiting on parent: ' + (roll.waiting_on_parent.action || 'ack'));
      }
      const dkev = roll.dnskey_evidence;
      if (dkev && dkev.content_ok === false) {
        return (dkev.summary || 'DNSKEY live checks fail.')
          + (dkev.details && dkev.details.length ? ' ' + dkev.details.join(' ') : '');
      }
      if (roll.advance_blocked_reason) {
        // Rewrite any leftover raw unix seconds in server text.
        return String(roll.advance_blocked_reason)
          .replace(/until\s+(\d{9,})/g, (_, u) => 'until ' + this.fmtTs(Number(u)))
          .replace(/\((\d+)s remaining\)/g, (_, s) => '(' + this.fmtDuration(Number(s)) + ' remaining)');
      }
      if (blockers.length) return blockers.join('; ');
      return roll.recommended_action || 'Safety gates are not clear yet.';
    },
    rollNeedsApproval() {
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll) return false;
      if (roll.waiting_on_parent) return true;
      return (roll.timeline || []).some((s) => s.status === 'current' && s.needs_approval);
    },
    rollApprovalLabel() {
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll) return 'Approve';
      if (roll.waiting_on_parent && roll.waiting_on_parent.action === 'publish') {
        return 'Approve new DS at parent';
      }
      if (roll.waiting_on_parent && roll.waiting_on_parent.action === 'remove') {
        return 'Approve old DS removal';
      }
      if (roll.waiting_on_parent && roll.waiting_on_parent.action === 'rollback_remove_new') {
        return 'Approve new DS removed (rollback)';
      }
      if (roll.waiting_on_parent && roll.waiting_on_parent.action === 'rollback_restore_old') {
        return 'Approve old DS restored (rollback)';
      }
      const cur = (roll.timeline || []).find((s) => s.status === 'current' && s.needs_approval);
      return (cur && cur.approval_label) || 'Approve';
    },
    rollWaitingOnParent() {
      return !!(this.rollStatus?.roll?.waiting_on_parent);
    },
    rollParentEvidenceAction() {
      return this.rollStatus?.roll?.waiting_on_parent?.action || '';
    },
    rollParentEvidenceIsRemove() {
      const a = this.rollParentEvidenceAction();
      return a === 'remove' || a === 'rollback_remove_new';
    },
    rollParentEvidenceLabel() {
      if (this.rollParentEvidenceIsRemove()) return 'Parent DS removal check';
      if (this.rollParentEvidenceAction() === 'rollback_restore_old') {
        return 'Parent DS restore check (rollback)';
      }
      return 'Parent DS publish check';
    },
    rollEvidence() {
      return this.rollStatus?.roll?.waiting_on_parent?.evidence || null;
    },
    rollEvidencePendingTtl() {
      const ev = this.rollEvidence();
      return !!(ev && ev.content_ok && !ev.ok && ev.eligible_at);
    },
    rollEvidenceTtlLeft() {
      const ev = this.rollEvidence();
      if (!ev || ev.eligible_at == null) return 0;
      const now = Math.floor((this.nowMs || Date.now()) / 1000);
      return Math.max(0, Number(ev.eligible_at) - now);
    },
    rollEvidencePanelClass() {
      const ev = this.rollEvidence();
      if (!ev) return 'missing';
      if (ev.ok) return 'ok';
      if (this.rollEvidencePendingTtl()) return 'soak';
      return 'fail';
    },
    rollEvidenceStatusText() {
      const ev = this.rollEvidence();
      const remove = this.rollParentEvidenceIsRemove();
      if (!ev) {
        return 'Ack-only: no live parent DS probe on this zone '
          + '(set [zones.parent_ds] require_parent_evidence = true to verify DS at the parent).';
      }
      if (ev.ok) {
        return ev.summary
          || (remove
            ? 'Old DS gone at configured parent servers; ack allowed.'
            : 'Parent DS matches at configured parent servers; ack allowed.');
      }
      if (this.rollEvidencePendingTtl()) {
        return (remove
          ? 'Old DS removed at parent. Waiting DS TTL soak ('
          : 'Parent DS matches. Waiting DS TTL soak (')
          + this.fmtDuration(this.rollEvidenceTtlLeft())
          + ' remaining; TTL ' + (ev.ttl_ds || 0) + 's) before ack is allowed.';
      }
      return ev.summary
        || (remove
          ? 'Old DS still present (or not confirmed removed) at configured parent servers.'
          : 'Parent DS does not match yet at configured parent servers.');
    },
    rollApproveBlockedByEvidence() {
      const ev = this.rollEvidence();
      // When evidence is attached, Approve requires content match + DS TTL soak.
      return !!(ev && ev.ok === false);
    },
    async rollRefreshDs() {
      const apex = this.rollApex || (this.zoneDetail && this.zoneDetail.apex);
      if (!apex) return;
      await this.withBusy('roll:refresh-ds', async () => {
        this.rollStatus = await this.api(this.rollPath(apex) + '?refresh_ds=true');
      }, 'DS check refreshed');
    },
    rollDnskeyEvidence() {
      return this.rollStatus?.roll?.dnskey_evidence || null;
    },
    rollDnskeyPublishPhase() {
      const phase = this.rollStatus?.roll?.phase;
      return phase === 'prepublish' || phase === 'double_sign' || phase === 'activate_new';
    },
    rollShowDnskeyEvidence() {
      return !!(this.rollDnskeyEvidence() || this.rollDnskeyPublishPhase());
    },
    rollDnskeyEvidencePanelClass() {
      const ev = this.rollDnskeyEvidence();
      if (!ev) return 'missing';
      if (ev.ok || ev.content_ok) return 'ok';
      return 'fail';
    },
    rollDnskeyEvidenceStatusText() {
      const ev = this.rollDnskeyEvidence();
      if (!ev) {
        return 'No DNSKEY publish probe attached '
          + '(enable [zones.dnskey_evidence] require_dnskey_evidence; default is on).';
      }
      if (ev.ok || ev.content_ok) {
        return ev.summary || 'Successor DNSKEY tags visible at configured auth servers.';
      }
      return ev.summary || 'Successor DNSKEY not yet visible at configured auth servers.';
    },
    async rollRefreshDnskey() {
      const apex = this.rollApex || (this.zoneDetail && this.zoneDetail.apex);
      if (!apex) return;
      await this.withBusy('roll:refresh-dnskey', async () => {
        this.rollStatus = await this.api(this.rollPath(apex) + '?refresh_dnskey=true');
      }, 'DNSKEY check refreshed');
    },
    rollApprove() {
      if (this.rollApproveBlockedByEvidence()) return;
      const kind = this.rollAckKind();
      if (kind) {
        const ev = this.rollEvidence();
        const evDetail = (ev && ev.ok === false)
          ? ((ev.summary || 'DS parent checks fail.')
            + (ev.details && ev.details.length ? ' ' + ev.details.join(' ') : '')
            + ' Approval will be rejected until parent DS matches and DS TTL has elapsed.')
          : 'Confirms the external gate so the roll can continue.';
        this.askConfirm({
          title: this.rollApprovalLabel() + '?',
          detail: evDetail,
          confirmLabel: this.rollApprovalLabel(),
          run: () => this.rollRun('roll:approve', '/ack', { body: JSON.stringify({ kind }) }, 'Approved'),
        });
        return;
      }
      // Manual gate → advance once.
      this.askConfirm({
        title: this.rollApprovalLabel() + '?',
        detail: 'Advances the rollover past the current manual hold.',
        confirmLabel: 'Approve',
        run: () => this.rollRun('roll:approve', '/advance', { body: JSON.stringify({ resign_percent: 100 }) }, 'Approved'),
      });
    },
    async rollRun(key, suffix, opts, okMsg) {
      const apex = this.rollApex || (this.zoneDetail && this.zoneDetail.apex);
      if (!apex) return;
      await this.withBusy(key, async () => {
        await this.api(this.rollPath(apex, suffix), { method: 'POST', ...(opts || {}) });
        await this.openRoll(apex);
        await this.loadZones();
      }, okMsg);
    },
    rollStart() {
      const apex = this.rollApex;
      if (!this.rollMethod) return;
      if (this.rollMethod === 'algorithm' && !String(this.rollAlgorithm || '').trim()) {
        this.error = 'Algorithm rolls require a target algorithm (number or mnemonic).';
        return;
      }
      const body = { method: this.rollMethod };
      const alg = String(this.rollAlgorithm || '').trim();
      if (alg) body.algorithm = alg;
      const succ = String(this.rollSuccessor || '').trim();
      if (succ) body.successor = succ;
      const bits = String(this.rollBits || '').trim();
      if (bits) {
        const n = Number(bits);
        if (!Number.isFinite(n) || n <= 0) {
          this.error = 'RSA bits must be a positive number (2048, 3072, 4096, or 8192).';
          return;
        }
        body.bits = n;
      }
      if (this.rollMethod === 'algorithm' && this.rollAlgorithmCsk) {
        body.algorithm_csk = true;
      }
      let detail = 'Generates successor key(s) and begins the ' + this.rollMethod + ' roll.';
      if (this.rollMethod === 'algorithm') {
        detail = 'Publishes and dual-signs with algorithm ' + alg + ', then drives parent DS add/remove.';
      }
      this.askConfirm({
        title: 'Start rollover for ' + (apex || '') + '?',
        detail,
        confirmLabel: 'Start rollover',
        run: () => this.rollRun('roll:start', '', { body: JSON.stringify(body) }, 'Rollover started'),
      });
    },
    rollAdvance() {
      if (!this.rollShowAdvanceButton()) return;
      this.rollRun('roll:advance', '/advance', { body: JSON.stringify({ resign_percent: 100 }) }, 'Rollover advanced');
    },
    rollCanRollback() {
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll || this.rollPhaseTerminal()) return false;
      if (typeof roll.can_rollback === 'boolean') return roll.can_rollback;
      return (roll.undo_depth || 0) > 0;
    },
    rollRollbackBlockedReason() {
      const roll = this.rollStatus && this.rollStatus.roll;
      if (!roll) return 'Rollback is not available.';
      return roll.rollback_blocked_reason || 'Cannot roll back this step.';
    },
    rollRollback() {
      if (!this.rollCanRollback()) return;
      this.askConfirm({
        title: 'Roll back one step?',
        detail: 'Restores key timings from before the last advance. If parent DS was already changed, you must reverse that at the parent (or wait for the parent-agent) before local restore finishes.',
        confirmLabel: 'Roll back',
        danger: true,
        run: () => this.rollRun('roll:rollback', '/rollback', { method: 'POST' }, 'Rolled back'),
      });
    },
    rollSafeAbort() {
      this.askConfirm({
        title: 'Safe abort?',
        detail: 'Rolls back as far as safely possible, then aborts. Stops if a parent DS reverse is required. Does not undo irreversible steps (purge / revoke).',
        confirmLabel: 'Safe abort',
        danger: true,
        run: () => this.rollRun('roll:safe-abort', '/safe-abort', { method: 'POST' }, 'Safe abort done'),
      });
    },
    rollAbort() {
      this.askConfirm({
        title: 'Raw abort (no undo)?',
        detail: 'Stops the roll state machine only. Key timings and parent DS changes are left as-is — this can leave a messy zone. Prefer Safe abort.',
        confirmLabel: 'Raw abort',
        danger: true,
        run: () => this.rollRun('roll:abort', '/abort', {}, 'Rollover aborted'),
      });
    },
    rollJfdi() {
      const reason = this.jfdiReason.trim();
      if (!reason) return;
      const roll = this.rollStatus && this.rollStatus.roll;
      const onRollbackWait = roll && roll.waiting_on_parent
        && String(roll.waiting_on_parent.action || '').startsWith('rollback');
      const why = onRollbackWait
        ? this.rollRollbackBlockedReason()
        : this.rollAdvanceBlockedReason();
      this.askConfirm({
        title: onRollbackWait ? 'Force rollback (JFDI)?' : 'Force advance (JFDI)?',
        detail: 'WARNING: ' + why + ' — Forces past safety gates. Reason logged: “' + reason + '”.',
        confirmLabel: 'Force',
        danger: true,
        run: async () => {
          if (onRollbackWait) {
            await this.rollRun('roll:jfdi', '/rollback', {
              method: 'POST',
              headers: { 'X-DWG-JFDI': reason },
            }, 'Rolled back (JFDI)');
          } else {
            await this.rollRun('roll:jfdi', '/advance', {
              body: JSON.stringify({ resign_percent: 100 }),
              headers: { 'X-DWG-JFDI': reason },
            }, 'Advanced (JFDI)');
          }
          this.jfdiReason = '';
        },
      });
    },
    async strategySave() {
      const apex = this.rollApex;
      const reason = this.strategyReason.trim();
      if (!apex || !reason) return;
      const body = { reason };
      if (this.strategyPreset) body.preset = this.strategyPreset;
      if (this.strategyAuto !== '') body.auto_advance = this.strategyAuto === 'true';
      const zsk = Number(this.strategyZsk);
      const ksk = Number(this.strategyKsk);
      if (this.strategyZsk !== null && this.strategyZsk !== '' && Number.isFinite(zsk)) {
        body.zsk_interval_secs = zsk;
      }
      if (this.strategyKsk !== null && this.strategyKsk !== '' && Number.isFinite(ksk)) {
        body.ksk_interval_secs = ksk;
      }
      await this.withBusy('roll:strategy', async () => {
        await this.api(this.rollPath(apex, '/strategy'), { method: 'PUT', body: JSON.stringify(body) });
        this.strategyReason = '';
        this.strategyPreset = '';
        this.strategyAuto = '';
        this.strategyZsk = null;
        this.strategyKsk = null;
        await this.openRoll(apex);
      }, 'Strategy override set');
    },
    strategyClear() {
      const apex = this.rollApex;
      if (!apex) return;
      this.askConfirm({
        title: 'Clear strategy override?',
        detail: 'Reverts ' + apex + ' to its configured rollover strategy.',
        confirmLabel: 'Clear override',
        run: () => this.withBusy('roll:strategy-clear', async () => {
          await this.api(this.rollPath(apex, '/strategy'), { method: 'DELETE' });
          await this.openRoll(apex);
        }, 'Override cleared'),
      });
    },
    mintZoneKey() {
      const apex = this.zoneDetail && this.zoneDetail.apex;
      if (!apex) return;
      const m = this.mint;
      const body = { algorithm: String(m.algorithm).trim(), role: m.role, engine: m.engine };
      if (m.engine !== 'disk' && m.hsm_server) body.hsm_server = m.hsm_server.trim();
      if (typeof m.size === 'number') body.size = m.size;
      this.mintOpen = false;
      this.askConfirm({
        title: 'Mint ' + m.role.toUpperCase() + ' for ' + apex + '?',
        detail: 'Generates a new ' + m.engine + ' key (alg ' + body.algorithm + ') in the zone key directory and reloads keys.',
        confirmLabel: 'Mint key',
        run: () => this.withBusy('keys:mint', async () => {
          await this.api('/v1/zones/' + encodeURIComponent(apex) + '/keys', {
            method: 'POST',
            body: JSON.stringify(body),
          });
          await this.openZone(apex);
        }, 'Key minted'),
      });
    },
    async loadReviews() {
      try {
        const r = await this.api('/v1/reviews');
        this.reviews = (r && r.reviews) || [];
      } catch (e) { this.error = String(e.message || e); }
    },
    reviewDecide(r, action) {
      const approve = action === 'approve';
      this.askConfirm({
        title: (approve ? 'Approve' : 'Reject') + ' held publish for ' + r.zone + '?',
        detail: approve
          ? 'Publishes now with the review gate bypassed (re-signed from current state).'
          : 'Discards the held candidate. Changes stay dirty and a new candidate is held on the next publish tick.',
        confirmLabel: approve ? 'Approve' : 'Reject',
        danger: !approve,
        run: () => this.withBusy('review:' + action + ':' + r.id, async () => {
          await this.api('/v1/reviews/' + encodeURIComponent(r.id) + '/' + action, { method: 'POST' });
          await this.loadReviews();
        }, approve ? 'Review approved' : 'Review rejected'),
      });
    },
    zoneActionLabel(action) {
      const map = {
        'refresh': 'Queued refresh',
        'publish': 'Published',
        'notify': 'NOTIFY sent',
        'block': 'Zone blocked',
        'unblock': 'Zone unblocked',
        'freeze': 'Zone frozen',
        'unfreeze': 'Zone unfrozen',
        'keys/reload': 'Keys reloaded',
        'resign/pause': 'Resign paused',
        'resign/resume': 'Resign resumed',
      };
      if (action === 'refresh') return 'Queued refresh';
      return map[action] || 'Done';
    },
    async zoneAction(action, body) {
      const apex = this.zoneDetail && this.zoneDetail.apex;
      if (!apex) return;
      const key = 'zone:' + action;
      const run = () => this.withBusy(key, async () => {
        const path = '/v1/zones/' + encodeURIComponent(apex) + '/' + action;
        await this.api(path, { method: 'POST', body: body ? JSON.stringify(body) : undefined });
        await this.openZone(apex);
      }, this.zoneActionLabel(action));

      const big = {
        block: {
          title: 'Block ' + apex + '?',
          detail: 'AXFR/IXFR will be REFUSED (EDE 18). Outbound NOTIFY and DDNS stop until unblocked.',
          confirmLabel: 'Block zone',
          danger: true,
        },
        unblock: {
          title: 'Unblock ' + apex + '?',
          detail: 'Transfers resume. If dirty and due (and not frozen), a publish + NOTIFY may run.',
          confirmLabel: 'Unblock zone',
        },
        freeze: {
          title: 'Freeze ' + apex + '?',
          detail: 'Holds the current signed serial. Dirty changes accumulate; auto publish is held. Manual Publish/Notify still work.',
          confirmLabel: 'Freeze zone',
          danger: true,
        },
        unfreeze: {
          title: 'Unfreeze ' + apex + '?',
          detail: 'Auto publish timer resumes for dirty changes. Nothing is published immediately.',
          confirmLabel: 'Unfreeze zone',
        },
        publish: {
          title: 'Publish ' + apex + ' now?',
          detail: 'Coalesce dirty changes into the signed view and notify peers (unless blocked).',
          confirmLabel: 'Publish now',
        },
      };

      if (action === 'refresh' && body && body.axfr) {
        this.askConfirm({
          title: 'Force AXFR for ' + apex + '?',
          detail: 'Skip IXFR and pull a full zone transfer from upstream.',
          confirmLabel: 'Force AXFR',
          danger: true,
          run,
        });
        return;
      }
      if (big[action]) {
        this.askConfirm({ ...big[action], run });
        return;
      }
      await run();
    },
    async post(path, key, okMsg) {
      await this.withBusy(key || path, async () => {
        await this.api(path, { method: 'POST' });
      }, okMsg || 'Done');
    },
    daemonReload() {
      this.askConfirm({
        title: 'Soft-reload config?',
        detail: 'Re-read TOML and apply non-disruptive changes. Disruptive settings are skipped.',
        confirmLabel: 'Reload',
        run: () => this.withBusy('daemon:reload', async () => {
          await this.api('/v1/reload', { method: 'POST' });
          await this.refreshDash();
        }, 'Config reloaded'),
      });
    },
    async loadConfigDump(kind) {
      const key = kind === 'effective' ? 'config:effective' : 'config:loaded';
      const path = kind === 'effective' ? '/v1/config/effective' : '/v1/config';
      await this.withBusy(key, async () => {
        const r = await fetch(this.url(path), {
          credentials: 'include',
          headers: this.headers(),
        });
        const text = await r.text();
        if (r.status === 401) {
          this.needLogin = true;
          throw new Error('unauthorized');
        }
        if (!r.ok) {
          let detail = text;
          try {
            const j = JSON.parse(text);
            detail = j.detail || j.error || text;
          } catch (_) {}
          throw new Error(detail || ('HTTP ' + r.status));
        }
        this.cfgDump = text;
        this.cfgKind = kind;
      });
    },
    downloadConfigDump() {
      if (!this.cfgDump) return;
      const name = this.cfgKind === 'effective' ? 'effective.toml' : 'loaded.toml';
      const blob = new Blob([this.cfgDump], { type: 'text/plain' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = name;
      a.click();
      URL.revokeObjectURL(a.href);
    },
    currentLogLevel() {
      if (this.status && this.status.log_level) {
        return String(this.status.log_level).toLowerCase();
      }
      return 'info';
    },
    async applyLogLevel(next) {
      await this.withBusy('daemon:log', async () => {
        await this.api('/v1/log-level', { method: 'PUT', body: JSON.stringify({ level: next }) });
        await this.refreshDash();
      }, 'Log level → ' + next.toUpperCase());
      // Snap select to server value (covers PUT failure and success).
      this.logLevel = this.currentLogLevel();
    },
    async setLevel(level) {
      const next = String(level || '').toLowerCase();
      const prev = this.currentLogLevel();
      // x-model already moved the select; keep UI on the server value until apply.
      this.logLevel = prev;
      if (!next || next === prev) return;
      if (next === 'debug') {
        this.askConfirm({
          title: 'Enable DEBUG logging?',
          detail: 'DEBUG generates a lot of log activity and can impact performance and disk use.',
          confirmLabel: 'Enable DEBUG',
          danger: true,
          run: () => this.applyLogLevel('debug'),
        });
        return;
      }
      await this.applyLogLevel(next);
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
      const body = { name: this.newKeyName, privileges };
      if (this.tenantMode && !this.canAdmin && (this.tenantGroups || []).length) {
        body.groups = this.tenantGroups.map((g) => ({
          name: g.group,
          privileges: (g.privileges && g.privileges.view !== undefined)
            ? Object.keys(g.privileges).filter((k) => g.privileges[k] && k !== 'tenant_admin' && k !== 'keys')
            : ['view'],
        }));
        body.privileges = [];
      }
      await this.withBusy('apikey:mint', async () => {
        const r = await this.api('/v1/api-keys', {
          method: 'POST',
          body: JSON.stringify(body),
        });
        this.mintedSecret = r.secret;
        this.newKeyName = '';
        await this.loadKeys();
      }, 'API key minted');
    },
    revokeKey(id) {
      this.askConfirm({
        title: 'Revoke API key?',
        detail: 'This key stops working immediately and cannot be restored.',
        confirmLabel: 'Revoke',
        danger: true,
        run: () => this.withBusy('apikey:revoke:' + id, async () => {
          await this.api('/v1/api-keys/' + encodeURIComponent(id), { method: 'DELETE' });
          await this.loadKeys();
        }, 'API key revoked'),
      });
    },
    copySecret() {
      navigator.clipboard.writeText(this.mintedSecret);
      this.flashOk('Copied', 'copy');
    },
    fmtBytes(n) {
      if (n == null) return '—';
      const u = ['B','KB','MB','GB'];
      let i = 0; let v = Number(n);
      while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
      return v.toFixed(i ? 1 : 0) + ' ' + u[i];
    },
    /** TCP cwnd is packets; show the MSS multiplier and the byte window. QUIC cwnd is already bytes. */
    fmtCwnd(path) {
      if (!path || path.cwnd == null) return '—';
      const cwnd = Number(path.cwnd);
      if (!Number.isFinite(cwnd)) return '—';
      if (path.source === 'quic') return this.fmtBytes(cwnd);
      const mss = Number(path.mss);
      if (Number.isFinite(mss) && mss > 0) {
        return cwnd + ' × ' + mss + ' B MSS (' + this.fmtBytes(cwnd * mss) + ')';
      }
      return String(cwnd);
    },
    /** Window scale is a shift; show the shift and the 2^n multiplier. */
    fmtWscale(n) {
      const scale = Number(n);
      if (!Number.isFinite(scale) || scale < 0) return '—';
      return scale + ' (×' + (2 ** scale) + ')';
    },
    /** Linux TCP delivery rate is bytes/s; show network-style bit rates. */
    fmtBitRateFromBytes(n) {
      if (n == null || n === '') return '—';
      let v = Number(n) * 8;
      if (!Number.isFinite(v)) return '—';
      const u = ['b/s', 'kb/s', 'Mb/s', 'Gb/s', 'Tb/s'];
      let i = 0;
      while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
      const digits = i === 0 ? 0 : (v >= 100 ? 0 : v >= 10 ? 1 : 2);
      return v.toFixed(digits).replace(/\.0+$/, '').replace(/(\.\d)0$/, '$1') + ' ' + u[i];
    },
    basename(p) {
      if (!p) return '—';
      const parts = String(p).split(/[/\\]/);
      return parts[parts.length - 1] || p;
    },
    keyStateLabel(state) {
      switch (state) {
        case 'published': return 'prepublished';
        case 'active': return 'signing';
        case 'future': return 'future';
        case 'retired': return 'retired';
        case 'deleted': return 'deleted';
        default: return state || '—';
      }
    },
    zoneKeysVisible() {
      const keys = (this.zoneDetail && this.zoneDetail.keys) || [];
      if (this.showDeletedKeys) return keys;
      return keys.filter((k) => k.state !== 'deleted');
    },
    zoneKeysLocalVisible() {
      return this.zoneKeysVisible().filter((k) => (k.origin || 'local') !== 'peer');
    },
    zoneKeysPeer() {
      return ((this.zoneDetail && this.zoneDetail.keys) || [])
        .filter((k) => k.origin === 'peer');
    },
    zoneKeysDeletedCount() {
      return ((this.zoneDetail && this.zoneDetail.keys) || [])
        .filter((k) => k.state === 'deleted').length;
    },
    async peerDnskeyAdd() {
      const apex = this.zoneDetail && this.zoneDetail.apex;
      if (!apex) return;
      const body = {};
      if (this.peerKeyPath.trim()) body.path = this.peerKeyPath.trim();
      if (this.peerKeyPres.trim()) body.presentation = this.peerKeyPres.trim();
      if (this.peerKeyProvider.trim()) body.provider = this.peerKeyProvider.trim();
      await this.withBusy('peer:add', async () => {
        await this.api(
          '/v1/zones/' + encodeURIComponent(apex) + '/peer-dnskeys',
          { method: 'POST', body: JSON.stringify(body) },
        );
        this.peerKeyPath = '';
        this.peerKeyPres = '';
        this.peerKeyProvider = '';
        this.zoneDetail = await this.api('/v1/zones/' + encodeURIComponent(apex));
        this.okMsg = 'Peer DNSKEY added';
      });
    },
    async peerDnskeyRemove(tag) {
      const apex = this.zoneDetail && this.zoneDetail.apex;
      if (!apex) return;
      await this.withBusy('peer:remove:' + tag, async () => {
        await this.api(
          '/v1/zones/' + encodeURIComponent(apex) + '/peer-dnskeys/' + tag,
          { method: 'DELETE' },
        );
        this.zoneDetail = await this.api('/v1/zones/' + encodeURIComponent(apex));
        this.okMsg = 'Peer DNSKEY removed';
      });
    },
    async csyncSet() {
      const apex = this.zoneDetail && this.zoneDetail.apex;
      if (!apex) return;
      await this.withBusy('csync:set', async () => {
        const r = await this.api(
          '/v1/zones/' + encodeURIComponent(apex) + '/csync',
          { method: 'PUT', body: JSON.stringify({ immediate: true, types: ['NS'] }) },
        );
        this.csyncStatus = (r && r.presentation) ? ('CSYNC ' + r.presentation) : 'CSYNC published';
        this.okMsg = 'CSYNC published';
      });
    },
    async csyncClear() {
      const apex = this.zoneDetail && this.zoneDetail.apex;
      if (!apex) return;
      await this.withBusy('csync:clear', async () => {
        await this.api(
          '/v1/zones/' + encodeURIComponent(apex) + '/csync',
          { method: 'DELETE' },
        );
        this.csyncStatus = 'CSYNC cleared';
        this.okMsg = 'CSYNC cleared';
      });
    },
    primaryLabel(z) {
      const primaries = (z && z.primaries) || [];
      if (!primaries.length) return '—';
      if (primaries.length === 1) return primaries[0];
      return primaries[0] + ' +' + (primaries.length - 1);
    },
    zoneSourceLabel(z) {
      if (!z) return '—';
      if (z.membership === 'catalog') {
        return z.catalog ? ('catalog · ' + z.catalog) : 'catalog';
      }
      return 'config';
    },
    membershipLabel(z) {
      if (!z) return '—';
      if (z.membership === 'catalog') {
        return z.catalog
          ? ('Learned via catalog ' + z.catalog)
          : 'Learned via catalog';
      }
      return 'Declared in config';
    },
    settingsLabel(z) {
      if (!z) return '—';
      switch (z.settings_source) {
        case 'config':
          return 'From [[zones]] / catalog zone stanza in config';
        case 'template':
          return z.template
            ? ('From template “' + z.template + '”')
            : 'From named template';
        case 'template_with_catalog_props':
          return (z.template
            ? ('Template “' + z.template + '”')
            : 'Template')
            + ' plus catalog XFR properties';
        default:
          return z.settings_source || '—';
      }
    },
    fmtDuration(secs) {
      const s = Math.max(0, Math.floor(Number(secs) || 0));
      if (s < 60) return s + 's';
      const m = Math.floor(s / 60);
      const r = s % 60;
      if (m < 60) return r ? (m + 'm ' + r + 's') : (m + 'm');
      const h = Math.floor(m / 60);
      const rm = m % 60;
      return rm ? (h + 'h ' + rm + 'm') : (h + 'h');
    },
    fetchElapsedSecs() {
      if (!this.zonesFetchedAt) return 0;
      return Math.max(0, (this.nowMs - this.zonesFetchedAt) / 1000);
    },
    nextPublishLeft(z) {
      if (!z || z.next_publish_secs == null || !this.zonesFetchedAt) return null;
      return Math.max(0, Number(z.next_publish_secs) - this.fetchElapsedSecs());
    },
    dirtyForSecs(z) {
      if (!z || !z.dirty || z.dirty_for_secs == null) return null;
      return Number(z.dirty_for_secs) + this.fetchElapsedSecs();
    },
    publishLabel(z) {
      // Touch tick so Alpine re-evaluates countdowns each second.
      void this.nowMs;
      if (!z) return '—';
      const gates = [];
      if (z.blocked) gates.push('blocked');
      if (z.frozen) gates.push('frozen');
      const gatePrefix = gates.length ? (gates.join('+') + ' · ') : '';
      if (z.publish_mode === 'periodic') {
        const every = this.fmtDuration(z.publish_interval_secs || 0);
        if (!z.dirty) return gatePrefix + 'clean · every ' + every;
        if (z.blocked || z.frozen) {
          const dirtyLive = this.dirtyForSecs(z);
          const dirty = dirtyLive != null ? ('dirty ' + this.fmtDuration(dirtyLive)) : 'dirty';
          return gatePrefix + dirty;
        }
        const left = this.nextPublishLeft(z);
        if (left == null) return gatePrefix + 'dirty · every ' + every;
        if (left <= 0) return gatePrefix + 'dirty · publish due';
        return gatePrefix + 'dirty · in ' + this.fmtDuration(left);
      }
      return gatePrefix + (z.dirty ? 'dirty · stream' : 'stream');
    },
    publishDetailLabel(z) {
      void this.nowMs;
      if (!z) return '';
      const dirtyLive = this.dirtyForSecs(z);
      const dirtyFor = (z.dirty && dirtyLive != null)
        ? (' Dirty for ' + this.fmtDuration(dirtyLive) + '.')
        : (z.dirty ? ' Zone is dirty.' : '');
      if (z.blocked || z.frozen) {
        const parts = [];
        if (z.blocked) {
          parts.push('BLOCKED — no NOTIFY/DDNS; AXFR/IXFR REFUSED (EDE 18).');
        }
        if (z.frozen) {
          parts.push('FROZEN at signed serial ' + z.published_serial
            + ' — auto publish held; XFR still serves that serial; manual Publish/Notify allowed.');
        }
        return parts.join(' ') + dirtyFor;
      }
      if (z.publish_mode === 'periodic') {
        const every = this.fmtDuration(z.publish_interval_secs || 0);
        if (!z.dirty) {
          return 'Periodic publish every ' + every + ' — working view matches signed/published.';
        }
        const left = this.nextPublishLeft(z);
        if (left == null) {
          return 'Periodic publish every ' + every + ' — unpublished changes in working store.' + dirtyFor;
        }
        if (left <= 0) {
          return 'Periodic publish every ' + every + ' — publish is due (coalescing next tick).' + dirtyFor;
        }
        return 'Periodic publish every ' + every
          + ' — next publish in ' + this.fmtDuration(left) + '.'
          + dirtyFor
          + ' Secondaries still see signed serial '
          + z.published_serial + '.';
      }
      return z.dirty
        ? 'Stream publish — change should be visible immediately.'
        : 'Stream publish — each change advances the signed view immediately.';
    },
  };
}
