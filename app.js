/* AAS admin -- GitHub Pages valtozat.
   A privat adat-repot kozvetlenul a GitHub Contents API-val kezeli,
   a token a bongeszoben marad. Nincs sajat szerver. */
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const GH = 'https://api.github.com';
  const CFG_KEY = 'aas_admin_cfg';
  const TOK_SESSION = 'aas_admin_token';
  const SESSION_KEY = 'aas_admin_session';
  const PBKDF2_ITER = 210000;
  const STATUS_TTL = 8;       // perc
  const SESSION_MAX_H = 8;    // ora
  const PRESENCE_DAYS = 3;

  /* ---------------- kozos ---------------- */
  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  let toastTimer = null;
  function toast(msg, bad) {
    const t = $('toast');
    t.textContent = msg;
    t.className = 'toast on' + (bad ? ' bad' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.className = 'toast'; }, 3200);
  }

  function setErr(id, msg) {
    const e = $(id);
    if (!e) return;
    if (msg) { e.textContent = msg; e.hidden = false; }
    else { e.textContent = ''; e.hidden = true; }
  }

  /* ---------------- allapot ---------------- */
  const CFG = { owner: 'laci7912', repo: 'aas-lab-data', branch: 'main', root: 'systems/aas-lab', token: '' };
  let session = null;
  let editingName = null;
  let usersCache = [];
  let currentTab = 'users';

  /* ---------------- kripto ---------------- */
  function bytesToB64(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  function b64ToBytes(b64) {
    const bin = atob(String(b64 || '').replace(/\s/g, ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function subtle() {
    const c = window.crypto || window.msCrypto;
    if (!c || !c.subtle) throw new Error('A böngésző nem támogatja a WebCrypto-t (https vagy localhost kell).');
    return c.subtle;
  }
  async function pbkdf2Key(password, salt, iterations) {
    return subtle().importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  }
  async function pbkdf2Hash(password) {
    const salt = (window.crypto || window.msCrypto).getRandomValues(new Uint8Array(16));
    const key = await pbkdf2Key(password, salt, PBKDF2_ITER);
    const bits = await subtle().deriveBits(
      { name: 'PBKDF2', salt: salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, key, 256);
    return 'pbkdf2_sha256$' + PBKDF2_ITER + '$' + bytesToB64(salt) + '$' + bytesToB64(new Uint8Array(bits));
  }
  async function pbkdf2Verify(password, encoded) {
    const parts = String(encoded || '').split('$');
    if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
    const iter = parseInt(parts[1], 10) || PBKDF2_ITER;
    let salt;
    try { salt = b64ToBytes(parts[2]); } catch (e) { return false; }
    const key = await pbkdf2Key(password, salt, iter);
    const bits = await subtle().deriveBits(
      { name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' }, key, 256);
    return bytesToB64(new Uint8Array(bits)) === parts[3];
  }

  /* ---------------- GitHub ---------------- */
  function ghHeaders() {
    return {
      'Accept': 'application/vnd.github+json',
      'Authorization': 'Bearer ' + CFG.token,
      'X-GitHub-Api-Version': '2022-11-28'
    };
  }
  function dataPath(p) {
    const root = String(CFG.root || '').replace(/^\/+|\/+$/g, '');
    return root ? root + '/' + String(p).replace(/^\/+/g, '') : String(p).replace(/^\/+/g, '');
  }
  function ghErr(r) {
    const m = r && r.data && r.data.message;
    if (r && r.status === 401) return 'Érvénytelen vagy lejárt token.';
    if (r && r.status === 403) return 'A token nem írhat ebbe a repóba (Contents: Read and write kell). ' + (m || '');
    if (r && r.status === 404) return 'Nincs ilyen fájl/repó, vagy a token nem látja.';
    if (r && r.status === 409) return 'Ütközés: közben módosult a fájl. Tölts újra és próbáld újra.';
    return m || ('HTTP ' + (r ? r.status : '?'));
  }
  async function ghRaw(method, fullPath, body) {
    const url = GH + '/repos/' + encodeURIComponent(CFG.owner) + '/' + encodeURIComponent(CFG.repo) +
      '/contents/' + String(fullPath).split('/').map(encodeURIComponent).join('/');
    const headers = ghHeaders();
    if (body) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method: method,
      headers: headers,
      body: body ? JSON.stringify(body) : undefined,
      cache: 'no-store'
    });
    let data = null;
    const txt = await res.text();
    if (txt) { try { data = JSON.parse(txt); } catch (e) { data = { message: txt }; } }
    return { ok: res.ok, status: res.status, data: data };
  }
  async function verifyRepo() {
    const res = await fetch(GH + '/repos/' + encodeURIComponent(CFG.owner) + '/' + encodeURIComponent(CFG.repo), {
      headers: ghHeaders(), cache: 'no-store'
    });
    let d = null;
    try { d = await res.json(); } catch (e) { d = null; }
    if (!res.ok) {
      if (res.status === 401) throw new Error('Érvénytelen vagy lejárt token.');
      if (res.status === 404) throw new Error('Nincs ilyen repó, vagy a token nem látja (a privát repóhoz hozzáférés kell).');
      throw new Error((d && d.message) || ('HTTP ' + res.status));
    }
    return d;
  }
  async function ghGet(path) { return ghRaw('GET', dataPath(path)); }
  async function ghList(dir) {
    const r = await ghGet(dir);
    if (r.status === 404) return [];
    if (!r.ok) throw new Error(ghErr(r));
    if (!Array.isArray(r.data)) return [];
    return r.data.filter((x) => x && x.type === 'file');
  }
  async function ghReadJson(path) {
    const r = await ghGet(path);
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(ghErr(r));
    if (!r.data || r.data.type !== 'file' || !r.data.content) return null;
    const txt = new TextDecoder().decode(b64ToBytes(r.data.content));
    return { data: JSON.parse(txt), sha: r.data.sha };
  }
  async function ghWriteJson(path, obj, sha, message) {
    const body = {
      message: message || 'admin: mentes',
      content: bytesToB64(new TextEncoder().encode(JSON.stringify(obj, null, 2))),
      branch: CFG.branch
    };
    if (sha) body.sha = sha;
    const r = await ghRaw('PUT', dataPath(path), body);
    if (!r.ok) throw new Error(ghErr(r));
    return r.data && r.data.content ? r.data.content.sha : '';
  }
  async function ghDelete(path, sha, message) {
    const r = await ghRaw('DELETE', dataPath(path), { message: message, sha: sha, branch: CFG.branch });
    if (!r.ok && r.status !== 404) throw new Error(ghErr(r));
  }

  /* ---------------- felhasznalok (adat) ---------------- */
  async function listUsers() {
    const files = await ghList('users');
    const out = [];
    for (const f of files) {
      if (!/\.json$/i.test(f.name)) continue;
      try {
        const r = await ghReadJson('users/' + f.name);
        if (!r) continue;
        const u = r.data || {};
        out.push({
          username: u.username || f.name.replace(/\.json$/i, ''),
          displayName: u.displayName || '',
          role: u.role || 'user',
          enabled: u.enabled !== false,
          created: u.created || '',
          note: u.note || '',
          userGroup: u.userGroup || '',
          vboxGroup: u.vboxGroup || '',
          mustChangePassword: u.mustChangePassword === true
        });
      } catch (e) { /* egy serult fajl ne allitsa meg a listat */ }
    }
    out.sort((a, b) => String(a.username).localeCompare(String(b.username)));
    return out;
  }

  async function saveUser(p) {
    const n = String(p.username || '').trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(n)) throw new Error('Érvénytelen felhasználónév.');
    const path = 'users/' + n + '.json';
    const cur = await ghReadJson(path);
    let pw = cur && cur.data && cur.data.pw ? String(cur.data.pw) : '';
    if (p.pwHash) {
      pw = String(p.pwHash);
    } else if (p.pw && /^pbkdf2_sha256\$/.test(String(p.pw))) {
      pw = String(p.pw);
    } else if (p.password) {
      if (p.password.length < 6) throw new Error('A jelszó legalább 6 karakter legyen.');
      pw = await pbkdf2Hash(p.password);
    }
    if (!pw) throw new Error('Új felhasználóhoz jelszó kell.');
    let grp = '';
    if (p.vboxGroup != null) {
      grp = String(p.vboxGroup).trim().replace(/\\/g, '/').replace(/\/{2,}/g, '/');
      if (grp && grp[0] !== '/') grp = '/' + grp;
      grp = grp.replace(/\/+$/, '');
    } else if (cur && cur.data && cur.data.vboxGroup) {
      grp = String(cur.data.vboxGroup);
    }
    let ugrp = '';
    if (p.userGroup !== undefined) {
      ugrp = normUserGroup(p.userGroup) || '';
    } else if (cur && cur.data && cur.data.userGroup) {
      ugrp = String(cur.data.userGroup);
    }
    let must = false;
    if (p.mustChangePassword != null) must = p.mustChangePassword === true;
    else if (cur && cur.data) must = cur.data.mustChangePassword === true;
    const doc = {
      username: n,
      displayName: p.displayName || (cur && cur.data && cur.data.displayName) || n,
      role: p.role === 'admin' ? 'admin' : 'user',
      enabled: p.enabled !== false,
      pw: pw,
      created: (cur && cur.data && cur.data.created) || p.created || new Date().toISOString(),
      note: p.note || '',
      userGroup: ugrp,
      vboxGroup: grp,
      mustChangePassword: must
    };
    await ghWriteJson(path, doc, cur ? cur.sha : null, 'admin: felhasználó mentés (' + n + ')');
    return { ok: true };
  }

  function normUserGroup(v) {
    if (v == null) return null;
    return String(v).trim().replace(/\s+/g, ' ').slice(0, 64);
  }

  async function deleteUser(name) {
    const n = String(name || '').toLowerCase();
    const path = 'users/' + n + '.json';
    const cur = await ghReadJson(path);
    if (!cur) throw new Error('Nincs ilyen felhasználó.');
    await ghDelete(path, cur.sha, 'admin: felhasználó törlés (' + n + ')');
  }

  /* ---------------- naplo (adat) ---------------- */
  function scopesFor(scope) {
    if (scope === 'auth') return ['auth'];
    if (scope === 'vm') return ['vm'];
    return ['auth', 'vm'];
  }
  async function readDayFile(scope, date) {
    const r = await ghReadJson('logs/' + scope + '-' + date + '.json');
    if (!r) return { scope: scope, date: date, events: [] };
    const d = r.data || {};
    const evts = Array.isArray(d.events) ? d.events : (d.events ? [d.events] : []);
    return { scope: scope, date: date, events: evts };
  }
  async function listDays(scope) {
    const files = await ghList('logs');
    const set = new Set();
    for (const f of files) {
      const m = /^(auth|vm)-(\d{4}-\d{2}-\d{2})\.json$/i.exec(f.name);
      if (!m) continue;
      if (scope && scope !== 'all' && m[1] !== scope) continue;
      set.add(m[2]);
    }
    return Array.from(set).sort().reverse();
  }
  async function loadDay(date, scope) {
    const parts = await Promise.all(scopesFor(scope).map((s) =>
      readDayFile(s, date).catch(() => ({ scope: s, date: date, events: [] }))));
    let events = [];
    for (const p of parts) {
      for (const e of p.events) events.push(Object.assign({ scope: p.scope }, e));
    }
    events.sort((a, b) => String(a.ts || '').localeCompare(String(b.ts || '')));
    return { scope: scope, date: date, events: events };
  }
  async function deleteUserPresence(user) {
    const u = String(user || '').toLowerCase();
    if (!u) return 0;
    const isPres = (e) =>
      String(e.user || '').toLowerCase() === u &&
      /^(admin\.)?(login|login\.unlock|logout)(\.fail)?$/i.test(String(e.action || ''));
    const files = await ghList('logs').catch(() => []);
    let removed = 0;
    for (const f of files) {
      const m = /^auth-(\d{4}-\d{2}-\d{2})\.json$/i.exec(f.name);
      if (!m) continue;
      const r = await ghReadJson('logs/' + f.name);
      if (!r) continue;
      const d = r.data || {};
      const all = Array.isArray(d.events) ? d.events : (d.events ? [d.events] : []);
      const keep = all.filter((e) => !isPres(e));
      if (keep.length !== all.length) {
        removed += (all.length - keep.length);
        await ghWriteJson('logs/' + f.name, {
          scope: 'auth', date: m[1], schema: 1,
          created: d.created || '',
          lastWrite: new Date().toISOString(),
          events: keep
        }, r.sha, 'admin: jelenlét törlés (' + u + ', ' + m[1] + ')');
      }
    }
    return removed;
  }

  async function deleteUserDay(user, date) {
    const system = user === '__system__';
    const u = String(user || '').toLowerCase();
    let removed = 0;
    for (const sc of scopesFor('all')) {
      const path = 'logs/' + sc + '-' + date + '.json';
      const r = await ghReadJson(path);
      if (!r) continue;
      const d = r.data || {};
      const all = Array.isArray(d.events) ? d.events : (d.events ? [d.events] : []);
      const keep = all.filter((e) => {
        const eu = String(e.user || '').toLowerCase();
        return system ? !!eu : eu !== u;
      });
      if (keep.length !== all.length) {
        removed += (all.length - keep.length);
        const doc = {
          scope: sc, date: date, schema: 1,
          created: d.created || '',
          lastWrite: new Date().toISOString(),
          events: keep
        };
        await ghWriteJson(path, doc, r.sha,
          'admin: ' + (system ? 'rendszer' : u) + ' napi napló törlés (' + date + ', ' + sc + ')');
      }
    }
    return removed;
  }
  async function deleteDay(date, scope) {
    let removed = 0;
    for (const sc of scopesFor(scope || 'all')) {
      const path = 'logs/' + sc + '-' + date + '.json';
      const r = await ghReadJson(path).catch(() => null);
      if (!r) continue;
      const all = Array.isArray((r.data || {}).events) ? r.data.events : [];
      removed += all.length;
      await ghDelete(path, r.sha, 'admin: napi napló törlés (' + date + ', ' + sc + ')');
    }
    return removed;
  }
  async function deleteAllDays() {
    let removed = 0;
    const files = await ghList('logs').catch(() => []);
    for (const f of files) {
      const m = /^(auth|vm)-(\d{4}-\d{2}-\d{2})\.json$/i.exec(f.name);
      if (!m) continue;
      const path = 'logs/' + f.name;
      const r = await ghReadJson(path).catch(() => null);
      if (!r) continue;
      const all = Array.isArray((r.data || {}).events) ? r.data.events : [];
      removed += all.length;
      await ghDelete(path, r.sha, 'admin: MINDEN napló törlése (' + m[2] + ', ' + m[1] + ')');
    }
    return removed;
  }
  function downloadUserDay(user, date, events) {
    const system = user === '__system__';
    const u = String(user || '').toLowerCase();
    const visible = events.filter((e) => {
      const eu = String(e.user || '').toLowerCase();
      return system ? !eu : eu === u;
    }).sort((a, b) => String(a.ts || '').localeCompare(String(b.ts || '')));
    const doc = {
      user: system ? '__system__' : u,
      date: date,
      count: visible.length,
      generated: new Date().toISOString(),
      events: visible
    };
    const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'naplo-' + (system ? 'rendszer' : u) + '-' + date + '.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 3000);
  }

  /* ---------------- ZIP (tar helyett, bongeszoben) ---------------- */
  const CRC_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      t[n] = c >>> 0;
    }
    return t;
  })();
  function crc32(u8) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < u8.length; i++) c = CRC_TABLE[(c ^ u8[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }
  function zipStore(files) {
    const enc = new TextEncoder();
    const now = new Date();
    const dosTime = ((now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1)) & 0xFFFF;
    const dosDate = (((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()) & 0xFFFF;
    const parts = [], central = [];
    let offset = 0;
    files.forEach((f) => {
      const name = enc.encode(f.name);
      const data = typeof f.data === 'string' ? enc.encode(f.data) : f.data;
      const crc = crc32(data);
      const lh = new Uint8Array(30 + name.length);
      const lv = new DataView(lh.buffer);
      lv.setUint32(0, 0x04034b50, true); lv.setUint16(4, 20, true); lv.setUint16(6, 0x0800, true);
      lv.setUint16(8, 0, true); lv.setUint16(10, dosTime, true); lv.setUint16(12, dosDate, true);
      lv.setUint32(14, crc, true); lv.setUint32(18, data.length, true); lv.setUint32(22, data.length, true);
      lv.setUint16(26, name.length, true); lv.setUint16(28, 0, true);
      lh.set(name, 30);
      parts.push(lh, data);
      const cd = new Uint8Array(46 + name.length);
      const cv = new DataView(cd.buffer);
      cv.setUint32(0, 0x02014b50, true); cv.setUint16(4, 20, true); cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true); cv.setUint16(10, 0, true);
      cv.setUint16(12, dosTime, true); cv.setUint16(14, dosDate, true);
      cv.setUint32(16, crc, true); cv.setUint32(20, data.length, true); cv.setUint32(24, data.length, true);
      cv.setUint16(28, name.length, true); cv.setUint16(30, 0, true); cv.setUint16(32, 0, true);
      cv.setUint16(34, 0, true); cv.setUint16(36, 0, true); cv.setUint32(38, 0, true);
      cv.setUint32(42, offset, true);
      cd.set(name, 46);
      central.push(cd);
      offset += lh.length + data.length;
    });
    let cdSize = 0;
    central.forEach((c) => { cdSize += c.length; });
    const eocd = new Uint8Array(22);
    const ev = new DataView(eocd.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(8, files.length, true); ev.setUint16(10, files.length, true);
    ev.setUint32(12, cdSize, true); ev.setUint32(16, offset, true); ev.setUint16(20, 0, true);
    return new Blob(parts.concat(central, [eocd]), { type: 'application/zip' });
  }

  async function downloadGroupLogs() {
    const group = $('logGroup').value || '__all__';
    const date = $('logDate').value;
    if (!date) { toast('Nincs kiválasztott nap.', true); return; }
    if (!usersCache.length) { try { await loadUsers(); } catch (e) { /* lentebb kiderul */ } }
    let members = usersCache;
    if (group === '__none__') members = usersCache.filter((u) => !u.userGroup);
    else if (group !== '__all__') members = usersCache.filter((u) => u.userGroup === group);
    members = members.slice().sort((a, b) => String(a.username).localeCompare(String(b.username)));
    if (!members.length) { toast('Nincs felhasználó ebben a csoportban.', true); return; }
    if (members.length > 60 &&
        !confirm(members.length + ' felhasználó naplója készül el. Folytatod?')) return;
    const btn = $('btnGroupLog');
    btn.disabled = true;
    btn.textContent = 'Készítés…';
    try {
      const scope = $('logScope').value || 'all';
      const parts = await Promise.all(scopesFor(scope).map((s) =>
        readDayFile(s, date).catch(() => ({ scope: s, date: date, events: [] }))));
      let events = [];
      parts.forEach((p) => { p.events.forEach((e) => events.push(Object.assign({ scope: p.scope }, e))); });
      events.sort((a, b) => String(a.ts || '').localeCompare(String(b.ts || '')));
      const groupLabel = group === '__all__' ? '(minden csoport)' : group === '__none__' ? '(nincs csoport)' : group;
      const summary = {
        group: groupLabel, date: date, scope: scope,
        generated: new Date().toISOString(), users: []
      };
      const files = [];
      for (const u of members) {
        const name = String(u.username).toLowerCase();
        const visible = events.filter((e) => String(e.user || '').toLowerCase() === name);
        files.push({
          name: 'naplo-' + name + '-' + date + '.json',
          data: JSON.stringify({
            user: name,
            displayName: u.displayName || '',
            group: u.userGroup || '',
            date: date, scope: scope, count: visible.length,
            generated: new Date().toISOString(),
            events: visible
          }, null, 2)
        });
        summary.users.push({
          username: name, displayName: u.displayName || '',
          group: u.userGroup || '', events: visible.length
        });
      }
      files.push({ name: '_csoport-osszesito-' + date + '.json', data: JSON.stringify(summary, null, 2) });
      const safe = groupLabel.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 40) || 'csoport';
      const blob = zipStore(files);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'naplo-' + safe + '-' + date + '.zip';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      toast('Csoport napló kész: ' + members.length + ' felhasználó, ' + files.length + ' fájl');
    } catch (e) {
      toast('Csoport napló hiba: ' + (e.message || e), true);
    } finally {
      btn.disabled = false;
      btn.textContent = '⇩ Csoport napló (ZIP)';
    }
  }

  /* ---------------- allapot (adat) ---------------- */
  async function computePresence() {
    const last = {};
    const lastLogin = {};
    const restarts = {};
    const now = Date.now();
    for (let i = 0; i < PRESENCE_DAYS; i++) {
      const d = new Date(now - i * 86400000).toISOString().slice(0, 10);
      const [a, v] = await Promise.all([
        readDayFile('auth', d).catch(() => null),
        readDayFile('vm', d).catch(() => null)
      ]);
      if (a) {
        for (const e of a.events) {
          const u = String(e.user || '');
          if (!u) continue;
          // a loader automatikus belepeset 'login.unlock' esemenykent naplozza
          if (!/^(admin\.)?(login|login\.unlock|logout)(\.fail)?$/.test(String(e.action || ''))) continue;
          const host = String(e.host || '').toLowerCase();
          const key = u + '|' + host;
          if (!last[key] || String(e.ts || '') > String(last[key].ts || '')) last[key] = e;
          if (/^(admin\.)?(login|login\.unlock)$/.test(String(e.action || ''))) {
            if (!lastLogin[key] || String(e.ts || '') > String(lastLogin[key] || '')) lastLogin[key] = String(e.ts || '');
          }
        }
      }
      if (v) {
        for (const e of v.events) {
          if (String(e.action || '') !== 'panel.start') continue;
          // panelenkénti (port) azonosito: egy gépen több panel futhat, ezért
          // csak a SAJÁT panel újraindulása zárja le a munkameneteket
          const h = String(e.host || '').toLowerCase();
          const rk = h + '|' + String(e.panel || '');
          if (!restarts[rk] || String(e.ts || '') > restarts[rk]) restarts[rk] = String(e.ts || '');
        }
      }
    }
    const out = [];
    for (const key of Object.keys(last)) {
      const e = last[key];
      const act = String(e.action || '');
      const host = String(e.host || '');
      let state = 'ended';
      if (act === 'login' || act === 'admin.login' || act === 'login.unlock') state = 'active';
      else if (act.slice(-5) === '.fail') state = 'failed';
      let age = -1;
      const t = Date.parse(e.ts);
      if (!isNaN(t)) age = Math.floor((Date.now() - t) / 60000);
      if (state === 'active') {
        const rk = String(e.host || '').toLowerCase() + '|' + String(e.panel || '');
        if (restarts[rk] && String(e.ts || '') < restarts[rk]) state = 'ended';
        else if (age >= 0 && age > SESSION_MAX_H * 60) state = 'expired';
      }
      const loginTs = lastLogin[key] || '';
      let loginAge = -1;
      const lt = Date.parse(loginTs);
      if (!isNaN(lt)) loginAge = Math.floor((Date.now() - lt) / 60000);
      out.push({
        user: String(e.user || ''), host: host, lastAction: act, lastTs: String(e.ts || ''),
        lastLoginTs: loginTs, loginAgeMinutes: loginAge,
        ageMinutes: age, online: state === 'active', state: state
      });
    }
    out.sort((a, b) => String(b.lastTs).localeCompare(String(a.lastTs)));
    return out;
  }

  async function loadStatusData() {
    const hosts = [];
    const files = await ghList('status');
    for (const f of files) {
      if (!/\.json$/i.test(f.name)) continue;
      try {
        const r = await ghReadJson('status/' + f.name);
        if (!r) continue;
        const d = r.data || {};
        let age = -1;
        const t = Date.parse(d.ts);
        if (!isNaN(t)) age = Math.floor((Date.now() - t) / 60000);
        hosts.push({
          host: d.host || f.name.replace(/\.json$/i, ''),
          ts: d.ts || '',
          ageMinutes: age,
          online: (age >= 0 && age <= STATUS_TTL),
          pending: d.pending || 0,
          panelVersion: d.panelVersion || '',
          user: d.user || '',
          users: Array.isArray(d.users) ? d.users : [],
          labs: Array.isArray(d.labs) ? d.labs : []
        });
      } catch (e) { }
    }
    // Csak azok a panelek jelenjenek meg, amelyeken van bejelentkezett user.
    // A heartbeat akkor is frissul, amikor epp senki nincs belepve.
    const activeHosts = hosts.filter((h) => Array.isArray(h.users) && h.users.length > 0);
    activeHosts.sort((a, b) => String(a.host).localeCompare(String(b.host)));
    // Az Állapot fül csak az AKTUALISAN bejelentkezetteket mutatja.
    const users = (await computePresence()).filter((u) => u.state === 'active');
    return { hosts: activeHosts, users: users };
  }

  /* ---------------- nezetek ---------------- */
  function showConnect() {
    $('loginView').hidden = false;
    $('appView').hidden = true;
    $('who').hidden = true;
    $('connectForm').hidden = false;
    $('loginForm').hidden = true;
    $('setupForm').hidden = true;
  }
  function showLogin() {
    $('loginView').hidden = false;
    $('appView').hidden = true;
    $('who').hidden = true;
    $('connectForm').hidden = true;
    $('setupForm').hidden = true;
    $('loginForm').hidden = false;
    $('loginRepo').textContent = 'Kapcsolódva a privát adat-repóhoz.';
    setTimeout(() => $('au').focus(), 40);
  }
  function showSetup() {
    $('loginView').hidden = false;
    $('appView').hidden = true;
    $('who').hidden = true;
    $('connectForm').hidden = true;
    $('loginForm').hidden = true;
    $('setupForm').hidden = false;
    setTimeout(() => $('setupName').focus(), 40);
  }
  function showApp(s) {
    session = s;
    $('loginView').hidden = true;
    $('appView').hidden = false;
    $('who').hidden = false;
    $('whoName').textContent = s.display || s.user;
    $('modeBadge').hidden = false;
    $('modeBadge').textContent = 'GitHub adatforrás';
    $('modeBadge').title = 'Privát adat-repó (GitHub)';
    setErr('connectErr', '');
    setErr('loginErr', '');
    setErr('setupErr', '');
    loadUsers();
    loadStatus();
  }

  function readSession() {
    try {
      const s = JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null');
      return (s && s.user) ? s : null;
    } catch (e) { return null; }
  }

  /* ---------------- konfiguracio ---------------- */
  function loadPrefs() {
    try {
      const j = JSON.parse(localStorage.getItem(CFG_KEY) || '{}');
      if (j.owner) CFG.owner = j.owner;
      if (j.repo) CFG.repo = j.repo;
      if (j.branch) CFG.branch = j.branch;
      if (j.root) CFG.root = j.root;
    } catch (e) { }
    $('ghOwner').value = CFG.owner;
    $('ghRepo').value = CFG.repo;
    $('ghBranch').value = CFG.branch;
    const tok = sessionStorage.getItem(TOK_SESSION) || localStorage.getItem(CFG_KEY + '_token') || '';
    if (tok) {
      $('ghToken').value = tok;
      $('ghRemember').checked = !!localStorage.getItem(CFG_KEY + '_token');
    }
  }
  function savePrefs(remember) {
    localStorage.setItem(CFG_KEY, JSON.stringify({
      owner: CFG.owner, repo: CFG.repo, branch: CFG.branch, root: CFG.root
    }));
    if (remember) localStorage.setItem(CFG_KEY + '_token', CFG.token);
    else localStorage.removeItem(CFG_KEY + '_token');
  }

  /* ---------------- kapcsolodas ---------------- */
  async function doConnect() {
    CFG.token = ($('ghToken').value || '').trim();
    CFG.owner = ($('ghOwner').value || '').trim() || 'laci7912';
    CFG.repo = ($('ghRepo').value || '').trim() || 'aas-lab-data';
    CFG.branch = ($('ghBranch').value || '').trim() || 'main';
    if (!CFG.token) throw new Error('Add meg a GitHub tokent.');
    const info = await verifyRepo();
    sessionStorage.setItem(TOK_SESSION, CFG.token);
    savePrefs($('ghRemember').checked);
    if (info.private !== true) toast('Figyelem: ez a repó publikus — az adatok nem ide valók!', true);

    let adm = null;
    try { adm = await ghReadJson('admin/admin.json'); }
    catch (e) { throw new Error('Az admin/admin.json nem olvasható: ' + e.message); }

    if (!adm) { showSetup(); return; }
    const s = readSession();
    if (s && Array.isArray(adm.data.admins) &&
        adm.data.admins.some((a) => String(a.username).toLowerCase() === String(s.user).toLowerCase() && a.enabled !== false)) {
      showApp(s);
      return;
    }
    showLogin();
  }

  $('connectForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    setErr('connectErr', '');
    const btn = $('connectBtn');
    btn.disabled = true; btn.textContent = 'Kapcsolódás…';
    try { await doConnect(); }
    catch (e) { setErr('connectErr', e.message || 'Kapcsolódási hiba.'); }
    finally { btn.disabled = false; btn.textContent = 'Kapcsolódás'; }
  });

  /* ---------------- admin belepes ---------------- */
  async function adminLogin() {
    const username = ($('au').value || '').trim();
    const password = $('ap').value;
    if (!username || !password) throw new Error('Add meg a nevet és a jelszót.');
    const adm = await ghReadJson('admin/admin.json');
    if (!adm) { showSetup(); throw new Error('Nincs admin/admin.json — hozd létre az első admint.'); }
    const list = Array.isArray(adm.data.admins) ? adm.data.admins : [];
    const acc = list.find((a) => String(a.username).toLowerCase() === username.toLowerCase());
    if (!acc || acc.enabled === false) throw new Error('Hibás admin felhasználónév vagy jelszó.');
    const ok = await pbkdf2Verify(password, String(acc.pw || ''));
    if (!ok) throw new Error('Hibás admin felhasználónév vagy jelszó.');
    const s = { user: String(acc.username), display: acc.displayName || String(acc.username) };
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(s));
    $('ap').value = '';
    showApp(s);
  }

  $('loginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    setErr('loginErr', '');
    const btn = $('loginBtn');
    btn.disabled = true; btn.textContent = 'Belépés…';
    try { await adminLogin(); }
    catch (e) { setErr('loginErr', e.message || 'Sikertelen belépés.'); }
    finally { btn.disabled = false; btn.textContent = 'Belépés'; }
  });

  /* ---------------- elso admin ---------------- */
  async function createFirstAdmin() {
    const username = ($('setupName').value || '').trim().toLowerCase();
    const display = ($('setupDisplay').value || '').trim();
    const pw = $('setupPw').value;
    const pw2 = $('setupPw2').value;
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(username)) throw new Error('Érvénytelen felhasználónév (a-z, 0-9, . _ -).');
    if (pw !== pw2) throw new Error('A két jelszó nem egyezik.');
    if (pw.length < 6) throw new Error('A jelszó legalább 6 karakter legyen.');
    const cur = await ghReadJson('admin/admin.json');
    if (cur) throw new Error('Már létezik admin/admin.json — jelentkezz be.');
    const doc = {
      version: 1,
      admins: [{
        username: username,
        displayName: display || username,
        enabled: true,
        pw: await pbkdf2Hash(pw),
        created: new Date().toISOString()
      }]
    };
    await ghWriteJson('admin/admin.json', doc, null, 'admin: első admin létrehozás');
    const s = { user: username, display: display || username };
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(s));
    showApp(s);
    toast('Első admin létrehozva: ' + username);
  }

  $('setupForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    setErr('setupErr', '');
    const btn = $('setupBtn');
    btn.disabled = true; btn.textContent = 'Létrehozás…';
    try { await createFirstAdmin(); }
    catch (e) { setErr('setupErr', e.message || 'Hiba a létrehozáskor.'); }
    finally { btn.disabled = false; btn.textContent = 'Admin létrehozása'; }
  });

  $('btnBackConnect').addEventListener('click', showConnect);
  $('btnBackConnect2').addEventListener('click', showConnect);
  $('btnSettings').addEventListener('click', showConnect);

  $('btnLogout').addEventListener('click', () => {
    sessionStorage.removeItem(SESSION_KEY);
    session = null;
    showLogin();
  });

  /* ---------------- szem ikonok ---------------- */
  function setPwVisible(inputId, btnId, visible) {
    const inp = $(inputId), btn = $(btnId);
    if (!inp || !btn) return;
    inp.type = visible ? 'text' : 'password';
    btn.classList.toggle('shown', visible);
    btn.title = visible ? 'Elrejtés' : 'Mutatás';
  }
  function wireEye(inputId, btnId) {
    $(btnId).addEventListener('click', () => {
      setPwVisible(inputId, btnId, $(inputId).type === 'password');
      $(inputId).focus();
    });
  }
  wireEye('ghToken', 'btnTokenEye');
  wireEye('setupPw', 'btnSetupEye');
  wireEye('setupPw2', 'btnSetup2Eye');
  wireEye('uPw', 'btnPwEye');
  wireEye('uPw2', 'btnPw2Eye');

  /* ---------------- tabs ---------------- */
  const panes = { users: 'paneUsers', log: 'paneLog', monitor: 'paneMonitor', status: 'paneStatus' };
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      currentTab = btn.getAttribute('data-tab');
      document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('on', b === btn));
      for (const k in panes) $(panes[k]).hidden = (k !== currentTab);
      if (currentTab === 'log') {
        if (!usersCache.length) loadUsers();
        else fillGroupSelects();
        loadDays();
      }
      if (currentTab === 'monitor') loadMonitor();
      if (currentTab === 'status') loadStatus();
      if (currentTab === 'users') loadUsers();
    });
  });

  /* ---------------- felhasznalok (UI) ---------------- */
  async function loadUsers() {
    try {
      usersCache = await listUsers();
      renderUsers();
    } catch (e) {
      toast('Nem sikerült betölteni a felhasználókat: ' + e.message, true);
    }
  }

  function groupValues() {
    const set = new Set();
    usersCache.forEach((u) => { if (u.userGroup) set.add(u.userGroup); });
    return Array.from(set).sort((a, b) => a.localeCompare(b, 'hu'));
  }

  function fillGroupSelects() {
    const vals = groupValues();
    ['groupFilter', 'logGroup'].forEach((id) => {
      const sel = $(id);
      if (!sel) return;
      const prev = sel.value;
      sel.innerHTML = '<option value="__all__">minden csoport</option>' +
        '<option value="__none__">(nincs csoport)</option>' +
        vals.map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
      if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
    });
    const dl = $('groupList');
    if (dl) dl.innerHTML = vals.map((v) => `<option value="${esc(v)}"></option>`).join('');
    const pick = $('uUserGroupPick');
    if (pick) {
      const prev = pick.value;
      pick.innerHTML = '<option value="">meglévő csoport…</option>' +
        vals.map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
      pick.value = vals.includes(prev) ? prev : '';
    }
  }

  function renderUsers() {
    const q = ($('userSearch').value || '').trim().toLowerCase();
    const gf = $('groupFilter') ? $('groupFilter').value : '__all__';
    const list = usersCache.filter((u) => {
      if (gf === '__none__' && u.userGroup) return false;
      if (gf && gf !== '__all__' && gf !== '__none__' && u.userGroup !== gf) return false;
      return !q || (u.username || '').toLowerCase().includes(q) ||
        (u.displayName || '').toLowerCase().includes(q) ||
        (u.userGroup || '').toLowerCase().includes(q);
    });
    const tb = $('usersTable').querySelector('tbody');
    tb.innerHTML = list.map((u) => {
      const created = (u.created || '').slice(0, 10);
      return `<tr>
        <td class="mono">${esc(u.username)}</td>
        <td>${esc(u.displayName || '—')}</td>
        <td>${u.userGroup ? esc(u.userGroup) : '<span class="muted">—</span>'}</td>
        <td><span class="pill ${u.role === 'admin' ? 'admin' : 'user'}">${esc(u.role)}</span></td>
        <td><span class="pill ${u.enabled ? 'on' : 'off'}">${u.enabled ? 'aktív' : 'letiltva'}</span></td>
        <td class="mono">${u.vboxGroup ? esc(u.vboxGroup) : '<span class="muted">auto</span>'}</td>
        <td>${u.mustChangePassword ? '<span class="pill off">kötelező</span>' : '<span class="muted">—</span>'}</td>
        <td class="mono">${esc(created)}</td>
        <td class="right">
          <button class="btn small" data-act="edit" data-u="${esc(u.username)}">szerkeszt</button>
          <button class="btn small" data-act="force" data-u="${esc(u.username)}" data-f="${u.mustChangePassword ? '0' : '1'}">${u.mustChangePassword ? 'kényszer le' : 'kényszer'}</button>
          <button class="btn small" data-act="toggle" data-u="${esc(u.username)}" data-en="${u.enabled ? '0' : '1'}">${u.enabled ? 'letilt' : 'engedélyez'}</button>
          <button class="btn small danger" data-act="del" data-u="${esc(u.username)}">törlés</button>
        </td>
      </tr>`;
    }).join('');
    $('usersEmpty').hidden = list.length > 0;
    $('usersTable').hidden = list.length === 0;
    fillGroupSelects();
  }

  $('userSearch').addEventListener('input', renderUsers);
  $('groupFilter').addEventListener('change', renderUsers);
  $('btnReloadUsers').addEventListener('click', loadUsers);

  /* ---------------- import / export ---------------- */
  $('btnExportUsers').addEventListener('click', async () => {
    const btn = $('btnExportUsers');
    btn.disabled = true;
    try {
      const files = await ghList('users');
      const users = [];
      for (const f of files) {
        if (!/\.json$/i.test(f.name)) continue;
        const r = await ghReadJson('users/' + f.name);
        if (!r) continue;
        const u = r.data || {};
        users.push({
          username: u.username || f.name.replace(/\.json$/i, ''),
          displayName: u.displayName || '',
          role: u.role || 'user',
          enabled: u.enabled !== false,
          pw: u.pw || '',
          created: u.created || '',
          note: u.note || '',
          userGroup: u.userGroup || '',
          vboxGroup: u.vboxGroup || '',
          mustChangePassword: u.mustChangePassword === true
        });
      }
      users.sort((a, b) => String(a.username).localeCompare(String(b.username)));
      const doc = { version: 1, exported: new Date().toISOString(), users: users };
      const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'aas-users-' + new Date().toISOString().slice(0, 10) + '.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 3000);
      toast('Export kész: ' + users.length + ' felhasználó');
    } catch (e) {
      toast('Export hiba: ' + (e.message || e), true);
    } finally {
      btn.disabled = false;
    }
  });

  $('btnImportUsers').addEventListener('click', () => $('importFile').click());
  $('importFile').addEventListener('change', async () => {
    const file = $('importFile').files[0];
    if (!file) return;
    const btn = $('btnImportUsers');
    btn.disabled = true;
    try {
      const doc = JSON.parse(await file.text());
      const users = Array.isArray(doc) ? doc : (doc.users || (doc.export && doc.export.users) || []);
      if (!users.length) throw new Error('Nincs importálható felhasználó.');
      if (!confirm('Importálás: ' + users.length + ' felhasználó.\nA meglévő azonos nevűek felülíródnak. Folytatod?')) return;
      let okCount = 0;
      const failed = [];
      for (const u of users) {
        try { await saveUser(u); okCount++; }
        catch (e) { failed.push((u.username || '?') + ': ' + (e.message || e)); }
      }
      toast('Import: ' + okCount + ' mentve' + (failed.length ? ', ' + failed.length + ' hiba' : ''));
      if (failed.length) alert('Sikertelen:\n' + failed.join('\n'));
      loadUsers();
    } catch (e) {
      toast('Import hiba: ' + (e.message || e), true);
    } finally {
      btn.disabled = false;
      $('importFile').value = '';
    }
  });

  /* ---------------- CSV (tomeges felvitel) ---------------- */
  function csvStripBom(s) { return String(s).charCodeAt(0) === 0xFEFF ? String(s).slice(1) : String(s); }
  function csvDeaccent(s) {
    const t = String(s);
    return t.normalize ? t.normalize('NFD').replace(/[\u0300-\u036f]/g, '') : t;
  }
  function csvNormHeader(s) { return csvDeaccent(s).toLowerCase().replace(/[^a-z0-9]/g, ''); }
  function csvDelimiter(text) {
    const line = text.split(/\r?\n/)[0] || '';
    const cnt = { ';': 0, ',': 0, '\t': 0 };
    let q = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === '"') { if (q && line[i + 1] === '"') i++; else q = !q; }
      else if (!q && (c === ';' || c === ',' || c === '\t')) cnt[c]++;
    }
    if (cnt[';'] > 0 && cnt[';'] >= cnt[','] && cnt[';'] >= cnt['\t']) return ';';
    return cnt['\t'] > cnt[','] ? '\t' : ',';
  }
  function csvParse(text) {
    const src = csvStripBom(text).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const d = csvDelimiter(src);
    const rows = [];
    let row = [], field = '', q = false;
    for (let i = 0; i < src.length; i++) {
      const c = src[i];
      if (q) {
        if (c === '"') { if (src[i + 1] === '"') { field += '"'; i++; } else q = false; }
        else field += c;
      } else if (c === '"') {
        q = true;
      } else if (c === d) {
        row.push(field); field = '';
      } else if (c === '\n') {
        row.push(field); rows.push(row); row = []; field = '';
      } else {
        field += c;
      }
    }
    if (field.length || row.length) { row.push(field); rows.push(row); }
    return rows.filter((r) => r.some((x) => String(x).trim() !== ''));
  }
  const CSV_FIELDS = {
    display: ['teljesnev', 'nev', 'fullname', 'displayname', 'display', 'name'],
    username: ['felhasznalonev', 'felhasznalo', 'username', 'user', 'login', 'azonosito'],
    password: ['jelszo', 'password', 'pass', 'pw'],
    group: ['csoport', 'group', 'usergroup'],
    note: ['megjegyzes', 'note']
  };
  function csvRead(text) {
    const rows = csvParse(text);
    if (!rows.length) throw new Error('A CSV fájl üres.');
    const head = rows[0].map(csvNormHeader);
    const idx = {};
    let matched = 0;
    for (const k in CSV_FIELDS) {
      idx[k] = -1;
      for (let i = 0; i < head.length; i++) {
        if (CSV_FIELDS[k].indexOf(head[i]) >= 0) { idx[k] = i; matched++; break; }
      }
    }
    const hasHeader = matched >= 2 && idx.username >= 0;
    if (!hasHeader) { idx.display = 0; idx.username = 1; idx.password = 2; idx.group = 3; idx.note = 4; }
    const data = hasHeader ? rows.slice(1) : rows;
    const entries = [], errors = [], seen = new Set();
    data.forEach((r, i) => {
      const line = i + (hasHeader ? 2 : 1);
      const get = (k) => idx[k] >= 0 ? String(r[idx[k]] == null ? '' : r[idx[k]]).trim() : '';
      const username = get('username').toLowerCase();
      const password = get('password');
      const displayName = get('display');
      const group = get('group');
      if (!username && !password && !displayName) return;
      if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(username)) {
        errors.push(line + '. sor: érvénytelen felhasználónév: „' + (username || '(üres)') + '”');
        return;
      }
      if (seen.has(username)) { errors.push(line + '. sor: a(z) „' + username + '” többször szerepel a fájlban.'); return; }
      if (password.length < 6) { errors.push(line + '. sor (' + username + '): a jelszó legalább 6 karakter legyen.'); return; }
      seen.add(username);
      entries.push({ username: username, displayName: displayName || username, password: password, userGroup: group, note: get('note') });
    });
    return { hasHeader: hasHeader, entries: entries, errors: errors };
  }
  function downloadCsvTemplate() {
    const lines = [
      'Teljes név;Felhasználónév;Jelszó;Csoport',
      'Kovács Anna;kovacs.anna;Titok123;10.A',
      'Nagy Péter;nagy.peter;Titok456;10.A',
      'Szabó Réka;szabo.reka;Titok789;'
    ];
    const blob = new Blob(['\uFEFF' + lines.join('\r\n') + '\r\n'], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'aas-user-sablon.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 3000);
  }

  const csvDlg = $('csvDlg');
  let csvParsed = null;

  function showCsvPreview() {
    const box = $('csvPreview');
    const err = $('csvErr');
    err.hidden = true;
    if (!csvParsed) { box.textContent = 'Válassz fájlt az előnézethez.'; $('csvImport').disabled = true; return; }
    const groups = new Map();
    csvParsed.entries.forEach((e) => {
      const g = e.userGroup || ($('csvGroup').value || '').trim();
      groups.set(g || '(nincs csoport)', (groups.get(g || '(nincs csoport)') || 0) + 1);
    });
    let html = '<b>' + csvParsed.entries.length + '</b> importálható felhasználó';
    if (groups.size) {
      html += ' — ' + Array.from(groups.entries())
        .map(([g, n]) => esc(g) + ': ' + n + ' fő').join(', ');
    }
    if (csvParsed.errors.length) {
      html += '<br><span style="color:#e06666">' + csvParsed.errors.length + ' hibás sor (kihagyva):</span><br>' +
        csvParsed.errors.slice(0, 6).map((e) => '• ' + esc(e)).join('<br>') +
        (csvParsed.errors.length > 6 ? '<br>…' : '');
    }
    box.innerHTML = html;
    $('csvImport').disabled = csvParsed.entries.length === 0;
  }

  function openCsvDlg() {
    csvParsed = null;
    $('csvInput').value = '';
    $('csvGroup').value = '';
    $('csvErr').hidden = true;
    showCsvPreview();
    if (typeof csvDlg.showModal === 'function') csvDlg.showModal();
    else csvDlg.setAttribute('open', '');
  }
  function closeCsvDlg() {
    if (typeof csvDlg.close === 'function') csvDlg.close();
    else csvDlg.removeAttribute('open');
    csvParsed = null;
  }

  $('btnTemplateUsers').addEventListener('click', downloadCsvTemplate);
  $('btnCsvTemplate2').addEventListener('click', downloadCsvTemplate);
  $('btnCsvUsers').addEventListener('click', openCsvDlg);
  $('csvCancel').addEventListener('click', closeCsvDlg);
  $('csvGroup').addEventListener('input', showCsvPreview);
  $('csvInput').addEventListener('change', async () => {
    const file = $('csvInput').files[0];
    if (!file) { csvParsed = null; showCsvPreview(); return; }
    $('csvErr').hidden = true;
    try {
      csvParsed = csvRead(await file.text());
      showCsvPreview();
    } catch (e) {
      csvParsed = null;
      $('csvErr').textContent = e.message || 'CSV hiba.';
      $('csvErr').hidden = false;
      showCsvPreview();
    }
  });

  $('csvImport').addEventListener('click', async () => {
    if (!csvParsed || !csvParsed.entries.length) return;
    const fallbackGroup = ($('csvGroup').value || '').trim();
    const entries = csvParsed.entries.map((e) => Object.assign({}, e, {
      userGroup: e.userGroup || fallbackGroup
    }));
    if (!confirm(entries.length + ' felhasználó importálása.\n' +
      'A meglévő azonos nevűek felülíródnak (a csoportjuk is).\n' +
      'Új felhasználóknál az első belépéskor kötelező a jelszóváltás.\n\n' +
      'A CSV jelszavakat tartalmaz — import után töröld a fájlt!\n\nFolytatod?')) return;
    // A meglévő user állapotához (szerep, letiltás, jelszó-kényszer) kell a lista.
    if (!usersCache.length) await loadUsers();
    const existing = new Set(usersCache.map((u) => String(u.username).toLowerCase()));
    const btn = $('csvImport');
    btn.disabled = true;
    const failed = [];
    let done = 0;
    for (const e of entries) {
      btn.textContent = 'Importálás… ' + done + '/' + entries.length;
      try {
        const isNew = !existing.has(e.username);
        const cur = isNew ? null : usersCache.find((u) => String(u.username).toLowerCase() === e.username);
        await saveUser({
          username: e.username,
          displayName: e.displayName || e.username,
          role: (cur && cur.role === 'admin') ? 'admin' : 'user',
          enabled: cur ? (cur.enabled !== false) : true,
          password: e.password,
          note: e.note || '',
          userGroup: e.userGroup || '',
          mustChangePassword: isNew ? true : undefined
        });
        done++;
      } catch (err) {
        failed.push(e.username + ': ' + (err.message || err));
      }
    }
    btn.textContent = 'Importálás';
    btn.disabled = false;
    closeCsvDlg();
    await loadUsers();
    toast('CSV import: ' + done + ' mentve' + (failed.length ? ', ' + failed.length + ' hiba' : ''));
    if (failed.length) alert('Sikertelen sorok:\n' + failed.join('\n'));
  });

  $('usersTable').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('button[data-act]');
    if (!btn) return;
    const act = btn.getAttribute('data-act');
    const name = btn.getAttribute('data-u');
    if (act === 'edit') {
      const u = usersCache.find((x) => x.username === name);
      openUserDlg(u || { username: name });
    } else if (act === 'force') {
      const must = btn.getAttribute('data-f') === '1';
      btn.disabled = true;
      try {
        const u = usersCache.find((x) => x.username === name) || {};
        btn.textContent = 'mentés…';
        await saveUser({
          username: name, displayName: u.displayName || '', role: u.role || 'user',
          enabled: u.enabled !== false, password: '', note: u.note || '',
          vboxGroup: u.vboxGroup || '', mustChangePassword: must
        });
        toast((must ? 'Kötelező jelszóváltás be: ' : 'Kötelező jelszóváltás ki: ') + name);
        loadUsers();
      } catch (e) {
        toast(e.message || 'Hiba.', true);
        btn.disabled = false;
      }
    } else if (act === 'toggle') {
      const enabled = btn.getAttribute('data-en') === '1';
      btn.disabled = true;
      try {
        const u = usersCache.find((x) => x.username === name) || {};
        await saveUser({
          username: name, displayName: u.displayName || '', role: u.role || 'user',
          enabled: enabled, password: '', note: u.note || '',
          vboxGroup: u.vboxGroup || '', mustChangePassword: u.mustChangePassword === true
        });
        toast(enabled ? 'Engedélyezve: ' + name : 'Letiltva: ' + name);
        loadUsers();
      } catch (e) {
        toast(e.message || 'Hiba.', true);
        btn.disabled = false;
      }
    } else if (act === 'del') {
      if (!confirm('Biztosan törlöd: ' + name + '?')) return;
      btn.disabled = true;
      try {
        await deleteUser(name);
        toast('Törölve: ' + name);
        loadUsers();
      } catch (e) {
        toast(e.message || 'Hiba.', true);
        btn.disabled = false;
      }
    }
  });

  /* ---------------- user dialog ---------------- */
  const dlg = $('userDlg');

  function openUserDlg(u) {
    editingName = u && u.username ? u.username : null;
    $('userDlgTitle').textContent = editingName ? 'Felhasználó szerkesztése' : 'Új felhasználó';
    $('uName').value = u.username || '';
    $('uName').disabled = !!editingName;
    $('uDisplay').value = u.displayName || '';
    $('uRole').value = u.role === 'admin' ? 'admin' : 'user';
    $('uEnabled').value = (u.enabled === false) ? 'false' : 'true';
    $('uUserGroup').value = u.userGroup || '';
    const gp = $('uUserGroupPick');
    if (gp) gp.value = groupValues().includes($('uUserGroup').value) ? $('uUserGroup').value : '';
    $('uGroup').value = u.vboxGroup || '';
    // uj felhasznalonal alapbol kenyszeritett jelszo-valtas (elso belepes)
    $('uForce').value = ((editingName ? (u.mustChangePassword === true) : true)) ? 'true' : 'false';
    $('uPw').value = '';
    $('uPw2').value = '';
    setPwVisible('uPw', 'btnPwEye', false);
    setPwVisible('uPw2', 'btnPw2Eye', false);
    $('uNote').value = u.note || '';
    $('pwHint').textContent = editingName ? '(üresen hagyva marad a régi)' : '(kötelező)';
    setErr('userErr', '');
    if (typeof dlg.showModal === 'function') dlg.showModal();
    else dlg.setAttribute('open', '');
    setTimeout(() => $('uName').focus(), 30);
  }
  function closeUserDlg() {
    if (typeof dlg.close === 'function') dlg.close();
    else dlg.removeAttribute('open');
    editingName = null;
  }

  $('btnNewUser').addEventListener('click', () => openUserDlg({}));
  $('userCancel').addEventListener('click', closeUserDlg);

  // user-csoport: meglévő választható a lenyílóból, új beírható a mezőbe
  const groupPick = $('uUserGroupPick');
  const groupInput = $('uUserGroup');
  if (groupPick && groupInput) {
    groupPick.addEventListener('change', () => {
      if (groupPick.value) groupInput.value = groupPick.value;
      groupInput.focus();
    });
    groupInput.addEventListener('input', () => {
      if (groupPick.value && groupPick.value !== groupInput.value.trim()) groupPick.value = '';
    });
  }

  $('btnGenPw').addEventListener('click', () => {
    const chars = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    let out = '';
    const buf = new Uint32Array(12);
    (window.crypto || window.msCrypto).getRandomValues(buf);
    for (let i = 0; i < 12; i++) out += chars[buf[i] % chars.length];
    $('uPw').value = out;
    $('uPw2').value = out;
    setPwVisible('uPw', 'btnPwEye', true);
    setPwVisible('uPw2', 'btnPw2Eye', true);
    $('uPw').select();
  });

  $('userSave').addEventListener('click', async () => {
    setErr('userErr', '');
    const username = ($('uName').value || '').trim();
    const displayName = ($('uDisplay').value || '').trim();
    const role = $('uRole').value;
    const enabled = $('uEnabled').value === 'true';
    const userGroup = ($('uUserGroup').value || '').trim();
    const vboxGroup = ($('uGroup').value || '').trim();
    const mustChangePassword = $('uForce').value === 'true';
    const password = $('uPw').value;
    const password2 = $('uPw2').value;
    const note = ($('uNote').value || '').trim();

    if (!username) { setErr('userErr', 'A felhasználónév kell.'); return; }
    if (!editingName && !password) { setErr('userErr', 'Új felhasználónál a jelszó kötelező.'); return; }
    if (password || password2) {
      if (password !== password2) { setErr('userErr', 'A két jelszó nem egyezik.'); return; }
      if (password.length < 6) { setErr('userErr', 'A jelszó legalább 6 karakter legyen.'); return; }
    }

    const btn = $('userSave');
    btn.disabled = true; btn.textContent = 'Mentés…';
    try {
      await saveUser({ username, displayName, role, enabled, password, note, userGroup, vboxGroup, mustChangePassword });
      toast('Mentve: ' + username);
      closeUserDlg();
      loadUsers();
    } catch (e) {
      setErr('userErr', e.message || 'Mentési hiba.');
    } finally {
      btn.disabled = false; btn.textContent = 'Mentés';
    }
  });

  /* ---------------- naplo (UI) ---------------- */
  const ACTION_LABEL = {
    'login': 'belépés', 'login.fail': 'sikertelen belépés', 'logout': 'kilépés',
    'login.unlock': 'belépés (loader)',
    'vm.start': 'VM indítás', 'vm.stop': 'VM leállítás', 'vm.restart': 'VM újraindítás',
    'lab.in': 'laborba be', 'lab.out': 'laborból ki', 'rdp.open': 'RDP megnyitás',
    'segment.rename': 'szegmens átnevezés', 'role.set': 'szerep beállítás',
    'vlan.change': 'VLAN változás', 'lab.rename': 'labor átnevezés',
    'panel.start': 'panel indítás', 'panel.stop': 'panel leállítás',
    'net.online': 'net online', 'net.offline': 'net offline',
    'vrde.on': 'VRDE be', 'vrde.off': 'VRDE ki',
    'admin.login': 'admin belépés', 'admin.login.fail': 'sikertelen admin belépés',
    'admin.logout': 'admin kilépés',
    'admin.user.save': 'felhasználó mentés',
    'admin.user.enabled': 'felhasználó tiltás/engedélyezés',
    'admin.user.delete': 'felhasználó törlés',
    'admin.log.delete': 'napi napló törlés',
    'admin.user.force': 'jelszó kényszer be/ki',
    'admin.user.import': 'felhasználó import',
    'admin.user.export': 'felhasználó export',
    'password.change': 'jelszó módosítás',
    'password.change.fail': 'sikertelen jelszó módosítás',
    'lab.create': 'labor létrehozás', 'lab.device.add': 'eszköz hozzáadás',
    'lab.device.remove': 'eszköz törlés', 'lab.clear': 'labor ürítés',
    'lab.logout': 'kilépés (labor megtartva)', 'lab.destroy': 'kilépés (labor törölve)'
  };

  async function loadDays() {
    const scope = $('logScope').value || 'all';
    let days = [];
    try { days = await listDays(scope); }
    catch (e) { toast('Nem sikerült a napok listája: ' + e.message, true); }
    const sel = $('logDate');
    const today = new Date().toISOString().slice(0, 10);
    if (!days.includes(today)) days.unshift(today);
    const prev = sel.value;
    sel.innerHTML = days.map((d) => `<option value="${esc(d)}">${esc(d)}</option>`).join('');
    sel.value = (prev && days.includes(prev)) ? prev : days[0];
    loadLog();
  }

  let lastLogEvents = [];

  async function loadLog() {
    const date = $('logDate').value;
    if (!date) return;
    const scope = $('logScope').value || 'all';
    try {
      const day = await loadDay(date, scope);
      lastLogEvents = Array.isArray(day.events) ? day.events : [];
      renderLog(lastLogEvents);
    } catch (e) {
      toast('Nem sikerült betölteni a naplót: ' + e.message, true);
    }
  }

  const openUsers = new Set();

  function fmtTs(ts) {
    return String(ts || '').replace('T', ' ').slice(0, 19);
  }

  function eventRow(e) {
    const sc = e.scope === 'auth'
      ? '<span class="pill admin">belépés</span>'
      : '<span class="pill user">VM</span>';
    const label = ACTION_LABEL[e.action] || e.action || '';
    return `<tr>
      <td class="mono" style="width:150px">${esc(fmtTs(e.ts))}</td>
      <td style="width:80px">${sc}</td>
      <td style="width:160px">${esc(label)}</td>
      <td style="width:50px">${e.ok === false ? '<span style="color:#f87171">✗</span>' : '<span style="color:#34d399">✓</span>'}</td>
      <td class="mono">${esc(e.detail || '')}</td>
    </tr>`;
  }

  function renderLog(events) {
    const q = ($('logFilter').value || '').trim().toLowerCase();
    const list = events.filter((e) => {
      if (!q) return true;
      return ((e.user || '') + ' ' + (e.action || '') + ' ' + (e.detail || '')).toLowerCase().includes(q);
    });

    const groups = new Map();
    for (const e of list) {
      const k = e.user || '';
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(e);
    }
    const arr = Array.from(groups.entries()).map(([user, evts]) => {
      const last = evts.reduce((m, e) => ((e.ts || '') > m ? (e.ts || '') : m), '');
      return { user: user, evts: evts, last: last };
    }).sort((a, b) => b.last.localeCompare(a.last));

    $('logGroups').innerHTML = arr.map((g) => {
      const key = g.user || '__none';
      const open = openUsers.has(key);
      const authCount = g.evts.filter((e) => e.scope === 'auth').length;
      const vmCount = g.evts.length - authCount;
      const failCount = g.evts.filter((e) => e.ok === false).length;
      const label = g.user ? esc(g.user) : '<span class="muted">rendszer / nincs user</span>';
      const rows = g.evts.slice().sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || '')));
      const date = $('logDate').value || '';
      const ukey = g.user || '__system__';
      const acts = `<span class="uacts">
        <button class="btn small" type="button" data-act="json" data-u="${esc(ukey)}"
          title="Napi napló mentése JSON fájlba">JSON</button>
        <button class="btn small danger" type="button" data-act="delday" data-u="${esc(ukey)}"
          title="${g.user ? 'A felhasználó' : 'A rendszer'} napi naplójának törlése (mindkét naplóból)">törlés</button>
      </span>`;
      return `<div class="ugroup ${open ? 'open' : ''}">
        <div class="ughead" role="button" tabindex="0" data-key="${esc(key)}">
          <span class="chev">${open ? '▾' : '▸'}</span>
          <span class="uname">${label}</span>
          <span class="muted">${g.evts.length} esemény</span>
          ${authCount ? `<span class="pill admin">${authCount} belépés</span>` : ''}
          ${vmCount ? `<span class="pill user">${vmCount} VM</span>` : ''}
          ${failCount ? `<span class="pill off">${failCount} hiba</span>` : ''}
          <span class="spacer"></span>
          ${acts}
          <span class="mono muted">${esc(fmtTs(g.last))}</span>
        </div>
        <div class="ugbody"${open ? '' : ' hidden'}>
          <table class="grid inner">
            <thead><tr>
              <th>Idő</th><th>Típus</th><th>Művelet</th><th>OK</th><th>Részlet</th>
            </tr></thead>
            <tbody>${rows.map(eventRow).join('')}</tbody>
          </table>
        </div>
      </div>`;
    }).join('');

    $('logGroups').hidden = arr.length === 0;
    $('logEmpty').hidden = arr.length > 0;
    $('logMeta').textContent = list.length + ' esemény · ' + arr.length + ' felhasználó';
  }

  function toggleUserGroup(key) {
    if (openUsers.has(key)) openUsers.delete(key); else openUsers.add(key);
    renderLog(lastLogEvents);
  }

  $('logGroups').addEventListener('click', async (ev) => {
    const actBtn = ev.target.closest('button[data-act]');
    if (actBtn) {
      ev.preventDefault();
      ev.stopPropagation();
      const act = actBtn.getAttribute('data-act');
      const u = actBtn.getAttribute('data-u');
      const date = $('logDate').value;
      if (act === 'json') {
        downloadUserDay(u, date, lastLogEvents);
        return;
      }
      if (act === 'delday') {
        const what = (u === '__system__')
          ? 'a rendszer (user nélküli) eseményeit'
          : '„' + u + '” teljes napi naplóját';
        if (!confirm('Törlöd ' + what + ' (' + date + ')?\n\nEz mindkét naplóból (belépések és VM) törli az eseményeket.')) return;
        actBtn.disabled = true;
        try {
          const removed = await deleteUserDay(u, date);
          const who = (u === '__system__') ? 'rendszer' : u;
          toast('Törölve: ' + who + ' / ' + date + ' (' + removed + ' esemény)');
          loadLog();
        } catch (e) {
          toast(e.message || 'Törlési hiba.', true);
          actBtn.disabled = false;
        }
      }
      return;
    }
    const head = ev.target.closest('.ughead');
    if (!head) return;
    toggleUserGroup(head.getAttribute('data-key'));
  });

  $('logGroups').addEventListener('keydown', (ev) => {
    if (ev.key !== 'Enter' && ev.key !== ' ') return;
    const head = ev.target.closest('.ughead');
    if (!head || ev.target.closest('a,button')) return;
    ev.preventDefault();
    toggleUserGroup(head.getAttribute('data-key'));
  });

  $('logDate').addEventListener('change', loadLog);
  $('logScope').addEventListener('change', loadDays);
  $('logFilter').addEventListener('input', () => renderLog(lastLogEvents));
  $('btnReloadLog').addEventListener('click', loadLog);
  $('btnGroupLog').addEventListener('click', downloadGroupLogs);
  $('btnDeleteDay').addEventListener('click', async () => {
    const d = $('logDate').value;
    const sc = $('logScope').value || 'all';
    if (!d) return;
    if (!confirm('Biztosan törlöd a(z) ' + d + ' napi összes naplóját (' + sc + ')?')) return;
    try {
      const n = await deleteDay(d, sc);
      toast(n + ' esemény törölve.');
      await loadDays();
    } catch (e) { toast('Törlési hiba: ' + (e.message || e), true); }
  });
  // Minden naplo torlese -- a Naplo, a Figyelo es az Allapot fulon is elerheto.
  // A Felhasznalok fulon szandekosan nincs ilyen gomb (a userkezeleshez nem nyulunk).
  async function confirmDeleteAllLogs() {
    if (!confirm('FIGYELEM! Minden napló törlődik, minden napról. Folytatod?')) return null;
    const word = prompt('Írd be a megerősítéshez: TORLES');
    if (String(word || '').trim().toUpperCase() !== 'TORLES') { toast('Megszakítva.'); return null; }
    try {
      const n = await deleteAllDays();
      toast(n + ' esemény törölve (összes napló).');
      return n;
    } catch (e) { toast('Törlési hiba: ' + (e.message || e), true); return null; }
  }
  $('btnDeleteAll').addEventListener('click', async () => {
    if (await confirmDeleteAllLogs() !== null) await loadDays();
  });
  $('btnDeleteAllMon').addEventListener('click', async () => {
    if (await confirmDeleteAllLogs() !== null) { loadMonitor(); loadStatus(); }
  });
  $('btnDeleteAllStatus').addEventListener('click', async () => {
    if (await confirmDeleteAllLogs() !== null) { loadStatus(); loadMonitor(); }
  });

  /* ---------------- allapot (UI) ---------------- */
  const PRESENCE_STATE = {
    active: ['on', 'bejelentkezve'],
    ended: ['off', 'kilépett'],
    expired: ['off', 'lejárt'],
    failed: ['off', 'sikertelen']
  };
  function fmtAge(min) {
    if (min < 0) return 'n/a';
    if (min < 1) return 'most';
    if (min < 60) return min + ' perce';
    const h = Math.floor(min / 60);
    if (h < 24) return h + ' órája';
    return Math.floor(h / 24) + ' napja';
  }

  function renderPresence(users, labOf, labs) {
    const tb = $('presenceTable').querySelector('tbody');
    const active = new Set(users.map((u) => String(u.user || '').toLowerCase()));
    const rows = users.map((u) => {
      const st = PRESENCE_STATE[u.state] || PRESENCE_STATE.ended;
      const last = ACTION_LABEL[u.lastAction] || u.lastAction || '';
      const login = u.lastLoginTs ? fmtAge(u.loginAgeMinutes) : '-';
      // A labor a panel eletjelebol (status/<host>.json -> labs) szarmazik.
      const info = (labOf && labOf[String(u.user).toLowerCase()]) || null;
      const lab = info
        ? `<span class="mono">${esc(info.labId || '-')}</span> ` +
          `<span class="pill ${info.devices > 0 ? 'on' : 'off'}" title="A labor gépeinek száma a panel életjelében">${info.devices} gép</span>`
        : '<span class="muted">—</span>';
      return `<tr>
        <td class="mono">${esc(u.user)}</td>
        <td><span class="pill ${st[0]}">${st[1]}</span></td>
        <td class="mono">${esc(u.host || '-')}</td>
        <td>${lab}</td>
        <td>${esc(last)}</td>
        <td class="muted">${esc(fmtAge(u.ageMinutes))}</td>
        <td class="muted">${esc(login)}</td>
        <td>${u.state === 'active' ? `<button class="btn small" data-unlock="${esc(u.user)}" title="A másik gépen lévő bejelentkezés feloldása">feloldás</button>` : ''}
          <button class="btn small danger" data-presdel="${esc(u.user)}" title="A felhasználó összes naplójának törlése">törlés</button></td>
      </tr>`;
    });
    // A kijelentkezett userek MEGTARTOTT laborja is latszik, hogy a kovetkezo
    // belepeskor folytathato legyen (a labor allapotfajlja a kilepes utan is
    // megmarad az adatrepoban).
    (labs || []).forEach((l) => {
      const k = String(l.user || '').toLowerCase();
      if (!k || active.has(k)) return;
      // Csak a kifejezetten MEGTARTOTT labor jelenjen meg kijelentkezett
      // sorkent. Ha a user VM-torlessel lepett ki, a labor-allapotfajl
      // torlodik, tehat nem kerul ide sor.
      if (String(l.state || '') !== 'kept') return;
      const n = Number(l.deviceCount || (Array.isArray(l.devices) ? l.devices.length : 0) || 0);
      const badge = n > 0
        ? `<span class="pill on" title="A labor gépei megvannak; a következő belépéskor ugyanez a labor folytatódik">${n} gép</span>`
        : '<span class="pill off" title="Nincs gép: a következő belépéskor új, üres labor jön létre">nincs gép</span>';
      rows.push(`<tr class="kept">
        <td class="mono">${esc(l.user)}</td>
        <td><span class="pill off" title="A felhasználó kilépett, a labor megmaradt">kijelentkezve</span></td>
        <td class="mono">—</td>
        <td><span class="mono">${esc(l.labId || '—')}</span> ${badge}</td>
        <td class="muted">labor megtartva</td>
        <td class="muted">${esc(fmtLabTs(l.updatedAt))}</td>
        <td class="mono muted">—</td>
        <td><button class="btn small danger" data-presdel="${esc(l.user)}" title="A felhasználó összes naplójának törlése">törlés</button></td>
      </tr>`);
    });
    tb.innerHTML = rows.join('');
    $('presenceEmpty').hidden = rows.length > 0;
    $('presenceTable').hidden = rows.length === 0;
  }

  async function loadStatus() {
    try {
      const dat = await loadStatusData();
      // user -> labor (a panel eletjelebol); tobb gep eseten az elsot vesszuk
      const labOf = {};
      for (const h of dat.hosts) {
        for (const lab of (h.labs || [])) {
          const k = String(lab.user || '').toLowerCase();
          if (!k || labOf[k]) continue;
          labOf[k] = { labId: String(lab.labId || ''), devices: Array.isArray(lab.devices) ? lab.devices.length : 0 };
        }
      }
      // a labor allapotfajlok (labs/<labId>.json) a kilepes utan is megvannak
      let labs = [];
      try { labs = await loadLabs(); } catch (e) { labs = []; }
      for (const l of (labs || [])) {
        const k = String(l.user || '').toLowerCase();
        if (!k) continue;
        const n = Number(l.deviceCount || (Array.isArray(l.devices) ? l.devices.length : 0) || 0);
        // a panel eletjele frissebb, de ha nincs, a labor allapotfajlja is jo
        if (!labOf[k]) labOf[k] = { labId: String(l.labId || ''), devices: n, state: String(l.state || '') };
      }
      renderPresence(dat.users, labOf, labs);
      $('statusCards').innerHTML = dat.hosts.map((h) => {
        const age = (h.ageMinutes >= 0) ? (h.ageMinutes + ' perc') : 'n/a';
        const us = Array.isArray(h.users) ? h.users : [];
        const userHtml = us.length
          ? us.map((x) => `<span class="pill user mono">${esc(x.user || '?')}</span>`).join(' ')
          : '<span class="muted">nincs bejelentkezve</span>';
        return `<div class="scard">
          <h3><span class="dot ${h.online ? 'ok' : 'bad'}"></span> ${esc(h.host || '?')}</h3>
          <div class="row"><span>Állapot</span><b>${h.online ? 'online' : 'offline'}</b></div>
          <div class="row"><span>Utoljára látva</span><b>${esc(age)}</b></div>
          <div class="row"><span>Függő esemény</span><b>${esc(h.pending)}</b></div>
          <div class="row"><span>Bejelentkezve (${us.length})</span><b>${userHtml}</b></div>
          <div class="row"><span>Verzió (építés)</span><b class="mono">${esc(h.panelVersion || '—')}</b></div>
          <div class="row"><button class="btn small danger" data-statusdel="${esc(h.host || '')}" title="A gép életjel-bejegyzésének törlése">életjel törlése</button></div>
        </div>`;
      }).join('');
      $('statusEmpty').hidden = dat.hosts.length > 0;
      $('statusCards').hidden = dat.hosts.length === 0;
    } catch (e) {
      toast('Nem sikerült betölteni az állapotot: ' + e.message, true);
    }
  }
  $('btnReloadStatus').addEventListener('click', loadStatus);

  // Laborok: a labor allapotfajlja (labs/<labId>.json) a kilepes utan is
  // megmarad, igy az adminon akkor is latszik a labor neve, ha a user kilepett.
  function fmtLabTs(ts) {
    if (!ts) return '—';
    const d = new Date(ts);
    if (isNaN(d.getTime())) return '—';
    const p = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + '.' + p(d.getMonth() + 1) + '.' + p(d.getDate()) + ' ' +
      p(d.getHours()) + ':' + p(d.getMinutes());
  }
  function renderLabs(labs) {
    const tb = $('labsTable').querySelector('tbody');
    tb.innerHTML = labs.map((l) => {
      const n = Number(l.deviceCount || (Array.isArray(l.devices) ? l.devices.length : 0) || 0);
      const badge = l.state === 'kept'
        ? `<span class="pill off" title="A felhasználó kilépett, a labor (a gépekkel) megmaradt">megtartva</span>`
        : (l.state === 'active'
          ? `<span class="pill on" title="A labor használatban van">aktív</span>`
          : `<span class="pill user">${esc(l.state || '—')}</span>`);
      return `<tr>
        <td class="mono">${esc(l.labId || '—')}</td>
        <td class="mono">${esc(l.user || '—')}</td>
        <td class="mono muted">${esc(l.group || '—')}</td>
        <td>${n ? `<span class="mono">${n}</span> gép` : '<span class="muted">nincs gép</span>'}</td>
        <td>${badge}</td>
        <td class="mono muted">${esc(fmtLabTs(l.updatedAt))}</td>
      </tr>`;
    }).join('');
    $('labsEmpty').hidden = labs.length > 0;
    $('labsTable').hidden = labs.length === 0;
  }
  let labsCache = [];
  async function loadLabs() {
    const files = await ghList('labs');
    const out = [];
    for (const f of files) {
      if (!/\.json$/i.test(f.name)) continue;
      try {
        const r = await ghReadJson('labs/' + f.name);
        if (!r || !r.data) continue;
        out.push(r.data);
      } catch (e) { }
    }
    labsCache = out;
    renderLabs(out);
    return out;
  }

  // gep eletjel-bejegyzesenek torlese az Allapot fulrol
  $('statusCards').addEventListener('click', async (ev) => {
    const b = ev.target.closest('button[data-statusdel]');
    if (!b) return;
    const h = String(b.getAttribute('data-statusdel') || '');
    if (!h) return;
    if (!confirm('Törlöd a(z) ' + h + ' gép életjel-bejegyzését?')) return;
    try { await delStatusHost(h); await loadStatus(); }
    catch (e) { toast('Törlési hiba: ' + (e.message || e), true); }
  });

  // élő óra: az aktuális dátum/idő másodpercenként frissül az Állapot fülön
  function tickClock() {
    const el = $('liveClock');
    if (!el) return;
    const d = new Date();
    const p = (n) => String(n).padStart(2, '0');
    el.textContent = d.getFullYear() + '.' + p(d.getMonth() + 1) + '.' + p(d.getDate()) + ' ' +
      p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }
  tickClock();
  setInterval(tickClock, 1000);

  // A tanar feloldhatja a masik gepen levo bejelentkezest: a jelenlet
  // fajlba "revoked" jelzes kerul, es a tulajdonos gep legkesobb ~90 s
  // mulva kilepteti a usert.
  $('presenceTable').addEventListener('click', async (ev) => {
    const delBtn = ev.target.closest('button[data-presdel]');
    if (delBtn) {
      const du = String(delBtn.getAttribute('data-presdel') || '');
      if (!du) return;
      if (!confirm('Törlöd a(z) ' + du + ' jelenlét-bejegyzéseit (belépés/kilépés, minden nap)? A többi naplója megmarad.')) return;
      try {
        const removed = await deleteUserPresence(du);
        toast(removed + ' esemény törölve.');
        await loadStatus();
      } catch (e) { toast('Törlési hiba: ' + (e.message || e), true); }
      return;
    }
    const btn = ev.target.closest('button[data-unlock]');
    if (!btn) return;
    const user = String(btn.getAttribute('data-unlock') || '').toLowerCase();
    if (!user) return;
    if (!confirm('Feloldod a(z) ' + user + ' bejelentkezeset? A masik gepen a munkamenet legkesobb 1 percen belul megszunik.')) return;
    btn.disabled = true;
    try {
      const rel = 'presence/' + user + '.json';
      const cur = await ghReadJson(rel).catch(() => null);
      const now = new Date().toISOString();
      const obj = cur && cur.data
        ? Object.assign({}, cur.data, { revoked: true, revokedAt: now, seen: now })
        : { user: user, host: '', sidHash: '', revoked: true, revokedAt: now, seen: now };
      await ghWriteJson(rel, obj, cur ? cur.sha : '', 'admin: belepes feloldasa (' + user + ')');
      toast('Feloldva: ' + user);
    } catch (e) {
      toast(e.message || 'Nem sikerult feloldani.', true);
    }
    btn.disabled = false;
  });

  /* ---------------- figyelo (userenkenti labor) ---------------- */
  let monUsers = [];
  let monSel = null;
  let monSelVm = null;
  const monDayCache = new Map();

  function monState(st) {
    return PRESENCE_STATE[st] || PRESENCE_STATE.ended;
  }

  function segList(d) {
    const s = d && d.segments;
    if (!s) return [];
    let arr = [];
    if (Array.isArray(s)) arr = s;
    else if (typeof s === 'object') arr = Object.keys(s).map((k) => s[k]);
    else arr = [s];
    const out = [];
    arr.forEach((v) => {
      const t = String(v == null ? '' : v).trim();
      if (t && !out.includes(t)) out.push(t);
    });
    return out;
  }

  async function monVmDay(date) {
    if (monDayCache.has(date)) return monDayCache.get(date);
    let evts = [];
    try {
      const d = await readDayFile('vm', date);
      evts = Array.isArray(d.events) ? d.events : [];
    } catch (e) { evts = []; }
    monDayCache.set(date, evts);
    return evts;
  }

  function vmEventOf(e, vmNames) {
    const v = String(e.vm || '');
    if (v) return v;
    const det = String(e.detail || '');
    for (const n of vmNames) {
      if (n && det.indexOf(n) >= 0) return n;
    }
    return '';
  }

  async function loadMonitor() {
    $('monitorMeta').textContent = 'Betöltés…';
    try {
      const dat = await loadStatusData();
      const today = new Date().toISOString().slice(0, 10);
      const vmEv = await monVmDay(today);

      const map = new Map();
      function ensure(name) {
        if (!map.has(name)) {
          map.set(name, {
            user: name, presence: null, lab: null, host: '', hostOnline: false, hostAge: -1
          });
        }
        return map.get(name);
      }
      dat.users.forEach((p) => {
        const m = ensure(String(p.user || ''));
        m.presence = p;
        if (p.host) m.host = String(p.host);
      });
      dat.hosts.forEach((h) => {
        (h.labs || []).forEach((lab) => {
          const u = ensure(String(lab.user || ''));
          u.lab = lab;
          u.host = h.host;
          u.hostOnline = h.online;
          u.hostAge = h.ageMinutes;
        });
      });

      monUsers = [];
      for (const u of map.values()) {
        if (!u.user) continue;
        // A Figyelő csak a jelenleg bejelentkezett felhasználókat mutatja.
        if (!u.presence || u.presence.state !== 'active') continue;
        const lab = u.lab;
        const devs = lab ? (lab.devices || []) : [];
        const devNames = devs.map((d) => String(d.vm || ''));
        const uEvts = vmEv.filter((e) => String(e.user || '') === u.user);
        const lastByVm = {};
        for (const e of uEvts) {
          const evm = vmEventOf(e, devNames);
          if (!evm) continue;
          if (!lastByVm[evm] || String(e.ts || '') > String(lastByVm[evm].ts || '')) {
            lastByVm[evm] = { ts: String(e.ts || ''), action: String(e.action || ''), ok: e.ok !== false, detail: String(e.detail || '') };
          }
        }
        const devices = devs.map((d) => ({
          vm: String(d.vm || ''), template: String(d.template || ''),
          label: String(d.label || d.template || ''), role: String(d.role || ''),
          port: d.port || '', segments: d.segments, state: String(d.state || ''),
          running: !!d.running, last: lastByVm[String(d.vm || '')] || null
        }));
        const lastVm = uEvts.slice().sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || '')))[0];
        const p = u.presence;
        let lastTs = p ? String(p.lastTs || '') : '';
        let lastAction = p ? String(p.lastAction || '') : '';
        if (lastVm && String(lastVm.ts || '') > lastTs) {
          lastTs = String(lastVm.ts || '');
          lastAction = String(lastVm.action || '');
        }
        monUsers.push({
          user: u.user,
          host: u.host,
          hostOnline: u.hostOnline,
          hostAge: u.hostAge,
          state: p ? p.state : 'ended',
          ageMinutes: p ? p.ageMinutes : -1,
          labId: lab ? String(lab.labId || '') : '',
          group: lab ? String(lab.group || '') : '',
          snapshotName: lab ? String(lab.snapshotName || '') : '',
          templates: lab ? (lab.templates || []) : [],
          devices: devices,
          deviceCount: devices.length,
          running: devices.filter((d) => d.running).length,
          hasLab: !!lab,
          todayEvents: uEvts.length,
          lastTs: lastTs,
          lastAction: lastAction
        });
      }
      monUsers.sort((a, b) => {
        const sa = (a.state === 'active') ? 0 : 1;
        const sb = (b.state === 'active') ? 0 : 1;
        if (sa !== sb) return sa - sb;
        return String(b.lastTs).localeCompare(String(a.lastTs));
      });

      if (!monSel || !monUsers.some((u) => u.user === monSel)) {
        const act = monUsers.find((u) => u.state === 'active' && u.hasLab);
        monSel = act ? act.user : (monUsers[0] ? monUsers[0].user : null);
        monSelVm = null;
        $('monVmLogWrap').hidden = true;
      }
      renderMonList();
      renderMonDetail();
      const hostLabs = dat.hosts.reduce((n, h) => n + ((h.labs || []).length), 0);
      $('monitorMeta').textContent = monUsers.length + ' felhasználó · ' + hostLabs +
        ' labor a heartbeatben · frissítve: ' + (new Date()).toLocaleTimeString('hu-HU');
      if (!hostLabs) {
        $('monitorMeta').textContent += ' (a topológia a host következő szinkronja után jelenik meg)';
      }
    } catch (e) {
      $('monitorMeta').textContent = 'Nem sikerült betölteni a figyelőt: ' + e.message;
    }
  }

  function renderMonList() {
    const box = $('monitorUsers');
    if (!monUsers.length) { box.innerHTML = '<div class="empty">Nincs felhasználó.</div>'; return; }
    box.innerHTML = monUsers.map((u) => {
      const st = monState(u.state);
      const on = (u.user === monSel);
      const last = ACTION_LABEL[u.lastAction] || u.lastAction || '—';
      return `<div class="monUser ${on ? 'on' : ''}" data-u="${esc(u.user)}">
        <div class="muTop">
          <span class="pill ${st[0]}">${st[1]}</span>
          <span class="muName mono">${esc(u.user)}</span>
          ${u.host ? `<span class="dot ${u.hostOnline ? 'ok' : 'bad'}" title="${esc(u.host)}"></span>` : ''}
        </div>
        <div class="muLine">
          <span class="mono muted">${esc(u.labId || '')}</span>
          ${u.hasLab ? `<span class="pill user">${u.deviceCount} gép</span>` : '<span class="muted">nincs labor</span>'}
          ${u.running ? `<span class="pill on">${u.running} fut</span>` : ''}
        </div>
        <div class="muFoot muted">
          <span>${esc(last)}</span>
          <span>${esc(fmtAge(u.ageMinutes))}</span>
          <button class="btn small danger" style="margin-left:auto" data-monpresdel="${esc(u.user)}" title="A felhasználó jelenlétének törlése (eltűnik a figyelőből)">törlés</button>
        </div>
      </div>`;
    }).join('');
  }

  // ---- topologia: kicsi, PNetLab/Packet Tracer jellegu ikonok ----
  const TOPO_COLORS = ['#38bdf8', '#c4b5fd', '#34d399', '#fbbf24', '#f472b6', '#60a5fa', '#fb923c', '#94a3b8'];

  function segPairs(d) {
    const s = d && d.segments;
    const out = [];
    if (!s) return out;
    if (Array.isArray(s)) {
      s.forEach((v) => { const t = String(v || ''); if (t) out.push({ iface: '', seg: t }); });
    } else if (typeof s === 'object') {
      Object.keys(s).forEach((k) => { const t = String(s[k] || ''); if (t) out.push({ iface: k, seg: t }); });
    } else {
      const t = String(s); if (t) out.push({ iface: '', seg: t });
    }
    return out;
  }

  function segLabel(seg, labId) {
    let t = String(seg || '');
    if (labId && t.indexOf(labId + '-') === 0) t = t.slice(labId.length + 1);
    return t;
  }

  function shortName(n) {
    const t = String(n || '');
    return t.length > 16 ? t.slice(0, 15) + '…' : t;
  }

  function devKind(role) {
    const r = String(role || '').toLowerCase();
    if (r.indexOf('router') >= 0) return 'router';
    if (r.indexOf('switch') >= 0) return 'switch';
    if (r.indexOf('server') >= 0 || r.indexOf('samba') >= 0) return 'server';
    if (r.indexOf('client') >= 0 || r.indexOf('pc') >= 0 || r.indexOf('kliens') >= 0) return 'client';
    return 'other';
  }

  // 64x48-as eszkozrajzok -- ugyanaz a jeloles, mint a tanulo klienseben
  function devArt(kind) {
    if (kind === 'router') {
      const top = '#3f8cff', body = '#1f6feb', dk = '#144a9e', port = '#0b1830';
      return `<g>
        <path d="M8 15h48l4 5H4z" fill="${top}"/>
        <rect x="4" y="20" width="56" height="16" rx="3" fill="${body}"/>
        <rect x="4" y="20" width="56" height="4" rx="2" fill="${top}" opacity=".35"/>
        <rect x="4" y="34" width="56" height="2.5" rx="1.2" fill="${dk}"/>
        <g fill="${port}">
          <rect x="11" y="25" width="8" height="6" rx="1"/>
          <rect x="23" y="25" width="8" height="6" rx="1"/>
          <rect x="35" y="25" width="8" height="6" rx="1"/>
          <rect x="47" y="25" width="8" height="6" rx="1"/>
        </g>
        <g fill="#4ade80">
          <circle cx="12.5" cy="23" r=".9"/><circle cx="24.5" cy="23" r=".9"/>
          <circle cx="36.5" cy="23" r=".9"/><circle cx="48.5" cy="23" r=".9"/>
        </g>
      </g>`;
    }
    if (kind === 'switch') {
      const top = '#34d17c', body = '#1a7f4b', dk = '#0e5230', port = '#08140e';
      let p = '';
      for (let i = 0; i < 8; i++) {
        p += `<rect x="${10 + i * 6.4}" y="27" width="5" height="5" rx=".8" fill="${port}"/>`;
      }
      return `<g>
        <rect x="4" y="20" width="56" height="16" rx="3" fill="${body}"/>
        <rect x="4" y="20" width="56" height="4" rx="2" fill="${top}" opacity=".4"/>
        <rect x="4" y="34" width="56" height="2.5" rx="1.2" fill="${dk}"/>
        ${p}
        <circle cx="56" cy="23" r="1" fill="#4ade80"/>
      </g>`;
    }
    if (kind === 'server') {
      return `<g>
        <rect x="21" y="4" width="22" height="42" rx="2.5" fill="#0d1a2e" stroke="#2b4266" stroke-width="1"/>
        <rect x="23" y="6" width="18" height="38" rx="1.6" fill="#123a63"/>
        <rect x="25" y="9" width="14" height="4" rx="1" fill="#7dd3fc" opacity=".5"/>
        <rect x="25" y="15" width="14" height="4" rx="1" fill="#7dd3fc" opacity=".35"/>
        <rect x="25" y="21" width="14" height="4" rx="1" fill="#fbbf24" opacity=".45"/>
        <rect x="25" y="27" width="14" height="4" rx="1" fill="#7dd3fc" opacity=".25"/>
        <circle cx="27.5" cy="36" r="1.4" fill="#4ade80"/><circle cx="32" cy="36" r="1.4" fill="#fbbf24"/>
        <rect x="25" y="40" width="14" height="2.4" rx="1.2" fill="#3a5a86"/>
        <path d="M21 46h22" stroke="#2b4266" stroke-width="1"/>
      </g>`;
    }
    if (kind === 'client') {
      return `<g>
        <rect x="8" y="8" width="48" height="30" rx="3" fill="#0d1a2e" stroke="#2b4266" stroke-width="1"/>
        <rect x="10.5" y="10.5" width="43" height="24" rx="1.6" fill="#123a63"/>
        <path d="M10.5 22h43" stroke="#1f5b91" stroke-width="1"/>
        <rect x="14" y="26" width="12" height="5" rx="1" fill="#fbbf24" opacity=".55"/>
        <rect x="29" y="13" width="18" height="3" rx="1.5" fill="#7dd3fc" opacity=".55"/>
        <rect x="29" y="18" width="12" height="3" rx="1.5" fill="#7dd3fc" opacity=".35"/>
        <path d="M27 38h10l2 5H25z" fill="#2b4266"/>
        <rect x="18" y="42" width="28" height="3" rx="1.5" fill="#3a5a86"/>
      </g>`;
    }
    return `<g>
      <rect x="12" y="12" width="40" height="26" rx="4" fill="#1b2740" stroke="#33465f"/>
      <circle cx="32" cy="25" r="7" fill="none" stroke="#94a3b8" stroke-width="1.6"/>
      <path d="M32 20v5.5M32 29h.01" stroke="#94a3b8" stroke-width="1.8" stroke-linecap="round"/>
    </g>`;
  }

  function renderMonTopo(u) {
    const devs = u.devices || [];
    if (!devs.length) return '<div class="empty">Nincs eszköz a laborban.</div>';
    const labId = u.labId || '';
    const ROLE_COL = { server: 0, panel: 0, router: 1, switch: 2, client: 3, other: 2 };

    // szegmens -> vegpontok (melyik eszkoz melyik interfesszel)
    const endpoints = {};
    const segOrder = [];
    devs.forEach((d, di) => {
      segPairs(d).forEach((p) => {
        if (!endpoints[p.seg]) { endpoints[p.seg] = []; segOrder.push(p.seg); }
        endpoints[p.seg].push({ di: di, iface: p.iface });
      });
    });
    const segColor = {};
    segOrder.forEach((seg, i) => { segColor[seg] = TOPO_COLORS[i % TOPO_COLORS.length]; });

    // oszlopos elrendezes szerep szerint (mint a tanulo klienseben)
    const NODE_W = 92, NODE_H = 58, GAP_X = 170, GAP_Y = 22, PAD = 14;
    const SCALE = 0.58, IW = 64 * SCALE;
    const COL_GAP = NODE_W + GAP_X;
    const hasShared = segOrder.some((seg) => endpoints[seg].length >= 2);
    const cols = {};
    devs.forEach((d, di) => {
      const k = devKind(d.role);
      const c = (ROLE_COL[k] != null) ? ROLE_COL[k] : 2;
      (cols[c] = cols[c] || []).push(di);
    });
    const usedCols = Object.keys(cols).map(Number).sort((a, b) => a - b);
    const pos = {};
    let maxRows = 0;
    usedCols.forEach((c, ci) => {
      cols[c].sort((a, b) => String(devs[a].label || devs[a].template || devs[a].vm).localeCompare(String(devs[b].label || devs[b].template || devs[b].vm)));
      cols[c].forEach((di, row) => {
        const x = PAD + ci * COL_GAP;
        const y = PAD + row * (NODE_H + GAP_Y);
        pos[di] = { x: x, y: y, cx: x + NODE_W / 2, cy: y + NODE_H / 2 };
      });
      maxRows = Math.max(maxRows, cols[c].length);
    });
    const W = PAD * 2 + Math.max(0, usedCols.length - 1) * COL_GAP + NODE_W;
    const H = PAD * 2 + Math.max(1, maxRows) * (NODE_H + GAP_Y) - GAP_Y + (hasShared ? 0 : 12);
    let s = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" class="topoSvg">`;

    function anchor(di, px, py) {
      const p = pos[di];
      if (Math.abs(px - p.cx) < 1) {
        return (py > p.cy)
          ? { x: p.cx, y: p.y + NODE_H, vert: 1 }
          : { x: p.cx, y: p.y, vert: -1 };
      }
      const right = px > p.cx;
      return { x: right ? p.x + NODE_W : p.x, y: p.cy, vert: 0 };
    }
    function cable(a, b) {
      if (a.vert || b.vert) {
        const my = (a.y + b.y) / 2;
        return `M${a.x} ${a.y} C ${a.x} ${my}, ${b.x} ${my}, ${b.x} ${b.y}`;
      }
      const mx = (a.x + b.x) / 2;
      return `M${a.x} ${a.y} C ${mx} ${a.y}, ${mx} ${b.y}, ${b.x} ${b.y}`;
    }
    function plug(a, col) {
      return `<rect x="${a.x - 2.4}" y="${a.y - 4}" width="4.8" height="8" rx="1.2" fill="${col}" stroke="#0b1220" stroke-width=".8"/>`;
    }
    function pill(x, y, title, sub, col) {
      const w = Math.max(title.length, sub ? sub.length : 0) * 4.9 + 12;
      const h = sub ? 23 : 14;
      let o = `<rect x="${x - w / 2}" y="${y - h / 2}" width="${w}" height="${h}" rx="4" fill="#0c1728" stroke="${col}" stroke-width="1"/>`;
      o += `<text x="${x}" y="${sub ? y - 1 : y + 3.2}" text-anchor="middle" fill="${col}" font-size="7.6">${esc(title)}</text>`;
      if (sub) o += `<text x="${x}" y="${y + 8.5}" text-anchor="middle" fill="#8ba0bd" font-size="6.4">${esc(sub)}</text>`;
      return o;
    }

    // kabelek: kozos szegmenseknel kozvetlen vonal (2 vegpont) vagy hub (3+)
    segOrder.forEach((seg) => {
      const eps = endpoints[seg];
      const col = segColor[seg];
      if (eps.length === 2) {
        const A = anchor(eps[0].di, pos[eps[1].di].cx, pos[eps[1].di].cy);
        const B = anchor(eps[1].di, pos[eps[0].di].cx, pos[eps[0].di].cy);
        s += `<path d="${cable(A, B)}" fill="none" stroke="${col}" stroke-width="1.6" stroke-linecap="round" opacity=".85"/>`;
        s += plug(A, col) + plug(B, col);
      } else if (eps.length >= 3) {
        const hx = eps.reduce((a, e) => a + pos[e.di].cx, 0) / eps.length;
        const hy = eps.reduce((a, e) => a + pos[e.di].cy, 0) / eps.length;
        eps.forEach((e) => {
          const A = anchor(e.di, hx, hy);
          s += `<path d="${cable(A, { x: hx, y: hy, vert: 0 })}" fill="none" stroke="${col}" stroke-width="1.5" stroke-linecap="round" opacity=".85"/>`;
          s += plug(A, col);
        });
        s += `<circle cx="${hx}" cy="${hy}" r="4.5" fill="#0c1728" stroke="${col}" stroke-width="1.6"/>`;
      }
    });

    // egyportos (szabad) szegmensek: rovid stub + portcimke
    const singleByDev = devs.map(() => []);
    segOrder.forEach((seg) => {
      const eps = endpoints[seg];
      if (eps.length === 1) singleByDev[eps[0].di].push({ iface: eps[0].iface, seg: seg });
    });
    devs.forEach((d, di) => {
      const p = pos[di];
      const isLast = p.x >= PAD + (usedCols.length - 1) * COL_GAP;
      const side = isLast ? -1 : 1;
      singleByDev[di].forEach((sp, k) => {
        const y = p.y + 13 + k * 10;
        const x0 = side > 0 ? p.x + NODE_W : p.x;
        const x1 = x0 + side * 11;
        const col = segColor[sp.seg];
        const label = sp.iface || segLabel(sp.seg, labId);
        s += `<line x1="${x0}" y1="${y}" x2="${x1}" y2="${y}" stroke="${col}" stroke-width="1.2" opacity=".75"/>`;
        s += `<circle cx="${x1}" cy="${y}" r="1.8" fill="${col}"/>`;
        const w = label.length * 4.1 + 8;
        const tx = x1 + side * (w / 2 + 2);
        s += `<rect x="${tx - w / 2}" y="${y - 5.4}" width="${w}" height="10.8" rx="3" fill="#0f1e31" stroke="${col}" stroke-width=".7"/>`;
        s += `<text x="${tx}" y="${y + 2.4}" text-anchor="middle" fill="${col}" font-size="6.8">${esc(label)}</text>`;
      });
    });

    // eszkozok (a kabelek FOLE)
    devs.forEach((d, di) => {
      const p = pos[di];
      const kind = devKind(d.role);
      const on = (d.vm === monSelVm);
      const st = d.running ? '#34d399' : '#64748b';
      s += `<g class="topoNode" data-vm="${esc(d.vm)}">`;
      s += `<title>${esc(d.vm)} — ${esc(d.role || '')}${d.running ? ' (fut)' : ''}</title>`;
      s += `<rect x="${p.x}" y="${p.y}" width="${NODE_W}" height="${NODE_H}" rx="7" fill="${on ? 'rgba(56,189,248,.13)' : '#0e1a2b'}" stroke="${on ? '#38bdf8' : '#22344d'}" stroke-width="${on ? 1.6 : 1}"/>`;
      s += `<g transform="translate(${p.cx - IW / 2},${p.y + 4}) scale(${SCALE})">${devArt(kind)}</g>`;
      s += `<circle cx="${p.x + 8}" cy="${p.y + 8}" r="2.6" fill="${st}"/>`;
      s += `<text x="${p.cx}" y="${p.y + NODE_H - 16}" text-anchor="middle" fill="#e6edf7" font-size="8.6">${esc(shortName(d.label || d.template || d.vm, 14))}</text>`;
      s += `<text x="${p.cx}" y="${p.y + NODE_H - 6}" text-anchor="middle" fill="#8ba0bd" font-size="7">${esc(d.role || '')}${d.port ? ' · ' + esc(d.port) : ''}</text>`;
      s += `</g>`;
    });

    if (segOrder.length && !hasShared) {
      s += `<text x="${PAD}" y="${H - 3}" fill="#64748b" font-size="7.4">A portok külön szegmensen vannak (még nincs összekötve).</text>`;
    }
    s += '</svg>';
    return s;
  }

  function renderMonDevTable(u) {
    const tb = $('monDevTable').querySelector('tbody');
    const devs = u.devices || [];
    tb.innerHTML = devs.map((d) => {
      const last = d.last ? (ACTION_LABEL[d.last.action] || d.last.action) : '—';
      const when = d.last ? fmtTs(d.last.ts) : '';
      return `<tr class="clickRow ${d.vm === monSelVm ? 'on' : ''}" data-vm="${esc(d.vm)}">
        <td class="mono">${esc(d.vm)}</td>
        <td>${esc(d.label || d.template || '')}</td>
        <td>${esc(d.role || '')}</td>
        <td class="mono">${esc(segList(d).join(', ') || '—')}</td>
        <td class="mono">${esc(d.port || '')}</td>
        <td><span class="pill ${d.running ? 'on' : 'off'}">${d.running ? 'fut' : esc(d.state || 'poweroff')}</span></td>
        <td><span class="muted">${esc(when)}</span> ${esc(last)}</td>
      </tr>`;
    }).join('');
    $('monDevTable').hidden = devs.length === 0;
    $('monDevEmpty').hidden = devs.length > 0;
  }

  function renderMonDetail() {
    const u = monUsers.find((x) => x.user === monSel);
    if (!u) {
      $('monitorHint').hidden = false;
      $('monitorBody').hidden = true;
      return;
    }
    $('monitorHint').hidden = true;
    $('monitorBody').hidden = false;
    const st = monState(u.state);
    $('monHead').innerHTML = `
      <div class="mhTitle">
        <span class="pill ${st[0]}">${st[1]}</span>
        <b>${esc(u.user)}</b>
      </div>
      <div class="mhMeta">
        <span>Labor: <b class="mono">${esc(u.labId || '—')}</b></span>
        <span>Gépek: <b>${u.deviceCount || 0}</b>${u.running ? ` · <b style="color:#34d399">${u.running} fut</b>` : ''}</span>
        <span>Host: <b>${esc(u.host || '—')}</b>${u.host ? (u.hostOnline ? ' (online)' : ' (offline)') : ''}</span>
        <span>Utolsó belépés: <b>${esc(fmtAge(u.ageMinutes))}</b></span>
        <span>Mai esemény: <b>${u.todayEvents || 0}</b></span>
        <button class="btn small danger" data-monpresdel="${esc(u.user)}" title="A felhasználó jelenlétének törlése (eltűnik a figyelőből)">jelenlét törlése</button>
        ${u.host ? `<button class="btn small danger" data-monhostdel="${esc(u.host)}" title="A gép életjel-bejegyzésének törlése">életjel törlése</button>` : ''}
      </div>`;
    $('monTopo').innerHTML = renderMonTopo(u);
    renderMonDevTable(u);
    if (monSelVm && !(u.devices || []).some((d) => d.vm === monSelVm)) {
      monSelVm = null;
      $('monVmLogWrap').hidden = true;
      if ($('monVmCfg')) { $('monVmCfg').hidden = true; $('monVmCfg').innerHTML = ''; }
    }
    if (monSelVm) loadMonVmLog(u.user, monSelVm);
  }

  function renderMonVmCfg(u, vm) {
    const box = $('monVmCfg');
    if (!box) return;
    const d = u ? (u.devices || []).find((x) => x.vm === vm) : null;
    if (!d) { box.innerHTML = ''; box.hidden = true; return; }
    const pairs = segPairs(d);
    const segTxt = pairs.length
      ? pairs.map((p) => (p.iface ? p.iface + ' → ' : '') + segLabel(p.seg, u.labId)).join(' · ')
      : '—';
    const last = d.last ? (ACTION_LABEL[d.last.action] || d.last.action) : '—';
    box.hidden = false;
    box.innerHTML = `
      <span>Szerep: <b>${esc(d.role || '—')}</b></span>
      <span>RDP: <b class="mono">${esc(d.port || '—')}</b></span>
      <span>Állapot: <b>${d.running ? 'fut' : esc(d.state || 'poweroff')}</b></span>
      <span>Csatlakozás: <b class="mono">${esc(segTxt)}</b></span>
      <span>Utolsó művelet: <b>${esc(d.last ? fmtTs(d.last.ts) : '—')}</b> ${esc(last)}</span>`;
  }

  async function loadMonVmLog(user, vm) {
    monSelVm = vm;
    const u = monUsers.find((x) => x.user === user);
    if (u) { $('monTopo').innerHTML = renderMonTopo(u); renderMonDevTable(u); renderMonVmCfg(u, vm); }
    $('monVmLogWrap').hidden = false;
    $('monVmLogTitle').textContent = 'VM előzmények — ' + vm + ' (betöltés…)';
    const now = Date.now();
    const seen = {};
    let list = [];
    for (let i = 0; i < 7; i++) {
      const d = new Date(now - i * 86400000).toISOString().slice(0, 10);
      const evts = await monVmDay(d);
      for (const e of evts) {
        if (String(e.user || '') !== user) continue;
        const evm = vmEventOf(e, [vm]);
        if (evm !== vm) continue;
        const id = String(e.id || '');
        if (id && seen[id]) continue;
        if (id) seen[id] = true;
        list.push(e);
      }
    }
    list = list.sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || ''))).slice(0, 500);
    $('monVmLogTitle').textContent = 'VM előzmények — ' + vm + ' (' + list.length + ' esemény)';
    const rows = list.map((e) => {
      const label = ACTION_LABEL[e.action] || e.action || '';
      return `<tr>
        <td class="mono" style="width:150px">${esc(fmtTs(e.ts))}</td>
        <td style="width:170px">${esc(label)}</td>
        <td style="width:46px">${e.ok === false ? '<span style="color:#f87171">✗</span>' : '<span style="color:#34d399">✓</span>'}</td>
        <td class="mono">${esc(e.detail || '')}</td>
      </tr>`;
    }).join('');
    $('monVmLog').innerHTML = list.length
      ? `<table class="grid inner"><thead><tr><th>Idő</th><th>Művelet</th><th>OK</th><th>Részlet</th></tr></thead><tbody>${rows}</tbody></table>`
      : '<div class="empty">Ehhez a VM-hez még nincs esemény a naplóban.</div>';
  }

  // Figyelo: jelenlet / eletjel torlese
  async function delStatusHost(host) {
    const r = await ghReadJson('status/' + host + '.json');
    if (!r) { toast('Nincs ilyen életjel: ' + host, true); return; }
    await ghDelete('status/' + host + '.json', r.sha, 'admin: status torles (' + host + ')');
    toast('Életjel törölve: ' + host);
  }
  $('monHead').addEventListener('click', async (ev) => {
    const bp = ev.target.closest('button[data-monpresdel]');
    if (bp) {
      const u = String(bp.getAttribute('data-monpresdel') || '');
      if (!u) return;
      if (!confirm('Törlöd a(z) ' + u + ' jelenlét-bejegyzéseit? Ezzel eltűnik a figyelőből.')) return;
      try {
        const n = await deleteUserPresence(u);
        toast(n + ' jelenlét-esemény törölve.');
        await loadMonitor();
      } catch (e) { toast('Törlési hiba: ' + (e.message || e), true); }
      return;
    }
    const bh = ev.target.closest('button[data-monhostdel]');
    if (bh) {
      const h = String(bh.getAttribute('data-monhostdel') || '');
      if (!h) return;
      if (!confirm('Törlöd a(z) ' + h + ' gép életjel-bejegyzését?')) return;
      try { await delStatusHost(h); await loadMonitor(); }
      catch (e) { toast('Törlési hiba: ' + (e.message || e), true); }
      return;
    }
  });

  $('monitorUsers').addEventListener('click', async (ev) => {
    const del = ev.target.closest('button[data-monpresdel]');
    if (del) {
      ev.stopPropagation();
      const du = String(del.getAttribute('data-monpresdel') || '');
      if (!du) return;
      if (!confirm('Törlöd a(z) ' + du + ' jelenlét-bejegyzéseit? Ezzel eltűnik a figyelőből.')) return;
      try {
        const n = await deleteUserPresence(du);
        toast(n + ' jelenlét-esemény törölve.');
        await loadMonitor();
      } catch (e) { toast('Törlési hiba: ' + (e.message || e), true); }
      return;
    }
    const card = ev.target.closest('.monUser');
    if (!card) return;
    const u = card.getAttribute('data-u');
    if (u !== monSel) {
      monSelVm = null;
      $('monVmLogWrap').hidden = true;
      if ($('monVmCfg')) { $('monVmCfg').hidden = true; $('monVmCfg').innerHTML = ''; }
    }
    monSel = u;
    renderMonList();
    renderMonDetail();
  });

  function monPickVm(vm) {
    const u = monUsers.find((x) => x.user === monSel);
    if (!u) return;
    loadMonVmLog(u.user, vm);
  }

  $('monTopo').addEventListener('click', (ev) => {
    const node = ev.target.closest('.topoNode');
    if (node) monPickVm(node.getAttribute('data-vm'));
  });
  $('monDevTable').addEventListener('click', (ev) => {
    const row = ev.target.closest('tr[data-vm]');
    if (row) monPickVm(row.getAttribute('data-vm'));
  });

  $('btnReloadMonitor').addEventListener('click', () => {
    monDayCache.clear();
    loadMonitor();
  });

  /* ---------------- inditas ---------------- */
  loadPrefs();
  showConnect();
  const savedTok = sessionStorage.getItem(TOK_SESSION) || localStorage.getItem(CFG_KEY + '_token') || '';
  if (savedTok) {
    // csendes ujracsatlakozas
    (async () => {
      try {
        CFG.token = savedTok;
        await verifyRepo();
        let adm = null;
        try { adm = await ghReadJson('admin/admin.json'); } catch (e) { adm = null; }
        if (!adm) { showSetup(); return; }
        const s = readSession();
        if (s && Array.isArray(adm.data.admins) &&
            adm.data.admins.some((a) => String(a.username).toLowerCase() === String(s.user).toLowerCase() && a.enabled !== false)) {
          showApp(s);
        } else {
          showLogin();
        }
      } catch (e) {
        showConnect();
      }
    })();
  }
})();
