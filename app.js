'use strict';
{
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const COLORS = ['#e8472a', '#0f7c8c', '#7a5cc4', '#c4862a', '#2f8f5b', '#c43d78', '#3d6bc4', '#8a6a4a'];
const colorOf = id => { let h = 0; for (const c of String(id)) h = (h * 31 + c.charCodeAt(0)) | 0; return COLORS[Math.abs(h) % COLORS.length]; };
const ini = n => (String(n || '?').trim()[0] || '?').toUpperCase();
const fmt = s => { s = Math.max(0, Math.floor(s)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
const ls = { get: k => { try { return localStorage.getItem(k); } catch (e) { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch (e) {} } };
const NV = window.nv || {};
const wait = ms => new Promise(r => setTimeout(r, ms));

/* ================= Nostr: servidores públicos ================= */
const RELAYS = (NV.relays && NV.relays.length) ? NV.relays : ['wss://relay.damus.io', 'wss://nos.lol', 'wss://relay.primal.net', 'wss://nostr.mom'];
const K_GROUP = 4567, K_EPH = 24567, K_PROF = 30567, K_FREQ = 4568;

const Pool = {
  socks: {}, subs: {}, seenBy: {}, outbox: [],
  start() { RELAYS.forEach(u => this.open(u, 0)); },
  connected() { return Object.values(this.socks).filter(s => s.readyState === 1).length; },
  open(url, tries) {
    let ws;
    try { ws = new WebSocket(url); } catch (e) { return; }
    this.socks[url] = ws;
    ws.onopen = () => {
      tries = 0;
      for (const [id, s] of Object.entries(this.subs)) ws.send(JSON.stringify(['REQ', id, ...s.filters]));
      for (const ev of this.outbox) ws.send(JSON.stringify(['EVENT', ev]));
      netChanged();
    };
    ws.onmessage = m => {
      let d; try { d = JSON.parse(m.data); } catch (e) { return; }
      if (d[0] === 'EVENT') {
        const s = this.subs[d[1]], ev = d[2];
        if (!s || !ev || typeof ev.id !== 'string') return;
        const seen = this.seenBy[d[1]] || (this.seenBy[d[1]] = new Set());
        if (seen.has(ev.id)) return;
        if (seen.size > 3000) seen.clear();   // evita que crezca sin límite (los avisos de presencia llegan cada pocos segundos)
        let ok = false; try { ok = NT.verifyEvent(ev); } catch (e) {}
        if (!ok) return;
        seen.add(ev.id);
        s.on(ev);
      } else if (d[0] === 'EOSE') {
        const s = this.subs[d[1]]; if (s) { s.eosed.add(url); s.eose && s.eose(s.eosed.size); }
      } else if (d[0] === 'OK') {
        const p = this.pending[d[1]]; if (p) { if (d[2]) p.ok++; else p.fail = d[3]; p.check(); }
      }
    };
    ws.onclose = () => { netChanged(); const t = Math.min(30000, 1000 * 2 ** tries); setTimeout(() => this.open(url, tries + 1), t); };
    ws.onerror = () => {};
  },
  sub(id, filters, on, eose) {
    this.unsub(id);
    this.subs[id] = { filters, on, eose, eosed: new Set() };
    this.seenBy[id] = new Set();
    for (const ws of Object.values(this.socks)) if (ws.readyState === 1) ws.send(JSON.stringify(['REQ', id, ...filters]));
  },
  unsub(id) {
    if (!this.subs[id]) return;
    delete this.subs[id]; delete this.seenBy[id];
    for (const ws of Object.values(this.socks)) if (ws.readyState === 1) ws.send(JSON.stringify(['CLOSE', id]));
  },
  pending: {},
  publish(ev) {
    const eph = ev.kind >= 20000 && ev.kind < 30000;
    if (!eph) { this.outbox.push(ev); setTimeout(() => { this.outbox = this.outbox.filter(e => e !== ev); }, 15000); }
    for (const ws of Object.values(this.socks)) if (ws.readyState === 1) ws.send(JSON.stringify(['EVENT', ev]));
    if (eph) return Promise.resolve(true);
    return new Promise(res => {
      const p = this.pending[ev.id] = { ok: 0, fail: null, check() { if (this.ok) { delete Pool.pending[ev.id]; res(true); } } };
      setTimeout(() => { if (Pool.pending[ev.id]) { delete Pool.pending[ev.id]; res(p.ok > 0); } }, 6000);
    });
  },
  // Una consulta que termina cuando la mayoría de servidores responden (o a los ms indicados)
  query(filters, ms = 5000) {
    return new Promise(res => {
      const id = 'q' + Math.random().toString(36).slice(2, 9), out = [];
      const done = () => { clearTimeout(t); this.unsub(id); res(out); };
      const t = setTimeout(done, ms);
      this.sub(id, filters, ev => out.push(ev), n => { if (n >= Math.max(1, Math.ceil(this.connected() * 0.6))) done(); });
    });
  }
};

/* ================= Cifrado ================= */
const te = new TextEncoder(), td = new TextDecoder();
const b64 = u => { let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = u => NT.bytesToHex(u);
const aesKey = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
async function seal(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(obj))));
  const all = new Uint8Array(12 + ct.length); all.set(iv); all.set(ct, 12); return b64(all);
}
async function unseal(key, s) {
  try { const b = unb64(s); const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, key, b.slice(12)); return JSON.parse(td.decode(pt)); } catch (e) { return null; }
}
const normCode = c => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const prettyCode = c => normCode(c).replace(/(.{4})(?=.)/g, '$1-');
const gidOf = code => hex(NT.sha256(te.encode('nido-gid:' + normCode(code)))).slice(0, 40);
const gkeyOf = code => aesKey(NT.hkdf(NT.sha256, te.encode(normCode(code)), te.encode('nido-v1'), te.encode('group-key'), 32));

/* ================= Estado ================= */
const S = {
  sk: null, pk: null, selfKey: null, user: '', profiles: {}, myServers: [], serversLoaded: false,
  G: {}, sid: null, cid: null, view: 'chat', vcid: null, inVoice: null, listening: false,
  vol: +(ls.get('nido.vol') || .7), sent: [], presence: {}, typing: false, modVer: 0
};
// Personas que has bloqueado (solo en este dispositivo): no ves sus mensajes ni oyes su voz
const BLOCK = new Set((() => { try { return JSON.parse(ls.get('nido.block') || '[]'); } catch (e) { return []; } })());
function setBlock(pk, on) { on ? BLOCK.add(pk) : BLOCK.delete(pk); ls.set('nido.block', JSON.stringify([...BLOCK])); S.modVer++; for (const k of Object.keys(V.peers)) vApplyVol(k); renderAll(); }
// Filtro de palabras ofensivas (activado por defecto)
const BAD = ['gilipollas', 'hijo de puta', 'hija de puta', 'hdp', 'puta', 'puto', 'cabrón', 'cabron', 'maricón', 'maricon', 'subnormal', 'mongolo', 'zorra', 'polla', 'coño', 'mierda', 'joder', 'follar', 'capullo', 'imbécil', 'imbecil', 'retrasado', 'malparido', 'pendejo', 'perra', 'idiota'];
const BAD_RE = new RegExp('(^|[^a-záéíóúñü])(' + BAD.map(w => w.replace(/ /g, '\\s+')).join('|') + ')(?=$|[^a-záéíóúñü])', 'gi');
const filterOn = () => ls.get('nido.filtro') !== '0';
const clean = t => filterOn() ? t.replace(BAD_RE, (m, pre, w) => pre + w[0] + '•'.repeat(Math.max(2, w.length - 1))) : t;
const me = () => S.profiles[S.pk] || { name: S.user };
const nameOf = pk => S.profiles[pk]?.name || 'Alguien';
const G = () => S.G[S.sid];
function newGroup(code) { return { code: normCode(code), gid: gidOf(code), key: null, name: '', nameAt: 0, creator: null, created: Infinity, mem: {}, chans: {}, msgs: {}, dels: new Set(), delAll: new Set(), cdel: {}, mdel: {}, banEv: {}, reports: [], dj: null, djAt: 0, peers: {}, loaded: false }; }

function toast(t) { const e = $('#toast'); e.textContent = t; e.style.display = 'block'; clearTimeout(toast.t); toast.t = setTimeout(() => e.style.display = 'none', 3200); }
function netChanged() {
  const n = Pool.connected(), el = $('#net'), na = $('#netAuth');
  if (el) { el.textContent = n ? `${n}/${RELAYS.length} servidores` : 'Sin conexión'; el.className = 'netdot ' + (n >= 2 ? 'ok' : n ? '' : 'bad'); }
  if (na) na.textContent = n ? `Conectado a ${n} de ${RELAYS.length} servidores.` : 'Conectando con los servidores…';
}

async function sign(kind, tags, content) {
  return NT.finalizeEvent({ kind, created_at: Math.floor(Date.now() / 1000), tags, content }, S.sk);
}
async function postGroup(g, payload) {
  payload.ms = Date.now();
  const ev = await sign(K_GROUP, [['n', g.gid]], await seal(g.key, payload));
  handleGroupEvent(g, ev, payload);
  const ok = await Pool.publish(ev);
  if (!ok) toast('No se ha podido enviar. Comprueba tu conexión.');
  return ok;
}

/* ================= Cuenta ================= */
const USER_RE = /^[a-z0-9_.]{3,20}$/;
let authMode = 'login';
function setAuthMode(m) {
  authMode = m;
  $('#tabLogin').classList.toggle('on', m === 'login'); $('#tabReg').classList.toggle('on', m === 'reg');
  $('#reqs').hidden = m !== 'reg'; $('#pass2Wrap').hidden = m !== 'reg'; $('#termsWrap').hidden = m !== 'reg'; $('#regWarn').hidden = m !== 'reg';
  $('#aGo').textContent = m === 'reg' ? 'Crear cuenta' : 'Entrar';
  $('#aPass').autocomplete = m === 'reg' ? 'new-password' : 'current-password';
  $('#aErr').textContent = ''; checkReqs();
}
function checkReqs() {
  const p = $('#aPass').value;
  const r = [p.length >= 8, /[a-zA-ZñÑáéíóúÁÉÍÓÚ]/.test(p), /\d/.test(p)];
  r.forEach((ok, i) => $('#r' + (i + 1)).classList.toggle('ok', ok));
  return r.every(Boolean);
}
$('#tabLogin').onclick = () => setAuthMode('login');
$('#tabReg').onclick = () => setAuthMode('reg');
$('#aPass').oninput = checkReqs;
$('#aUser').oninput = e => { const v = e.target.value.toLowerCase().replace(/\s/g, ''); if (v !== e.target.value) e.target.value = v; };
$('#showPw').onclick = () => { const p = $('#aPass'), q = $('#aPass2'); const show = p.type === 'password'; p.type = q.type = show ? 'text' : 'password'; $('#showPw').textContent = show ? 'Ocultar' : 'Ver'; };

function deriveKey(user, pass) {
  return NT.scrypt(te.encode(pass), te.encode('nido-v1:' + user), { N: 2 ** 15, r: 8, p: 1, dkLen: 32 });
}
async function fetchProfiles(authors, ms) {
  const evs = await Pool.query([{ kinds: [K_PROF], authors, '#d': ['nido-profile'] }], ms);
  return evs;
}
$('#authForm').onsubmit = async e => {
  e.preventDefault();
  const err = $('#aErr'), go = $('#aGo'); err.textContent = '';
  const user = $('#aUser').value.trim().toLowerCase(), pass = $('#aPass').value;
  if (!USER_RE.test(user)) { err.textContent = 'El usuario debe tener de 3 a 20 caracteres: letras minúsculas, números, punto o guion bajo.'; return; }
  if (authMode === 'reg') {
    if (!checkReqs()) { err.textContent = 'La contraseña no cumple los requisitos de arriba.'; return; }
    if (pass !== $('#aPass2').value) { err.textContent = 'Las dos contraseñas no coinciden.'; return; }
  } else if (!pass) { err.textContent = 'Escribe tu contraseña.'; return; }
  if (!Pool.connected()) { err.textContent = 'No hay conexión con los servidores. Comprueba tu internet y vuelve a intentarlo.'; return; }
  go.disabled = true; go.textContent = authMode === 'reg' ? 'Creando tu cuenta…' : 'Entrando…';
  await wait(30);
  try {
    const sk = deriveKey(user, pass), pk = NT.getPublicKey(sk);
    const mine = await fetchProfiles([pk], 5000);
    if (authMode === 'login') {
      if (!mine.length) { err.textContent = 'Usuario o contraseña incorrectos. Si aún no tienes cuenta, pulsa «Crear cuenta».'; return; }
      if (mine.some(isDeletedProf) && !mine.some(ev => !isDeletedProf(ev) && ev.created_at > Math.max(...mine.filter(isDeletedProf).map(x => x.created_at)))) { err.textContent = 'Esta cuenta se borró. Si quieres, crea una nueva con «Crear cuenta».'; return; }
    } else if (!$('#aTerms').checked) { err.textContent = 'Para crear la cuenta tienes que aceptar las condiciones de uso.'; return; }
    if (authMode === 'reg' && mine.length && mine.every(isDeletedProf)) mine.length = 0; // vuelve a crear una cuenta que se borró
    if (authMode === 'login') {} else if (!mine.length) {
      const taken = (await Pool.query([{ kinds: [K_PROF], '#u': [user] }], 4000)).filter(ev => ev.pubkey !== pk);
      if (taken.length) { err.textContent = 'Ese usuario ya existe. Elige otro o inicia sesión.'; return; }
    }
    await startSession(sk, user, $('#aRemember').checked, mine, authMode === 'reg' && !mine.length);
  } catch (ex) {
    console.error(ex); err.textContent = 'Algo ha fallado. Vuelve a intentarlo.';
  } finally { go.disabled = false; go.textContent = authMode === 'reg' ? 'Crear cuenta' : 'Entrar'; }
};

function isDeletedProf(ev) { try { return JSON.parse(ev.content).deleted === true; } catch (e) { return false; } }
// Borrar la cuenta: sale de todas las pandillas, oculta todos sus mensajes, borra el perfil y pide a los servidores que lo eliminen
async function deleteAccount() {
  if (S.inVoice) leaveVoice(true);
  for (const code of S.myServers) { const g = S.G[gidOf(code)]; if (g && g.key) { await postGroup(g, { t: 'delall' }); await postGroup(g, { t: 'leave' }); } }
  S.myServers = []; await saveServers();
  const ev = await sign(K_PROF, [['d', 'nido-profile'], ['u', S.user]], JSON.stringify({ deleted: true, name: 'Cuenta borrada', user: S.user }));
  await Pool.publish(ev);
  const ids = []; for (const g of Object.values(S.G)) for (const arr of Object.values(g.msgs)) for (const m of arr) if (m.pk === S.pk) ids.push(m.id);
  const del = await sign(5, [['a', `${K_PROF}:${S.pk}:nido-profile`], ['a', `${K_PROF}:${S.pk}:nido-servers`], ['k', String(K_PROF)], ...ids.slice(-800).map(id => ['e', id])], 'Cuenta borrada por su dueño');
  await Pool.publish(del);
  try { for (const k of Object.keys(localStorage)) if (k.startsWith('nido.')) localStorage.removeItem(k); } catch (e) {}
  NV.clearSecret && await NV.clearSecret();
}
function deleteAsk() {
  modal(`<h2>Borrar tu cuenta</h2><p>Se borran tu perfil y tus mensajes, y sales de todas tus pandillas. <b>No se puede deshacer.</b></p>
   <p class="note">Velone no tiene servidores propios: se pide el borrado a los servidores públicos donde se guardaban tus datos cifrados.</p>
   <label class="fl">Escribe tu usuario (<b>${esc(S.user)}</b>) para confirmar<input id="delUser" autocomplete="off" spellcheck="false"></label>
   <div class="err" id="mErr"></div>
   <div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn danger" id="mOk">Borrar mi cuenta</button></div>`);
  $('#mNo').onclick = closeModal;
  $('#mOk').onclick = async () => {
    if ($('#delUser').value.trim().toLowerCase() !== S.user) { $('#mErr').textContent = 'El usuario no coincide.'; return; }
    $('#mOk').disabled = true; $('#mOk').textContent = 'Borrando…';
    try { await deleteAccount(); } catch (e) {}
    location.reload();
  };
}
async function startSession(sk, user, remember, profEvents, isNew) {
  S.sk = sk; S.pk = NT.getPublicKey(sk); S.user = user;
  S.selfKey = await aesKey(NT.hkdf(NT.sha256, sk, te.encode('nido-v1'), te.encode('self-key'), 32));
  if (remember && NV.saveSecret) NV.saveSecret(JSON.stringify({ sk: hex(sk), user }));
  for (const ev of profEvents || []) takeProfile(ev);
  if (isNew) await saveProfile({ name: user, user });
  $('#auth').hidden = true; $('#app').hidden = false; netChanged();
  Pool.sub('me', [{ kinds: [K_PROF], authors: [S.pk], '#d': ['nido-profile', 'nido-servers', 'nido-friends'] }], async ev => {
    const d = ev.tags.find(t => t[0] === 'd')?.[1];
    if (d === 'nido-profile') { takeProfile(ev); renderAll(); }
    else if (d === 'nido-friends') {
      if (ev.created_at < S.friendsAt) return;
      const data = await unseal(S.selfKey, ev.content); if (!data || typeof data.friends !== 'object') return;
      S.friendsAt = ev.created_at; S.friends = {};
      for (const [pk, f] of Object.entries(data.friends)) if (/^[0-9a-f]{64}$/.test(pk) && f && (f.st === 'ok' || f.st === 'out')) S.friends[pk] = { st: f.st, at: Number(f.at) || 0 };
      syncFriends(); renderFriends();
    }
    else if (d === 'nido-servers') {
      if (ev.created_at < (S.serversAt || 0)) return;
      const data = await unseal(S.selfKey, ev.content);
      if (!data || !Array.isArray(data.servers)) return;
      S.serversAt = ev.created_at; S.myServers = data.servers.filter(s => s && normCode(s.code).length >= 6).map(s => normCode(s.code));
      syncGroups();
    }
  }, () => { if (!S.serversLoaded) { S.serversLoaded = true; syncGroups(); } frStart(); });
  setTimeout(() => { if (!S.serversLoaded) { S.serversLoaded = true; syncGroups(); } frStart(); }, 6000);
  renderAll();
}
function logout() { if (S.inVoice) leaveVoice(true); NV.clearSecret && NV.clearSecret(); location.reload(); }

/* ================= Perfiles ================= */
const okImg = v => typeof v === 'string' && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(v) && v.length < 200000 ? v : null;
const BANNERS = ['#0f4c5c', '#e8472a', '#c4862a', '#7a5cc4', '#2f8f5b', '#c43d78', '#3d6bc4', '#1d1b18'];
function takeProfile(ev) {
  const cur = S.profiles[ev.pubkey];
  if (cur && cur._at >= ev.created_at) return;
  let d; try { d = JSON.parse(ev.content); } catch (e) { return; }
  if (!d || typeof d !== 'object') return;
  S.profVer = (S.profVer || 0) + 1;
  S.profiles[ev.pubkey] = {
    _at: ev.created_at,
    name: String(d.name || '').slice(0, 32) || 'Alguien',
    user: String(d.user || '').slice(0, 20),
    bio: String(d.bio || '').slice(0, 120),
    avatar: okImg(d.avatar), bannerImg: okImg(d.bannerImg),
    banner: BANNERS.includes(d.banner) ? d.banner : null,
    deleted: d.deleted === true
  };
  if (d.deleted === true) Object.assign(S.profiles[ev.pubkey], { name: 'Cuenta borrada', bio: '', avatar: null, bannerImg: null });
}
async function saveProfile(patch) {
  const p = { ...me(), ...patch }; delete p._at;
  const user = S.user;
  const ev = await sign(K_PROF, [['d', 'nido-profile'], ['u', user]], JSON.stringify({ name: p.name, user, bio: p.bio || '', avatar: p.avatar || null, bannerImg: p.bannerImg || null, banner: p.banner || null }));
  takeProfile(ev); renderAll();
  const ok = await Pool.publish(ev);
  if (!ok) throw new Error('publish');
}
async function saveServers() {
  const ev = await sign(K_PROF, [['d', 'nido-servers']], await seal(S.selfKey, { servers: S.myServers.map(code => ({ code })) }));
  S.serversAt = ev.created_at;
  return Pool.publish(ev);
}
/* ================= Amigos y chats privados =================
   Cada chat privado es una «mini pandilla» de solo dos personas. Su código y su clave salen de las claves de los dos
   (solo vosotros podéis calcularlos), así que reutiliza mensajes, llamadas, sonidos… sin servidores nuevos. */
S.friends = {}; S.freq = {}; S.friendsAt = 0;
const FNO = (() => { try { return JSON.parse(ls.get('nido.fno') || '{}'); } catch (e) { return {}; } })();   // solicitudes que rechazaste
const dmCache = {}, dmKeyCache = {};
function dmSecret(pk) { return dmCache[pk] || (dmCache[pk] = NT.getConversationKey(S.sk, pk)); }
function dmCode(pk) { const h = NT.hkdf(NT.sha256, dmSecret(pk), te.encode('velone-dm'), te.encode('code'), 20); return 'DM' + Array.from(h, b => 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'[b % 31]).join(''); }
const dmKey = pk => dmKeyCache[pk] || (dmKeyCache[pk] = aesKey(NT.hkdf(NT.sha256, dmSecret(pk), te.encode('velone-dm'), te.encode('key'), 32)));
const isFriend = pk => S.friends[pk]?.st === 'ok';
const dmGroupOf = pk => S.G[gidOf(dmCode(pk))];
const isDM = g => !!(g && g.dm);
async function saveFriends() {
  const ev = await sign(K_PROF, [['d', 'nido-friends']], await seal(S.selfKey, { friends: S.friends }));
  S.friendsAt = ev.created_at; return Pool.publish(ev);
}
async function friendSend(pk, t) {
  const ev = await sign(K_FREQ, [['p', pk]], await seal(await dmKey(pk), { t, ms: Date.now() }));
  return Pool.publish(ev);
}
function setFriend(pk, st) { if (st) S.friends[pk] = { st, at: Date.now() }; else delete S.friends[pk]; delete S.freq[pk]; saveFriends(); syncFriends(); }
// Solicitudes que te llegan (solo cuenta la última de cada persona)
const freqLast = {};
async function onFriendEvent(ev) {
  if (ev.pubkey === S.pk || BLOCK.has(ev.pubkey)) return;
  const pk = ev.pubkey, prev = freqLast[pk];
  if (prev && prev.created_at > ev.created_at) return;
  const d = await unseal(await dmKey(pk), ev.content); if (!d) return;
  freqLast[pk] = ev;
  const ms = Number(d.ms) || ev.created_at * 1000, f = S.friends[pk];
  if (f && ms < f.at - 5000) return;          // ya se decidió algo después
  if (d.t === 'req') {
    if (f?.st === 'ok') return;
    if (f?.st === 'out') { setFriend(pk, 'ok'); friendSend(pk, 'ok'); toast(`Ahora eres amigo de ${nameOf(pk)}`); return; }
    if (FNO[pk] && ms < FNO[pk]) return;
    if (!S.freq[pk]) {
      S.freq[pk] = { ms }; wantProfile(pk);
      if (Date.now() - ms < 120000) { sfx('peerIn'); setTimeout(() => toast(`${nameOf(pk)} quiere ser tu amigo`), 800); if (NV.notify && document.hidden) NV.notify({ title: 'Solicitud de amistad', body: `${nameOf(pk)} quiere ser tu amigo en Velone`, extra: {} }); }
    }
  } else if (d.t === 'ok') { if (f?.st === 'out') { setFriend(pk, 'ok'); toast(`${nameOf(pk)} ha aceptado tu solicitud`); } }
  else if (d.t === 'no' || d.t === 'del') { if (f) setFriend(pk, null); delete S.freq[pk]; }
  schedRender(); renderFriends();
}
// Las solicitudes se leen cuando ya ha llegado tu lista de amigos (si no, parecerían nuevas)
function frStart() { if (S.frSub) return; S.frSub = true; setTimeout(subFriends, 300); }
function subFriends() {
  Pool.sub('fr', [{ kinds: [K_FREQ], '#p': [S.pk], since: Math.floor(Date.now() / 1000) - 60 * 86400 }], ev => onFriendEvent(ev));
}
// Crea o quita la mini pandilla de cada amigo
async function syncFriends() {
  const want = new Set();
  for (const [pk, f] of Object.entries(S.friends)) {
    if (f.st !== 'ok') continue;
    const code = dmCode(pk), gid = gidOf(code); want.add(gid);
    if (S.G[gid]) continue;
    const g = newGroup(code); g.key = await dmKey(pk); g.dm = pk; g.creator = null;
    g.mem = { [S.pk]: { at: 0, in: true }, [pk]: { at: 0, in: true } };
    g.chans = { dmchat: { id: 'dmchat', by: S.pk, name: 'privado', kind: 'text', created: 0 }, dmcall: { id: 'dmcall', by: S.pk, name: 'Llamada', kind: 'voice', created: 1 } };
    S.G[gid] = g; subGroup(g); pushPresence(false, g);
  }
  for (const [gid, g] of Object.entries(S.G)) if (g.dm && !want.has(gid)) {
    if (S.inVoice && S.inVoice.sid === gid) leaveVoice(true);
    Pool.unsub('g' + gid.slice(0, 12)); Pool.unsub('e' + gid.slice(0, 12)); delete S.G[gid];
    if (S.sid === gid) { S.sid = null; syncGroups(); }
  }
  subProfiles(); schedRender();
}
const wantProf = new Set();
function wantProfile(pk) { if (!S.profiles[pk] && !wantProf.has(pk)) { wantProf.add(pk); subProfiles(); } }
const dmUnread = () => Object.values(S.G).some(g => g.dm && g.gid !== S.sid && chanUnread(g, g.chans.dmchat));
const friendOnline = pk => { const g = dmGroupOf(pk), p = g?.peers[pk]; return !!(p && Date.now() - p.at < 150000); };
async function findUser(user) {
  user = String(user || '').trim().replace(/^@/, '').toLowerCase();
  if (!USER_RE.test(user)) return null;
  const evs = (await Pool.query([{ kinds: [K_PROF], '#u': [user] }], 5000)).filter(ev => !isDeletedProf(ev));
  if (!evs.length) return null;
  evs.sort((a, b) => a.created_at - b.created_at);
  for (const ev of evs) takeProfile(ev);
  return evs[0].pubkey;
}
async function addFriend(pk) {
  if (pk === S.pk) return toast('No puedes agregarte a ti mismo.');
  if (isFriend(pk)) return openDM(pk);
  if (S.freq[pk]) return acceptFriend(pk);
  if (BLOCK.has(pk)) setBlock(pk, false);
  S.friends[pk] = { st: 'out', at: Date.now() }; await saveFriends();
  await friendSend(pk, 'req'); wantProfile(pk);
  toast(`Solicitud enviada a ${nameOf(pk)}`); renderFriends(); renderAll();
}
async function acceptFriend(pk) { setFriend(pk, 'ok'); await friendSend(pk, 'ok'); toast(`Ahora eres amigo de ${nameOf(pk)}`); renderFriends(); }
async function rejectFriend(pk) { delete S.freq[pk]; FNO[pk] = Date.now(); ls.set('nido.fno', JSON.stringify(FNO)); await friendSend(pk, 'no'); renderFriends(); renderAll(); }
async function removeFriend(pk) { const was = S.friends[pk]; setFriend(pk, null); await friendSend(pk, was?.st === 'out' ? 'no' : 'del'); renderFriends(); renderAll(); }
function openDM(pk, call) {
  const g = dmGroupOf(pk); if (!g) return;
  closeModal(); closeNest(); selectServer(g.gid);
  if (call) { goSection('voz'); if (!(S.inVoice && S.inVoice.sid === g.gid)) joinVoice('dmcall'); }
  else selectChannel('dmchat');
}
const FR_ICO = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.6 3.2-5.5 6.5-5.5s5.9 1.9 6.5 5.5"/><path d="M17 8v6M14 11h6"/></svg>';
const CALL_ICO = '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M6.6 10.8a15.1 15.1 0 0 0 6.6 6.6l2.2-2.2c.3-.3.7-.4 1-.2 1.1.4 2.3.6 3.6.6.6 0 1 .4 1 1V20c0 .6-.4 1-1 1A17 17 0 0 1 3 4c0-.6.4-1 1-1h3.5c.6 0 1 .4 1 1 0 1.3.2 2.5.6 3.6.1.4 0 .8-.2 1z"/></svg>';
// Panel de amigos (como Discord): chats privados a la izquierda y pestañas Conectados · Todos · Pendientes · Añadir
let frTab = '', frQ = '', frSig = '';
const CHAT_ICO = '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M4 4h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H9l-5 4V6a2 2 0 0 1 2-2z"/></svg>';
const frUnread = pk => { const g = dmGroupOf(pk); return !!(g && g.gid !== S.sid && chanUnread(g, g.chans.dmchat)); };
const frCalling = pk => { const g = dmGroupOf(pk), p = g?.peers[pk]; return !!(p && p.voice && Date.now() - p.at < 60000); };
const frAt = pk => S.profiles[pk]?.user ? '@' + S.profiles[pk].user : '';
function renderFriends() {
  const box = $('#frBox'); if (!box) return;
  const reqs = Object.keys(S.freq).filter(pk => !BLOCK.has(pk));
  const out = Object.keys(S.friends).filter(pk => S.friends[pk].st === 'out');
  const ok = Object.keys(S.friends).filter(isFriend).sort((a, b) => (friendOnline(b) - friendOnline(a)) || nameOf(a).localeCompare(nameOf(b)));
  const online = ok.filter(friendOnline);
  if (!frTab) frTab = reqs.length ? 'pend' : online.length ? 'on' : ok.length ? 'all' : 'add';
  const q = frQ.trim().toLowerCase(), match = pk => !q || nameOf(pk).toLowerCase().includes(q) || frAt(pk).toLowerCase().includes(q);
  const status = pk => frCalling(pk) ? '<i class="ondot"></i>Te está llamando' : friendOnline(pk) ? '<i class="ondot"></i>Conectado' : 'Desconectado';
  const ib = (attr, pk, ico, label, cls = '') => `<button class="fib ${cls}" ${attr}="${esc(pk)}" title="${label}" aria-label="${label}">${ico}</button>`;
  const row = (pk, sub, acts, open) => `<div class="frow${open ? ' click' : ''}"${open ? ` data-fo="${esc(pk)}"` : ''}>${av(pk, friendOnline(pk) ? 'on' : '')}<div class="fn"><b>${esc(nameOf(pk))}</b><small>${sub}</small></div><div class="fa">${acts}</div></div>`;
  const friendRow = pk => row(pk, status(pk), ib('data-fo', pk, CHAT_ICO + (frUnread(pk) ? '<em class="dot"></em>' : ''), 'Escribir') + ib('data-fc', pk, CALL_ICO.replace(/16/g, '18'), 'Llamar', frCalling(pk) ? 'ring' : '') + ib('data-fm', pk, '⋯', 'Más opciones'), true);
  let body = '';
  if (frTab === 'on' || frTab === 'all') {
    const list = (frTab === 'on' ? online : ok).filter(match);
    body = `<input id="frQ" class="frq" placeholder="Buscar" value="${esc(frQ)}" aria-label="Buscar amigo">`
      + `<div class="plab">${frTab === 'on' ? 'Conectados' : 'Todos tus amigos'} — ${list.length}</div>`
      + (list.map(friendRow).join('') || `<p class="frempty">${q ? 'Nadie con ese nombre.' : frTab === 'on' ? 'Ninguno de tus amigos está conectado ahora mismo.' : 'Todavía no tienes amigos. Pulsa «Añadir amigo».'}</p>`);
  } else if (frTab === 'pend') {
    body = (reqs.length ? `<div class="plab">Te quieren agregar — ${reqs.length}</div>` + reqs.map(pk => row(pk, esc(frAt(pk)) || 'Quiere ser tu amigo', ib('data-fa', pk, '✓', 'Aceptar', 'yes') + ib('data-fr', pk, '✕', 'Rechazar', 'no'))).join('') : '')
      + (out.length ? `<div class="plab">Enviadas — ${out.length}</div>` + out.map(pk => row(pk, 'Esperando a que acepte', ib('data-fx', pk, '✕', 'Cancelar solicitud', 'no'))).join('') : '')
      + (!reqs.length && !out.length ? '<p class="frempty">No tienes solicitudes pendientes.</p>' : '');
  } else {
    body = `<h3>Añadir amigo</h3><p class="note">Escribe su usuario de Velone. Tu usuario es <b>@${esc(S.user)}</b> <button class="linkb" id="frCopy">Copiar</button></p>
      <form id="frAdd" class="frAdd" autocomplete="off"><input id="frUser" placeholder="Por ejemplo, pepe_23" maxlength="21" aria-label="Usuario de tu amigo"><button class="btn" id="frGo">Enviar solicitud</button></form>
      <p class="note">También puedes pulsar en alguien de una pandilla y elegir «Agregar amigo». Los chats privados van cifrados: solo los leéis vosotros dos.</p>`;
  }
  const tabs = [['on', 'Conectados'], ['all', 'Todos'], ['pend', 'Pendientes', reqs.length], ['add', 'Añadir amigo']];
  const top = `<div class="frtabs" role="tablist"><b class="frtitle">${FR_ICO} Amigos</b>${tabs.map(([k, l, n]) => `<button role="tab" data-tab="${k}" class="${k === 'add' ? 'addt ' : ''}${frTab === k ? 'on' : ''}">${l}${n ? `<small>${n}</small>` : ''}</button>`).join('')}<button class="frx" id="mNo" aria-label="Cerrar">✕</button></div>`;
  // Chats privados: primero los que tienen mensajes sin leer, luego los conectados
  const dms = [...ok].sort((a, b) => (frUnread(b) - frUnread(a)) || (friendOnline(b) - friendOnline(a)) || nameOf(a).localeCompare(nameOf(b)));
  const side = `<div class="plab">Mensajes directos</div>` + (dms.map(pk => `<button class="dmi${frUnread(pk) ? ' unread' : ''}" data-fo="${esc(pk)}">${av(pk, 's' + (friendOnline(pk) ? ' on' : ''))}<b>${esc(nameOf(pk))}</b>${frUnread(pk) ? '<em class="dot"></em>' : ''}</button>`).join('') || '<p class="frempty sm">Aquí saldrán tus chats privados.</p>');
  const sig = top + side + body;
  if (sig === frSig && box.childElementCount) return;   // nada ha cambiado: no se toca la pantalla
  const focused = document.activeElement?.id, val = $('#frUser')?.value || '';
  frSig = sig;
  $('#frTop').innerHTML = top; $('#frDms').innerHTML = side; box.innerHTML = body;
  if ($('#frUser')) $('#frUser').value = val;
  if (focused === 'frQ' && $('#frQ')) { const i = $('#frQ'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }
  if (focused === 'frUser' && $('#frUser')) $('#frUser').focus();
}
function friendsModal(tab) {
  closeNest();
  if (tab) frTab = tab;
  frSig = '';
  modal(`<div class="frui"><aside class="frside" id="frDms"></aside><section class="frmain"><div id="frTop"></div><div id="frBox" class="frbox"></div></section></div>`);
  $('#ovCard').classList.add('frwide');
  modal.closable = true; renderFriends();
  const ui = $('#ovCard .frui');
  ui.onclick = e => {
    const t = e.target.closest('[data-tab],[data-fa],[data-fr],[data-fx],[data-fo],[data-fc],[data-fm],#mNo,#frCopy'); if (!t) return;
    const d = t.dataset;
    if (t.id === 'mNo') return closeModal();
    if (t.id === 'frCopy') { navigator.clipboard?.writeText('@' + S.user).then(() => toast('Usuario copiado')).catch(() => {}); return; }
    if (d.tab) { frTab = d.tab; frQ = ''; renderFriends(); if (frTab === 'add') $('#frUser')?.focus(); return; }
    if (d.fa) acceptFriend(d.fa); else if (d.fr) rejectFriend(d.fr); else if (d.fx) removeFriend(d.fx);
    else if (d.fc) openDM(d.fc, true); else if (d.fm) friendMenu(d.fm); else if (d.fo) openDM(d.fo);
  };
  ui.oninput = e => { if (e.target.id === 'frQ') { frQ = e.target.value; renderFriends(); } };
  ui.onsubmit = async e => {
    if (e.target.id !== 'frAdd') return;
    e.preventDefault(); const u = $('#frUser').value.trim(); if (!u) return;
    $('#frGo').disabled = true; $('#frGo').textContent = 'Buscando…';
    const pk = await findUser(u).catch(() => null);
    if ($('#frGo')) { $('#frGo').disabled = false; $('#frGo').textContent = 'Enviar solicitud'; }
    if (!pk) return toast('No encuentro a nadie con ese usuario. Revisa que esté bien escrito.');
    $('#frUser').value = ''; await addFriend(pk); frTab = 'pend'; renderFriends();
  };
}
function friendMenu(pk) {
  modal(profileCard(pk, S.profiles[pk], false) + `<div class="row pacts"><button class="ghost danger" id="fDel">Eliminar amigo</button><button class="ghost danger" id="fBlk">Bloquear</button></div><button class="ghost" id="mNo">Volver</button>`);
  $('#mNo').onclick = () => friendsModal();
  $('#fDel').onclick = () => { modal(`<h2>¿Eliminar a ${esc(nameOf(pk))}?</h2><p>Dejaréis de ser amigos y desaparecerá el chat privado. Podéis volver a agregaros cuando queráis.</p><div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn danger" id="mOk">Eliminar</button></div>`); $('#mNo').onclick = () => friendsModal(); $('#mOk').onclick = async () => { await removeFriend(pk); friendsModal(); toast('Amigo eliminado'); }; };
  $('#fBlk').onclick = async () => { await removeFriend(pk); setBlock(pk, true); friendsModal(); toast(`${nameOf(pk)} está bloqueado: no podrá escribirte ni enviarte solicitudes.`); };
}
// Te llaman por privado: aviso con «Contestar» y un timbre suave
const RING = {};
function ringCheck(g, pk, wasVoice) {
  if (!g.dm || pk !== g.dm || BLOCK.has(pk)) return;
  const p = g.peers[pk], inCall = S.inVoice && S.inVoice.sid === g.gid;
  if (!p.voice || wasVoice || inCall || Date.now() - (RING[pk] || 0) < 30000) return;
  RING[pk] = Date.now();
  $('#ring')?.remove();
  const bar = document.createElement('div'); bar.id = 'ring';
  bar.innerHTML = `${av(pk)}<span><b>${esc(nameOf(pk))}</b> te está llamando</span><button class="btn" id="ringGo">${CALL_ICO} Contestar</button><button class="ghost" id="ringNo">Ahora no</button>`;
  document.body.appendChild(bar);
  let n = 0;
  const tick = setInterval(() => { const q = g.peers[pk], gone = !q || !q.voice || Date.now() - q.at > 60000;
    if (++n > 12 || !document.getElementById('ring') || gone || (S.inVoice && S.inVoice.sid === g.gid)) { clearInterval(tick); if (n > 12 || gone) bar.remove(); return; }
    sfx('peerIn'); }, 2200);
  sfx('peerIn');
  if (NV.notify && (document.hidden || (NV.setKeys && !document.hasFocus()))) NV.notify({ title: `${nameOf(pk)} te está llamando`, body: 'Abre Velone para contestar', extra: { gid: g.gid, cid: 'dmchat' } });
  $('#ringGo').onclick = () => { bar.remove(); openDM(pk, true); };
  $('#ringNo').onclick = () => bar.remove();
}

let profSubKey = '';
function subProfiles() {
  const pks = new Set([S.pk]);
  for (const g of Object.values(S.G)) for (const pk of members(g)) pks.add(pk);
  for (const pk of [...Object.keys(S.friends), ...Object.keys(S.freq), ...wantProf]) pks.add(pk);
  const list = [...pks].sort(), key = list.join(',');
  if (key === profSubKey) return; profSubKey = key;
  Pool.sub('prof', [{ kinds: [K_PROF], authors: list, '#d': ['nido-profile'] }], ev => { takeProfile(ev); schedRender(); });
}
function av(pk, cls = '') {
  const p = S.profiles[pk];
  if (p?.avatar) return `<span class="av ${cls}" style="background:${colorOf(pk)}" aria-hidden="true"><img src="${esc(p.avatar)}" alt=""></span>`;
  return `<span class="av ${cls}" style="background:${colorOf(pk)}" aria-hidden="true">${esc(ini(nameOf(pk)))}</span>`;
}

/* ================= Pandillas (grupos) ================= */
const PEER_TTL = 90000;   // sin noticias de alguien en 90 s = se ha ido
async function syncGroups() {
  for (const code of S.myServers) {
    if (S.G[gidOf(code)]) continue;
    const g = newGroup(code); g.key = await gkeyOf(code); S.G[g.gid] = g;
    subGroup(g);
  }
  for (const gid of Object.keys(S.G)) if (!S.G[gid].dm && !S.myServers.includes(S.G[gid].code)) { Pool.unsub('g' + gid.slice(0, 12)); Pool.unsub('e' + gid.slice(0, 12)); delete S.G[gid]; }
  const ids = S.myServers.map(gidOf);
  if (!S.sid || !(ids.includes(S.sid) || isDM(S.G[S.sid]))) { const last = ls.get('nido.sid'); selectServer(ids.includes(last) ? last : ids[0] || null); }
  subProfiles(); renderAll();
}
function subGroup(g) {
  firstSeen(g);
  Pool.sub('g' + g.gid.slice(0, 12), [{ kinds: [K_GROUP], '#n': [g.gid], limit: 3000 }], async ev => {
    const d = await unseal(g.key, ev.content); if (d) handleGroupEvent(g, ev, d);
  }, () => { if (!g.loaded) { g.loaded = true; afterLoad(g); } });
  setTimeout(() => { if (!g.loaded) { g.loaded = true; afterLoad(g); } }, 6000);
  Pool.sub('e' + g.gid.slice(0, 12), [{ kinds: [K_EPH], '#n': [g.gid], since: Math.floor(Date.now() / 1000) - 5 }], async ev => {
    const d = await unseal(g.key, ev.content);
    if (d && d.t === 'pres' && ev.pubkey !== S.pk) { const old = g.peers[ev.pubkey], wasV = !!(old && old.voice && Date.now() - old.at < PEER_TTL); if (!old || Date.now() - old.at > PEER_TTL || old.voice !== (typeof d.voice === 'string' ? d.voice : null) || old.vs !== (typeof d.vs === 'string' ? d.vs : null)) presReply(g); g.peers[ev.pubkey] = { cid: d.cid, typing: !!d.typing, voice: typeof d.voice === 'string' ? d.voice : null, vs: typeof d.vs === 'string' ? d.vs : null, mu: !!d.mu, df: !!d.df, ai: d.ai === true, yt: d.yt === true, at: Date.now() }; if (g.dm) { ringCheck(g, ev.pubkey, wasV); renderFriends(); } schedRender(); if (S.inVoice) vReconcile(); }
    else if (d && d.t === 'rtc' && d.to === S.pk && ev.pubkey !== S.pk) vOnSignal(g, ev.pubkey, d, ev.created_at);
  });
}
function afterLoad(g) {
  if (g.gid === S.sid) { pickChannel(); renderAll(); }
}
// Windows: si la ventana se recuperó de un fallo, vuelves sola a la llamada en la que estabas
(() => {
  let rj = null; try { rj = NV.setKeys && JSON.parse(sessionStorage.getItem('nido.rejoin') || 'null'); } catch (e) {}
  if (!rj) return;
  const t0 = Date.now(), iv = setInterval(async () => {
    if (Date.now() - t0 > 120000 || S.inVoice) return clearInterval(iv);
    const g = S.G && S.G[rj.gid]; if (!g || !g.loaded || !g.chans[rj.cid] || V.joining) return;
    clearInterval(iv);
    if (S.sid !== g.gid) selectServer(g.gid);
    await joinVoice(rj.cid);
    if (S.inVoice) { if (rj.deaf) toggleDeaf(); else if (rj.muted) toggleMute(); toast('Velone se ha recuperado de un fallo y te ha vuelto a meter en la llamada.'); }
  }, 1500);
})();
function saveRejoin() { try { if (S.inVoice) sessionStorage.setItem('nido.rejoin', JSON.stringify({ gid: S.inVoice.sid, cid: S.inVoice.cid, muted: V.muted, deaf: V.deaf })); else sessionStorage.removeItem('nido.rejoin'); } catch (e) {} }
const txt = (v, n) => String(v ?? '').slice(0, n);
function handleGroupEvent(g, ev, d) {
  const pk = ev.pubkey, ms = Number(d.ms) || ev.created_at * 1000;
  if (g.dm && pk !== S.pk && pk !== g.dm) return;
  if (g.dm && ['server', 'join', 'leave', 'chan', 'chandel', 'mod', 'report'].includes(d.t)) return;
  switch (d.t) {
    case 'server':
      if (ms >= g.nameAt) { g.name = txt(d.name, 40); g.nameAt = ms; }
      if (ms < g.created) { g.created = ms; g.creator = pk; }
      break;
    case 'join': case 'leave': {
      const cur = g.mem[pk];
      if (!cur || ms >= cur.at) g.mem[pk] = { at: ms, in: d.t === 'join' };
      subProfiles();
      break;
    }
    case 'chan': {
      const id = txt(d.id, 24); if (!/^[a-z0-9]{6,24}$/.test(id)) return;
      if (!g.chans[id]) g.chans[id] = { id, by: pk, name: txt(d.name, 24), kind: d.kind === 'voice' ? 'voice' : d.kind === 'ai' ? 'ai' : 'text', created: ms, room: 'Nido' + hex(NT.sha256(te.encode(g.gid + ':' + id))).slice(0, 20) };
      break;
    }
    case 'chandel': { const id = txt(d.id, 24); (g.cdel[id] = g.cdel[id] || new Set()).add(pk); break; }
    case 'msg': {
      const cid = txt(d.cid, 24); const arr = g.msgs[cid] || (g.msgs[cid] = []);
      if (arr.some(m => m.id === ev.id)) return;
      const ask = typeof d.ask === 'string' ? txt(d.ask, 64) : '';
      arr.push({ id: ev.id, pk, text: txt(d.text, 2000), ms, ai: d.ai === true, bot: d.bot === 'dj', ask });
      if (ask && ask === S.pk && pk !== S.pk) aiHelp(g, cid, ev.id, ms);
      if (d.ytq === S.pk && pk !== S.pk && typeof d.vc === 'string') ytHelp(g, cid, ev.id, pk, txt(d.text, 300), txt(d.vc, 24), ms);
      if (d.bot === 'dj' && YTQ.wait && YTQ.wait.cid === cid && ms >= YTQ.wait.at - 2000) YTQ.wait = null;
      if (NV.notify && pk !== S.pk && (document.hidden || (NV.setKeys && !document.hasFocus())) && Date.now() - ms < 60000 && !BLOCK.has(pk) && !banned(g, pk) && g.loaded) {
        const who = d.ai === true ? 'Velone IA' : d.bot === 'dj' ? 'DJ Velone' : nameOf(pk);
        NV.notify({ title: g.dm ? `${who} (privado)` : `${who} · ${g.name || 'Velone'}`, body: clean(txt(d.text, 2000)).slice(0, 140), extra: { gid: g.gid, cid } });
      }
      if (d.ai === true && AI.wait && AI.wait.cid === cid && ms >= AI.wait.at - 5000) { AI.wait = null; setTimeout(renderTyping); }
      arr.sort((a, b) => a.ms - b.ms); if (arr.length > 400) arr.splice(0, arr.length - 400);
      break;
    }
    case 'del': g.dels.add(pk + ':' + txt(d.mid, 80)); S.modVer++; break;
    case 'delall': g.delAll.add(pk); S.modVer++; break; // borró su cuenta: fuera todos sus mensajes
    // Moderación: solo cuenta lo que hace quien creó la pandilla (se comprueba al mostrar)
    case 'mod': {
      if (d.act === 'del') { const k = txt(d.author, 64) + ':' + txt(d.mid, 80); (g.mdel[k] = g.mdel[k] || new Set()).add(pk); }
      else if (d.act === 'ban' || d.act === 'unban') { const w = txt(d.who, 64); (g.banEv[w] = g.banEv[w] || []).push({ by: pk, on: d.act === 'ban', ms }); }
      S.modVer++; break;
    }
    case 'report': if (!g.reports.some(r => r.id === ev.id)) { g.reports.push({ id: ev.id, by: pk, mid: txt(d.mid, 80), author: txt(d.author, 64), text: txt(d.text, 300), why: txt(d.why, 40), ms }); S.modVer++; } break;
    case 'dj': if (ms >= g.djAt && d.state && typeof d.state === 'object') { g.dj = sanitizeDJ(d.state); g.djAt = ms; djNoteTitles(g); S.djVer++; vSig = ''; applyDJ(); } break;
  }
  if (g.gid === S.sid || (g.dm && d.t === 'msg')) { schedRender(); if (g.dm) renderFriends(); }
}
function sanitizeDJ(s) {
  const tr = t => t && t.kind === 'yt' && /^[\w-]{11}$/.test(t.vid || '') ? { uid: txt(t.uid, 12), kind: 'yt', vid: t.vid, title: txt(t.title, 100) || YT_DEF, dur: Math.min(43200, Math.max(0, Number(t.dur) || 0)), by: txt(t.by, 64) } : null;
  return { vc: typeof s.vc === 'string' ? txt(s.vc, 24) : null, cur: tr(s.cur), startedAt: Number(s.startedAt) || 0, paused: !!s.paused, pausedAt: Number(s.pausedAt) || 0, queue: (Array.isArray(s.queue) ? s.queue : []).map(tr).filter(Boolean).slice(0, 30) };
}
let rT = 0; function schedRender() { if (rT) return; rT = requestAnimationFrame(() => { rT = 0; renderAll(); }); }

const members = g => Object.keys(g?.mem || {}).filter(pk => g.mem[pk].in && !banned(g, pk));
// Expulsado por quien creó la pandilla (gana su última decisión)
function banned(g, pk) { const l = (g?.banEv?.[pk] || []).filter(e => e.by === g.creator); if (!l.length) return false; return l.reduce((a, b) => b.ms >= a.ms ? b : a).on; }
// Mensaje oculto: borrado por su autor, borrado por quien creó la pandilla, autor expulsado o bloqueado por ti
function hidden(g, m) { if (g.dels.has(m.pk + ':' + m.id) || g.delAll.has(m.pk) || banned(g, m.pk) || BLOCK.has(m.pk)) return true; const k = g.mdel[m.pk + ':' + m.id]; return !!(k && k.has(g.creator)); }
// Un canal está borrado si lo borró quien lo creó o quien creó la pandilla
const alive = (g, c) => !!c && ![...(g.cdel[c.id] || [])].some(pk => pk === c.by || pk === g.creator);
const voiceChans = g => Object.values(g?.chans || {}).filter(c => alive(g, c) && c.kind === 'voice').sort((a, b) => a.created - b.created);

function selectServer(gid) {
  S.sid = gid; S.cid = null; S.vcid = null; S.view = 'chat';
  document.body.classList.remove('menu');
  renderMsgs.done = false; msgSig = '';
  if (gid) { ls.set('nido.sid', gid); pickChannel(); }
  applyDJ(); renderAll(); pushPresence();
}
function pickChannel() {
  const g = G(); if (!g) return;
  const tc = plainChans(g);
  if (!S.cid || !tc.find(c => c.id === S.cid)) { const last = ls.get('nido.cid.' + g.gid); const c = tc.find(c => c.id === last) || tc[0]; S.cid = c ? c.id : null; }
}
function selectChannel(cid) { S.view = 'chat'; S.cid = cid; ls.set('nido.cid.' + S.sid, cid); renderMsgs.done = false; renderAll(); pushPresence(); setTimeout(() => { const c = $('#composer'); if (c && !c.closest('[hidden]')) c.focus(); }, 0); }
const seenKey = (gid, cid) => 'nido.seen.' + gid + '.' + cid;
function firstSeen(g) { let v = +ls.get('nido.first.' + g.gid); if (!v) { v = Date.now(); ls.set('nido.first.' + g.gid, String(v)); } return v; }
function chanUnread(g, c) {
  const arr = g.msgs[c.id]; if (!arr || !arr.length) return false;
  const seen = +(ls.get(seenKey(g.gid, c.id)) || firstSeen(g));
  for (let i = arr.length - 1; i >= 0; i--) { const m = arr[i]; if (m.ms <= seen) return false; if (m.pk !== S.pk && !hidden(g, m)) return true; }
  return false;
}
const nestUnread = g => [...plainChans(g), ...aiChans(g)].some(c => chanUnread(g, c));
function markSeen() {
  const g = G(); if (!g || S.view !== 'chat' || !S.cid || document.hidden) return;
  const arr = g.msgs[S.cid] || [], last = arr.length ? arr[arr.length - 1].ms : 0;
  const k = seenKey(g.gid, S.cid), v = Math.max(last, Date.now());
  if (+ls.get(k) < last || !ls.get(k)) ls.set(k, String(v));
}
document.addEventListener('visibilitychange', () => { if (!document.hidden) { markSeen(); schedRender(); } });
const rid = n => Array.from(crypto.getRandomValues(new Uint8Array(n)), b => 'abcdefghijkmnpqrstuvwxyz23456789'[b % 32]).join('');
const rcode = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), b => 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'[b % 31]).join('');

async function createServer(name, withAI) {
  const code = rcode(); const g = newGroup(code); g.key = await gkeyOf(code); S.G[g.gid] = g; g.loaded = true;
  await postGroup(g, { t: 'server', name });
  await postGroup(g, { t: 'join' });
  await postGroup(g, { t: 'chan', id: rid(10), name: 'general', kind: 'text' });
  if (withAI) await postGroup(g, { t: 'chan', id: rid(10), name: 'pregunta-a-la-ia', kind: 'ai' });
  S.myServers = [...S.myServers, code]; await saveServers();
  subGroup(g); selectServer(g.gid); subProfiles();
  return code;
}
async function joinServer(code) {
  code = normCode(code); const gid = gidOf(code);
  if (S.myServers.includes(code)) { selectServer(gid); return; }
  const key = await gkeyOf(code);
  const evs = await Pool.query([{ kinds: [K_GROUP], '#n': [gid], limit: 50 }], 6000);
  let real = false;
  for (const ev of evs) if (await unseal(key, ev.content)) { real = true; break; }
  if (!real) throw new Error('nf');
  const g = newGroup(code); g.key = key; S.G[gid] = g;
  subGroup(g);
  await postGroup(g, { t: 'join' });
  S.myServers = [...S.myServers, code]; await saveServers();
  selectServer(gid); subProfiles();
}
async function leaveServer() {
  const g = G(); if (!g) return;
  if (S.inVoice && S.inVoice.sid === g.gid) leaveVoice();
  await postGroup(g, { t: 'leave' });
  S.myServers = S.myServers.filter(c => c !== g.code); await saveServers();
  S.sid = null; syncGroups();
}

/* ================= Denunciar, bloquear y moderar ================= */
const WHY = { ofensivo: 'Insultos u ofensas', acoso: 'Acoso o amenazas', sexual: 'Contenido sexual', spam: 'Spam o engaño', otro: 'Otro motivo' };
function findMsg(g, mid) { for (const arr of Object.values(g.msgs)) { const m = arr.find(x => x.id === mid); if (m) return m; } return null; }
function msgOptions(mid) {
  const g = G(), m = g && findMsg(g, mid); if (!m) return;
  const mod = g.creator === S.pk;
  modal(`<h2>Mensaje de ${esc(m.ai ? 'Velone IA' : m.bot ? 'DJ Velone' : nameOf(m.pk))}</h2><p class="quote">${esc(clean(m.text).slice(0, 200))}</p>
   <div class="col"><button class="ghost" id="oRep">Denunciar este mensaje</button>${m.ai || m.bot ? '' : `<button class="ghost" id="oBlock">Bloquear a ${esc(nameOf(m.pk))}</button>`}
   ${mod ? `<button class="ghost danger" id="oDel">Borrar para todos</button>${m.ai || m.bot ? '' : `<button class="ghost danger" id="oBan">Expulsar a ${esc(nameOf(m.pk))}</button>`}` : ''}
   <button class="btn" id="mNo">Cancelar</button></div>`);
  modal.closable = true;
  $('#mNo').onclick = closeModal;
  $('#oRep').onclick = () => reportModal(m.pk, m);
  if (!m.ai && !m.bot) $('#oBlock').onclick = () => blockAsk(m.pk);
  if (mod) { $('#oDel').onclick = () => modAct(g, { act: 'del', mid: m.id, author: m.pk }, 'Mensaje borrado para todos'); if (!m.ai && !m.bot) $('#oBan').onclick = () => banAsk(m.pk); }
}
function reportModal(pk, m) {
  const g = G(); if (!g) return;
  modal(`<h2>Denunciar${m ? ' mensaje' : ''}</h2><p>¿Qué pasa con ${m ? 'este mensaje' : esc(nameOf(pk))}? Se avisa a quien creó la pandilla, que puede borrarlo y expulsar a esa persona. Si es grave, escríbenos también (el contacto está en las condiciones de uso).</p>
   <div class="col">${Object.entries(WHY).map(([k, v]) => `<button class="ghost" data-why="${k}">${v}</button>`).join('')}</div>
   ${m && (m.ai || m.bot) ? '' : `<label class="chk"><input type="checkbox" id="rBlock" checked> Bloquear también a ${esc(nameOf(pk))}</label>`}
   <div class="row"><button class="btn" id="mNo">Cancelar</button></div>`);
  modal.closable = true;
  $('#mNo').onclick = closeModal;
  document.querySelectorAll('[data-why]').forEach(b => b.onclick = async () => {
    const blk = !!$('#rBlock')?.checked;
    await postGroup(g, { t: 'report', mid: m ? m.id : '', author: pk, text: m ? m.text.slice(0, 300) : '', why: b.dataset.why });
    if (blk) setBlock(pk, true);
    closeModal(); toast('Gracias. Denuncia enviada' + (blk ? ' y persona bloqueada.' : '.'));
  });
}
function blockAsk(pk) {
  modal(`<h2>¿Bloquear a ${esc(nameOf(pk))}?</h2><p>Dejarás de ver sus mensajes y de oír su voz en las llamadas, en todas tus pandillas. No se le avisa. Puedes desbloquearlo desde su perfil.</p>
   <div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">Bloquear</button></div>`);
  $('#mNo').onclick = closeModal; $('#mOk').onclick = () => { setBlock(pk, true); closeModal(); toast(nameOf(pk) + ' bloqueado'); };
}
function banAsk(pk) {
  const g = G();
  modal(`<h2>¿Expulsar a ${esc(nameOf(pk))}?</h2><p>Sus mensajes dejarán de verse, no podrá escribir ni hablar en esta pandilla y desaparecerá de la lista de miembros.</p>
   <div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn danger" id="mOk">Expulsar</button></div>`);
  $('#mNo').onclick = closeModal; $('#mOk').onclick = () => modAct(g, { act: 'ban', who: pk }, nameOf(pk) + ' ha sido expulsado');
}
async function modAct(g, d, msg) { const ok = await postGroup(g, { t: 'mod', ...d }); closeModal(); if (ok) toast(msg); }
const dismissed = () => { try { return new Set(JSON.parse(ls.get('nido.repdone') || '[]')); } catch (e) { return new Set(); } };
function pendingReports(g) {
  const done = dismissed();
  return g.reports.filter(r => !done.has(r.id) && r.by !== S.pk && !banned(g, r.author) && !(r.mid && hidden(g, { pk: r.author, id: r.mid })));
}
function reportsModal() {
  const g = G(); if (!g || g.creator !== S.pk) return;
  const list = pendingReports(g).sort((a, b) => b.ms - a.ms);
  modal(`<h2>Denuncias</h2><p class="note">Como creaste esta pandilla, tú decides. Revísalas cuanto antes.</p>
   ${list.length ? list.map(r => `<div class="rep"><b>${esc(nameOf(r.author))}</b> · ${esc(WHY[r.why] || 'Otro motivo')} <small>(lo denuncia ${esc(nameOf(r.by))})</small>
     ${r.text ? `<p class="quote">${esc(clean(r.text))}</p>` : ''}
     <div class="row">${r.mid ? `<button class="ghost danger" data-rd="${esc(r.id)}">Borrar mensaje</button>` : ''}<button class="ghost danger" data-rb="${esc(r.id)}">Expulsar</button><button class="ghost" data-rx="${esc(r.id)}">Descartar</button></div></div>`).join('') : '<p>No hay denuncias pendientes.</p>'}
   <button class="btn" id="mNo">Cerrar</button>`);
  modal.closable = true;
  $('#mNo').onclick = closeModal;
  const byId = id => list.find(r => r.id === id);
  document.querySelectorAll('[data-rd]').forEach(b => b.onclick = async () => { const r = byId(b.dataset.rd); await postGroup(g, { t: 'mod', act: 'del', mid: r.mid, author: r.author }); toast('Mensaje borrado'); reportsModal(); });
  document.querySelectorAll('[data-rb]').forEach(b => b.onclick = async () => { const r = byId(b.dataset.rb); await postGroup(g, { t: 'mod', act: 'ban', who: r.author }); toast('Expulsado'); reportsModal(); });
  document.querySelectorAll('[data-rx]').forEach(b => b.onclick = () => { const d = dismissed(); d.add(b.dataset.rx); ls.set('nido.repdone', JSON.stringify([...d])); reportsModal(); });
}

/* ================= Modales ================= */
function leaveAsk() {
  const g = G(); if (!g) return;
  modal(`<h2>¿Salir de «${esc(g.name || 'esta pandilla')}»?</h2><p>Dejarás de ver sus mensajes. Para volver a entrar necesitarás el código otra vez.</p>
 <div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">Salir de la pandilla</button></div>`);
  $('#mNo').onclick = closeModal; $('#mOk').onclick = async () => { $('#mOk').disabled = true; await leaveServer(); closeModal(); };
}
function chanOptions() {
  const g = G(), sec = section(), c = g?.chans[sec === 'voz' ? S.vcid : S.cid]; if (!c) return;
  const canDel = c.by === S.pk || g.creator === S.pk;
  const last = c.kind === 'text' && plainChans(g).length <= 1;
  const label = c.kind === 'voice' ? 'la sala de voz' : c.kind === 'ai' ? 'el chat con IA' : 'el canal';
  modal(`<h2>${c.kind === 'text' ? '#' : ''}${esc(c.name)}</h2><p class="note">Creado por ${esc(nameOf(c.by))}.</p>
 ${!canDel ? `<p>Solo quien creó ${label} o quien creó la pandilla puede borrarlo.</p>` : last ? '<p>Es el único canal de texto de la pandilla, así que no se puede borrar.</p>' : `<p>Si borras ${label}, desaparece para toda la pandilla.</p>`}
 <div class="row"><button class="ghost" id="mNo">Cerrar</button>${canDel && !last ? `<button class="btn" id="mDel">Borrar ${label}</button>` : ''}</div>`);
  $('#mNo').onclick = closeModal;
  const b = $('#mDel'); if (b) b.onclick = async () => { b.disabled = true; await postGroup(g, { t: 'chandel', id: c.id }); closeModal(); renderAll(); toast('Borrado'); };
}
function modal(html, closable = true) { modal.closable = closable; $('#ovCard').className = 'card'; $('#ovCard').innerHTML = html; const o = $('#ov'); o.classList.add('show'); o.onclick = e => { if (closable && e.target === o) closeModal(); }; }
function closeModal() { $('#ov').classList.remove('show'); }
addEventListener('keydown', e => { if (e.key === 'Escape' && $('#ov').classList.contains('show') && $('#mNo')) closeModal(); });
function newServerModal(tab = 'new') {
  modal(`<div class="tabs"><button id="tNew" class="${tab === 'new' ? 'on' : ''}">Crear pandilla</button><button id="tJoin" class="${tab === 'join' ? 'on' : ''}">Unirme</button></div>
 ${tab === 'new' ? `<h2>Crea una pandilla</h2><p>Un espacio para tu grupo, con canales de texto y de voz. Trae a DJ Velone, el bot de música: escribe /play y el nombre de una canción.</p><input id="srvName" maxlength="40" placeholder="Nombre de la pandilla, por ejemplo Los del insti">
 <label class="chk aiopt"><input type="checkbox" id="srvAI" checked><span><b>Añadir un chat con IA</b><br><small>Un canal donde cualquiera de la pandilla le pregunta cosas a una IA. Gratis y sin iniciar sesión en ninguna web.</small></span></label>`
    : `<h2>Únete a una pandilla</h2><p>Pide el código a alguien que ya esté dentro.</p><input id="joinCode" maxlength="16" placeholder="XXXX-XXXX-XXXX" style="text-transform:uppercase;letter-spacing:2px">`}
 <div class="err" id="mErr"></div><div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">${tab === 'new' ? 'Crear' : 'Unirme'}</button></div>`);
  $('#tNew').onclick = () => newServerModal('new'); $('#tJoin').onclick = () => newServerModal('join'); $('#mNo').onclick = closeModal;
  const inp = $('#srvName') || $('#joinCode'); inp.focus();
  const go = async () => {
    const v = inp.value.trim(); $('#mErr').textContent = '';
    if (tab === 'new' && v.length < 2) return $('#mErr').textContent = 'Ponle un nombre de al menos 2 letras.';
    if (tab === 'join' && normCode(v).length < 6) return $('#mErr').textContent = 'Ese código está incompleto.';
    $('#mOk').disabled = true; $('#mOk').textContent = tab === 'new' ? 'Creando…' : 'Buscando…';
    try {
      if (tab === 'new') { const code = await createServer(v, !!$('#srvAI')?.checked); showCode(code, true); }
      else { await joinServer(v); closeModal(); toast('Ya estás dentro'); }
    } catch (e) {
      $('#mOk').disabled = false; $('#mOk').textContent = tab === 'new' ? 'Crear' : 'Unirme';
      $('#mErr').textContent = e.message === 'nf' ? 'No hay ninguna pandilla con ese código (o los servidores no responden).' : 'No se ha podido. Comprueba tu conexión.';
    }
  };
  $('#mOk').onclick = go; inp.onkeydown = e => { if (e.key === 'Enter') go(); };
}
function showCode(code, fresh) {
  modal(`<h2>${fresh ? 'Pandilla creada' : 'Invita a tus amigos'}</h2><p>Pasa este código a tus amigos. Con él entran en la pandilla desde su app de Velone.</p>
 <div class="codeBig">${esc(prettyCode(code))}</div><p class="note">Quien tenga el código puede entrar y leer la pandilla, así que pásalo solo a tu gente.</p>
 <div class="row"><button class="ghost" id="mNo">Cerrar</button>${NV.share ? '<button class="btn" id="mShare">Compartir invitación</button>' : '<button class="btn" id="mCopy">Copiar código</button>'}</div>`);
  $('#mNo').onclick = closeModal;
  if (NV.share) { $('#mShare').onclick = () => NV.share({ title: 'Únete a mi pandilla en Velone', text: `¡Únete a mi pandilla en Velone! Código: ${prettyCode(code)}`, url: WEB_URL }); return; }
  $('#mCopy').onclick = async () => { try { await navigator.clipboard.writeText(prettyCode(code)); toast('Código copiado'); } catch (e) { toast(prettyCode(code)); } };
}
function newChanModal(preset = 'text') {
  let kind = 'text';
  modal(`<h2>Nuevo canal</h2><div class="tabs"><button id="kT" class="on">Texto</button><button id="kV">Voz</button><button id="kA">IA</button></div><p id="kDesc">Para escribir: memes, deberes, planes…</p><input id="chanName" maxlength="24" placeholder="nombre-del-canal">
 <div class="err" id="mErr"></div><div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">Crear canal</button></div>`);
  const inp = $('#chanName'); inp.focus(); $('#mNo').onclick = closeModal;
  const setK = k => { kind = k; $('#kT').classList.toggle('on', k === 'text'); $('#kV').classList.toggle('on', k === 'voice'); $('#kA').classList.toggle('on', k === 'ai'); $('#kDesc').textContent = k === 'voice' ? 'Para hablar mientras jugáis, dentro de Velone.' : k === 'ai' ? 'Un chat donde le preguntáis cosas a una IA gratuita, sin iniciar sesión en ninguna web.' : 'Para escribir: memes, deberes, planes…'; if (k === 'ai' && !inp.value) inp.value = 'pregunta-a-la-ia'; inp.focus(); };
  $('#kT').onclick = () => setK('text'); $('#kV').onclick = () => setK('voice'); $('#kA').onclick = () => setK('ai'); setK(preset);
  const go = async () => {
    const v = inp.value.trim().toLowerCase().replace(/\s+/g, '-').replace(/[^a-z0-9ñáéíóúü_-]/g, ''); if (v.length < 2) return $('#mErr').textContent = 'Al menos 2 letras.';
    const id = rid(10); await postGroup(G(), { t: 'chan', id, name: v, kind }); closeModal(); kind === 'voice' ? openVoice(id) : selectChannel(id);
  };
  $('#mOk').onclick = go; inp.onkeydown = e => { if (e.key === 'Enter') go(); };
}
// Recorta y comprime la imagen hasta que quepa en el perfil (los servidores rechazan eventos grandes)
function shrink(file, w, h, maxLen) {
  return new Promise((res, rej) => {
    const img = new Image(); const url = URL.createObjectURL(file);
    img.onload = () => {
      URL.revokeObjectURL(url);
      const c = document.createElement('canvas'), x = c.getContext('2d');
      let out = '';
      for (const sc of [1, .8, .65, .5, .4]) {
        const cw = Math.round(w * sc), ch = Math.round(h * sc), r = Math.max(cw / img.width, ch / img.height);
        c.width = cw; c.height = ch; x.fillStyle = '#131722'; x.fillRect(0, 0, cw, ch);
        const sw = cw / r, sh = ch / r; x.drawImage(img, (img.width - sw) / 2, (img.height - sh) / 2, sw, sh, 0, 0, cw, ch);
        for (const q of [.82, .72, .62, .52, .42]) { out = c.toDataURL('image/jpeg', q); if (out.length <= maxLen) return res(out); }
      }
      res(out);
    };
    img.onerror = () => { URL.revokeObjectURL(url); rej(new Error('img')); }; img.src = url;
  });
}
const bannerCss = p => p?.bannerImg ? `background:${BANNERS[0]} url('${esc(p.bannerImg)}') center/cover` : `background:${BANNERS.includes(p?.banner) ? p.banner : BANNERS[0]}`;
const avBig = (pk, p) => p?.avatar ? `<img class="avb" style="background:${colorOf(pk)}" src="${esc(p.avatar)}" alt="">` : `<span class="avb" style="background:${colorOf(pk)}">${esc(ini(p?.name))}</span>`;
function profileCard(pk, p, edit) {
  return `<div class="pc"><div class="pban" style="${bannerCss(p)}">${edit ? `<div class="pbanbtns">${p?.bannerImg ? '<button class="pedit" id="rmBan">Quitar</button>' : ''}<button class="pedit" id="pBanBtn">📷 Cambiar banner</button></div>` : ''}</div>
 <div class="phead">${avBig(pk, p)}${edit ? '<button class="pedit pav" id="pAvBtn">Cambiar foto</button>' : ''}</div>
 ${edit ? '' : `<h2 style="margin-top:8px">${esc(p?.name || 'Alguien')}</h2>${p?.user ? `<p class="pbio">@${esc(p.user)}</p>` : ''}${p?.bio ? `<p class="pbio">${esc(p.bio)}</p>` : ''}`}</div>`;
}
function viewProfile(pk) {
  const p = S.profiles[pk]; if (!p) return;
  const g = G(), other = pk !== S.pk, mod = g && g.creator === S.pk && other;
  const fr = S.friends[pk]?.st, frBtn = other ? `<button class="btn" id="pFriend">${fr === 'ok' ? 'Escribir por privado' : fr === 'out' ? 'Solicitud enviada' : S.freq[pk] ? 'Aceptar solicitud' : 'Agregar amigo'}</button>${fr === 'ok' ? `<button class="ghost" id="pCall">${CALL_ICO} Llamar</button>` : ''}` : '';
  modal(profileCard(pk, p, false) + (other ? `<div class="row pacts">${frBtn}</div><div class="row pacts"><button class="ghost" id="pBlock">${BLOCK.has(pk) ? 'Desbloquear' : 'Bloquear'}</button><button class="ghost" id="pReport">Denunciar</button>${mod ? `<button class="ghost danger" id="pBan">${banned(g, pk) ? 'Readmitir' : 'Expulsar'}</button>` : ''}</div>` : '') + `<button class="ghost" id="mNo">Cerrar</button>`);
  modal.closable = true;
  $('#mNo').onclick = closeModal;
  if (!other) return;
  $('#pFriend').onclick = () => { if (fr === 'ok') openDM(pk); else if (fr !== 'out') { addFriend(pk); closeModal(); } };
  if ($('#pCall')) $('#pCall').onclick = () => openDM(pk, true);
  $('#pBlock').onclick = () => BLOCK.has(pk) ? (setBlock(pk, false), toast('Desbloqueado'), closeModal()) : blockAsk(pk);
  $('#pReport').onclick = () => reportModal(pk, null);
  if (mod) $('#pBan').onclick = () => banned(g, pk) ? modAct(g, { act: 'unban', who: pk }, 'Ha vuelto a la pandilla') : banAsk(pk);
}
function profileModal() {
  const p = { ...me() };
  const draw = () => {
    modal(profileCard(S.pk, p, true) + `
 <label class="fl">Nombre visible<input id="nameIn" maxlength="32" value="${esc(p.name)}"></label>
 <label class="fl">Sobre mí<input id="bioIn" maxlength="120" placeholder="Juego a… / Me encanta…" value="${esc(p.bio || '')}"></label>
 ${p.avatar ? `<div class="row">${p.avatar ? '<button class="ghost" id="rmAv">Quitar foto</button>' : ''}</div>` : ''}
 <input type="file" id="pFile" accept="image/png,image/jpeg,image/webp,image/gif" hidden>
 <p class="note">Tu usuario: @${esc(S.user)}</p>
 <div class="err" id="mErr"></div>
 <div class="row"><button class="ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">Guardar perfil</button></div>
 <label class="chk"><input type="checkbox" id="filterIn" ${filterOn() ? 'checked' : ''}> Ocultar palabras ofensivas en los mensajes</label>
 <div class="row"><button class="ghost" id="logout">Cerrar sesión</button></div>
 <p class="note legal"><a href="${LEGAL}condiciones.html" target="_blank" rel="noopener">Condiciones de uso</a> · <a href="${LEGAL}privacidad.html" target="_blank" rel="noopener">Privacidad</a> · <button class="linkbtn danger" id="delAcc">Borrar mi cuenta</button></p>
 ${NV.keepInBackground ? `<label class="chk"><input type="checkbox" id="bgIn" ${bgOn() ? 'checked' : ''}> Al cerrar la ventana, Velone sigue abierto junto al reloj (llamadas y avisos)</label>` : ''}
 ${NV.appVersion ? `<p class="note legal" id="verLine">Velone para Windows · <button class="linkbtn" id="updChk">Buscar actualizaciones</button></p>` : ''}`);
  if (NV.appVersion) { NV.appVersion().then(v => { const l = $('#verLine'); if (l) l.firstChild.textContent = `Velone ${v} para Windows · `; });
    $('#updChk').onclick = () => updatesModal(); }
  if ($('#bgIn')) $('#bgIn').onchange = e => { ls.set('nido.bg', e.target.checked ? '1' : '0'); NV.keepInBackground(e.target.checked); toast(e.target.checked ? 'Al cerrar la ventana, Velone seguirá en segundo plano' : 'Al cerrar la ventana, Velone se cerrará del todo'); };
    const keep = () => { p.name = $('#nameIn').value; p.bio = $('#bioIn').value; };
    let target = '';
    const pick = async t => {
      target = t;
      if (!NV.pickPhoto) return $('#pFile').click();
      const f = await NV.pickPhoto(); if (!f) return;
      $('#pFile').onchange({ target: { files: [f], value: '' } });
    };
    $('#pAvBtn').onclick = () => pick('avatar'); $('#pBanBtn').onclick = () => pick('bannerImg');
    const ban = document.querySelector('.pban');
    ban.ondragover = e => { e.preventDefault(); ban.classList.add('drop'); };
    ban.ondragleave = () => ban.classList.remove('drop');
    ban.ondrop = e => { e.preventDefault(); ban.classList.remove('drop'); const f = e.dataTransfer.files[0]; if (f) { target = 'bannerImg'; $('#pFile').onchange({ target: { files: [f], value: '' } }); } };
    $('#pFile').onchange = async e => {
      const f = e.target.files[0]; e.target.value = ''; if (!f) return; keep();
      if (!/^image\//.test(f.type)) return $('#mErr').textContent = 'Ese archivo no es una imagen.';
      if (f.size > 20 * 1024 * 1024) return $('#mErr').textContent = 'La imagen pesa demasiado (máx. 20 MB).';
      try { $('#mErr').textContent = 'Preparando la imagen…'; p[target] = target === 'avatar' ? await shrink(f, 160, 160, 14000) : await shrink(f, 960, 320, 38000); if (target === 'bannerImg') p.banner = null; draw(); }
      catch (err) { $('#mErr').textContent = 'No se ha podido leer esa imagen.'; }
    };
    document.querySelectorAll('[data-bc]').forEach(b => b.onclick = () => { keep(); p.banner = b.dataset.bc; p.bannerImg = null; draw(); });
    const ra = $('#rmAv'); if (ra) ra.onclick = () => { keep(); p.avatar = null; draw(); };
    const rb = $('#rmBan'); if (rb) rb.onclick = () => { keep(); p.bannerImg = null; draw(); };
    $('#mNo').onclick = closeModal;
    $('#mOk').onclick = async () => {
      keep(); const n = p.name.trim(); if (n.length < 2) return $('#mErr').textContent = 'El nombre necesita al menos 2 letras.';
      $('#mOk').disabled = true;
      try { await saveProfile({ name: n, bio: p.bio.trim().slice(0, 120), avatar: p.avatar || null, bannerImg: p.bannerImg || null, banner: p.banner || null }); closeModal(); toast('Perfil guardado'); }
      catch (e) { $('#mOk').disabled = false; $('#mErr').textContent = 'No se ha podido guardar. Si pusiste una imagen grande, prueba con otra.'; }
    };
    $('#logout').onclick = logout;
    $('#delAcc').onclick = deleteAsk;
    $('#filterIn').onchange = e => { ls.set('nido.filtro', e.target.checked ? '1' : '0'); S.modVer++; renderAll(); };
  };
  draw();
}

/* ================= Pintar ================= */
function renderAll() {
  if ($('#app').hidden) return;
  const g = G();
  if (g) {
    if (S.view === 'chat' && S.cid && g.chans[S.cid] && !alive(g, g.chans[S.cid])) { const wasAI = g.chans[S.cid].kind === 'ai'; S.cid = null; if (wasAI) S.view = 'ia0'; else pickChannel(); }
    if (S.view === 'ia0' && aiChans(g).length) { S.view = 'chat'; S.cid = aiChans(g)[0].id; renderMsgs.done = false; }
    if (S.view === 'voice' && S.vcid && !alive(g, g.chans[S.vcid])) { S.vcid = null; vSig = ''; }
  }
  const vg = vGroup(); if (vg && S.inVoice && vg.chans[S.inVoice.cid] && !alive(vg, vg.chans[S.inVoice.cid])) { leaveVoice(true); toast('La sala de voz se ha borrado.'); }
  renderHeader(); renderNestMenu(); renderRooms(); renderVDock(); renderPeople();
  const chat = S.view === 'chat';
  const cc = G()?.chans[S.cid]; $('#composer').placeholder = cc?.kind === 'ai' ? 'Pregúntale algo a Velone IA…' : G()?.dm ? `Escribe a ${nameOf(G().dm)}…` : cc ? `Escribe en #${cc.name}…` : 'Escribe un mensaje…';
  $('#msgs').hidden = !chat; $('#send').hidden = !chat || !S.cid; $('#typing').hidden = !chat; $('#dj').hidden = chat;
  if (chat) renderMsgs(); else if (S.view === 'voice') renderVoice(); else renderAI0();
  renderTyping();
}
const SPK = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M4 9v6h4l5 4V5L8 9z" fill="currentColor"/><path d="M16.5 8.5a5 5 0 0 1 0 7M19 6a8.5 8.5 0 0 1 0 12"/></svg>';
function livePeers(g) { const now = Date.now(); return Object.entries(g?.peers || {}).filter(([, p]) => now - p.at < PEER_TTL); }
const ICONS = {
  chat: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round"><path d="M4 5h16v11H9l-5 4z"/></svg>',
  voz: SPK.replace(/16/g, '20'),
  musica: '<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M9 18V5l11-2v13" stroke="currentColor" stroke-width="2" fill="none"/><circle cx="6" cy="18" r="3"/><circle cx="17" cy="16" r="3"/></svg>',
  chev: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M6 9l6 6 6-6"/></svg>'
};
const plainChans = g => Object.values(g?.chans || {}).filter(c => alive(g, c) && c.kind === 'text').sort((a, b) => a.created - b.created);
const aiChans = g => Object.values(g?.chans || {}).filter(c => alive(g, c) && c.kind === 'ai').sort((a, b) => a.created - b.created);
function section() { if (S.view === 'voice') return 'voz'; if (S.view === 'ia0') return 'ia'; return G()?.chans[S.cid]?.kind === 'ai' ? 'ia' : 'chat'; }
function goSection(sec) {
  const g = G(); if (!g) return;
  closeNest();
  if (sec === 'chat') { const tc = plainChans(g), last = ls.get('nido.cid.' + g.gid); const c = tc.find(c => c.id === last) || tc[0]; if (c) return selectChannel(c.id); S.view = 'chat'; S.cid = null; }
  else if (sec === 'ia') { const c = aiChans(g)[0]; if (c) { S.view = 'chat'; S.cid = c.id; renderMsgs.done = false; } else S.view = 'ia0'; }
  else { const vc = voiceChans(g); const cur = S.inVoice?.sid === g.gid ? S.inVoice.cid : null; S.vcid = cur || (vc.find(c => c.id === S.vcid) || vc[0])?.id || null; S.view = 'voice'; vSig = ''; }
  renderAll(); pushPresence();
}
function renderHeader() {
  const g = G(), others = S.myServers.map(gidOf).some(id => id !== S.sid && S.G[id] && nestUnread(S.G[id]));
  const n = g ? (g.dm ? nameOf(g.dm) : g.name || (g.loaded ? 'Pandilla' : 'Cargando…')) : 'Elige una pandilla';
  $('#nestBtn').innerHTML = g?.dm ? `${av(g.dm, 's' + (friendOnline(g.dm) ? ' on' : ''))}<span>${esc(n)}<small class="dmtag">privado</small></span>${others ? '<em class="dot"></em>' : ''}${ICONS.chev}`
    : `<b style="background:${g ? colorOf(g.gid) : 'rgba(255,255,255,.2)'}">${esc(ini(n))}</b><span>${esc(n)}</span>${others ? '<em class="dot"></em>' : ''}${ICONS.chev}`;
  const fb = $('#friendsBtn'); if (fb) { const nreq = Object.keys(S.freq).filter(pk => !BLOCK.has(pk)).length;
    fb.innerHTML = FR_ICO + '<span>Amigos</span>' + (nreq ? `<small>${nreq}</small>` : dmUnread() ? '<em class="dot"></em>' : ''); }
  const sec = section(), vin = g ? voiceIn() : {}, inV = Object.values(vin).reduce((a, x) => a + x.length, 0);
  const dot = l => l.some(c => chanUnread(g, c) && !(S.view === 'chat' && c.id === S.cid)) ? '<em class="dot"></em>' : '';
  const tabs = [['chat', 'Chat', ICONS.chat, g ? dot(plainChans(g)) : ''], ['voz', g?.dm ? 'Llamada' : 'Voz', g?.dm ? CALL_ICO.replace(/16/g, '20') : ICONS.voz, inV ? `<small>${inV}</small>` : ''], ['ia', 'IA', SPARK.replace(/16/g, '20'), g ? dot(aiChans(g)) : '']].filter(t => !(g?.dm && t[0] === 'ia'));
  $('#secs').innerHTML = g ? tabs.map(([k, l, ic, b]) => `<button class="sec ${sec === k ? 'on' : ''}" data-sec="${k}" aria-current="${sec === k}">${ic}<span>${l}</span>${b}</button>`).join('') : '';
  const live = new Set(g ? livePeers(g).map(([pk]) => pk) : []), on = g ? members(g).filter(pk => pk === S.pk || live.has(pk)).sort((a, b) => (b === S.pk) - (a === S.pk)) : [];
  $('#peopleBtn').hidden = !g || !!g.dm; $('#inviteBtn').hidden = !g || !!g.dm;
  if (g) $('#peopleBtn').innerHTML = on.slice(0, 4).map(pk => av(pk, 's')).join('') + `<span>${on.length}/${members(g).length}</span>`;
  $('#editMe').innerHTML = S.pk ? av(S.pk, 's') : '';
}
function renderNestMenu() {
  const m = $('#nestMenu'); if (m.hidden) return;
  const gg = G() && !G().dm ? G() : null;
  m.innerHTML = `<button class="pitem act" id="hFriends"><b>${FR_ICO.replace(/20/g, '16')}</b><span>Amigos y chats privados</span>${Object.keys(S.freq).length ? '<em class="dot"></em>' : ''}</button><div class="psep"></div><div class="plab">Tus pandillas</div>` + (S.myServers.map(gidOf).filter(id => S.G[id]).map(id => { const g = S.G[id], n = g.name || (g.loaded ? 'Pandilla' : 'Cargando…');
    return `<button class="pitem ${id === S.sid ? 'on' : ''}" data-s="${esc(id)}"><b style="background:${colorOf(id)}">${esc(ini(n))}</b><span>${esc(n)}</span>${id !== S.sid && nestUnread(g) ? '<em class="dot"></em>' : ''}${id === S.sid ? '<i>✓</i>' : ''}</button>`; }).join('') || '<p class="note" style="padding:4px 12px">Todavía no estás en ninguna pandilla.</p>') +
    `${gg && gg.creator === S.pk ? (() => { const n = pendingReports(G()).length; return `<div class="psep"></div><button class="pitem act" id="hReports"><b>!</b><span>Denuncias${n ? ` (${n} pendiente${n > 1 ? 's' : ''})` : ''}</span>${n ? '<em class="dot"></em>' : ''}</button>`; })() : ''}${gg ? `<div class="psep"></div><button class="pitem act" id="menuInvite"><b>＋</b><span>Invitar a alguien a «${esc(G().name || 'esta pandilla')}»</span></button>` : ''}<div class="psep"></div><button class="pitem act" id="hUpdates"><b>↻</b><span>Buscar actualizaciones</span></button><div class="psep"></div><button class="pitem act" id="hNew"><b>+</b><span>Crear una pandilla nueva</span></button><button class="pitem act" id="hJoin"><b>#</b><span>Unirme con un código</span></button>${gg ? `<div class="psep"></div><button class="pitem act danger" id="leaveAsk"><b>↩</b><span>Salir de «${esc(G().name || 'esta pandilla')}»</span></button>` : ''}`;
}
function openNest() { const m = $('#nestMenu'), r = $('#nestBtn').getBoundingClientRect(); m.style.left = Math.max(8, Math.min(r.left, innerWidth - 308)) + 'px'; m.hidden = false; $('#nestBtn').setAttribute('aria-expanded', 'true'); renderNestMenu(); }
function closeNest() { $('#nestMenu').hidden = true; $('#nestBtn').setAttribute('aria-expanded', 'false'); }
document.addEventListener('mousedown', e => { if (!$('#nestMenu').hidden && !e.target.closest('#nestMenu,#nestBtn')) closeNest(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') { closeNest(); document.body.classList.remove('people'); if ($('#ov').classList.contains('show') && modal.closable) closeModal(); } });
function renderRooms() {
  const r = $('#rooms'), g = G(), sec = section();
  if (!g || sec === 'musica' || (g.dm && sec === 'chat')) { r.hidden = true; return; }
  r.hidden = false;
  let chips = '', add = '';
  if (sec === 'chat') { chips = plainChans(g).map(c => `<button class="chip ${c.id === S.cid ? 'on' : ''}" data-c="${esc(c.id)}"><i>#</i>${esc(c.name)}${c.id !== S.cid && chanUnread(g, c) ? '<em class="dot"></em>' : ''}</button>`).join(''); add = 'Canal'; }
  else if (sec === 'ia') { chips = aiChans(g).map(c => `<button class="chip ai ${c.id === S.cid ? 'on' : ''}" data-c="${esc(c.id)}">${SPARK}${esc(c.name)}${c.id !== S.cid && chanUnread(g, c) ? '<em class="dot"></em>' : ''}</button>`).join(''); add = 'Chat con IA'; }
  else { const vin = voiceIn(); chips = voiceChans(g).map(c => { const ppl = vin[c.id] || []; return `<button class="chip ${c.id === S.vcid ? 'on' : ''}" data-v="${esc(c.id)}">${SPK}${esc(c.name)}${ppl.length ? `<span class="cav">${ppl.slice(0, 3).map(pk => av(pk, 'xs')).join('')}</span>` : ''}</button>`; }).join(''); add = 'Sala de voz'; }
  const curId = sec === 'voz' ? S.vcid : S.cid, cur = curId && g.chans[curId];
  if (g.dm) { r.innerHTML = `<div class="chips">${chips}</div>`; return; }
  r.innerHTML = `<div class="chips">${chips}<button class="chip add" id="addChan" data-k="${sec === 'voz' ? 'voice' : sec === 'ia' ? 'ai' : 'text'}">+ ${add}</button>${cur && alive(g, cur) ? `<button class="chip chopt" id="chanOpts" title="Opciones de este canal" aria-label="Opciones de este canal">⋯</button>` : ''}</div>`;
}
function renderPeople() {
  const g = G(); if (!g || g.dm) { $('#people').innerHTML = ''; if (g?.dm) document.body.classList.remove('people'); return; }
  const on = new Set(livePeers(g).map(([pk]) => pk)); on.add(S.pk);
  const list = members(g).sort((a, b) => (on.has(b) - on.has(a)) || nameOf(a).localeCompare(nameOf(b)));
  $('#people').innerHTML = `<button class="mb" id="djBot"><span class="av s djav">${DJ_ICON.replace(/20/g, '16')}</span><span>DJ Velone</span><em class="bot">BOT</em></button>` + list.map(pk => `<button class="mb ${on.has(pk) ? '' : 'off'}" data-p="${esc(pk)}">${av(pk, 's ' + (on.has(pk) ? 'on' : ''))}<span>${esc(nameOf(pk))}${pk === S.pk ? ' (tú)' : ''}</span>${pk === g.creator ? '<em>creador</em>' : ''}</button>`).join('') ;
}
function linkify(t) {
  return esc(t).replace(/(https:\/\/[^\s<]+?)(?=[.,;:!?)\]]*(?:\s|$|<))/g, '<a href="$1" target="_blank" rel="noopener">$1</a>').replace(/(^|\s)@([\wÀ-ÿ.]+)/g, (m, s, n) => `${s}<span class="at">@${n}</span>`);
}
let msgSig = '';
function dayLabel(ms) {
  const d = new Date(ms), t = new Date(); const day = x => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((day(t) - day(d)) / 86400000);
  if (diff === 0) return 'Hoy'; if (diff === 1) return 'Ayer';
  return d.toLocaleDateString('es', { weekday: 'long', day: 'numeric', month: 'long', ...(d.getFullYear() !== t.getFullYear() ? { year: 'numeric' } : {}) });
}
function renderMsgs() {
  const box = $('#msgs'), g = G();
  if (!g) { msgSig = ''; box.innerHTML = `<div class="hello"><h2>Tu primera pandilla te espera</h2><p>Crea una pandilla para tu grupo o entra en el de tus amigos con su código.</p><div class="row" style="display:flex;gap:8px;justify-content:center;margin-top:18px"><button class="btn" id="hNew">Crear pandilla</button><button class="ghost" id="hJoin">Tengo un código</button></div></div>`; return; }
  if (!S.cid) { msgSig = ''; box.innerHTML = `<p class="hello">${g.loaded ? 'Esta pandilla no tiene canales de texto. Crea uno con «+ Canal».' : 'Descargando la pandilla…'}</p>`; return; }
  const near = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
  const all = g.msgs[S.cid] || [];
  const sig = [S.sid, S.cid, all.length, all.length && all[all.length - 1].id, g.dels.size, S.modVer, filterOn(), S.profVer, g.loaded, g.chans[S.cid]?.name, S.djVer].join('|');
  markSeen();
  if (sig === msgSig && renderMsgs.done) return;
  msgSig = sig;
  const myName = (me().name || '').toLowerCase(), myUser = S.user;
  const list = (g.msgs[S.cid] || []).filter(m => !hidden(g, m));
  if (banned(g, S.pk)) { box.innerHTML = '<div class="hello"><h2>Te han expulsado de esta pandilla</h2><p>Quien la creó te ha sacado. Ya no puedes escribir ni hablar aquí. Puedes salir de ella desde el menú de pandillas.</p></div>'; return; }
  const c = g.chans[S.cid]; let prev = null;
  box.innerHTML = (c?.kind === 'ai' ? `<div class="hello aihello"><span class="av aiav">${SPARK.replace(/16/g, '30')}</span><h2>Pregúntale a Velone IA</h2><p>Escribe tu pregunta y la IA responde aquí, a la vista de toda la pandilla. Recuerda lo último que se ha hablado en este canal.</p><p class="note">${(NV.web || NV.native) ? 'Funciona dentro de tu dispositivo: gratis, sin cuentas y sin mandar nada a otras webs. La primera vez se descarga (unos 470 MB). Si un amigo tiene Velone abierto en Windows con la IA activada, responde su ordenador, que tiene una IA más lista. Es una IA pequeña, así que a veces se equivoca.' : 'Funciona dentro del ordenador de quien pregunta: gratis, sin cuentas, sin límites y sin mandar nada a otras webs. La primera vez se descarga (alrededor de 1 GB). Es una IA pequeña, así que a veces se equivoca.'}</p>${NV.askAI ? `<label class="chk aishare"><input type="checkbox" id="aiShare" ${aiShare() ? 'checked' : ''}> Responder también a los amigos que preguntan desde el móvil (usa tu ordenador)</label>` : ''}</div>`
    : list.length ? '' : g.dm ? `<div class="hello"><span class="dmhello">${av(g.dm)}</span><h2>Tu chat privado con ${esc(nameOf(g.dm))}</h2><p>Solo lo veis vosotros dos: va cifrado y nadie más lo puede leer. También podéis llamaros desde «Llamada».</p></div>` : `<div class="hello"><h2>Este es el principio de #${esc(c?.name || '')}</h2><p>${g.loaded ? 'Saluda, que nadie muerde.' : 'Descargando mensajes…'}</p></div>`) + list.map(m => {
    const newDay = !prev || new Date(prev.ms).toDateString() !== new Date(m.ms).toDateString();
    const before = prev; const first = newDay || prev.pk !== m.pk || prev.ai !== m.ai || prev.bot !== m.bot || m.ms - prev.ms > 300000; prev = m;
    const sep = newDay ? `<div class="day"><span>${dayLabel(m.ms)}</span></div>` : '';
    if (m.bot) { const tm = new Date(m.ms).toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit' });
      const body = mdLite(m.text.replace(/\{\{([\w-]{1,12})\}\}/g, (x, u) => djTitle(g, u)));
      return sep + `<div class="m first aim djm ${m.eph ? 'eph' : ''}"><button class="avbtn" id="djBot2" aria-label="DJ Velone"><span class="av djav">${DJ_ICON}</span></button><div><span class="who">DJ Velone</span><em class="bot">BOT</em><time>${tm}${m.eph ? ' · solo lo ves tú' : ''}</time><div class="tx">${body.replace(/\n/g, '<br>')}</div></div>${m.eph ? '' : m.pk === S.pk ? `<button class="del" data-d="${esc(m.id)}">Borrar</button>` : `<button class="del mopt" data-mo="${esc(m.id)}" aria-label="Opciones del mensaje">···</button>`}</div>`; }
    if (m.ai) { const tm = new Date(m.ms).toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit' });
      return sep + `<div class="m first aim"><span class="av aiav" aria-hidden="true">${SPARK.replace(/16/g, '22')}</span><div><span class="who">Velone IA</span><time>${tm} · ${before && !before.ai && before.ask === m.pk ? `responde a ${esc(nameOf(before.pk))} desde el ordenador de ${esc(nameOf(m.pk))}` : `le pregunta ${esc(nameOf(m.pk))}`}</time><div class="tx">${mdLite(m.text)}</div></div>${m.pk === S.pk ? `<button class="del" data-d="${esc(m.id)}">Borrar</button>` : `<button class="del mopt" data-mo="${esc(m.id)}" aria-label="Opciones del mensaje">···</button>`}</div>`; }
    const low = m.text.toLowerCase(); const ment = (myName && low.includes('@' + myName)) || low.includes('@' + myUser);
    const yt = !m.text.startsWith('/') && /https:\/\/(www\.)?(youtube\.com\/watch\?v=|youtu\.be\/)[\w-]{6,}/.test(m.text);
    const tm = new Date(m.ms).toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit' });
    return sep + `<div class="m ${first ? 'first' : ''} ${ment ? 'ment' : ''}">${first ? `<button class="avbtn" data-p="${esc(m.pk)}" aria-label="Ver perfil">${av(m.pk)}</button>` : '<span></span>'}<div>${first ? `<span class="who" style="color:${colorOf(m.pk)}">${esc(nameOf(m.pk))}</span><time>${tm}</time>` : ''}<div class="tx">${linkify(clean(m.text))}</div>${yt ? '<div class="yt"><svg width="22" height="22" viewBox="0 0 24 24" fill="var(--acc)"><path d="M8 5v14l11-7z"/></svg>Vídeo de YouTube: ábrelo con el enlace de arriba</div>' : ''}</div>${m.pk === S.pk ? `<button class="del" data-d="${esc(m.id)}">Borrar</button>` : `<button class="del mopt" data-mo="${esc(m.id)}" aria-label="Opciones del mensaje">···</button>`}</div>`;
  }).join('');
  if (near || !renderMsgs.done) box.scrollTop = box.scrollHeight; renderMsgs.done = true;
}
function renderTyping() {
  const g = G(); if (!g) { $('#typing').textContent = ''; return; }
  const w = livePeers(g).filter(([pk, p]) => p.cid === S.cid && p.typing && Date.now() - p.at < 7000 && !BLOCK.has(pk) && !banned(g, pk)).map(([pk]) => nameOf(pk));
  const others = w.length ? w.join(', ') + (w.length > 1 ? ' están escribiendo…' : ' está escribiendo…') : '';
  const aiOn = (AI.busy && AI.busy === S.cid) || (AI.wait && AI.wait.cid === S.cid);
  $('#typing').textContent = aiOn ? aiStatusText() + (others ? ' · ' + others : '') : others;
}
setInterval(() => { if (!$('#app').hidden && !document.hidden) { renderTyping(); renderPeople(); } }, 3000);
let presAt = 0;
// Cuando aparece alguien nuevo (o entra/sale de una llamada) le contestamos enseguida con nuestra presencia,
// así no tiene que esperar a la siguiente ronda (25 s) para saber quién está en la llamada
const presRT = {};
function presReply(g) {
  if (presRT[g.gid]) return;
  presRT[g.gid] = setTimeout(() => { presRT[g.gid] = 0; if (S.G[g.gid]) pushPresence(S.typing, g); }, 400 + Math.random() * 600);
}
async function pushPresence(typing = false, only) {
  if (!S.sk) return;
  if (!only || !only.dm) presAt = Date.now();
  const list = only ? [only] : [G(), vGroup()].filter((g, i, a) => g && a.indexOf(g) === i);
  for (const g of list) {
    const here = g.gid === S.sid, inv = S.inVoice && S.inVoice.sid === g.gid;
    const ev = await sign(K_EPH, [['n', g.gid]], await seal(g.key, { t: 'pres', cid: here ? S.cid : null, typing: here && typing, voice: inv ? S.inVoice.cid : null, vs: inv ? V.vs : null, mu: inv && V.muted, df: inv && V.deaf, ai: AI.host, yt: !!NV.ytSearchHtml }));
    Pool.publish(ev);
  }
}
const presBeat = () => { vWake(); if (Date.now() - presAt > (S.inVoice ? 15000 : 25000)) pushPresence(S.typing); };
// En segundo plano el navegador frena los relojes de la página (a uno por minuto); el de un «worker» no, y así la llamada no se corta
try { const w = new Worker(URL.createObjectURL(new Blob(['setInterval(() => postMessage(0), 5000)'], { type: 'text/javascript' }))); w.onmessage = presBeat; }
catch (e) { setInterval(presBeat, 5000); }
// En los chats privados se avisa de que estás conectado cada minuto (para la lista de amigos)
let dmPresAt = 0;
setInterval(() => { if (!S.sk || Date.now() - dmPresAt < 60000) return; dmPresAt = Date.now(); for (const g of Object.values(S.G)) if (g.dm && g.gid !== S.sid && !(S.inVoice && S.inVoice.sid === g.gid)) pushPresence(false, g); }, 5000);

/* ================= Enviar ================= */
$('#send').onsubmit = async e => {
  e.preventDefault(); const inp = $('#composer'), t = inp.value.trim(); if (!t || !S.cid) return;
  const g0 = G(), ch = g0?.chans[S.cid], isAI = ch?.kind === 'ai';
  let helper = '';
  if (isAI) {
    if (AI.busy) return toast('Espera a que Velone IA termine de responder.');
    // Desde el móvil, si hay un ordenador de la pandilla con la IA grande, responde él; si no, la del propio móvil
    if (!NV.askAI) helper = aiHelper(g0);
    if (!helper && !(await aiReady())) return;
  }
  const now = Date.now(); S.sent = S.sent.filter(x => now - x < 10000); if (S.sent.length >= 6) return toast('Vas muy rápido. Espera unos segundos.'); S.sent.push(now);
  inp.value = ''; S.typing = false; pushPresence(false); NV.haptic && NV.haptic('light'); $('#cmdPop').hidden = true;
  if (!isAI && t.startsWith('/') && /^\/\w/.test(t)) { if (await djCommand(g0, S.cid, t)) return; }
  const ok = await postGroup(g0, helper ? { t: 'msg', cid: S.cid, text: t.slice(0, 2000), ask: helper } : { t: 'msg', cid: S.cid, text: t.slice(0, 2000) });
  if (!ok && !inp.value) inp.value = t;
  if (ok && isAI && helper) { AI.wait = { cid: ch.id, who: helper, at: Date.now() }; renderTyping(); setTimeout(() => { if (AI.wait && Date.now() - AI.wait.at >= 89000) { AI.wait = null; renderTyping(); toast('Velone IA no ha contestado. Prueba otra vez.'); } }, 90000); }
  else if (ok && isAI) askAI(g0, ch.id);
};
$('#composer').addEventListener('input', cmdPop);
$('#composer').addEventListener('blur', () => setTimeout(() => { $('#cmdPop').hidden = true; }, 200));
$('#composer').oninput = () => { if (!S.typing) { S.typing = true; pushPresence(true); } clearTimeout(S.typT); S.typT = setTimeout(() => { S.typing = false; pushPresence(false); }, 3000); };

/* ================= Clics ================= */
$('#scrim').onclick = () => document.body.classList.remove('people');
document.addEventListener('click', async e => {
  const t = e.target.closest('button'); if (!t || $('#app').hidden) return;
  if (t.dataset.s) { closeNest(); selectServer(t.dataset.s); return; }
  if (t.dataset.sec) { goSection(t.dataset.sec); return; }
  if (t.dataset.c) { selectChannel(t.dataset.c); return; }
  if (t.dataset.uv) return;
  if (t.dataset.v) { if (t.dataset.vs && t.dataset.vs !== S.sid) selectServer(t.dataset.vs); openVoice(t.dataset.v); return; }
  if (t.dataset.p) { viewProfile(t.dataset.p); return; }
  if (t.dataset.d) { await postGroup(G(), { t: 'del', mid: t.dataset.d }); return; }
  if (t.dataset.mo) { msgOptions(t.dataset.mo); return; }
  if (t.dataset.cmd) { const inp = $('#composer'); inp.value = t.dataset.cmd + ' '; $('#cmdPop').hidden = true; inp.focus(); return; }
  switch (t.id) {
    case 'hNew': closeNest(); newServerModal('new'); break;
    case 'hJoin': closeNest(); newServerModal('join'); break;
    case 'addChan': newChanModal(t.dataset.k || 'text'); break;
    case 'aiAdd': { const id = rid(10); await postGroup(G(), { t: 'chan', id, name: 'pregunta-a-la-ia', kind: 'ai' }); selectChannel(id); break; }
    case 'nestBtn': $('#nestMenu').hidden ? openNest() : closeNest(); break;
    case 'closePeople': document.body.classList.remove('people'); break;
    case 'chanOpts': chanOptions(); break;
    case 'leaveAsk': closeNest(); leaveAsk(); break;
    case 'editMe': profileModal(); break;
    case 'inviteBtn': showCode(G().code, false); break;
    case 'hUpdates': closeNest(); updatesModal(); break;
    case 'friendsBtn': case 'hFriends': friendsModal(); break;
    case 'hReports': closeNest(); reportsModal(); break;
    case 'menuInvite': closeNest(); showCode(G().code, false); break;
    case 'peopleBtn': document.body.classList.toggle('people'); break;
    case 'djBot': case 'djBot2': djHelpModal(); break;
    case 'vJoin': joinVoice(); break;
    case 'vLeave': case 'vdLeave': leaveVoice(); break;
    case 'vMute': case 'vdMute': toggleMute(); break;
    case 'vDeaf': case 'vdDeaf': toggleDeaf(); break;
    case 'kMute': keyModal('mute'); break;
    case 'kDeaf': keyModal('deaf'); break;
  }
});

/* ================= Voz (directa entre amigos, sin webs externas) ================= */
const ICE = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] }, { urls: 'stun:stun.cloudflare.com:3478' }];
/* Servidor puente (TURN) de Cloudflare: solo se usa cuando dos personas no pueden conectarse directamente
   (p. ej. datos móviles). Las claves las da nuestro Worker de Cloudflare; aquí no hay ninguna clave guardada. */
const TURN_URL = '';
const TURN = { list: null, exp: 0, req: null };
// Servidor puente público y gratuito (Open Relay de Metered), sin cuenta. Puede ir lento o dejar de funcionar;
// si no responde, la llamada sigue como siempre. La voz va cifrada: el puente no puede oír lo que decís.
const TURN_PUBLIC = [{ urls: ['turn:openrelay.metered.ca:80', 'turn:openrelay.metered.ca:80?transport=tcp', 'turn:openrelay.metered.ca:443', 'turns:openrelay.metered.ca:443?transport=tcp'], username: 'openrelayproject', credential: 'openrelayproject' }];
function vTurnLoad() {
  const url = window.__turnUrl || TURN_URL;
  if (!url || (TURN.list && Date.now() < TURN.exp) || TURN.req) return TURN.req || Promise.resolve();
  return TURN.req = (async () => {
    try {
      const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), 4000);
      const j = await (await fetch(url, { cache: 'no-store', signal: ctl.signal })).json(); clearTimeout(t);
      let l = j.iceServers; if (l && !Array.isArray(l)) l = [l];
      l = (l || []).filter(x => x && x.urls && x.username && x.credential);
      if (l.length) { TURN.list = l; TURN.exp = Date.now() + 6 * 3600 * 1000; }
    } catch (e) {} finally { TURN.req = null; }
  })();
}
const iceCfg = () => ({ iceServers: TURN.list && Date.now() < TURN.exp + 12 * 3600 * 1000 ? ICE.concat(TURN.list) : window.__noPublicTurn ? ICE : ICE.concat(TURN_PUBLIC), ...(window.__forceRelay ? { iceTransportPolicy: 'relay' } : {}) });
const MIC = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3"/></svg>';
const MICOFF = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3M3 3l18 18"/></svg>';
const HEAD = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M4 15v-3a8 8 0 0 1 16 0v3"/><rect x="3" y="14" width="5" height="7" rx="2"/><rect x="16" y="14" width="5" height="7" rx="2"/></svg>';
const HEADOFF = HEAD.replace('</svg>', '<path d="M3 3l18 18"/></svg>');
const HANG = '<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M12 9c-3.2 0-6.2.8-8.8 2.3-.8.5-1.2 1.4-1 2.3l.4 1.7c.2.8 1 1.3 1.8 1.2l3-.5c.8-.1 1.4-.8 1.4-1.6v-1.7a12 12 0 0 1 6.4 0v1.7c0 .8.6 1.5 1.4 1.6l3 .5c.8.1 1.6-.4 1.8-1.2l.4-1.7c.2-.9-.2-1.8-1-2.3C18.2 9.8 15.2 9 12 9z"/></svg>';
const V = { stream: null, raw: null, nsNodes: null, ns: ['off', 'normal', 'max'].includes(ls.get('nido.ns')) ? ls.get('nido.ns') : 'max', drag: false, peers: {}, rly: {}, rout: {}, first: {}, tried: {}, muted: false, deaf: false, vs: null, mic: ls.get('nido.mic') || '', out: ls.get('nido.out') || '', ac: null, an: {}, talk: {}, lvl: 0, devs: { in: [], out: [] }, bye: null, joining: false };
// Volumen de cada amigo (0 a 2 = 0 % a 200 %) y silencio solo para ti
const uvol = pk => { const r = ls.get('nido.uv.' + pk), v = +r; return r !== null && isFinite(v) ? Math.min(1, Math.max(0, v)) : 1; };
const umuted = pk => ls.get('nido.um.' + pk) === '1';
// Amplificar: ×1 (normal), ×2, ×3 o ×4. Los que lo tenían por encima del 100 % siguen amplificados.
const ubx = pk => { const v = +ls.get('nido.ub.' + pk); return v >= 1 && v <= 4 ? Math.round(v) : +ls.get('nido.uv.' + pk) > 1.05 ? 2 : 1; };
const uboost = pk => ubx(pk) > 1;
function vPeerGain(pk) { return V.deaf || BLOCK.has(pk) || umuted(pk) ? 0 : uvol(pk) * ubx(pk); }
function vApplyVol(pk) {
  const v = vPeerGain(pk), R = V.rly[pk];
  if (R && R.gain) R.gain.gain.setTargetAtTime(v, R.gain.context.currentTime, .03);
  const P = V.peers[pk]; if (!P) return;
  if (P.gain) { P.gain.gain.setTargetAtTime(v, P.gain.context.currentTime, .03); P.audio.muted = true; }
  else { P.audio.muted = v === 0; P.audio.volume = Math.min(1, v); }
}

function vAC() {
  if (!V.ac) { const C = window.AudioContext || window.webkitAudioContext; try { V.ac = new C({ sampleRate: 48000, latencyHint: 'interactive' }); } catch (e) { V.ac = new C(); } if (V.out && V.ac.setSinkId) V.ac.setSinkId(V.out).catch(() => {}); V.ac.onstatechange = () => setTimeout(vWake, 200); }
  if (V.ac.state === 'suspended') V.ac.resume(); return V.ac;
}
function vWatch(key, stream) {
  try {
    if (V.an[key]) { try { V.an[key].src.disconnect(); } catch (e) {} }
    const ac = vAC(), src = ac.createMediaStreamSource(stream), an = ac.createAnalyser(); an.fftSize = 512; src.connect(an);
    V.an[key] = { src, an, buf: new Float32Array(an.fftSize), hold: 0 };
  } catch (e) {}
}
function vUnwatch(key) { const a = V.an[key]; if (a) { try { a.src.disconnect(); } catch (e) {} delete V.an[key]; delete V.talk[key]; } }

// Quitar ruido de fondo: off = nada, normal = el del navegador, max = IA (RNNoise) en este dispositivo
let nsLoad = null;
const loadNS = () => nsLoad || (nsLoad = new Promise((res, rej) => {
  const sc = document.createElement('script'); sc.src = 'ns.js';
  sc.onload = () => window.PandiNS ? res(window.PandiNS) : rej(new Error('ns')); sc.onerror = () => { nsLoad = null; sc.remove(); rej(new Error('ns')); };
  document.head.appendChild(sc);
}));
function vNSStop() { const n = V.nsNodes; V.nsNodes = null; if (!n) return; try { n.src.disconnect(); n.node.disconnect(); n.node.destroy && n.node.destroy(); } catch (e) {} }
// Devuelve lo que se manda a los demás: el micro tal cual o ya limpio de ruido
async function vProcess(raw) {
  vNSStop();
  if (V.ns !== 'max') return raw;
  try {
    const ac = vAC(), lib = await loadNS();
    const src = ac.createMediaStreamSource(raw), node = await lib.node(ac), dest = ac.createMediaStreamDestination();
    src.connect(node); node.connect(dest);
    V.nsNodes = { src, node, dest };
    return dest.stream;
  } catch (e) {
    console.warn('ruido', e);
    try { await raw.getAudioTracks()[0].applyConstraints({ noiseSuppression: true }); } catch (_) {}
    toast('No se ha podido activar el quitarruido con IA en este dispositivo. Uso el normal.');
    return raw;
  }
}
async function vGetMic() {
  const base = { echoCancellation: true, noiseSuppression: V.ns === 'normal', autoGainControl: true, channelCount: 1 };
  try { return await navigator.mediaDevices.getUserMedia({ audio: V.mic ? { ...base, deviceId: { exact: V.mic } } : base, video: false }); }
  catch (e) {
    if (V.mic && (e.name === 'OverconstrainedError' || e.name === 'NotFoundError')) { V.mic = ''; return await navigator.mediaDevices.getUserMedia({ audio: base, video: false }); }
    throw e;
  }
}
function vMicError(e) {
  if (NV.native && e && (e.name === 'NotAllowedError' || e.name === 'SecurityError')) return 'Velone no tiene permiso para el micrófono. Ve a Ajustes → Velone → Micrófono, actívalo y vuelve a entrar en la llamada.';
  if (NV.web && e && (e.name === 'NotAllowedError' || e.name === 'SecurityError')) return 'El navegador no deja usar el micrófono. En iPhone: Ajustes → Safari → Micrófono → Permitir, y vuelve a entrar en la llamada.';
  if (e && (e.name === 'NotAllowedError' || e.name === 'SecurityError')) return 'Windows no deja usar el micrófono. Ve a Configuración → Privacidad → Micrófono y activa «Permitir que las aplicaciones de escritorio accedan al micrófono».';
  if (e && e.name === 'NotFoundError') return 'No encuentro ningún micrófono. Conecta uno (o los cascos con micro) y vuelve a probar.';
  if (e && e.name === 'NotReadableError') return 'Otro programa está usando el micrófono. Ciérralo y vuelve a probar.';
  return 'No he podido abrir el micrófono.';
}
async function vDevices() {
  try {
    const d = await navigator.mediaDevices.enumerateDevices();
    V.devs.in = d.filter(x => x.kind === 'audioinput' && x.deviceId !== 'communications');
    V.devs.out = d.filter(x => x.kind === 'audiooutput' && x.deviceId !== 'communications');
  } catch (e) {}
}
if (navigator.mediaDevices) navigator.mediaDevices.ondevicechange = () => vDevices().then(() => {
  // Si se desconectan los cascos que tenías elegidos, el sonido pasa al altavoz en vez de quedarse mudo
  if (V.out && !V.devs.out.some(d => d.deviceId === V.out)) { vSetOut(''); if (S.inVoice) toast('Se han desconectado tus cascos: ahora suena por el altavoz.'); }
  vWake(); vSig = ''; if (S.view === 'voice') renderVoice(); });

function vGroup() { return S.inVoice ? S.G[S.inVoice.sid] : null; }
async function vSignal(g, to, obj) {
  const ev = await sign(K_EPH, [['n', g.gid]], await seal(g.key, { t: 'rtc', to, ...obj }));
  Pool.publish(ev);
}
function iceDone(pc) {
  return new Promise(res => {
    if (pc.iceGatheringState === 'complete') return res();
    const t = setTimeout(res, 2500);
    pc.addEventListener('icegatheringstatechange', () => { if (pc.iceGatheringState === 'complete') { clearTimeout(t); res(); } });
  });
}
function vNewPeer(pk, rvs) {
  vDrop(pk);
  const pc = new RTCPeerConnection(iceCfg());
  V.stream.getTracks().forEach(t => pc.addTrack(t, V.stream));
  const audio = new Audio(); audio.autoplay = true;
  const P = { pc, audio, rvs, created: Date.now(), sess: null };
  pc.ontrack = e => {
    const st = e.streams[0] || new MediaStream([e.track]);
    audio.srcObject = st; P.track = e.track;
    // Si hago de puente para otros, les paso la pista nueva
    for (const o of Object.values(V.rout)) if (o.of === pk && o.sender) o.sender.replaceTrack(e.track).catch(() => {});
    try { if (P.src) P.src.disconnect(); } catch (_) {}
    try {
      // El sonido pasa por un control de volumen propio; el elemento <audio> queda mudo (solo «tira» del audio)
      const ac = vAC(); P.src = ac.createMediaStreamSource(st); P.gain = P.gain || ac.createGain();
      // Limitador: al amplificar mucho, frena los picos para que no se oiga roto
      if (!P.lim) { P.lim = ac.createDynamicsCompressor(); P.lim.threshold.value = -3; P.lim.knee.value = 3; P.lim.ratio.value = 20; P.lim.attack.value = .002; P.lim.release.value = .15; P.gain.connect(P.lim); P.lim.connect(ac.destination); }
      P.src.connect(P.gain);
    } catch (_) { P.gain = null; if (V.out && audio.setSinkId) audio.setSinkId(V.out).catch(() => {}); }
    vApplyVol(pk);
    audio.play().catch(() => {});
    vWatch(pk, st);
  };
  pc.onconnectionstatechange = () => {
    if (pc.connectionState === 'connected') P.ok = true;
    if (pc.connectionState === 'failed') P.failedAt = Date.now();
    vLive();
  };
  V.peers[pk] = P; return P;
}
function vDrop(pk) {
  const P = V.peers[pk]; if (!P) return;
  try { P.pc.close(); } catch (e) {}
  try { P.audio.srcObject = null; } catch (e) {}
  try { P.src && P.src.disconnect(); P.gain && P.gain.disconnect(); P.lim && P.lim.disconnect(); } catch (e) {}
  vUnwatch(pk); delete V.peers[pk];
}
async function vOffer(g, pk, rvs) {
  const P = vNewPeer(pk, rvs); P.sess = rid(10); P.mine = true;
  try {
    await P.pc.setLocalDescription(await P.pc.createOffer());
    await iceDone(P.pc);
    if (V.peers[pk] !== P) return;
    await vSignal(g, pk, { k: 'offer', sess: P.sess, vs: V.vs, tvs: rvs, sdp: P.pc.localDescription.sdp });
  } catch (e) { P.failedAt = Date.now(); }
}
async function vOnSignal(g, pk, d, at) {
  if (!V.stream || !S.inVoice || g.gid !== S.inVoice.sid) return;
  if (Date.now() / 1000 - at > 60) return;
  if (d.k && d.k[0] === 'r') return vRelaySignal(g, pk, d);
  if (typeof d.sdp !== 'string' || d.sdp.length > 60000) return;
  if (window.__noDirect && window.__noDirect.has(pk)) return; // solo pruebas (?debug): simula una red que no deja conectar
  if (d.k === 'offer') {
    if (d.tvs !== V.vs || !(S.pk > pk)) return;
    g.peers[pk] = { ...(g.peers[pk] || {}), voice: S.inVoice.cid, vs: String(d.vs || ''), at: Date.now() };
    const P = vNewPeer(pk, String(d.vs || '')); P.sess = String(d.sess || '');
    try {
      await P.pc.setRemoteDescription({ type: 'offer', sdp: d.sdp });
      await P.pc.setLocalDescription(await P.pc.createAnswer());
      await iceDone(P.pc);
      if (V.peers[pk] !== P) return;
      await vSignal(g, pk, { k: 'answer', sess: P.sess, vs: V.vs, sdp: P.pc.localDescription.sdp });
    } catch (e) { P.failedAt = Date.now(); }
  } else if (d.k === 'answer') {
    const P = V.peers[pk];
    if (!P || !P.mine || P.sess !== d.sess || P.pc.signalingState !== 'have-local-offer') return;
    try { await P.pc.setRemoteDescription({ type: 'answer', sdp: d.sdp }); } catch (e) { P.failedAt = Date.now(); }
  }
}
/* ===== Puente: si no puedo conectar con alguien (p. ej. está con datos móviles), su voz me llega a través
   de otro amigo de la llamada que sí está conectado con los dos. Sin servidores ni cuentas. ===== */
const vOK = pk => V.peers[pk]?.pc.connectionState === 'connected';
function vAudioChain(R, pk, st) {
  try {
    const ac = vAC(); R.src = ac.createMediaStreamSource(st); R.gain = ac.createGain();
    R.lim = ac.createDynamicsCompressor(); R.lim.threshold.value = -3; R.lim.knee.value = 3; R.lim.ratio.value = 20; R.lim.attack.value = .002; R.lim.release.value = .15;
    R.src.connect(R.gain); R.gain.connect(R.lim); R.lim.connect(ac.destination); R.audio.muted = true;
  } catch (e) { R.gain = null; }
  R.stream = st; vApplyVol(pk); if (!R.gain) { R.audio.muted = vPeerGain(pk) === 0; R.audio.volume = Math.min(1, vPeerGain(pk)); }
  R.audio.play().catch(() => {}); vWatch(pk, st);
}
// Yo escucho a «of» a través de otro: cierro ese puente
function vRelayEnd(of, tell) {
  const R = V.rly[of]; if (!R) return;
  try { R.pc && R.pc.close(); } catch (e) {}
  try { R.audio && (R.audio.srcObject = null); R.src && R.src.disconnect(); R.gain && R.gain.disconnect(); R.lim && R.lim.disconnect(); } catch (e) {}
  const g = vGroup(); if (tell && g && R.via) vSignal(g, R.via, { k: 'rstop', of, sess: R.sess }).catch(() => {});
  if (!vOK(of)) vUnwatch(of);
  V.tried[of] = V.tried[of] || {}; if (R.via && !R.ok) V.tried[of][R.via] = Date.now();
  delete V.rly[of];
}
// Yo hago de puente para «to»: cierro ese reenvío
function vRoutEnd(id) { const o = V.rout[id]; if (!o) return; try { o.pc.close(); } catch (e) {} delete V.rout[id]; }
function vRelayTick(g, want) {
  const now = Date.now();
  V.tried = V.tried || {};
  // Puentes que recibo
  for (const of of Object.keys(V.rly)) {
    const R = V.rly[of], st = R.pc?.connectionState;
    if (!want[of] || vOK(of)) vRelayEnd(of, true);
    else if (!vOK(R.via) || st === 'failed' || st === 'closed' || (!R.ok && now - R.at > 15000)) vRelayEnd(of, true);
  }
  for (const of of Object.keys(want)) {
    if (V.rly[of] || vOK(of) || now - (V.first[of] || now) < 10000) continue;
    const tried = V.tried[of] || {};
    const via = Object.keys(V.peers).filter(c => c !== of && want[c] && vOK(c) && !(now - (tried[c] || 0) < 60000)).sort()[0];
    if (!via) continue;
    const sess = rid(10);
    V.rly[of] = { via, sess, at: now, ok: false, audio: null, pc: null };
    vSignal(g, via, { k: 'rq', of, sess }).catch(() => {});
  }
  // Reenvíos que hago yo
  for (const [id, o] of Object.entries(V.rout)) {
    const st = o.pc.connectionState;
    if (!want[o.to] || !want[o.of] || !vOK(o.to) || !vOK(o.of) || st === 'failed' || st === 'closed' || (st !== 'connected' && now - o.at > 20000)) vRoutEnd(id);
  }
}
async function vRelaySignal(g, pk, d) {
  const of = String(d.of || ''), sess = String(d.sess || '');
  if (!/^[0-9a-f]{64}$/.test(of) || !sess) return;
  if (d.k === 'rq') {
    // Alguien de la llamada no puede conectar con «of» y me pide que le pase su voz
    const P = V.peers[of];
    if (of === S.pk || !vOK(pk) || !vOK(of) || !P.track || Object.keys(V.rout).length >= 6) return vSignal(g, pk, { k: 'rno', of, sess });
    const id = pk + '|' + of; vRoutEnd(id);
    const pc = new RTCPeerConnection(iceCfg()), o = { pc, to: pk, of, sess, at: Date.now() };
    o.sender = pc.addTrack(P.track, new MediaStream([P.track]));
    V.rout[id] = o;
    try {
      await pc.setLocalDescription(await pc.createOffer()); await iceDone(pc);
      if (V.rout[id] !== o) return;
      await vSignal(g, pk, { k: 'roffer', of, sess, sdp: pc.localDescription.sdp });
    } catch (e) { vRoutEnd(id); }
  } else if (d.k === 'ranswer') {
    const o = V.rout[pk + '|' + of];
    if (!o || o.sess !== sess || o.pc.signalingState !== 'have-local-offer' || typeof d.sdp !== 'string' || d.sdp.length > 60000) return;
    try { await o.pc.setRemoteDescription({ type: 'answer', sdp: d.sdp }); } catch (e) { vRoutEnd(pk + '|' + of); }
  } else if (d.k === 'rstop') {
    const o = V.rout[pk + '|' + of]; if (o && o.sess === sess) vRoutEnd(pk + '|' + of);
  } else if (d.k === 'rno') {
    const R = V.rly[of]; if (R && R.via === pk && R.sess === sess) vRelayEnd(of, false);
  } else if (d.k === 'roffer') {
    const R = V.rly[of];
    if (!R || R.via !== pk || R.sess !== sess || R.pc || typeof d.sdp !== 'string' || d.sdp.length > 60000) return;
    const pc = new RTCPeerConnection(iceCfg()); R.pc = pc; R.audio = new Audio(); R.audio.autoplay = true;
    pc.ontrack = e => { if (V.rly[of] !== R) return; const st = e.streams[0] || new MediaStream([e.track]); R.audio.srcObject = st; vAudioChain(R, of, st); };
    pc.onconnectionstatechange = () => { if (pc.connectionState === 'connected') R.ok = true; vLive(); };
    try {
      await pc.setRemoteDescription({ type: 'offer', sdp: d.sdp });
      await pc.setLocalDescription(await pc.createAnswer()); await iceDone(pc);
      if (V.rly[of] !== R) return;
      await vSignal(g, pk, { k: 'ranswer', of, sess, sdp: pc.localDescription.sdp });
    } catch (e) { vRelayEnd(of, true); }
  }
}

// Mantiene una conexión con cada persona que está en el mismo canal de voz
function vReconcile() {
  const g = vGroup();
  if (!g || !V.stream) { for (const pk in V.peers) vDrop(pk); for (const of in V.rly) vRelayEnd(of, false); for (const id in V.rout) vRoutEnd(id); return; }
  const want = {};
  for (const [pk, p] of livePeers(g)) if (p.voice === S.inVoice.cid && p.vs && !banned(g, pk)) want[pk] = p.vs;
  const now = Date.now();
  // Sonido cuando un amigo entra o sale de tu sala (no al entrar tú, que ya suena el tuyo)
  const ids = Object.keys(want);
  if (V.inCh && now - V.inChAt > 2500) { if (ids.some(k => !V.inCh.includes(k))) sfx('peerIn'); else if (V.inCh.some(k => !want[k])) sfx('peerOut'); }
  if (!V.inCh) V.inChAt = now;
  V.inCh = ids;
  for (const pk of Object.keys(V.peers)) {
    const P = V.peers[pk];
    if (want[pk] ? (P.rvs && P.rvs !== want[pk]) : now - P.created > 10000) vDrop(pk);
  }
  for (const [pk, rvs] of Object.entries(want)) {
    const P = V.peers[pk], st = P?.pc.connectionState;
    if (S.pk < pk) {
      if (!P || st === 'failed' || st === 'closed' || (!P.ok && now - P.created > 15000) || (st === 'disconnected' && now - (P.discAt || (P.discAt = now)) > 8000)) vOffer(g, pk, rvs);
      else if (st !== 'disconnected') P.discAt = 0;
    } else if (P && ((st === 'failed' || st === 'closed') || (!P.ok && now - P.created > 25000))) vDrop(pk);
  }
  for (const pk of Object.keys(want)) if (!vOK(pk) && !V.first[pk]) V.first[pk] = now;
  for (const pk of Object.keys(V.first)) if (!want[pk] || vOK(pk)) delete V.first[pk];
  vRelayTick(g, want);
  for (const [of, R] of Object.entries(V.rly)) if (R.stream && !V.an[of]) vWatch(of, R.stream);
}
// Si el motor de audio se para en plena llamada (otro programa, cambio de cascos, una llamada en el móvil…), se vuelve a poner en marcha
function vWake() { if (S.inVoice && V.ac && V.ac.state !== 'running' && V.ac.state !== 'closed') V.ac.resume().catch(() => {}); }
setInterval(() => { if (S.inVoice) { vWake(); vReconcile(); if (Date.now() > TURN.exp) vTurnLoad(); } }, 3000);

async function joinVoice(cid) {
  const g = G(), c = g?.chans[cid || S.vcid]; if (!c || V.joining) return;
  if (S.inVoice) leaveVoice(true);
  if (!navigator.mediaDevices?.getUserMedia || !window.RTCPeerConnection) return toast('Este equipo no puede hacer llamadas.');
  V.joining = true; vSig = ''; renderVoice(); const turnP = vTurnLoad();
  try { V.raw = await vGetMic(); V.stream = await vProcess(V.raw); }
  catch (e) { V.joining = false; vSig = ''; renderAll(); modal(`<h2>No se oye tu micrófono</h2><p>${esc(vMicError(e))}</p><div class="row"><button class="btn" id="mNo">Vale</button></div>`); $('#mNo').onclick = closeModal; return; }
  V.joining = false;
  await Promise.race([turnP, new Promise(r => setTimeout(r, 2500))]);
  await vDevices();
  vAC(); vWatch('me', V.stream);
  V.vs = rid(10); V.muted = false; V.deaf = false; vApplyMute();
  S.inVoice = { sid: g.gid, cid: c.id };
  NV.setInCall && NV.setInCall(true); saveRejoin();
  sfx('join'); NV.haptic && NV.haptic('medium');
  await pushPresence();
  V.bye = await sign(K_EPH, [['n', g.gid]], await seal(g.key, { t: 'pres', cid: null, voice: null }));
  vReconcile(); renderAll();
}
function leaveVoice(silent) {
  for (const pk in V.peers) vDrop(pk);
  for (const of in V.rly) vRelayEnd(of, false); for (const id in V.rout) vRoutEnd(id); V.first = {}; V.tried = {}; V.inCh = null; V.deaf0 = false;
  vUnwatch('me');
  if (V.stream) V.stream.getTracks().forEach(t => t.stop());
  if (V.raw) V.raw.getTracks().forEach(t => t.stop());
  vNSStop(); V.raw = null;
  const g = vGroup();
  V.stream = null; V.vs = null; S.inVoice = null; V.bye = null; saveRejoin();
  NV.setInCall && NV.setInCall(false);
  if (g) pushPresence(false, g);
  if (!silent) { sfx('leave'); NV.haptic && NV.haptic('medium'); vSig = ''; renderAll(); }
}
function vApplyMute() {
  const on = !V.muted && !V.deaf;
  if (NV.voiceState) NV.voiceState({ muted: V.muted, deaf: V.deaf });
  saveRejoin();
  for (const st of [V.stream, V.raw]) if (st) st.getAudioTracks().forEach(t => { t.enabled = on; });
  for (const pk of Object.keys(V.peers)) vApplyVol(pk);
}
function toggleMute() {
  if (!S.inVoice) return; NV.haptic && NV.haptic('light');
  if (V.deaf) { V.deaf = false; V.muted = false; } else V.muted = !V.muted;
  const wasDeaf = V.deaf0; V.deaf0 = V.deaf; vApplyMute(); sfx(wasDeaf && !V.deaf ? 'undeaf' : V.muted ? 'mute' : 'unmute'); pushPresence(S.typing); vSig = ''; renderAll();
}
function toggleDeaf() {
  if (!S.inVoice) return; NV.haptic && NV.haptic('light');
  V.deaf = !V.deaf; V.deaf0 = V.deaf; vApplyMute(); sfx(V.deaf ? 'deaf' : 'undeaf'); pushPresence(S.typing); vSig = ''; renderAll();
}
if (NV.onToggleMute) NV.onToggleMute(toggleMute);
if (NV.onToggleDeaf) NV.onToggleDeaf(toggleDeaf);
if (NV.setTyping) { const isTxt = el => !!(el && el.closest && el.closest('input:not([type=range]):not([type=checkbox]),textarea,[contenteditable]')); addEventListener('focusin', e => NV.setTyping(isTxt(e.target))); addEventListener('focusout', () => setTimeout(() => NV.setTyping(isTxt(document.activeElement)), 0)); }
if (NV.lastCrash) setTimeout(() => NV.lastCrash().then(c => { if (c) toast('Velone se cerró de golpe la última vez. Ya está apuntado para arreglarlo; si vuelve a pasar, dime qué estabas haciendo.'); }).catch(() => {}), 4000);
if (NV.onLeaveCall) NV.onLeaveCall(() => { if (S.inVoice) leaveVoice(); });
// Windows: al cerrar la ventana, Velone sigue en segundo plano (se puede desactivar en tu perfil)
const bgOn = () => ls.get('nido.bg') !== '0';
if (NV.keepInBackground) NV.keepInBackground(bgOn());

/* ===== Atajos de teclado para silenciar y ensordecer (personalizables) ===== */
const KEYS_DEF = { mute: 'CommandOrControl+Shift+M', deaf: 'CommandOrControl+Shift+D' };
let KEYS = (() => { try { const k = JSON.parse(ls.get('nido.keys') || 'null'); if (k && typeof k === 'object') return { mute: typeof k.mute === 'string' ? k.mute : KEYS_DEF.mute, deaf: typeof k.deaf === 'string' ? k.deaf : KEYS_DEF.deaf }; } catch (e) {} return { ...KEYS_DEF }; })();
const keyText = a => a ? a.split('+').map(x => ({ CommandOrControl: 'Ctrl', Shift: 'Mayús', Alt: 'Alt', Space: 'Espacio', Up: '↑', Down: '↓', Left: '←', Right: '→', Delete: 'Supr', Insert: 'Insert', Home: 'Inicio', End: 'Fin', PageUp: 'RePág', PageDown: 'AvPág', Pause: 'Pausa', Scrolllock: 'Bloq Despl', Numlock: 'Bloq Num', PrintScreen: 'Impr Pant',
  numadd: 'Num +', numsub: 'Num −', nummult: 'Num ×', numdiv: 'Num ÷', numdec: 'Num ,', VolumeMute: 'Tecla de silencio', VolumeUp: 'Subir volumen', VolumeDown: 'Bajar volumen', MediaPlayPause: 'Play/Pausa', MediaNextTrack: 'Siguiente', MediaPreviousTrack: 'Anterior', MediaStop: 'Stop' }[x] || x.replace(/^num(\d)$/, 'Num $1'))).join(' + ') : 'Sin atajo';
const FREE_KEYS = /^(F\d{1,2}|num\w+|Insert|Delete|Home|End|PageUp|PageDown|Pause|Scrolllock|Numlock|PrintScreen|Volume\w+|Media\w+)$/;
const TYPING_KEY = a => a.split('+').length === 1 && !FREE_KEYS.test(a);   // letra, número, espacio o flecha sola
function accelOf(e) {
  const c = e.code || ''; let k = '';
  if (/^Key[A-Z]$/.test(c)) k = c.slice(3); else if (/^Digit\d$/.test(c)) k = c.slice(5); else if (/^F\d{1,2}$/.test(c)) k = c;
  else if (/^Numpad\d$/.test(c)) k = 'num' + c.slice(6);
  else k = { Space: 'Space', ArrowUp: 'Up', ArrowDown: 'Down', ArrowLeft: 'Left', ArrowRight: 'Right', Insert: 'Insert', Delete: 'Delete', Home: 'Home', End: 'End', PageUp: 'PageUp', PageDown: 'PageDown', Pause: 'Pause', ScrollLock: 'Scrolllock', NumLock: 'Numlock', PrintScreen: 'PrintScreen',
    NumpadAdd: 'numadd', NumpadSubtract: 'numsub', NumpadMultiply: 'nummult', NumpadDivide: 'numdiv', NumpadDecimal: 'numdec',
    AudioVolumeMute: 'VolumeMute', AudioVolumeUp: 'VolumeUp', AudioVolumeDown: 'VolumeDown', VolumeMute: 'VolumeMute', VolumeUp: 'VolumeUp', VolumeDown: 'VolumeDown',
    MediaPlayPause: 'MediaPlayPause', MediaTrackNext: 'MediaNextTrack', MediaTrackPrevious: 'MediaPreviousTrack', MediaStop: 'MediaStop' }[c] || '';
  if (!k) return '';
  return [e.ctrlKey || e.metaKey ? 'CommandOrControl' : '', e.altKey ? 'Alt' : '', e.shiftKey ? 'Shift' : '', k].filter(Boolean).join('+');
}
let KEYPASS = false; if (NV.keysPassThrough) NV.keysPassThrough().then(v => { KEYPASS = !!v; }).catch(() => {});
async function applyKeys(k) {
  if (!NV.setKeys) return { mute: true, deaf: true };
  try { return await NV.setKeys(k); } catch (e) { return { mute: false, deaf: false }; }
}
if (NV.setKeys) applyKeys(KEYS);
// En la versión web los atajos funcionan con Velone abierto delante (el navegador no deja otros)
document.addEventListener('keydown', e => {
  if (NV.setKeys || !S.inVoice || e.repeat || keyCap) return;
  if (e.target.closest && e.target.closest('input,textarea,select,[contenteditable]')) return;
  const a = accelOf(e); if (!a) return;
  if (a === KEYS.mute) { e.preventDefault(); toggleMute(); } else if (a === KEYS.deaf) { e.preventDefault(); toggleDeaf(); }
});
let keyCap = null;
function keyModal(which) {
  const name = which === 'mute' ? 'silenciar tu micro' : 'ensordecer (no oír ni hablar)';
  modal(`<h2>Atajo para ${name}</h2><p>Pulsa ahora la tecla o la combinación que quieras.</p>
 <div class="keycap" id="kcShow">${esc(keyText(KEYS[which]))}</div>
 <p class="note">Vale cualquier tecla: una letra, un número, F1–F24, las del teclado numérico, las de música o volumen… o una combinación con Ctrl, Alt o Mayús. ${NV.setKeys ? 'Funciona aunque estés dentro del juego o con la ventana de Velone cerrada.' : 'En la versión web funciona con Velone abierto delante.'}</p>
 <div class="err" id="mErr"></div><p class="note warnk" id="kcWarn"></p>
 <div class="row"><button class="ghost" id="kcNone">Quitar atajo</button><button class="ghost" id="kcDef">Volver al de siempre</button></div>
 <div class="row"><button class="btn" id="mNo">Listo</button></div>`);
  modal.closable = false;
  const save = async a => {
    const other = which === 'mute' ? 'deaf' : 'mute';
    if (a && a === KEYS[other]) { $('#mErr').textContent = 'Ese atajo ya lo usas para ' + (other === 'mute' ? 'silenciar.' : 'ensordecer.'); return; }
    const next = { ...KEYS, [which]: a }, r = await applyKeys(next);
    if (a && r && r[which] === false) { $('#mErr').textContent = 'Ese atajo ya lo está usando otro programa. Prueba con otro.'; await applyKeys(KEYS); return; }
    KEYS = next; ls.set('nido.keys', JSON.stringify(KEYS)); $('#mErr').textContent = ''; $('#kcShow').textContent = keyText(a); $('#kcShow').classList.add('ok'); vSig = ''; renderAll();
    $('#kcWarn').textContent = a && TYPING_KEY(a) ? (NV.setKeys ? (KEYPASS ? `La tecla ${keyText(a)} sigue escribiendo normal en el juego y en otros programas, y además te silencia. En el chat de Velone solo escribe.` : `Ojo: mientras estés en una llamada, la tecla ${keyText(a)} solo servirá para esto y no escribirá en otros programas.`) : `Mientras escribes en el chat, la tecla ${keyText(a)} escribe normal; fuera del chat, silencia.`) : '';
  };
  keyCap = e => {
    if (e.key === 'Escape') return; // Esc cierra
    if (['Control', 'Shift', 'Alt', 'Meta', 'Tab', 'Enter', 'AltGraph', 'CapsLock'].includes(e.key)) return;
    e.preventDefault(); e.stopPropagation();
    const a = accelOf(e);
    if (!a) { $('#mErr').textContent = 'Esa tecla no se puede usar (Windows no deja vigilar las de símbolos como ñ, º o ´). Prueba con otra.'; return; }
    save(a);
  };
  document.addEventListener('keydown', keyCap, true);
  const done = () => { document.removeEventListener('keydown', keyCap, true); keyCap = null; closeModal(); };
  $('#mNo').onclick = done;
  $('#kcNone').onclick = () => save('');
  $('#kcDef').onclick = () => save(KEYS_DEF[which]);
}
window.addEventListener('beforeunload', () => { if (V.bye) Pool.publish(V.bye); });
async function vSetMic(id) {
  V.mic = id; ls.set('nido.mic', id);
  await vReopenMic();
}
async function vReopenMic() {
  if (!V.stream) return;
  try {
    const oldRaw = V.raw, oldOut = V.stream;
    const raw = await vGetMic(), out = await vProcess(raw), nt = out.getAudioTracks()[0];
    for (const P of Object.values(V.peers)) for (const s of P.pc.getSenders()) if (s.track && s.track.kind === 'audio') await s.replaceTrack(nt);
    for (const st of [oldOut, oldRaw]) if (st && st !== raw) st.getTracks().forEach(t => t.stop());
    V.raw = raw; V.stream = out; vApplyMute(); vWatch('me', out);
  } catch (e) { toast(vMicError(e)); }
}
addEventListener('pointerup', () => { if (V.drag) setTimeout(() => { V.drag = false; }, 60); });
if (/[?&]debug\b/.test(location.search)) window.__pandi = { V, S };   // solo para pruebas
async function vSetNS(mode) {
  V.ns = mode; ls.set('nido.ns', mode);
  if (V.stream) { await vReopenMic(); toast(mode === 'max' ? 'Quitar ruido: máximo (IA)' : mode === 'normal' ? 'Quitar ruido: normal' : 'Quitar ruido: desactivado'); }
}
function vSetOut(id) {
  V.out = id; ls.set('nido.out', id);
  if (V.ac && V.ac.setSinkId) V.ac.setSinkId(id || '').catch(() => {});
  for (const P of Object.values(V.peers)) if (!P.gain && P.audio.setSinkId) P.audio.setSinkId(id).catch(() => {});
}
// Pitidos cortos al entrar/salir/silenciar
/* Sonidos de Velone: un «brillo» de dos o tres notas (mi–si–mi) con un pequeño eco. Hechos aquí mismo, sin archivos. */
const sfxOn = () => ls.get('nido.sfx') !== '0';
const SFX = {
  join:     [[659, 0], [988, .07], [1319, .14, 1.2]],        // tú entras: sube y brilla
  leave:    [[1319, 0], [988, .07], [659, .14, 1.2]],        // tú sales: baja
  peerIn:   [[988, 0, .7], [1319, .08, .9]],                 // entra un amigo
  peerOut:  [[1319, 0, .7], [988, .08, .9]],                 // sale un amigo
  mute:     [[784, 0, .8, 'p'], [587, .055, .9, 'p']],       // te silencias: «toc» que baja
  unmute:   [[587, 0, .8, 'p'], [784, .055, .9, 'p']],       // vuelves a hablar
  deaf:     [[587, 0, .8, 'p'], [440, .06, .8, 'p'], [294, .12, .9, 'p']],
  undeaf:   [[294, 0, .8, 'p'], [440, .06, .8, 'p'], [587, .12, .9, 'p']]
};
let sfxBus = null;
function sfx(name) {
  if (!sfxOn() || !SFX[name]) return;
  try {
    const ac = vAC(), t0 = ac.currentTime + .01;
    if (!sfxBus || sfxBus.ac !== ac) {
      const out = ac.createGain(), lp = ac.createBiquadFilter(), dl = ac.createDelay(1), fb = ac.createGain(), wet = ac.createGain();
      out.gain.value = 1.5; lp.type = 'lowpass'; lp.frequency.value = 5200; dl.delayTime.value = .11; fb.gain.value = .22; wet.gain.value = .28;
      out.connect(lp); lp.connect(ac.destination); lp.connect(dl); dl.connect(fb); fb.connect(dl); dl.connect(wet); wet.connect(ac.destination);
      sfxBus = { ac, out };
    }
    for (const [f, at, v = 1, kind] of SFX[name]) {
      const t = t0 + at, pluck = kind === 'p', dur = pluck ? .09 : .2;
      const g = ac.createGain(), a = ac.createOscillator(), b = ac.createOscillator(), bg = ac.createGain();
      a.type = pluck ? 'triangle' : 'sine'; a.frequency.value = f;
      b.type = 'sine'; b.frequency.value = f * 2.005; bg.gain.value = pluck ? .12 : .25;   // un armónico suave da el «brillo»
      g.gain.setValueAtTime(.0001, t); g.gain.exponentialRampToValueAtTime(.16 * v, t + .008); g.gain.exponentialRampToValueAtTime(.0001, t + dur);
      a.connect(g); b.connect(bg); bg.connect(g); g.connect(sfxBus.out);
      a.start(t); b.start(t); a.stop(t + dur + .02); b.stop(t + dur + .02);
    }
  } catch (e) {}
}
// Quién está hablando (se actualiza 8 veces por segundo sin repintar todo)
setInterval(() => {
  if (!S.inVoice || document.hidden) return;
  for (const [k, a] of Object.entries(V.an)) {
    a.an.getFloatTimeDomainData(a.buf); let s = 0; for (const x of a.buf) s += x * x; const rms = Math.sqrt(s / a.buf.length);
    if (k === 'me') V.lvl = (V.muted || V.deaf) ? 0 : Math.min(1, rms * 7);
    const on = rms > 0.02 && !(k === 'me' && (V.muted || V.deaf));
    a.hold = on ? 4 : Math.max(0, a.hold - 1); V.talk[k] = a.hold > 0;
  }
  vLive();
}, 120);
const setTxt = (el, t) => { if (el && el.textContent !== t) el.textContent = t; };
function vLive() {
  if (document.hidden) return;
  document.querySelectorAll('[data-vpk]').forEach(el => {
    const pk = el.dataset.vpk, key = pk === S.pk ? 'me' : pk, on = !!V.talk[key];
    if (el.classList.contains('talk') !== on) el.classList.toggle('talk', on);
    const P = V.peers[pk], st = el.querySelector('.vst');
    setTxt(st, pk === S.pk || !S.inVoice ? '' : V.rly[pk]?.ok && !vOK(pk) ? 'por puente' : !P ? 'esperando…' : P.pc.connectionState === 'connected' ? '' : P.pc.connectionState === 'failed' ? 'sin conexión, reintentando…' : 'conectando…');
  });
  const m = $('#vMeter'); if (m) { const w = Math.round(V.lvl * 20) * 5 + '%'; if (m.style.width !== w) m.style.width = w; }
  setTxt($('#vHear'), V.deaf ? 'Ensordecido: ni oyes ni te oyen' : V.muted ? 'Estás silenciado' : V.lvl > .08 ? 'Se te oye' : 'Habla para probar el micro');
}

function voiceIn() {
  const g = G(), r = {};
  for (const [pk, p] of livePeers(g)) if (p.voice && !banned(g, pk)) (r[p.voice] = r[p.voice] || []).push(pk);
  if (S.inVoice && S.inVoice.sid === S.sid) (r[S.inVoice.cid] = r[S.inVoice.cid] || []).push(S.pk);
  return r;
}
function openVoice(cid) { S.view = 'voice'; S.vcid = cid; document.body.classList.remove('menu'); vSig = ''; renderAll(); }
let vSig = '';
function renderVoice() {
  const box = $('#dj'), g = G(), c = g?.chans[S.vcid];
  if (!c) { vSig = ''; box.innerHTML = `<div class="hello empty"><span class="bigico">${SPK.replace(/16/g, '34')}</span><h2>${voiceChans(g).length ? 'Elige una sala de voz' : 'Aún no hay salas de voz'}</h2><p>Las salas de voz sirven para hablar mientras jugáis, sin salir de Velone.</p>${voiceChans(g).length ? '' : '<button class="btn" id="addChan" data-k="voice">Crear la primera sala</button>'}</div>`; return; }
  const ppl = voiceIn()[c.id] || [], mine = S.inVoice?.cid === c.id && S.inVoice?.sid === S.sid;
  const peerInfo = pk => pk === S.pk ? { mu: V.muted, df: V.deaf } : (g.peers[pk] || {});
  const sig = JSON.stringify([c.id, c.name, ppl, mine, V.joining, V.muted, V.deaf, ppl.map(pk => [nameOf(pk), S.profiles[pk]?.avatar?.length, peerInfo(pk).mu, peerInfo(pk).df]), V.devs.in.length, V.devs.out.length, V.mic, V.out, V.ns, ppl.map(pk => [uvol(pk), umuted(pk), uboost(pk)]), S.vol, KEYS, g.dj?.vc, g.dj?.cur?.uid, g.dj?.paused, (g.dj?.queue || []).length, S.djVer, !!YTX.f]);
  if (sig === vSig && box.querySelector('.vstage')) { vLive(); return; }
  if (V.drag && box.querySelector('.vstage')) { vLive(); return; }   // no repintar mientras mueves una barra de volumen
  vSig = sig;
  const tile = pk => { const p = peerInfo(pk); return `<div class="vt" data-vpk="${esc(pk)}">${av(pk)}<b>${esc(nameOf(pk))}${pk === S.pk ? ' (tú)' : ''}</b>${p.df ? `<i title="Ensordecido">${HEADOFF}</i>` : p.mu ? `<i title="Silenciado">${MICOFF}</i>` : ''}<small class="vst"></small>
   ${mine && pk !== S.pk ? `<div class="vvol ${umuted(pk) ? 'muted' : ''}"><button class="vmu" data-um="${esc(pk)}" title="${umuted(pk) ? 'Volver a oír' : 'Silenciar'} a ${esc(nameOf(pk))} solo para ti" aria-label="${umuted(pk) ? 'Volver a oír' : 'Silenciar'} a ${esc(nameOf(pk))}">${umuted(pk) ? HEADOFF : SPK}</button><input type="range" min="0" max="100" step="5" value="${Math.round(uvol(pk) * 100)}" data-uv="${esc(pk)}" style="--p:${Math.round(uvol(pk) * 100)}%" aria-label="Volumen de ${esc(nameOf(pk))}"><button class="vboost ${uboost(pk) ? 'on' : ''}" data-ub="${esc(pk)}" title="Amplificar a ${esc(nameOf(pk))} si se oye bajo (×2, ×3, ×4)" aria-pressed="${uboost(pk)}">${uboost(pk) ? '×' + ubx(pk) : '×2'}</button><output data-uvl="${esc(pk)}" title="Doble clic: volver al 100 %">${Math.round(uvol(pk) * 100 * ubx(pk))} %</output></div>` : ''}</div>`; };
  const opt = (list, cur, def) => `<option value="">${def}</option>` + list.filter(d => d.deviceId && d.deviceId !== 'default').map(d => `<option value="${esc(d.deviceId)}" ${d.deviceId === cur ? 'selected' : ''}>${esc(d.label || 'Dispositivo')}</option>`).join('');
  box.innerHTML = `<div class="vstage">
  <div class="vcard"><div class="vhead"><span class="vico">${SPK.replace(/16/g, '34')}</span><div><h2>${esc(c.name)}</h2>
   <p>${ppl.length ? (ppl.length === 1 ? '1 persona en la llamada' : ppl.length + ' personas en la llamada') : 'Nadie en la llamada todavía'}</p></div></div>
   <div class="vgrid">${ppl.map(tile).join('') || '<p class="vempty">Entra tú primero y avisa a tus amigos.</p>'}</div>
   ${djVoiceCard(g, c.id) || (mine ? '<p class="note djtip">🎵 Pon música para todos: escribe <code>/play</code> y el nombre de una canción (o un enlace de YouTube) en el chat.</p>' : '')}
   <div class="vbtns">${mine ? `<button class="vround ${V.muted || V.deaf ? 'off' : ''}" id="vMute" title="Silenciar (${esc(keyText(KEYS.mute))})">${V.muted || V.deaf ? MICOFF : MIC}<span>${V.muted || V.deaf ? 'Activar micro' : 'Silenciar'}</span></button>
     <button class="vround ${V.deaf ? 'off' : ''}" id="vDeaf" title="Ensordecer (${esc(keyText(KEYS.deaf))})">${V.deaf ? HEADOFF : HEAD}<span>${V.deaf ? 'Oír' : 'Ensordecer'}</span></button>
     <button class="vround hang" id="vLeave" title="Salir de la llamada">${HANG}<span>Salir</span></button>`
     : `<button class="btn vjoin" id="vJoin" ${V.joining ? 'disabled' : ''}>${V.joining ? 'Abriendo micrófono…' : 'Entrar en la llamada'}</button>`}</div>
  </div>
  <div class="box vset"><h3>Tu audio</h3>
   ${mine ? `<div class="vmeter"><i id="vMeter"></i></div><p class="vhear" id="vHear"></p>` : ''}
   <label class="fl">Micrófono<select id="vMic">${opt(V.devs.in, V.mic, (NV.web || NV.native) ? 'El predeterminado' : 'El de Windows (predeterminado)')}</select></label>
   <label class="fl">Quitar ruido de fondo<select id="vNS">
     <option value="max" ${V.ns === 'max' ? 'selected' : ''}>Máximo (IA): quita teclado, ventilador, calle…</option>
     <option value="normal" ${V.ns === 'normal' ? 'selected' : ''}>Normal</option>
     <option value="off" ${V.ns === 'off' ? 'selected' : ''}>Desactivado (para música o instrumentos)</option></select></label>
   <label class="fl">Altavoces o cascos<select id="vOut">${opt(V.devs.out, V.out, (NV.web || NV.native) ? 'Los predeterminados' : 'Los de Windows (predeterminado)')}</select></label>
   <div class="fl">Atajos de teclado${NV.setKeys ? ' <small class="note">(funcionan aunque estés dentro del juego)</small>' : ''}
    <div class="krow"><span>${MIC} Silenciar</span><button class="keybtn" id="kMute">${esc(keyText(KEYS.mute))}</button></div>
    <div class="krow"><span>${HEAD} Ensordecer</span><button class="keybtn" id="kDeaf">${esc(keyText(KEYS.deaf))}</button></div></div>
   <label class="chk"><input type="checkbox" id="vSfx" ${sfxOn() ? 'checked' : ''}> Sonidos de la llamada (entrar, salir, silenciar…)</label>
   <p class="note">Usa cascos para que no haya eco.</p>
   <p class="note">La voz va directa entre vosotros y cifrada; no pasa por ninguna web.</p></div>
 </div>`;
  if (!V.devs.in.length) vDevices().then(() => { if (V.devs.in.length) { vSig = ''; if (S.view === 'voice') renderVoice(); } });
  $('#vMic').onchange = e => vSetMic(e.target.value);
  $('#vOut').onchange = e => vSetOut(e.target.value);
  const setUv = (pk, pct) => {
    if (+ls.get('nido.uv.' + pk) > 1.05) ls.set('nido.ub.' + pk, '1');
    ls.set('nido.uv.' + pk, String(pct / 100));
    const o = box.querySelector(`[data-uvl="${CSS.escape(pk)}"]`), r = box.querySelector(`[data-uv="${CSS.escape(pk)}"]`);
    if (o) o.textContent = pct * ubx(pk) + ' %'; if (r) r.style.setProperty('--p', pct + '%');
    vApplyVol(pk);
  };
  box.querySelectorAll('[data-ub]').forEach(b => b.onclick = () => { const pk = b.dataset.ub, n = ubx(pk) % 4 + 1; if (+ls.get('nido.uv.' + pk) > 1) ls.set('nido.uv.' + pk, '1'); ls.set('nido.ub.' + pk, String(n)); vApplyVol(pk); vSig = ''; renderVoice(); toast(n > 1 ? `${nameOf(pk)} se oirá ${['', '', 'al doble', 'al triple', 'cuatro veces más'][n]} de alto` : `${nameOf(pk)} vuelve a su volumen normal`); });
  box.querySelectorAll('[data-uv]').forEach(r => {
    r.oninput = () => setUv(r.dataset.uv, Math.round(+r.value));
    r.onpointerdown = () => { V.drag = true; };
    r.onchange = () => { V.drag = false; };
  });
  box.querySelectorAll('[data-uvl]').forEach(o => o.ondblclick = () => { const pk = o.dataset.uvl, r = box.querySelector(`[data-uv="${CSS.escape(pk)}"]`); if (r) r.value = 100; setUv(pk, 100); });
  box.querySelectorAll('[data-um]').forEach(b => b.onclick = () => { const pk = b.dataset.um; ls.set('nido.um.' + pk, umuted(pk) ? '0' : '1'); vApplyVol(pk); vSig = ''; renderVoice(); });
  $('#vNS').onchange = e => vSetNS(e.target.value);
  if ($('#vSfx')) $('#vSfx').onchange = e => { ls.set('nido.sfx', e.target.checked ? '1' : '0'); if (e.target.checked) sfx('peerIn'); };
  const dv = $('#djVol');
  if (dv) { dv.onpointerdown = () => { V.drag = true; }; dv.onchange = () => { V.drag = false; };
    dv.oninput = () => { const n = Math.round(+dv.value); S.vol = n / 100; ls.set('nido.vol', S.vol); dv.style.setProperty('--p', n + '%'); $('#djVolL').textContent = n + ' %'; ytVolume(); }; }
  vLive();
}
// Barra pequeña en la columna izquierda mientras estás en una llamada
function renderVDock() {
  const d = $('#vdock'), g = vGroup(), c = g?.chans[S.inVoice?.cid];
  if (!c || (S.view === 'voice' && S.vcid === c.id && S.sid === g.gid)) { d.hidden = true; d.innerHTML = ''; return; }
  d.hidden = false;
  const live = Object.values(V.peers).some(P => P.pc.connectionState === 'connected') || Object.values(V.rly).some(R => R.ok);
  d.innerHTML = `<span class="vdlive"></span><button class="vdinfo" data-v="${esc(c.id)}" data-vs="${esc(g.gid)}"><b>${live || !Object.keys(V.peers).length ? 'En llamada' : 'Conectando la llamada…'}</b><span>${esc(c.name)} · ${esc(g.name || '')} · ${(voiceIn()[c.id] || []).length || 1} en la sala</span></button>
   <button class="ico ${V.muted || V.deaf ? 'off' : ''}" id="vdMute" title="Silenciar (${esc(keyText(KEYS.mute))})" aria-label="Silenciar">${V.muted || V.deaf ? MICOFF : MIC}</button>
   <button class="ico ${V.deaf ? 'off' : ''}" id="vdDeaf" title="Ensordecer (${esc(keyText(KEYS.deaf))})" aria-label="Ensordecer">${V.deaf ? HEADOFF : HEAD}</button>
   <button class="ico hang" id="vdLeave" title="Salir de la llamada" aria-label="Salir de la llamada">${HANG}</button>`;
}

/* ================= Instalar Velone en cada dispositivo ================= */
const WEB_URL = 'https://poty12345.github.io/pandi-app/#instalar';
const LEGAL = location.protocol === 'https:' ? '' : 'https://poty12345.github.io/pandi-app/';
// La app de Windows pesa más de lo que GitHub deja por archivo: está en trozos y el navegador los une al descargar
const WIN_INFO = 'descargas/windows.json';
// Tienda: la app de Windows se compra aquí (pago único). Vacío = descarga gratis desde esta web.
const STORE = { url: '', price: '2,95 €', name: 'itch.io' };
const PLAT = (() => { const u = navigator.userAgent || '', ios = /iPhone|iPad|iPod/.test(u) || (/Macintosh/.test(u) && navigator.maxTouchPoints > 1);
  return NV.setKeys ? 'app' : NV.native ? 'iosapp' : ios ? 'ios' : /Android/.test(u) ? 'android' : /Windows/.test(u) ? 'windows' : 'other'; })();
const STANDALONE = (() => { try { return matchMedia('(display-mode: standalone)').matches || navigator.standalone === true; } catch (e) { return false; } })();
const IOS_SAFARI = PLAT === 'ios' && !/CriOS|FxiOS|EdgiOS|OPiOS|GSA\//.test(navigator.userAgent);
let installEv = null;
addEventListener('beforeinstallprompt', e => { e.preventDefault(); installEv = e; renderGetApp(); });
addEventListener('appinstalled', () => { installEv = null; toast('¡Velone instalada! Ya la tienes en tu pantalla de inicio.'); });
const SHARE_ICO = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-3px"><path d="M12 15V3M7 8l5-5 5 5"/><path d="M5 12v7a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-7"/></svg>';
const DEV = {
  windows: { ico: '<svg width="26" height="26" viewBox="0 0 24 24" fill="currentColor"><path d="M3 5.5 10 4.5v7H3zM11 4.3 21 3v8.5H11zM3 12.5h7v7l-7-1zM11 12.5h10V21l-10-1.4z"/></svg>', name: 'Windows' },
  ios: { ico: '<svg width="26" height="26" viewBox="0 0 24 24" fill="currentColor"><path d="M16.4 12.6c0-2.6 2.1-3.8 2.2-3.9-1.2-1.8-3.1-2-3.7-2-1.6-.2-3.1.9-3.9.9-.8 0-2-.9-3.3-.9-1.7 0-3.3 1-4.2 2.5-1.8 3.1-.5 7.7 1.3 10.2.9 1.2 1.9 2.6 3.2 2.6 1.3-.1 1.8-.8 3.3-.8 1.6 0 2 .8 3.4.8 1.4 0 2.3-1.3 3.1-2.5 1-1.4 1.4-2.8 1.4-2.9 0 0-2.8-1.1-2.8-4zM13.9 5c.7-.8 1.2-2 1-3.1-1 0-2.2.7-2.9 1.5-.6.7-1.2 1.9-1 3 1.1.1 2.2-.6 2.9-1.4z"/></svg>', name: 'iPhone y iPad' },
  android: { ico: '<svg width="26" height="26" viewBox="0 0 24 24" fill="currentColor"><path d="M6 9h12v8a2 2 0 0 1-2 2h-1v3h-2v-3h-2v3H9v-3H8a2 2 0 0 1-2-2zM4 9.5a1.5 1.5 0 0 1 3 0v5a1.5 1.5 0 0 1-3 0zM17 9.5a1.5 1.5 0 0 1 3 0v5a1.5 1.5 0 0 1-3 0zM7.5 8a4.5 4.5 0 0 1 9 0zM9.6 3.2l1 1.6M14.4 3.2l-1 1.6" /><circle cx="10" cy="6" r=".8" fill="#131722"/><circle cx="14" cy="6" r=".8" fill="#131722"/></svg>', name: 'Android' }
};
// Botones en la pantalla de inicio de sesión
function renderGetApp() {
  const box = $('#getApp'); if (!box) return;
  if (PLAT === 'app' || PLAT === 'iosapp') { box.innerHTML = ''; return; }
  const mine = PLAT === 'ios' || PLAT === 'android' ? PLAT : 'windows';
  const order = [mine, ...['windows', 'ios', 'android'].filter(k => k !== mine)];
  box.innerHTML = `<p class="gtitle">Instala Velone${STANDALONE ? ' en tus otros dispositivos' : ''}</p><div class="gbtns">${order.map(k => `<button type="button" class="gbtn ${k === mine && !STANDALONE ? 'main' : ''}" data-inst="${k}">${DEV[k].ico}<span>${DEV[k].name}</span></button>`).join('')}</div>`;
  box.querySelectorAll('[data-inst]').forEach(b => b.onclick = () => installModal(b.dataset.inst));
}
function installModal(focus) {
  const mine = focus || (PLAT === 'iosapp' ? 'ios' : PLAT === 'ios' || PLAT === 'android' ? PLAT : 'windows');
  const here = k => (k === 'ios' && (PLAT === 'ios' || PLAT === 'iosapp')) || (k === 'android' && PLAT === 'android');
  const body = {
    windows: `<p>La app completa: voz con atajos que funcionan dentro del juego y Velone IA en tu propio ordenador.</p>
      ${PLAT === 'app' ? `<p class="ok">Ya estás usando Velone para Windows.</p><p class="note">Para instalarla en otro ordenador, abre en él: <b>${esc(WEB_URL)}</b></p>`
        : PLAT === 'ios' || PLAT === 'iosapp' || PLAT === 'android' ? `<p class="note">Ábrelo desde el ordenador: <b>${esc(WEB_URL)}</b></p>`
        : STORE.url ? `<a class="btn ilink" href="${esc(STORE.url)}" target="_blank" rel="noopener">Comprar Velone para Windows · ${esc(STORE.price)}</a><p class="note">Pago único y seguro en ${esc(STORE.name)} (tarjeta o PayPal). Al pagar, la descarga empieza al momento y te llega también por email. Después Velone se actualiza sola, sin pagar más.</p>`
        : `<p class="updnew">Muy pronto a la venta por ${esc(STORE.price)} (pago único). Mientras tanto puedes usar Velone gratis aquí en la web y en el móvil.</p>`}
      ${STORE.url ? `<ol><li>Descomprime el zip (clic derecho → <b>Extraer todo</b>).</li><li>Abre <b>Velone.exe</b>.</li><li>Si Windows avisa, pulsa <b>Más información → Ejecutar de todas formas</b>. Sale porque Velone es nueva, no porque tenga nada malo.</li></ol>` : ''}`,
    ios: here('ios') && (STANDALONE || PLAT === 'iosapp') ? `<p class="ok">Ya tienes Velone instalada en este iPhone.</p>`
      : here('ios') && !IOS_SAFARI ? `<p>En iPhone solo se puede instalar desde <b>Safari</b>. Copia este enlace y ábrelo en Safari:</p><p class="ilinkt">${esc(WEB_URL)}</p><button class="ghost" id="cpUrl">Copiar enlace</button>`
      : `${here('ios') ? '' : `<p>Abre este enlace en <b>Safari</b> en el iPhone: <b>${esc(WEB_URL)}</b></p>`}
      <ol><li>Pulsa el botón <b>Compartir</b> ${SHARE_ICO} (abajo en el iPhone, arriba en el iPad).</li><li>Baja y pulsa <b>Añadir a pantalla de inicio</b>.</li><li>Pulsa <b>Añadir</b>. Te saldrá el icono de Velone en tu pantalla de inicio.</li></ol>`,
    android: here('android') && STANDALONE ? `<p class="ok">Ya tienes Velone instalada en este móvil.</p>`
      : here('android') && installEv ? `<p>Se instala como una app más, sin pasar por la Play Store.</p><button class="btn" id="doInstall">Instalar Velone</button>`
      : `${here('android') ? '' : `<p>Abre este enlace en <b>Chrome</b> en el móvil: <b>${esc(WEB_URL)}</b></p>`}
      <ol><li>Pulsa el menú <b>⋮</b> de Chrome (arriba a la derecha).</li><li>Pulsa <b>Instalar aplicación</b> o <b>Añadir a pantalla de inicio</b>.</li><li>Confirma con <b>Instalar</b>.</li></ol>`
  };
  const order = [mine, ...['windows', 'ios', 'android'].filter(k => k !== mine)];
  modal(`<h2>Instalar Velone</h2><p class="note">${STORE.url ? `En el móvil y en la web es gratis. La app de Windows cuesta ${esc(STORE.price)} (pago único).` : 'Gratis en todos tus dispositivos.'} Con tu mismo usuario y contraseña verás las mismas pandillas.</p>
   <div class="itabs">${order.map(k => `<button class="itab ${k === mine ? 'on' : ''}" data-it="${k}">${DEV[k].ico}<span>${DEV[k].name}</span></button>`).join('')}</div>
   <div class="ibody">${body[mine]}</div>
   <div class="row"><button class="ghost" id="cpWeb">Copiar enlace para tus amigos</button><button class="btn" id="mNo">Cerrar</button></div>`);
  modal.closable = true;
  document.querySelectorAll('[data-it]').forEach(b => b.onclick = () => installModal(b.dataset.it));
  $('#mNo').onclick = closeModal;
  const copy = async () => { try { await navigator.clipboard.writeText(WEB_URL); toast('Enlace copiado'); } catch (e) { toast(WEB_URL); } };
  $('#cpWeb').onclick = copy; const cu = $('#cpUrl'); if (cu) cu.onclick = copy;
  const di = $('#doInstall'); if (di) di.onclick = async () => { const e = installEv; if (!e) return; e.prompt(); try { const r = await e.userChoice; if (r.outcome === 'accepted') { installEv = null; closeModal(); } } catch (x) {} };
}
if (LEGAL) document.querySelectorAll('#termsWrap a').forEach(a => a.href = LEGAL + a.getAttribute('href'));
if (NV.onNotifyTap) NV.onNotifyTap(x => { if (x && S.G[x.gid]) { selectServer(x.gid); if (x.cid) selectChannel(x.cid); } });
if (!NV.setKeys) { const r = $('#aRemember'); if (r && r.parentNode) r.parentNode.lastChild.textContent = ' Recordarme en este dispositivo'; }
renderGetApp();
if (location.hash === '#instalar') setTimeout(() => installModal(), 300);

/* ================= Velone IA (en tu ordenador, sin cuentas ni límites) ================= */
const AI = { busy: null, phase: '', pct: 0, partial: '', host: false, wait: null, q: Promise.resolve(), done: new Set() };
// En Windows: si la IA ya está descargada, este ordenador puede responder a quien pregunte desde el móvil
// Prestar tu ordenador para responder a los demás: solo si lo activas (si no, cada uno usa su propia IA)
const aiShare = () => ls.get('nido.aiShare') === '1';
document.addEventListener('change', e => { if (e.target.id !== 'aiShare') return; ls.set('nido.aiShare', e.target.checked ? '1' : '0');
  NV.aiStatus && NV.aiStatus().then(st => { AI.host = !!(st && st.installed) && aiShare(); pushPresence(S.typing); }).catch(() => {});
  toast(e.target.checked ? 'Tu ordenador también responderá a los amigos que pregunten desde el móvil.' : 'Tu ordenador solo responderá a tus preguntas.'); });
if (NV.aiStatus) NV.aiStatus().then(st => { AI.host = !!(st && st.installed) && aiShare(); if (AI.host) setTimeout(() => pushPresence(S.typing), 3000); }).catch(() => {});
// Quién responde por los móviles: el ordenador conectado con Velone IA de clave más baja (todos eligen el mismo)
function aiHelper(g) { return livePeers(g).filter(([, p]) => p.ai).map(([pk]) => pk).sort()[0] || ''; }
// Este ordenador responde a una pregunta hecha desde un móvil
function aiHelp(g, cid, id, ms) {
  if (!AI.host || !NV.askAI || AI.done.has(id) || Date.now() - ms > 120000 || BLOCK.has(findMsg(g, id)?.pk) ) return;
  AI.done.add(id);
  setTimeout(() => {
    const arr = g.msgs[cid] || [], i = arr.findIndex(m => m.id === id);
    if (i < 0 || arr.slice(i + 1).some(m => m.ai)) return; // ya respondida
    if (g.chans[cid]?.kind !== 'ai') return;
    AI.q = AI.q.then(() => askAI(g, cid, true)).catch(() => {});
  }, 1200);
}
const SPARK = '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2l2.2 6.3L20.5 10l-6.3 2.2L12 18.5l-2.2-6.3L3.5 10l6.3-1.7z"/><path d="M19 15l.9 2.4 2.4.9-2.4.9L19 21.6l-.9-2.4-2.4-.9 2.4-.9z"/></svg>';
function aiProg(p) {
  if (p.phase === 'text') { AI.partial = String(p.text || ''); AI.phase = 'text'; }
  else { AI.phase = p.phase; if (p.phase === 'download') AI.pct = p.total ? Math.floor(p.got / p.total * 100) : 0; }
  renderTyping();
}
if (NV.onAIProgress) NV.onAIProgress(aiProg);
// Motor de la IA: en Windows, el del ordenador; en la web y el iPhone, el del propio dispositivo (se carga solo al usarla)
let webAIp = null;
const loadWebAI = () => webAIp || (webAIp = new Promise((res, rej) => {
  const sc = document.createElement('script'); sc.src = 'ai-web.js';
  sc.onload = () => window.PandiWebAI ? res(window.PandiWebAI) : rej(new Error('ai')); sc.onerror = () => { webAIp = null; sc.remove(); rej(new Error('ai')); };
  document.head.appendChild(sc);
}));
// Si la página se cerró mientras la IA pensaba (falta de memoria), se apunta y la próxima vez va en modo ligero;
// si vuelve a pasar, este dispositivo deja de cargarla y responde el ordenador de un amigo
const MOBILE = /iPhone|iPad|iPod|Android/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const aiCrashes = () => Number(ls.get('nido.aiCrash') || 0);
const aiTooBig = () => !NV.askAI && aiCrashes() >= 2;
const aiEngine = {
  status: () => NV.aiStatus ? NV.aiStatus() : loadWebAI().then(m => m.status()),
  ask: async m => {
    if (NV.askAI) return NV.askAI(m);
    ls.set('nido.aiCrash', aiCrashes() + 1);   // si la página se cae antes de acabar, queda apuntado
    let r; try { r = await (await loadWebAI()).ask(m, aiProg, MOBILE || aiCrashes() > 1); } catch (e) { r = { ok: false, code: 'load' }; }
    ls.set('nido.aiCrash', Math.max(0, aiCrashes() - 1));
    if (r && r.ok) ls.set('nido.aiCrash', 0);
    return r;
  }
};
const DEVICE = NV.askAI ? 'ordenador' : /iPhone|iPad|Android/i.test(navigator.userAgent) ? 'móvil' : 'navegador';
function aiStatusText() {
  if (AI.phase === 'download') return `Descargando Velone IA (solo la primera vez): ${AI.pct} %…`;
  if (AI.phase === 'check') return 'Comprobando la descarga de Velone IA…';
  if (AI.phase === 'load') return 'Velone IA se está preparando…';
  if (AI.phase === 'text' && AI.partial) { const t = AI.partial.replace(/\s+/g, ' ').trim(); return 'Velone IA: ' + (t.length > 140 ? '…' + t.slice(-140) : t); }
  if (!AI.busy && AI.wait) return `Velone IA está pensando en el ordenador de ${nameOf(AI.wait.who)}…`;
  return 'Velone IA está pensando…';
}
// La primera vez pide permiso antes de descargar la IA
function aiNoRoom() {
  modal(`<div class="aihello" style="text-align:center"><span class="av aiav">${SPARK.replace(/16/g, '30')}</span></div><h2>Velone IA no cabe en este ${DEVICE}</h2>
 <p>Las últimas veces se ha quedado sin memoria al pensar, así que aquí no la cargamos para que no se cierre Velone.</p>
 <p>Puedes preguntar igual cuando un amigo de la pandilla tenga <b>Velone abierto en Windows</b>: responde su ordenador.</p>
 <div class="row"><button class="ghost" id="mOk">Volver a intentarlo aquí</button><button class="btn" id="mNo">Entendido</button></div>`);
  $('#mNo').onclick = closeModal;
  $('#mOk').onclick = () => { ls.set('nido.aiCrash', 1); closeModal(); toast('Vale. Pregunta otra vez: irá en modo ligero.'); };
}
async function aiReady() {
  if (aiTooBig()) { aiNoRoom(); return false; }
  let st; try { st = await aiEngine.status(); } catch (e) { toast('No se ha podido preparar Velone IA. Comprueba tu internet.'); return false; }
  if (st.installed) return true;
  return new Promise(res => {
    modal(`<div class="aihello" style="text-align:center"><span class="av aiav">${SPARK.replace(/16/g, '30')}</span></div><h2>Activar Velone IA en este ${DEVICE}</h2>
 <p>Velone IA funciona <b>dentro de tu ${DEVICE}</b>: sin cuentas, sin límites y sin mandar tus preguntas a ninguna web.</p>
 <p>La primera vez hay que descargarla: <b>unos ${st.sizeMB} MB</b>, una sola vez${DEVICE === 'móvil' ? ' (mejor con wifi)' : ''}. Después responde aunque no tengas internet.</p>
 <p class="note">Mientras responde usa algo más de memoria; al minuto sin usarla se libera sola.</p>
 <div class="row"><button class="ghost" id="mNo">Ahora no</button><button class="btn" id="mOk">Descargar y preguntar</button></div>`);
    $('#mNo').onclick = () => { closeModal(); res(false); };
    $('#mOk').onclick = () => { closeModal(); res(true); };
  });
}
function mdLite(t) {
  return linkify(t).replace(/\*\*([^*\n]+)\*\*/g, '<b>$1</b>').replace(/`([^`\n]+)`/g, '<code>$1</code>').replace(/^#{1,4} (.+)$/gm, '<b>$1</b>');
}
// Quita las muletillas fijas de los modelos pequeños («¡Claro!», «¿En qué más puedo ayudarte?»…) para que no se repitan
function aiClean(t) {
  const o = String(t || '').replace(/<think>[\s\S]*?<\/think>/g, '').trim(); let s = o;
  s = s.replace(/^(?:¡?\s*(?:claro(?: que sí)?|por supuesto|desde luego|perfecto|genial|vale|bueno|de acuerdo|hola)(?:\s*,?\s*[A-ZÁÉÍÓÚÑa-záéíóúñ]{2,15})?\s*[!.,:]+\s*)+/i, '');
  const tail = /\s*(?:[¡¿]?\s*(?:¿?en qué (?:más )?(?:te )?puedo ayudarte(?: hoy)?\??|si (?:tienes|necesitas) (?:más|alguna|otra)[^.!?]*[.!?]|no dudes en (?:preguntar|decírmelo)[^.!?]*[.!?]|espero (?:que )?(?:te )?(?:haya|sea|sirva)[^.!?]*[.!?]|¡?hasta (?:la próxima|luego)!?|¿?quieres que te (?:sugiera|dé|cuente|ayude)[^?]*\?|¿?te gustaría que te[^?]*\?|que tengas un[^.!?]*[.!?])\s*)+$/i;
  for (let i = 0; i < 3; i++) s = s.replace(tail, '').trim();
  if (s && /^[a-záéíóúñ]/.test(s)) s = s[0].toUpperCase() + s.slice(1);
  return s || o;
}
async function askAI(g, cid, forOther) {
  AI.busy = cid; AI.phase = 'think'; AI.partial = ''; renderTyping();
  // En el móvil y la web la IA tiene menos memoria: se le pasa solo lo último y recortado
  const small = !NV.askAI, hist = (g.msgs[cid] || []).filter(m => !hidden(g, m) && !m.eph).slice(small ? -6 : -12)
    .map(m => small ? { ...m, text: m.text.length > 600 ? m.text.slice(0, 600) + '…' : m.text } : m);
  const messages = [{ role: 'system', content: `Eres Velone IA, el asistente del chat de amigos "${g.dm ? 'privado' : g.name || 'una pandilla'}". Hablas en español de España, natural y cercano.
- Cada mensaje empieza con el nombre de quien escribe. Contesta a la persona del último mensaje.
- Si te piden algo (un chiste, ideas, un nombre, una explicación), dalo directamente en tu respuesta. No preguntes si lo quieren: hazlo.
- Sé breve: 1 a 4 frases, salvo que pidan algo largo. No uses tablas.
- No empieces con "¡Claro!" ni "¡Por supuesto!" y no acabes con "¿En qué más puedo ayudarte?".
- No repitas lo que ya has dicho antes. Si no sabes algo, dilo.` },
    ...hist.map(m => m.ai ? { role: 'assistant', content: aiClean(m.text) } : { role: 'user', content: `${nameOf(m.pk)}: ${m.text}` })];
  let r;
  try { r = await aiEngine.ask(messages); } catch (e) { r = { ok: false }; }
  AI.busy = null; AI.phase = ''; AI.partial = ''; renderTyping();
  if (!r || !r.ok || !r.text) {
    const why = { crash: 'Velone IA se ha quedado sin memoria y se ha cerrado (Velone sigue abierto). Vuelve a preguntar: irá en modo ligero.', download: 'No se ha podido descargar Velone IA. Comprueba tu internet y vuelve a preguntar: seguirá por donde iba.', corrupt: 'La descarga de Velone IA llegó dañada. Vuelve a preguntar para descargarla otra vez.', load: `Velone IA no ha podido arrancar en este ${DEVICE}.`, busy: 'Velone IA todavía está respondiendo otra pregunta.' };
    if (!forOther) toast(why[r && r.code] || 'Velone IA no ha podido responder. Prueba otra vez.'); return;
  }
  let text = aiClean(r.text); if (text.length > 1990) text = text.slice(0, 1985) + '…';
  if (NV.askAI) AI.host = aiShare();
  await postGroup(g, { t: 'msg', cid, text, ai: true });
}

function renderAI0() {
  $('#dj').innerHTML = `<div class="hello empty aihello"><span class="av aiav">${SPARK.replace(/16/g, '30')}</span><h2>Esta pandilla aún no tiene chat con IA</h2><p>Actívalo y cualquiera de la pandilla podrá preguntarle cosas a una IA gratis, sin iniciar sesión en ninguna web.</p><button class="btn" id="aiAdd">Activar chat con IA</button></div>`;
}
/* ================= DJ Velone: el bot de música de todas las pandillas =================
   Se maneja con comandos en cualquier canal de texto (/play, /pause, /stop…) y suena en la sala de voz
   de quien lo llama. Cada persona de esa sala lo reproduce a la vez, sincronizada con las demás. */
const YT_DEF = 'Canción de YouTube';
const DJ_ICON = '<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M9 18V5l11-2v13" stroke="currentColor" stroke-width="2" fill="none"/><circle cx="6" cy="18" r="3"/><circle cx="17" cy="16" r="3"/></svg>';
const DJ_CMDS = [
  ['/play', '<nombre o enlace>', 'Busca la canción en YouTube y la pone en tu sala de voz (o la añade a la cola)'],
  ['/pause', '', 'Pausa la música'],
  ['/resume', '', 'Sigue con la música pausada'],
  ['/skip', '', 'Pasa a la siguiente canción de la cola'],
  ['/stop', '', 'Para la música, vacía la cola y DJ Velone sale de la llamada'],
  ['/queue', '', 'Muestra lo que suena y la cola'],
  ['/volume', '<0-100>', 'Cambia el volumen de la música solo para ti'],
  ['/help', '', 'Lista de comandos de DJ Velone']
];
const DJ_ALIAS = { play: 'play', p: 'play', poner: 'play', pause: 'pause', pausa: 'pause', resume: 'resume', reanudar: 'resume', seguir: 'resume', skip: 'skip', saltar: 'skip', next: 'skip', siguiente: 'skip', stop: 'stop', parar: 'stop', detener: 'stop', leave: 'stop', queue: 'queue', q: 'queue', cola: 'queue', np: 'queue', volume: 'volume', vol: 'volume', volumen: 'volume', help: 'help', ayuda: 'help', comandos: 'help' };
S.djVer = 0;
const elapsed = d => d?.cur ? (d.paused ? d.pausedAt || 0 : (Date.now() - d.startedAt) / 1000) : 0;
const uidGen = () => rid(8);
const startTrack = (d, tr) => ({ ...d, cur: tr, startedAt: Date.now(), paused: false, pausedAt: 0 });
// Títulos ya conocidos de las canciones (para las respuestas del bot)
function djTitle(g, uid) { return g?.djTitles?.[uid] || YT_DEF; }
function djNoteTitles(g) {
  const d = g.dj; if (!d) return; g.djTitles = g.djTitles || {};
  for (const t of [d.cur, ...(d.queue || [])]) if (t && t.title && t.title !== YT_DEF && g.djTitles[t.uid] !== t.title) { g.djTitles[t.uid] = t.title; S.djVer++; }
}
function ytVid(v) {
  v = String(v || '').trim();
  const m = v.match(/(?:youtube\.com\/(?:watch\?(?:[^#\s]*&)?v=|shorts\/|embed\/|live\/)|youtu\.be\/)([\w-]{11})/);
  return m ? m[1] : /^[\w-]{11}$/.test(v) ? v : '';
}
// Buscar una canción por su nombre en YouTube (desde Windows o la app del iPhone)
function ytParse(html) {
  const out = [], seen = new Set();
  const i = html.indexOf('ytInitialData'), j = i < 0 ? -1 : html.indexOf('{', i);
  let data = null;
  if (j >= 0) { const k = html.indexOf(';</script>', j); try { data = JSON.parse(html.slice(j, k)); } catch (e) {} }
  const dur = t => { if (!t) return 0; const p = String(t).split(':').map(Number); return p.some(isNaN) ? 0 : p.reduce((a, b) => a * 60 + b, 0); };
  const walk = (o, depth) => {
    if (!o || typeof o !== 'object' || depth > 40 || out.length >= 8) return;
    const v = o.videoRenderer;
    if (v && /^[\w-]{11}$/.test(v.videoId || '') && !seen.has(v.videoId)) {
      seen.add(v.videoId);
      const title = (v.title?.runs || []).map(r => r.text).join('') || v.title?.simpleText || '';
      const len = v.lengthText?.simpleText || '';
      if (len) out.push({ vid: v.videoId, title: title.slice(0, 120), dur: dur(len) });   // sin duración = directo: se salta
      return;
    }
    for (const k in o) walk(o[k], depth + 1);
  };
  if (data) walk(data, 0);
  if (!out.length) for (const m of html.matchAll(/"videoRenderer":\{"videoId":"([\w-]{11})"/g)) { if (!seen.has(m[1])) { seen.add(m[1]); out.push({ vid: m[1], title: '', dur: 0 }); } if (out.length >= 3) break; }
  return out;
}
async function ytFind(q) {
  if (!NV.ytSearchHtml) return null;
  const html = await NV.ytSearchHtml(q);
  return ytParse(String(html || ''))[0] || null;
}
const YTQ = { done: new Set(), wait: null };
// Quién busca por los que usan la web: el ordenador conectado que pueda, de clave más baja (todos eligen el mismo)
function ytHelper(g) { return livePeers(g).filter(([pk, p]) => p.yt && !BLOCK.has(pk)).map(([pk]) => pk).sort()[0] || ''; }
// Pone (o encola) una canción en la sala de voz «vc»
async function djQueueTrack(g, cid, tr, vc, who) {
  const now = !g.dj?.cur, qlen = (g.dj?.queue || []).length;
  await djWrite(g, x => now || !x.cur ? { ...startTrack(x, tr), vc } : { ...x, vc, queue: [...(x.queue || []), tr].slice(-30) });
  const vcName = '🔊 ' + (g.chans[vc]?.name || 'sala de voz');
  await djSay(g, cid, now ? `▶ Sonando en ${vcName}: **{{${tr.uid}}}** · la ha puesto @${who}` : `➕ Añadida a la cola (${qlen + 1}ª): **{{${tr.uid}}}**`);
}
// Este ordenador busca la canción que ha pedido alguien desde la web
function ytHelp(g, cid, id, pk, text, vc, ms) {
  if (!NV.ytSearchHtml || YTQ.done.has(id) || Date.now() - ms > 60000 || BLOCK.has(pk) || banned(g, pk)) return;
  YTQ.done.add(id);
  const q = text.replace(/^\/\S+\s*/, '').trim(); if (!q) return;
  ytFind(q).then(r => r ? djQueueTrack(g, cid, { uid: uidGen(), kind: 'yt', vid: r.vid, title: r.title || YT_DEF, dur: r.dur || 0, by: pk }, vc, nameOf(pk))
    : djSay(g, cid, `No he encontrado «${q.slice(0, 80)}» en YouTube. Prueba con otro nombre o pega el enlace.`)).catch(() => {});
}
async function djWrite(g, fn) {
  const cur = g.dj || { queue: [] }; const next = fn({ queue: [], ...JSON.parse(JSON.stringify(cur)) });
  if (next) await postGroup(g, { t: 'dj', state: next });
}
// Lo que dice DJ Velone: público (lo ve toda la pandilla) o solo para ti
function djSay(g, cid, text) { return postGroup(g, { t: 'msg', cid, text, bot: 'dj' }); }
function djPrivate(g, cid, text) {
  const arr = g.msgs[cid] || (g.msgs[cid] = []);
  arr.push({ id: 'e' + rid(8), pk: S.pk, text, ms: Date.now(), bot: true, eph: true });
  renderAll();
}
const djHelpText = () => '**Comandos de DJ Velone**\n' + DJ_CMDS.map(([c, a, h]) => `\`${c}${a ? ' ' + a : ''}\` · ${h}`).join('\n') + '\nPrimero entra en una sala de voz: la música suena para todos los que estén dentro.';
// Ejecuta un comando escrito en el chat. Devuelve false si no era un comando de DJ Velone.
async function djCommand(g, cid, text) {
  const m = text.match(/^\/(\S+)\s*([\s\S]*)$/); if (!m) return false;
  const cmd = DJ_ALIAS[m[1].toLowerCase()], arg = m[2].trim();
  if (!cmd) { djPrivate(g, cid, `No conozco el comando \`/${m[1].slice(0, 20)}\`. Escribe \`/help\` para ver los de DJ Velone.`); return true; }
  const d = g.dj || {}, inHere = S.inVoice && S.inVoice.sid === g.gid ? S.inVoice.cid : null;
  const vcName = id => '🔊 ' + (g.chans[id]?.name || 'sala de voz');
  const playingElsewhere = d.cur && d.vc && d.vc !== inHere && alive(g, g.chans[d.vc]);
  if (cmd === 'help') { djPrivate(g, cid, djHelpText()); return true; }
  if (cmd === 'queue') {
    const q = d.queue || [];
    djPrivate(g, cid, !d.cur ? 'No está sonando nada. Pon algo con `/play <nombre o enlace>`.' :
      `${d.paused ? '⏸ En pausa' : '▶ Sonando'} en ${vcName(d.vc)}: **${djTitle(g, d.cur.uid)}** (${fmt(elapsed(d))}${d.cur.dur ? ' / ' + fmt(d.cur.dur) : ''})` +
      (q.length ? '\n' + q.map((t, i) => `${i + 1}. ${djTitle(g, t.uid)}`).join('\n') : '\nLa cola está vacía.'));
    return true;
  }
  if (cmd === 'volume') {
    const n = Math.round(Number(arg.replace('%', '')));
    if (!arg || !isFinite(n) || n < 0 || n > 100) { djPrivate(g, cid, `Tu volumen de la música está al ${Math.round(S.vol * 100)} %. Para cambiarlo: \`/volume 0-100\`.`); return true; }
    S.vol = n / 100; ls.set('nido.vol', S.vol); ytVolume();
    djPrivate(g, cid, `Volumen de la música al ${n} % (solo para ti).`); return true;
  }
  if (!inHere) { djPrivate(g, cid, 'Primero entra en una sala de voz de esta pandilla: DJ Velone pone la música en la llamada en la que estés.'); return true; }
  if (playingElsewhere && cmd !== 'play') { djPrivate(g, cid, `DJ Velone está ahora en ${vcName(d.vc)}. Entra ahí para manejarlo.`); return true; }
  if (cmd === 'play') {
    if (!arg) { djPrivate(g, cid, 'Escribe el nombre de la canción o pega un enlace de YouTube, por ejemplo: `/play bad bunny monaco` o `/play https://youtu.be/…`'); return true; }
    if (playingElsewhere) { djPrivate(g, cid, `DJ Velone ya está poniendo música en ${vcName(d.vc)}. Entra ahí o usa \`/stop\` desde esa sala.`); return true; }
    let vid = ytVid(arg), title = YT_DEF, dur = 0;
    if (!vid && /^https?:\/\//i.test(arg)) { djPrivate(g, cid, 'Ese enlace no es de YouTube. Pega uno de YouTube o escribe el nombre de la canción.'); return true; }
    if (!vid && !NV.ytSearchHtml) {
      // En la web no se puede buscar en YouTube: se lo pide al ordenador de un amigo con Velone para Windows
      const helper = ytHelper(g);
      if (!helper) { djPrivate(g, cid, 'Desde la web solo puedo buscar por nombre si hay alguien de la pandilla con Velone abierto en Windows. Pega el enlace de YouTube: `/play https://youtu.be/…`'); return true; }
      YTQ.wait = { cid, at: Date.now() };
      djPrivate(g, cid, `🔎 Buscando «${arg.slice(0, 80)}»…`);
      await postGroup(g, { t: 'msg', cid, text: text.slice(0, 300), ytq: helper, vc: inHere });
      setTimeout(() => { if (YTQ.wait && Date.now() - YTQ.wait.at >= 19000) { YTQ.wait = null; djPrivate(g, cid, 'No ha llegado respuesta de la búsqueda. Prueba otra vez o pega el enlace de YouTube.'); } }, 20000);
      return true;
    }
    if (!vid) {
      djPrivate(g, cid, `🔎 Buscando «${arg.slice(0, 80)}»…`);
      let r = null; try { r = await ytFind(arg); } catch (e) {}
      if (!r) { djPrivate(g, cid, `No he encontrado «${arg.slice(0, 80)}» en YouTube. Prueba con otro nombre o pega el enlace.`); return true; }
      vid = r.vid; title = r.title || YT_DEF; dur = r.dur || 0;
    }
    await postGroup(g, { t: 'msg', cid, text: text.slice(0, 300) });
    await djQueueTrack(g, cid, { uid: uidGen(), kind: 'yt', vid, title, dur, by: S.pk }, inHere, S.user);
    return true;
  }
  if (!d.cur) { djPrivate(g, cid, 'No está sonando nada. Pon algo con `/play <nombre o enlace>`.'); return true; }
  await postGroup(g, { t: 'msg', cid, text: '/' + cmd });
  if (cmd === 'pause') {
    if (d.paused) { djPrivate(g, cid, 'Ya está en pausa. Usa `/resume` para seguir.'); return true; }
    await djWrite(g, x => x.cur && !x.paused ? { ...x, paused: true, pausedAt: elapsed(x) } : null);
    await djSay(g, cid, `⏸ Pausada: **{{${d.cur.uid}}}**`);
  } else if (cmd === 'resume') {
    if (!d.paused) { djPrivate(g, cid, 'La música ya está sonando.'); return true; }
    await djWrite(g, x => x.cur && x.paused ? { ...x, paused: false, startedAt: Date.now() - (x.pausedAt || 0) * 1000 } : null);
    await djSay(g, cid, `▶ Sigue sonando: **{{${d.cur.uid}}}**`);
  } else if (cmd === 'skip') {
    const nx = (d.queue || [])[0];
    await djNext(g, true);
    await djSay(g, cid, nx ? `⏭ Saltada. Ahora suena: **{{${nx.uid}}}**` : '⏭ Saltada. No queda nada en la cola.');
  } else if (cmd === 'stop') {
    await djWrite(g, x => ({ ...x, cur: null, queue: [], paused: false, vc: null }));
    await djSay(g, cid, `⏹ Música parada y cola vaciada. DJ Velone sale de ${vcName(d.vc)}.`);
  }
  return true;
}
async function djNext(g, manual) {
  const want = g?.dj?.startedAt;
  if (!manual) { await wait(Math.random() * 2500); if (g.dj?.startedAt !== want) return; }
  await djWrite(g, d => { const q = [...(d.queue || [])]; const nx = q.shift(); return nx ? startTrack({ ...d, queue: q }, nx) : { ...d, queue: q, cur: null, paused: false, vc: null }; });
}
let advancing = false;
function djAdvance() { const g = vGroup(); if (advancing || !g) return; advancing = true; djNext(g, false).finally(() => setTimeout(() => advancing = false, 4000)); }
// ¿Suena DJ Velone en la sala de voz en la que estoy?
function djHere() { const g = vGroup(), d = g?.dj; return d?.cur && d.vc && S.inVoice && d.vc === S.inVoice.cid ? { g, d } : null; }
let playingSig = '';
function applyDJ() {
  const h = djHere(), sig = h && !h.d.paused ? `${h.g.gid}|${h.d.cur.uid}|${h.d.startedAt}` : '';
  if (sig !== playingSig) { playingSig = sig; if (sig) ytStart(h.d.cur); else ytStop(); }
  ytVolume();
}
setInterval(() => {
  applyDJ();
  const h = djHere();
  if (h && !h.d.paused && h.d.cur.dur && elapsed(h.d) >= h.d.cur.dur + 4) djAdvance();
  if (document.hidden) return;
  const d = h?.d, p = d?.cur?.dur ? Math.min(1, elapsed(d) / d.cur.dur) : 0, w = (p * 100).toFixed(1) + '%';
  document.querySelectorAll('.pbar').forEach(b => { if (b.style.width !== w) b.style.width = w; });
  const tt = $('#tNow'); if (tt && d?.cur) setTxt(tt, fmt(elapsed(d)));
}, 500);

/* ---- Reproductor de YouTube (cada uno en su dispositivo, todos a la vez) ---- */
const YT_PAGE = NV.web ? 'yt.html' : 'https://poty12345.github.io/pandi-app/yt.html';
const YTX = { box: null, f: null, uid: '', made: 0, t: 0, dur: 0, state: -1, title: '', seekAt: 0, sent: '', vol: -1 };
function ytCmd(func, args) { if (YTX.f?.contentWindow) YTX.f.contentWindow.postMessage({ pandi: 'cmd', func, args: args || [] }, '*'); }
// Ensordecido = la música tampoco se oye
function ytVolume(force) { const v = V.deaf ? 0 : Math.round(S.vol * 100); if (YTX.f && (force || v !== YTX.vol)) { YTX.vol = v; ytCmd('setVolume', [v]); } }
function ytStart(tr) {
  if (YTX.f && YTX.uid === tr.uid) { ytSync(true); return; }
  ytStop();
  if (!YTX.box) { YTX.box = document.createElement('div'); YTX.box.id = 'ytBox'; document.body.appendChild(YTX.box); }
  const f = document.createElement('iframe');
  f.allow = 'autoplay; encrypted-media; picture-in-picture'; f.title = 'YouTube'; f.setAttribute('allowfullscreen', '');
  f.src = YT_PAGE + '?v=' + tr.vid + '&t=' + Math.floor(elapsed(djHere()?.d));
  YTX.box.innerHTML = ''; YTX.box.appendChild(f);
  Object.assign(YTX, { f, uid: tr.uid, made: Date.now(), t: 0, dur: 0, state: -1, title: '', seekAt: 0, vol: -1 });
  vSig = ''; ytPlace();
}
function ytStop() { if (YTX.f) { YTX.f.remove(); YTX.f = null; YTX.uid = ''; vSig = ''; } if (YTX.box) YTX.box.hidden = true; }
function ytSync(force) {
  const d = djHere()?.d; if (!YTX.f || !d || d.cur.uid !== YTX.uid) return;
  const want = elapsed(d);
  if (YTX.dur && want > YTX.dur) return;
  if ((force || (YTX.state === 1 && Math.abs(YTX.t - want) > 2.5)) && Date.now() - YTX.seekAt > 4000) { YTX.seekAt = Date.now(); ytCmd('seekTo', [want, true]); }
}
addEventListener('message', e => {
  if (!YTX.f || e.source !== YTX.f.contentWindow || e.data?.pandi !== 'yt') return;
  const m = e.data.d || {}, info = m.info, h = djHere();
  if (m.event === 'onReady') { ytVolume(true); ytCmd('playVideo'); ytSync(true); }
  if (m.event === 'onError') {
    toast(info === 101 || info === 150 ? 'Ese vídeo no deja que se ponga fuera de YouTube. DJ Velone pasa al siguiente.' : 'DJ Velone no ha podido poner ese vídeo. Pasa al siguiente.');
    if (h?.d.cur.uid === YTX.uid) djAdvance(); return;
  }
  if (m.event === 'onStateChange') YTX.state = Number(info);
  if (m.event === 'infoDelivery' && info && typeof info === 'object') {
    if (typeof info.currentTime === 'number') YTX.t = info.currentTime;
    if (info.duration > 0) YTX.dur = info.duration;
    if (typeof info.playerState === 'number') YTX.state = info.playerState;
    if (info.videoData?.title) YTX.title = String(info.videoData.title);
  }
  const cur = h?.d.cur;
  if (!cur || cur.uid !== YTX.uid) return;
  if (YTX.state === 0) djAdvance();
  ytSync(false);
  // El primero que lo sabe apunta el título y la duración para todos
  if (((!cur.dur && YTX.dur > 0) || (cur.title === YT_DEF && YTX.title)) && YTX.sent !== cur.uid) {
    YTX.sent = cur.uid; const uid = cur.uid, g = h.g;
    setTimeout(() => { const c = g.dj?.cur; if (c?.uid !== uid || (c.dur && c.title !== YT_DEF)) return;
      djWrite(g, d => d.cur?.uid === uid ? { ...d, cur: { ...d.cur, dur: Math.round(YTX.dur) || d.cur.dur, title: (YTX.title || d.cur.title).slice(0, 100) } } : null); }, cur.by === S.pk ? 200 : 1500 + Math.random() * 3000);
  }
});
// El vídeo se ve en la sala de voz; en el resto de pantallas, en pequeño en una esquina
function ytPlace() {
  const b = YTX.box; if (!b) return;
  if (!YTX.f) { b.hidden = true; return; }
  b.hidden = false;
  // El vídeo no se ve: solo se oye. Si el navegador no deja que empiece solo (iPhone), se enseña pequeño para tocarlo una vez.
  const tap = YTX.state !== 1 && Date.now() - YTX.made > 3500;
  const slot = $('#ytSlot'); if (slot) slot.classList.toggle('show', tap && S.view === 'voice');
  if (!tap) { b.className = 'ythide'; Object.assign(b.style, { left: '', top: '', width: '', height: '' }); return; }
  const r = slot && S.view === 'voice' && slot.getBoundingClientRect();
  if (r && r.width) { b.className = 'tap'; Object.assign(b.style, { left: r.left + 'px', top: r.top + 'px', width: r.width + 'px', height: r.height + 'px' }); }
  else { b.className = 'ytmini tap'; Object.assign(b.style, { left: '', top: '', width: '', height: '' }); }
}
addEventListener('resize', ytPlace);
setInterval(() => { if (YTX.box && !document.hidden) ytPlace(); }, 500);
// Tarjeta de DJ Velone dentro de la sala de voz
function djVoiceCard(g, cid) {
  const d = g?.dj; if (!d?.cur || d.vc !== cid) return '';
  const here = S.inVoice?.sid === g.gid && S.inVoice.cid === cid;
  return `<div class="djcard"><div class="djtop"><span class="av djav">${DJ_ICON}</span><div><b>DJ Velone <em class="bot">BOT</em></b><small>${d.paused ? '⏸ En pausa' : '▶ Sonando'} · ${esc(djTitle(g, d.cur.uid))}</small></div></div>
   ${here && !d.paused ? '<div id="ytSlot"><span>Toca el recuadro para que empiece a sonar</span></div>' : here ? '' : '<p class="note">Entra en la llamada para oír la música.</p>'}
   <div class="bar"><i class="pbar"></i></div><div class="tm"><span id="tNow">${fmt(elapsed(d))}</span><span>${d.cur.dur ? fmt(d.cur.dur) : '--:--'}</span></div>
   ${here ? `<div class="vvol djvol"><span title="Volumen de la música (solo para ti)">${SPK}</span><input type="range" min="0" max="100" step="5" value="${Math.round(S.vol * 100)}" id="djVol" style="--p:${Math.round(S.vol * 100)}%" aria-label="Volumen de DJ Velone"><output id="djVolL">${Math.round(S.vol * 100)} %</output></div>` : ''}
   ${(d.queue || []).length ? `<p class="note">Después: ${esc(djTitle(g, d.queue[0].uid))}${d.queue.length > 1 ? ` y ${d.queue.length - 1} más` : ''}</p>` : ''}</div>`;
}
function djHelpModal() {
  modal(`<div style="text-align:center"><span class="av djav big">${DJ_ICON.replace(/20/g, '30')}</span></div><h2>DJ Velone <em class="bot">BOT</em></h2>
 <p>Está en todas tus pandillas. Entra en una sala de voz y escribe en cualquier canal de texto:</p>
 <div class="cmdlist">${DJ_CMDS.map(([c, a, h]) => `<div><code>${esc(c)}${a ? ' ' + esc(a) : ''}</code><span>${esc(h)}</span></div>`).join('')}</div>
 <p class="note">La música suena a la vez para todos los que estén en esa llamada.</p><button class="btn" id="mNo">Entendido</button>`);
  $('#mNo').onclick = closeModal;
}
// Sugerencias al escribir «/» en el chat
function cmdPop() {
  const inp = $('#composer'), box = $('#cmdPop'), v = inp.value, c = G()?.chans[S.cid];
  const m = /^\/(\w*)$/.exec(v);
  if (!m || c?.kind === 'ai') { box.hidden = true; return; }
  const list = DJ_CMDS.filter(([cmd]) => cmd.slice(1).startsWith(m[1].toLowerCase()));
  if (!list.length) { box.hidden = true; return; }
  box.innerHTML = `<small>DJ Velone</small>` + list.map(([cmd, a, h]) => `<button type="button" data-cmd="${esc(cmd)}"><code>${esc(cmd)}${a ? ' ' + esc(a) : ''}</code><span>${esc(h)}</span></button>`).join('');
  box.hidden = false;
}


// Al minimizar: libera la lista interna de eventos ya vistos (no cambia nada de lo que ves)
window.__nidoTrim = () => {
  for (const set of Object.values(Pool.seenBy)) set.clear();
  msgSig = '';
};
/* ================= Actualizaciones y novedades ================= */
const APP_VER = '5.2.8';
const NEWS_URL = NV.web ? 'novedades.json' : 'https://poty12345.github.io/pandi-app/novedades.json';
async function updatesModal() {
  modal(`<h2>Actualizaciones</h2><p class="note">Buscando la última versión…</p>`);
  let mine = APP_VER, news = [];
  try { if (NV.appVersion) mine = await NV.appVersion(); } catch (e) {}
  try { news = await (await fetch(NEWS_URL + '?t=' + Date.now(), { cache: 'no-store' })).json(); if (!Array.isArray(news)) news = []; } catch (e) {}
  const last = news[0]?.version || mine, newer = newerVer(last, mine);
  const status = !news.length ? `<p class="note">No se ha podido comprobar ahora mismo. Mira tu conexión a internet.</p>`
    : NV.appVersion ? (newer ? `<p class="updnew">Hay una versión nueva: <b>${esc(last)}</b>. Tú tienes la ${esc(mine)}.</p>` : `<p class="updok">✓ Estás al día: tienes la ${esc(mine)}, la última.</p>`)
    : NV.native ? `<p class="updok">Tienes la ${esc(mine)}. La app del iPhone se actualiza sola desde la App Store.</p>`
    : `<p class="updok">✓ Estás al día: la versión web se actualiza sola${mine.startsWith('__') ? '' : ` (${esc(mine)})`}.</p>`;
  const list = news.slice(0, 6).map((v, i) => `<div class="updv ${i === 0 ? 'last' : ''}"><div><b>${esc(v.version)}</b>${i === 0 ? '<em>la última</em>' : ''}${v.version === mine ? '<em class="mine">la tuya</em>' : ''}<small>${esc(v.fecha || '')}</small></div>
    <ul>${(v.cambios || []).slice(0, 6).map(c => `<li>${esc(c)}</li>`).join('')}</ul></div>`).join('');
  modal(`<h2>Actualizaciones</h2>${status}
 ${NV.appVersion && newer ? `<button class="btn" id="updGo2">${NV.updateCheck ? 'Actualizar ahora' : `Descargar la ${esc(last)} para Windows`}</button>` : ''}
 ${!NV.appVersion && !NV.native ? `<button class="btn" id="updWin">${STORE.url ? `Comprar Velone para Windows · ${esc(STORE.price)}` : `Velone para Windows · muy pronto`}</button>` : ''}
 ${list ? `<h3 style="margin:16px 0 6px">Novedades recientes</h3><div class="updlist">${list}</div>` : ''}
 <p class="note">Se descarga siempre la última versión: es la que funciona con las de tus amigos y la más segura.</p>
 <div class="row"><button class="ghost" id="updOther">Instalar en otro dispositivo</button><button class="btn" id="mNo">Cerrar</button></div>`);
  $('#mNo').onclick = closeModal;
  $('#updOther').onclick = () => installModal();
  if ($('#updWin')) $('#updWin').onclick = () => installModal('windows');
  if ($('#updGo2')) $('#updGo2').onclick = () => { if (NV.updateCheck) { $('#updGo2').disabled = true; $('#updGo2').textContent = 'Descargando…'; checkUpdate(true); } else updateSteps(last); };
}
function updateSteps(ver) {
  modal(`<h2>Actualizar Velone a la ${esc(ver)}</h2>
 <p>Esta versión trae cambios por dentro, así que hay que descargarla entera una vez.</p>
 ${STORE.url ? `<p>1. Abre el email de tu compra de ${esc(STORE.name)} (o tu biblioteca en ${esc(STORE.name)}) y descarga otra vez <b>Velone-Windows.zip</b>. No tienes que volver a pagar.</p>` : `<p>1. Descarga otra vez <b>Velone-Windows.zip</b> desde donde la conseguiste.</p>`}
 <p>2. Cierra Velone y descomprime el zip <b>encima de la carpeta donde lo tenías</b> (o en una nueva).</p>
 <p>3. Abre <b>Velone.exe</b>. Tu cuenta, tus pandillas y Velone IA siguen ahí.</p>
 <div class="row"><button class="ghost" id="mNo">Cancelar</button>${STORE.url ? `<button class="btn" id="mOk">Ir a ${esc(STORE.name)}</button>` : ''}</div>`);
  $('#mNo').onclick = closeModal;
  if ($('#mOk')) $('#mOk').onclick = () => { closeModal(); location.href = STORE.url; };
}
/* ================= Aviso de versión nueva (Windows) ================= */
const newerVer = (a, b) => { const x = String(a).split('.').map(Number), y = String(b).split('.').map(Number); for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); return false; };
// Windows: la actualización se descarga sola (unos 2 MB) y se aplica al reiniciar Velone
/* ===== Aviso de versión nueva: barra arriba + botón fijo «Actualizar» en la cabecera hasta que actualices ===== */
const UPDST = { kind: null, ver: '', mine: '', closed: '' };   // kind: ready (Windows, ya descargada) · full (zip entero) · web (recargar)
function updDo() {
  const { kind, ver } = UPDST;
  if (kind === 'ready') { if (S.inVoice) leaveVoice(true); setTimeout(() => NV.updateRestart(), 300); }
  else if (kind === 'full') updateSteps(ver);
  else if (kind === 'web') { if (S.inVoice) leaveVoice(true); setTimeout(() => location.replace(location.pathname + '?v=' + encodeURIComponent(ver) + location.hash), 300); }
}
function updUI() {
  const { kind, ver, mine } = UPDST;
  // Botón fijo en la cabecera, al lado de «Invitar»
  let pill = $('#updPill');
  if (kind && !pill) { const inv = $('#inviteBtn'); if (inv) { pill = document.createElement('button'); pill.id = 'updPill'; pill.className = 'updpill'; inv.parentNode.insertBefore(pill, inv); pill.onclick = updDo; } }
  if (pill) { pill.hidden = !kind; pill.innerHTML = `<i></i>${kind === 'full' ? 'Nueva versión' : 'Actualizar'}`; pill.title = kind ? `Velone ${ver} ya está disponible` : ''; }
  // Barra arriba (una vez por versión; si la cierras queda el botón de la cabecera)
  if (!kind || UPDST.closed === ver) return;
  $('#upd')?.remove();
  const txt = kind === 'ready' ? `✓ Velone <b>${esc(ver)}</b> ya está descargada.${S.inVoice ? ' Reinicia cuando acabe la llamada.' : ''}`
    : kind === 'web' ? `✨ Hay una versión nueva de Velone: <b>${esc(ver)}</b>.${S.inVoice ? ' Actualiza cuando acabe la llamada.' : ''}`
    : `Hay una versión nueva de Velone: <b>${esc(ver)}</b>${mine ? ` (tienes la ${esc(mine)})` : ''}.`;
  const bar = document.createElement('div'); bar.id = 'upd';
  bar.innerHTML = `<span>${txt}</span><button class="btn" id="updGo">${kind === 'ready' ? 'Reiniciar ahora' : kind === 'web' ? 'Actualizar ahora' : 'Descargar'}</button><button class="ghost" id="updNo">Luego</button>`;
  document.body.appendChild(bar);
  $('#updNo').onclick = () => { UPDST.closed = ver; bar.remove(); toast(kind === 'ready' ? 'Se pondrá sola la próxima vez que abras Velone. También puedes pulsar «Actualizar» arriba.' : 'Cuando quieras, pulsa «Actualizar» arriba.'); };
  $('#updGo').onclick = () => { bar.remove(); updDo(); };
}
function updSet(kind, ver, mine) { if (UPDST.kind === kind && UPDST.ver === ver) return updUI(); Object.assign(UPDST, { kind, ver, mine: mine || '' }); updUI(); }
let updLast = 0;
async function checkUpdate(manual) {
  if (NV.native) return;   // la app de iPhone se actualiza desde la tienda
  updLast = Date.now();
  if (manual) { toast('Buscando actualizaciones…'); UPDST.closed = ''; }
  // Web y móvil: basta con recargar
  if (!NV.appVersion) {
    try {
      const j = await (await fetch('descargas/windows.json?t=' + Date.now(), { cache: 'no-store' })).json();
      if (newerVer(j.version, APP_VER)) { if (manual) closeModal(); updSet('web', j.version); }
      else if (manual) toast(`Ya tienes la última versión (${APP_VER}).`);
    } catch (e) { if (manual) toast('No se ha podido comprobar. Mira tu conexión a internet.'); }
    return;
  }
  // Windows: se descarga sola en segundo plano
  if (NV.updateCheck) {
    let r = null; try { r = await NV.updateCheck(); } catch (e) {}
    if (r && r.status === 'ready') { if (manual) closeModal(); updSet('ready', r.version); return; }
    if (r && r.status === 'latest') { if (manual) toast(`Ya tienes la última versión (${r.version}).`); return; }
    if (r && r.status === 'error') { if (manual) toast('No se ha podido descargar la actualización. Mira tu conexión a internet.'); return; }
    // status «full»: esta vez hace falta el zip entero (cambió el motor o una pieza interna)
  }
  try {
    const mine = await NV.appVersion();
    const j = await (await fetch('https://poty12345.github.io/pandi-app/descargas/windows.json?t=' + Date.now(), { cache: 'no-store' })).json();
    if (!newerVer(j.version, mine)) { if (manual) toast(`Ya tienes la última versión (${mine}).`); return; }
    if (manual) closeModal();
    updSet('full', j.version, mine);
  } catch (e) { if (manual) toast('No se ha podido comprobar. Mira tu conexión a internet.'); }
}
// Se mira al abrir, cada 30 minutos y cada vez que vuelves a la ventana (como mucho cada 10 minutos)
setTimeout(checkUpdate, 5000); setInterval(checkUpdate, 30 * 60 * 1000);
const updFocus = () => { if (document.visibilityState !== 'hidden' && Date.now() - updLast > 10 * 60 * 1000) checkUpdate(); };
addEventListener('focus', updFocus); document.addEventListener('visibilitychange', updFocus);

/* ================= Arranque ================= */
Pool.start(); netChanged(); setAuthMode('login');
(async () => {
  let saved = null;
  try { saved = NV.loadSecret ? JSON.parse(await NV.loadSecret() || 'null') : null; } catch (e) {}
  if (saved && /^[0-9a-f]{64}$/.test(saved.sk || '') && USER_RE.test(saved.user || '')) {
    $('#aUser').value = saved.user;
    $('#netAuth').textContent = 'Entrando con tu sesión guardada…';
    await startSession(NT.hexToBytes(saved.sk), saved.user, false, [], false);
    fetchProfiles([S.pk], 6000).then(evs => { evs.forEach(takeProfile); renderAll(); });
  } else { $('#aUser').focus(); }
})();
}
