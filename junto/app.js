'use strict';
// Junto: comparte coche, alojamiento o compañía para ir a festivales, conciertos y partidos.
// Sin servidor propio: los anuncios y mensajes viajan por servidores públicos Nostr; los chats van cifrados de extremo a extremo.
{
const $ = s => document.querySelector(s);
const NV = window.nv || {};
const ls = { get: k => { try { return localStorage.getItem(k); } catch (e) { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch (e) {} }, del: k => { try { localStorage.removeItem(k); } catch (e) {} } };
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const wait = ms => new Promise(r => setTimeout(r, ms));
const RELAYS = (NV.relays && NV.relays.length) ? NV.relays : ['wss://relay.damus.io', 'wss://nos.lol', 'wss://relay.primal.net', 'wss://nostr.mom'];
const K_PROF = 30580, K_LIST = 30581, K_MSG = 4582, K_RATE = 30583, K_EVT = 30584;
const TAG = 'festiruta'; // nombre interno antiguo: no cambiar, lo usan los anuncios ya publicados

/* ================= Conexión con los servidores ================= */
const Pool = {
  socks: {}, subs: {}, seenBy: {}, outbox: [], pending: {},
  start() { RELAYS.forEach(u => this.open(u, 0)); },
  connected() { return Object.values(this.socks).filter(s => s.readyState === 1).length; },
  open(url, tries) {
    let ws; try { ws = new WebSocket(url); } catch (e) { return; }
    this.socks[url] = ws;
    ws.onopen = () => { tries = 0; for (const [id, s] of Object.entries(this.subs)) ws.send(JSON.stringify(['REQ', id, ...s.filters])); for (const ev of this.outbox) ws.send(JSON.stringify(['EVENT', ev])); netChanged(); };
    ws.onmessage = m => {
      let d; try { d = JSON.parse(m.data); } catch (e) { return; }
      if (d[0] === 'EVENT') {
        const s = this.subs[d[1]], ev = d[2]; if (!s || !ev || typeof ev.id !== 'string') return;
        const seen = this.seenBy[d[1]] || (this.seenBy[d[1]] = new Set()); if (seen.has(ev.id)) return;
        let ok = false; try { ok = NT.verifyEvent(ev); } catch (e) {} if (!ok) return;
        if (seen.size > 5000) seen.clear(); seen.add(ev.id); s.on(ev);
      } else if (d[0] === 'EOSE') { const s = this.subs[d[1]]; if (s) { s.eosed.add(url); s.eose && s.eose(s.eosed.size); } }
      else if (d[0] === 'OK') { const p = this.pending[d[1]]; if (p && d[2]) { delete this.pending[d[1]]; p(true); } }
    };
    ws.onclose = () => { netChanged(); setTimeout(() => this.open(url, tries + 1), Math.min(30000, 1000 * 2 ** tries)); };
    ws.onerror = () => {};
  },
  sub(id, filters, on, eose) {
    this.unsub(id); this.subs[id] = { filters, on, eose, eosed: new Set() }; this.seenBy[id] = new Set();
    for (const ws of Object.values(this.socks)) if (ws.readyState === 1) ws.send(JSON.stringify(['REQ', id, ...filters]));
  },
  unsub(id) { if (!this.subs[id]) return; delete this.subs[id]; delete this.seenBy[id]; for (const ws of Object.values(this.socks)) if (ws.readyState === 1) ws.send(JSON.stringify(['CLOSE', id])); },
  publish(ev) {
    this.outbox.push(ev); setTimeout(() => { this.outbox = this.outbox.filter(e => e !== ev); }, 15000);
    for (const ws of Object.values(this.socks)) if (ws.readyState === 1) ws.send(JSON.stringify(['EVENT', ev]));
    return new Promise(res => { this.pending[ev.id] = res; setTimeout(() => { if (this.pending[ev.id]) { delete this.pending[ev.id]; res(false); } }, 6000); });
  },
  query(filters, ms = 5000) {
    return new Promise(res => {
      const id = 'q' + Math.random().toString(36).slice(2, 9), out = [];
      const done = () => { clearTimeout(t); this.unsub(id); res(out); };
      const t = setTimeout(done, ms);
      this.sub(id, filters, ev => out.push(ev), n => { if (n >= Math.max(1, Math.ceil(this.connected() * 0.6))) done(); });
    });
  }
};
function netChanged() {
  const n = Pool.connected(), a = $('#net'), d = $('#netdot');
  if (a) a.textContent = n ? `Conectado a ${n} de ${RELAYS.length} servidores.` : 'Conectando con los servidores…';
  if (d) { d.className = 'netdot ' + (n >= 2 ? 'ok' : n ? '' : 'bad'); d.title = n ? `${n}/${RELAYS.length} servidores` : 'Sin conexión'; }
}

/* ================= Cifrado y firma ================= */
const te = new TextEncoder(), td = new TextDecoder();
const b64 = u => { let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = u => NT.bytesToHex(u);
const aesKey = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
async function seal(key, obj) { const iv = crypto.getRandomValues(new Uint8Array(12)); const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(obj)))); const all = new Uint8Array(12 + ct.length); all.set(iv); all.set(ct, 12); return b64(all); }
async function unseal(key, s) { try { const b = unb64(s); return JSON.parse(td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, key, b.slice(12)))); } catch (e) { return null; } }
const deriveKey = (user, pass) => NT.scrypt(te.encode(pass), te.encode('festiruta-v1:' + user), { N: 2 ** 15, r: 8, p: 1, dkLen: 32 });
const sign = (kind, tags, content) => NT.finalizeEvent({ kind, created_at: Math.floor(Date.now() / 1000), tags, content }, S.sk);
const DMK = {};
async function dmKey(pk) { return DMK[pk] || (DMK[pk] = await aesKey(NT.hkdf(NT.sha256, NT.getConversationKey(S.sk, pk), te.encode('festiruta'), te.encode('dm'), 32))); }

/* ================= Estado ================= */
const S = { sk: null, pk: null, user: '', profiles: {}, events: {}, lists: {}, chats: {}, rates: {}, read: {}, wantProf: new Set() };
try { S.read = JSON.parse(ls.get('fr.read') || '{}'); } catch (e) {}
const BLOCK = new Set((() => { try { return JSON.parse(ls.get('fr.block') || '[]'); } catch (e) { return []; } })());
const nameOf = pk => S.profiles[pk]?.name || S.profiles[pk]?.user || 'Alguien';
const avatar = (pk, cls = '') => { const n = nameOf(pk), h = parseInt(pk.slice(0, 6), 16) % 360; return `<span class="av ${cls}" style="background:hsl(${h} 65% 48%)">${esc(n[0]?.toUpperCase() || '?')}</span>`; };
const slug = s => String(s).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40);
const rid = () => hex(crypto.getRandomValues(new Uint8Array(8)));
const TYPES = { coche: { name: 'Coche', verb: 'plazas en coche', price: '€/plaza' }, casa: { name: 'Dormir', verb: 'sitio para dormir', price: '€/noche' }, grupo: { name: 'Ir juntos', verb: 'gente para ir', price: '' } };

// Lista de eventos: viene dentro de la app (eventos.js) y se actualiza sola desde la web al abrirla
const CATS = { festival: 'Festivales', concierto: 'Conciertos', futbol: 'Fútbol', baloncesto: 'Baloncesto', motor: 'Motor', tenis: 'Tenis', fiesta: 'Fiestas' };
const EVENTS_URL = location.protocol === 'https:' ? 'eventos.json' : 'https://poty12345.github.io/pandi-app/junto/eventos.json';
function takeEvents(d) {
  if (!d || !Array.isArray(d.eventos)) return false;
  for (const e of d.eventos) {
    if (!e || typeof e.id !== 'string' || !e.name) continue;
    const id = slug(e.id); if (!id) continue;
    S.events[id] = { id, name: String(e.name).slice(0, 60), city: String(e.city || '').slice(0, 60), place: String(e.place || '').slice(0, 60), cat: CATS[e.cat] ? e.cat : 'festival', fixed: true,
      date: /^\d{4}-\d{2}-\d{2}$/.test(e.date || '') ? e.date : '', end: /^\d{4}-\d{2}-\d{2}$/.test(e.end || '') ? e.end : '', note: String(e.note || '').slice(0, 200) };
  }
  return true;
}
takeEvents(window.FR_EVENTS);
// Fechas del evento: «9 may 2027» o «7–10 jul 2027»
const MES = ['ene', 'feb', 'mar', 'abr', 'may', 'jun', 'jul', 'ago', 'sep', 'oct', 'nov', 'dic'];
function evWhen(e) {
  if (!e.date) return '';
  const [y, m, d] = e.date.split('-').map(Number);
  if (!e.end || e.end === e.date) return `${d} ${MES[m - 1]} ${y}`;
  const [y2, m2, d2] = e.end.split('-').map(Number);
  return m === m2 && y === y2 ? `${d}–${d2} ${MES[m - 1]} ${y}` : `${d} ${MES[m - 1]} – ${d2} ${MES[m2 - 1]} ${y2}`;
}
const today = () => new Date(Date.now() - 864e5).toISOString().slice(0, 10);
const evPast = e => !!e.date && (e.end || e.date) < today();
try { takeEvents(JSON.parse(ls.get('fr.events') || 'null')); } catch (e) {}
fetch(EVENTS_URL, { cache: 'no-cache' }).then(r => r.ok ? r.json() : null).then(d => { if (takeEvents(d)) { ls.set('fr.events', JSON.stringify(d)); if (curView === 'home') schedRender(); } }).catch(() => {});

/* ================= Interfaz básica ================= */
function toast(t) { const e = $('#toast'); e.textContent = t; e.classList.add('show'); clearTimeout(toast.t); toast.t = setTimeout(() => e.classList.remove('show'), 3200); }
function modal(html) { $('#modal').innerHTML = html; $('#ov').classList.add('show'); }
function closeModal() { $('#ov').classList.remove('show'); $('#modal').innerHTML = ''; }
$('#ov').onclick = e => { if (e.target.id === 'ov') closeModal(); };
const fmtDate = d => { if (!d) return 'fecha por concretar'; const x = new Date(d + 'T12:00:00'); return isNaN(x) ? d : x.toLocaleDateString('es-ES', { weekday: 'short', day: 'numeric', month: 'short' }); };
const fmtTime = ts => { const d = new Date(ts * 1000), now = new Date(); return d.toDateString() === now.toDateString() ? d.toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit' }) : d.toLocaleDateString('es-ES', { day: 'numeric', month: 'short' }); };
const stars = pk => { const r = Object.values(S.rates[pk] || {}); if (!r.length) return '<span class="muted">nuevo</span>'; const avg = r.reduce((a, x) => a + x.stars, 0) / r.length; return `<span class="stars">★ ${avg.toFixed(1)}</span> <span class="muted">(${r.length})</span>`; };

/* ================= Cuenta ================= */
let mode = 'login';
const USER_RE = /^[a-z0-9._]{3,20}$/;
function setMode(m) {
  mode = m; $('#tabLogin').classList.toggle('on', m === 'login'); $('#tabReg').classList.toggle('on', m === 'reg');
  $('#pass2Wrap').hidden = $('#reqs').hidden = $('#termsWrap').hidden = m === 'login';
  $('#aGo').textContent = m === 'login' ? 'Entrar' : 'Crear cuenta'; $('#aErr').textContent = '';
}
$('#tabLogin').onclick = () => setMode('login'); $('#tabReg').onclick = () => setMode('reg');
$('#aUser').oninput = e => { const v = e.target.value.toLowerCase().replace(/\s/g, ''); if (v !== e.target.value) e.target.value = v; };
$('#authForm').onsubmit = async e => {
  e.preventDefault();
  const err = $('#aErr'), go = $('#aGo'), user = $('#aUser').value.trim().toLowerCase(), pass = $('#aPass').value; err.textContent = '';
  if (!USER_RE.test(user)) return err.textContent = 'El usuario debe tener de 3 a 20 letras minúsculas, números, punto o guion bajo.';
  if (mode === 'reg') {
    if (pass.length < 8 || !/[a-zA-Z]/.test(pass) || !/\d/.test(pass)) return err.textContent = 'La contraseña necesita 8 caracteres o más, con letras y números.';
    if (pass !== $('#aPass2').value) return err.textContent = 'Las dos contraseñas no coinciden.';
    if (!$('#aTerms').checked) return err.textContent = 'Tienes que aceptar las condiciones.';
  } else if (!pass) return err.textContent = 'Escribe tu contraseña.';
  if (!Pool.connected()) return err.textContent = 'No hay conexión. Comprueba tu internet.';
  go.disabled = true; go.textContent = mode === 'reg' ? 'Creando tu cuenta…' : 'Entrando…'; await wait(30);
  try {
    const sk = deriveKey(user, pass), pk = NT.getPublicKey(sk);
    const mine = await Pool.query([{ kinds: [K_PROF], authors: [pk], '#d': ['fr-profile'] }], 5000);
    if (mode === 'login' && !mine.length) return err.textContent = 'Usuario o contraseña incorrectos.';
    if (mode === 'reg' && !mine.length) {
      const taken = (await Pool.query([{ kinds: [K_PROF], '#u': [user] }], 4000)).filter(ev => ev.pubkey !== pk);
      if (taken.length) return err.textContent = 'Ese usuario ya existe. Elige otro.';
    }
    await startSession(sk, user, $('#aRemember').checked, mine, mode === 'reg' && !mine.length);
  } catch (ex) { console.error(ex); err.textContent = 'Algo ha fallado. Vuelve a intentarlo.'; }
  finally { go.disabled = false; go.textContent = mode === 'reg' ? 'Crear cuenta' : 'Entrar'; }
};
function takeProfile(ev) {
  let d; try { d = JSON.parse(ev.content); } catch (e) { return; }
  const old = S.profiles[ev.pubkey]; if (old && old.at >= ev.created_at) return;
  S.profiles[ev.pubkey] = { name: String(d.name || '').slice(0, 30), user: String(d.user || '').slice(0, 20), bio: String(d.bio || '').slice(0, 200), city: String(d.city || '').slice(0, 40), at: ev.created_at };
}
async function saveProfile(p) {
  const ev = sign(K_PROF, [['d', 'fr-profile'], ['u', S.user], ['t', TAG]], JSON.stringify(p)); takeProfile(ev); return Pool.publish(ev);
}
async function startSession(sk, user, remember, profEvents, isNew) {
  S.sk = sk; S.pk = NT.getPublicKey(sk); S.user = user;
  if (remember) ls.set('fr.session', JSON.stringify({ sk: hex(sk), user }));
  for (const ev of profEvents || []) takeProfile(ev);
  if (isNew) await saveProfile({ name: user, user, bio: '', city: '' });
  $('#auth').hidden = true; $('#app').hidden = false; netChanged();
  Pool.sub('me', [{ kinds: [K_PROF], authors: [S.pk], '#d': ['fr-profile'] }], ev => { takeProfile(ev); route(); });
  Pool.sub('evs', [{ kinds: [K_EVT], '#t': [TAG + '-ev'], limit: 500 }], ev => {
    let d; try { d = JSON.parse(ev.content); } catch (e) { return; } const id = ev.tags.find(t => t[0] === 'd')?.[1];
    if (!id || S.events[id]?.fixed || !d.name) return; S.events[id] = { id, name: String(d.name).slice(0, 60), city: String(d.city || '').slice(0, 60), by: ev.pubkey }; if (curView === 'home') schedRender();
  });
  subChats(); subRates([S.pk]); route();
}
function logout() { ls.del('fr.session'); location.hash = '#/'; location.reload(); }

/* ================= Perfiles y valoraciones ================= */
let profT = null;
function wantProfiles(pks) { let add = false; for (const pk of pks) if (!S.profiles[pk] && !S.wantProf.has(pk)) { S.wantProf.add(pk); add = true; } if (add) { clearTimeout(profT); profT = setTimeout(() => Pool.sub('profs', [{ kinds: [K_PROF], authors: [...S.wantProf], '#d': ['fr-profile'] }], ev => { takeProfile(ev); schedRender(); }), 300); } }
const rateWant = new Set();
function subRates(pks) {
  let add = false; for (const pk of pks) if (!rateWant.has(pk)) { rateWant.add(pk); add = true; }
  if (add) Pool.sub('rates', [{ kinds: [K_RATE], '#p': [...rateWant] }], ev => {
    const to = ev.tags.find(t => t[0] === 'p')?.[1], d = ev.tags.find(t => t[0] === 'd')?.[1]; if (!to || !d || ev.pubkey === to) return;
    let c; try { c = JSON.parse(ev.content); } catch (e) { return; } const n = Math.round(+c.stars); if (!(n >= 1 && n <= 5)) return;
    const r = (S.rates[to] = S.rates[to] || {}), k = ev.pubkey + ':' + d; if (r[k] && r[k].at >= ev.created_at) return;
    r[k] = { stars: n, text: String(c.text || '').slice(0, 200), by: ev.pubkey, at: ev.created_at }; schedRender();
  });
}

/* ================= Anuncios ================= */
function takeList(ev) {
  const id = ev.tags.find(t => t[0] === 'd')?.[1]; let d; try { d = JSON.parse(ev.content); } catch (e) { return; }
  if (!id || !TYPES[d.type] || BLOCK.has(ev.pubkey)) return;
  const key = ev.pubkey + ':' + id, old = S.lists[key]; if (old && old.at >= ev.created_at) return;
  S.lists[key] = { key, id, by: ev.pubkey, at: ev.created_at, ev: String(d.ev || ''), type: d.type, from: String(d.from || '').slice(0, 60), date: String(d.date || '').slice(0, 10), time: String(d.time || '').slice(0, 5),
    seats: Math.max(0, Math.min(20, +d.seats || 0)), price: Math.max(0, Math.min(999, +d.price || 0)), note: String(d.note || '').slice(0, 400), closed: !!d.closed, taken: Array.isArray(d.taken) ? d.taken.filter(x => /^[0-9a-f]{64}$/.test(x)).slice(0, 20) : [] };
}
async function publishList(l) {
  const ev = sign(K_LIST, [['d', l.id], ['t', 'fr-' + l.ev], ['t', TAG]], JSON.stringify({ ev: l.ev, type: l.type, from: l.from, date: l.date, time: l.time, seats: l.seats, price: l.price, note: l.note, closed: !!l.closed, taken: l.taken || [] }));
  takeList(ev); schedRender(); return Pool.publish(ev);
}
const left = l => Math.max(0, l.seats - l.taken.length);
let evSub = '';
function subEvent(id) { if (evSub === id) return; evSub = id; Pool.sub('lists', [{ kinds: [K_LIST], '#t': ['fr-' + id], limit: 500 }], ev => { takeList(ev); const l = S.lists[ev.pubkey + ':' + ev.tags.find(t => t[0] === 'd')?.[1]]; if (l) { wantProfiles([l.by]); subRates([l.by]); } schedRender(); }); }
// Anuncios concretos de otros (los que has pedido o te han nombrado en un chat)
const listWant = new Map(); let lwT = null;
function wantList(pk, lid) { const k = pk + ':' + lid; if (!lid || listWant.has(k) || S.lists[k]) return; listWant.set(k, [pk, lid]); clearTimeout(lwT);
  lwT = setTimeout(() => { const v = [...listWant.values()]; Pool.sub('wl', [{ kinds: [K_LIST], authors: [...new Set(v.map(x => x[0]))], '#d': [...new Set(v.map(x => x[1]))] }], ev => { takeList(ev); schedRender(); }); }, 300); }
let mineSubbed = false;
function subMine() { if (mineSubbed) return; mineSubbed = true; Pool.sub('mine', [{ kinds: [K_LIST], authors: [S.pk] }], ev => { takeList(ev); schedRender(); }); }

/* ================= Mensajes (cifrados entre los dos) ================= */
function subChats() {
  Pool.sub('chats', [{ kinds: [K_MSG], '#p': [S.pk], limit: 1000 }, { kinds: [K_MSG], authors: [S.pk], limit: 1000 }], async ev => {
    const other = ev.pubkey === S.pk ? ev.tags.find(t => t[0] === 'p')?.[1] : ev.pubkey; if (!other || !/^[0-9a-f]{64}$/.test(other) || BLOCK.has(other)) return;
    const d = await unseal(await dmKey(other), ev.content); if (!d || !['msg', 'req', 'ok', 'no'].includes(d.t)) return;
    const c = (S.chats[other] = S.chats[other] || { pk: other, msgs: [] }); if (c.msgs.some(m => m.id === ev.id)) return;
    c.msgs.push({ id: ev.id, mine: ev.pubkey === S.pk, t: d.t, text: String(d.text || '').slice(0, 1000), lid: String(d.lid || ''), lev: String(d.lev || ''), at: ev.created_at });
    c.msgs.sort((a, b) => a.at - b.at); wantProfiles([other]); subRates([other]);
    // Si te piden plaza en uno de tus anuncios, se carga el anuncio para poder aceptar
    if (d.lid) { if (ev.pubkey === S.pk && d.t === 'req') wantList(other, d.lid); else if (d.t === 'req') subMine(); else wantList(ev.pubkey === S.pk ? S.pk : other, d.lid); if (d.t !== 'req') subMine(); }
    schedRender(); badge();
  });
}
async function sendMsg(pk, obj) {
  const ev = sign(K_MSG, [['p', pk], ['t', TAG]], await seal(await dmKey(pk), obj));
  const ok = await Pool.publish(ev); if (!ok) toast('No se ha podido enviar. Mira tu conexión.'); return ok;
}
const unreadOf = c => c.msgs.filter(m => !m.mine && m.at > (S.read[c.pk] || 0)).length;
function badge() { const n = Object.values(S.chats).reduce((a, c) => a + unreadOf(c), 0); const b = $('#unread'); if (b) { b.hidden = !n; b.textContent = n > 9 ? '9+' : n; } }
// Estado de tu petición en un anuncio: none · req (esperando) · ok · no
function reqState(pk, lid) {
  const c = S.chats[pk]; if (!c) return 'none'; let st = 'none';
  for (const m of c.msgs) if (m.lid === lid) { if (m.t === 'req' && m.mine) st = 'req'; else if ((m.t === 'ok' || m.t === 'no') && !m.mine) st = m.t; else if (m.t === 'req' && !m.mine) st = st; }
  return st;
}

/* ================= Pantallas ================= */
let curView = '', renderT = null;
function schedRender() { clearTimeout(renderT); renderT = setTimeout(route, 120); }
function route() {
  if (!S.sk) return;
  const h = location.hash.replace(/^#\/?/, '').split('/'), v = $('#view'); const keep = document.activeElement && v.contains(document.activeElement) && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName) && document.activeElement.id !== 'chatIn';
  if (keep && renderT !== null) { renderT = null; return; }
  renderT = null;
  document.querySelectorAll('[data-nav]').forEach(a => a.classList.toggle('on', a.dataset.nav === (h[0] === 'e' ? 'home' : h[0] === 'chat' ? 'msgs' : h[0] || 'home')));
  if (h[0] === 'e' && h[1]) { curView = 'event'; return viewEvent(decodeURIComponent(h[1]), h[2] || 'coche'); }
  if (h[0] === 'mis') { curView = 'mis'; return viewMine(); }
  if (h[0] === 'msgs') { curView = 'msgs'; return viewChats(); }
  if (h[0] === 'chat' && h[1]) { curView = 'chat'; return viewChat(h[1]); }
  if (h[0] === 'u' && h[1]) { curView = 'user'; return viewUser(h[1]); }
  if (h[0] === 'yo') { curView = 'yo'; return viewMe(); }
  curView = 'home'; viewHome();
}
addEventListener('hashchange', () => { scrollTo(0, 0); route(); });

let homeQ = '', homeCat = '';
function viewHome() {
  const q = slug(homeQ).replace(/-/g, ' '), evs = Object.values(S.events).filter(e => (!homeCat || (e.cat || 'otros') === homeCat) && (!q || slug(e.name + ' ' + e.city + ' ' + (e.place || '')).replace(/-/g, ' ').includes(q))).filter(e => !evPast(e)).sort((a, b) => (b.date ? 1 : 0) - (a.date ? 1 : 0) || (a.date || '').localeCompare(b.date || '') || (b.fixed ? 1 : 0) - (a.fixed ? 1 : 0) || a.name.localeCompare(b.name));
  $('#view').innerHTML = `<section class="hero"><h2>¿A qué evento vas?</h2><p>Encuentra coche, sitio para dormir o gente con quien ir. Pagáis entre vosotros, sin comisiones.</p>
   <input id="q" class="search" placeholder="Busca festival, equipo, ciudad…" value="${esc(homeQ)}"></section>
   <div class="chips"><button data-cat="" class="${homeCat ? '' : 'on'}">Todo</button>${Object.entries(CATS).map(([k, n]) => `<button data-cat="${k}" class="${homeCat === k ? 'on' : ''}">${n}</button>`).join('')}<button data-cat="otros" class="${homeCat === 'otros' ? 'on' : ''}">Otros</button></div>
   <div class="evlist">${evs.map(e => `<a class="evcard card" href="#/e/${encodeURIComponent(e.id)}"><span class="evico">${esc(e.name[0])}</span><span><b>${esc(e.name)}</b><small>${e.date ? `<em>${esc(evWhen(e))}</em> · ` : ''}${esc([e.place, e.city].filter(Boolean).join(' · '))}</small></span><span class="go">›</span></a>`).join('') || '<p class="empty">No hay ningún evento con ese nombre.</p>'}</div>
   <button class="btn ghost wide" id="newEv">+ Añadir otro evento (concierto, partido…)</button>`;
  const qi = $('#q'); qi.oninput = () => { homeQ = qi.value; const p = qi.selectionStart; viewHome(); const n = $('#q'); n.focus(); n.setSelectionRange(p, p); };
  $('#newEv').onclick = newEventModal;
  document.querySelectorAll('[data-cat]').forEach(c => c.onclick = () => { homeCat = c.dataset.cat; viewHome(); });
}
function newEventModal() {
  modal(`<h3>Añadir un evento</h3><p class="note">Un concierto, un partido, una feria… Aparecerá para todos.</p>
   <label class="fl">Nombre<input id="evName" maxlength="60" placeholder="Bad Bunny en el Metropolitano"></label>
   <label class="fl">Ciudad<input id="evCity" maxlength="60" placeholder="Madrid"></label>
   <div class="row"><button class="btn ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">Añadir</button></div>`);
  $('#mNo').onclick = closeModal;
  $('#mOk').onclick = async () => {
    const name = $('#evName').value.trim(), city = $('#evCity').value.trim(); if (name.length < 3) return toast('Escribe el nombre del evento.');
    const id = slug(name + '-' + city); if (!id) return;
    if (!S.events[id]) { S.events[id] = { id, name, city, by: S.pk }; await Pool.publish(sign(K_EVT, [['d', id], ['t', TAG + '-ev']], JSON.stringify({ name, city }))); }
    closeModal(); location.hash = '#/e/' + encodeURIComponent(id);
  };
}

function listCard(l, showEv) {
  const T = TYPES[l.type], st = l.by === S.pk ? 'mine' : reqState(l.by, l.id), n = left(l), ev = S.events[l.ev];
  return `<div class="lcard card ${l.closed ? 'closed' : ''}">
   <div class="lhead"><a href="#/u/${l.by}" class="who">${avatar(l.by)}<span><b>${esc(nameOf(l.by))}</b><small>${stars(l.by)}</small></span></a><span class="tag">${T.name}</span></div>
   ${showEv && ev ? `<p class="lev">${esc(ev.name)}</p>` : ''}
   <p class="lroute">${l.type === 'casa' ? `En <b>${esc(l.from || 'la zona del evento')}</b>` : `Desde <b>${esc(l.from || '¿?')}</b>`} · ${esc(fmtDate(l.date))}${l.time ? ' · ' + esc(l.time) : ''}</p>
   ${l.note ? `<p class="lnote">${esc(l.note)}</p>` : ''}
   <div class="lfoot"><span>${l.type === 'grupo' ? `${l.seats ? `Buscan ${l.seats} persona${l.seats > 1 ? 's' : ''}` : 'Buscan gente'}` : `<b class="price">${l.price ? l.price + ' ' + T.price : 'Gratis'}</b> · ${l.closed ? 'cerrado' : n ? `${n} libre${n > 1 ? 's' : ''}` : 'completo'}`}</span>
   ${st === 'mine' ? `<a class="btn sm ghost" href="#/mis">Gestionar</a>` : l.closed || (!n && l.type !== 'grupo') ? '' : st === 'req' ? '<span class="pill">Pedida, esperando respuesta</span>' : st === 'ok' ? `<a class="btn sm" href="#/chat/${l.by}">Te ha aceptado · Chat</a>` : st === 'no' ? '<span class="pill no">No aceptada</span>' : `<button class="btn sm" data-ask="${l.key}">${l.type === 'grupo' ? 'Me apunto' : 'Pedir plaza'}</button>`}</div></div>`;
}
function bindAsk() {
  document.querySelectorAll('[data-ask]').forEach(b => b.onclick = () => {
    const l = S.lists[b.dataset.ask]; if (!l) return;
    modal(`<h3>${l.type === 'grupo' ? 'Apuntarte' : 'Pedir plaza'} a ${esc(nameOf(l.by))}</h3>
     <label class="fl">Mensaje<textarea id="askT" maxlength="400" rows="3">¡Hola! Me interesa${l.type === 'coche' ? ' una plaza' : l.type === 'casa' ? ' el alojamiento' : ' ir con vosotros'}. ¿Sigue libre?</textarea></label>
     <p class="note">No adelantes dinero a desconocidos: pagad en mano o por Bizum al veros.</p>
     <div class="row"><button class="btn ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">Enviar</button></div>`);
    $('#mNo').onclick = closeModal;
    $('#mOk').onclick = async () => { const t = $('#askT').value.trim().slice(0, 400); $('#mOk').disabled = true; if (await sendMsg(l.by, { t: 'req', lid: l.id, lev: l.ev, text: t })) { closeModal(); toast('Petición enviada. Te avisará por Mensajes.'); } else $('#mOk').disabled = false; };
  });
}
let fromQ = '';
function viewEvent(id, tab) {
  const e = S.events[id] || { id, name: id.replace(/-/g, ' '), city: '' }; subEvent(id); if (!TYPES[tab]) tab = 'coche';
  const q = slug(fromQ), all = Object.values(S.lists).filter(l => l.ev === id && !l.closed);
  const ls2 = all.filter(l => l.type === tab && (!q || slug(l.from).includes(q))).sort((a, b) => (a.date || '9').localeCompare(b.date || '9') || b.at - a.at);
  $('#view').innerHTML = `<a class="back" href="#/">‹ Eventos</a><section class="evhead"><h2>${esc(e.name)}</h2>${e.date ? `<p class="evwhen">${esc(evWhen(e))}</p>` : ''}<p>${esc([e.place, e.city].filter(Boolean).join(' · '))}</p>${e.note ? `<p class="evnote">${esc(e.note)}</p>` : ''}</section>
   <div class="seg">${Object.entries(TYPES).map(([k, T]) => `<a href="#/e/${encodeURIComponent(id)}/${k}" class="${k === tab ? 'on' : ''}">${T.name}<i>${all.filter(l => l.type === k).length}</i></a>`).join('')}</div>
   ${tab !== 'casa' ? `<input id="from" class="search" placeholder="¿Desde dónde sales? (ciudad)" value="${esc(fromQ)}">` : ''}
   <div class="lists">${ls2.map(l => listCard(l)).join('') || `<p class="empty">${q ? 'Nadie sale desde ahí todavía.' : 'Todavía no hay anuncios aquí.'} Publica tú el primero.</p>`}</div>
   <button class="fab" id="pub">+ Publicar</button>`;
  const f = $('#from'); if (f) f.oninput = () => { fromQ = f.value; const p = f.selectionStart; viewEvent(id, tab); const n = $('#from'); n.focus(); n.setSelectionRange(p, p); };
  $('#pub').onclick = () => publishModal(id, tab); bindAsk(); wantProfiles(ls2.map(l => l.by));
}
function publishModal(evId, type, edit) {
  const l = edit || { type, from: S.profiles[S.pk]?.city || '', date: S.events[evId]?.date || '', time: '', seats: type === 'coche' ? 3 : type === 'casa' ? 2 : 1, price: 0, note: '' };
  modal(`<h3>${edit ? 'Editar anuncio' : 'Publicar anuncio'}</h3>
   <div class="seg mini">${Object.entries(TYPES).map(([k, T]) => `<button type="button" data-t="${k}" class="${k === l.type ? 'on' : ''}">${T.name}</button>`).join('')}</div>
   <label class="fl" id="fromL">${l.type === 'casa' ? 'Dónde está (zona)' : 'Sales desde (ciudad)'}<input id="pFrom" maxlength="60" value="${esc(l.from)}"></label>
   <div class="row2"><label class="fl">Día<input id="pDate" type="date" value="${esc(l.date)}"></label><label class="fl" id="timeL">Hora<input id="pTime" type="time" value="${esc(l.time)}"></label></div>
   <div class="row2"><label class="fl" id="seatsL">Plazas<input id="pSeats" type="number" min="1" max="20" value="${l.seats}"></label><label class="fl" id="priceL">Precio (${TYPES[l.type].price || '€'})<input id="pPrice" type="number" min="0" max="999" step="0.5" value="${l.price}"></label></div>
   <label class="fl">Detalles<textarea id="pNote" maxlength="400" rows="3" placeholder="Vuelta el domingo, sitio para mochilas, música…">${esc(l.note)}</textarea></label>
   <p class="note">No pongas tu teléfono: hablaréis por el chat de Junto. Cobra solo el coste (gasolina, peajes, alojamiento), no hagas negocio.</p>
   <div class="row"><button class="btn ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">${edit ? 'Guardar' : 'Publicar'}</button></div>`);
  let t = l.type;
  const sync = () => { document.querySelectorAll('[data-t]').forEach(b => b.classList.toggle('on', b.dataset.t === t)); $('#fromL').firstChild.textContent = t === 'casa' ? 'Dónde está (zona)' : 'Sales desde (ciudad)'; $('#timeL').hidden = t === 'casa'; $('#priceL').hidden = t === 'grupo'; $('#priceL').firstChild.textContent = `Precio (${TYPES[t].price || '€'})`; $('#seatsL').firstChild.textContent = t === 'grupo' ? 'Cuántos buscáis' : 'Plazas'; };
  document.querySelectorAll('[data-t]').forEach(b => b.onclick = () => { t = b.dataset.t; sync(); }); sync();
  $('#mNo').onclick = closeModal;
  $('#mOk').onclick = async () => {
    const from = $('#pFrom').value.trim(); if (t !== 'grupo' && from.length < 2) return toast(t === 'casa' ? 'Pon la zona del alojamiento.' : 'Pon desde qué ciudad sales.');
    const n = { id: edit?.id || rid(), ev: evId, type: t, from, date: $('#pDate').value, time: t === 'casa' ? '' : $('#pTime').value, seats: Math.max(1, Math.min(20, +$('#pSeats').value || 1)), price: t === 'grupo' ? 0 : Math.max(0, Math.min(999, +$('#pPrice').value || 0)), note: $('#pNote').value.trim(), closed: false, taken: edit?.taken || [] };
    $('#mOk').disabled = true; const ok = await publishList(n); closeModal(); toast(ok ? '¡Publicado!' : 'Guardado; se enviará cuando haya conexión.'); subMine();
  };
}

function viewMine() {
  subMine();
  const mine = Object.values(S.lists).filter(l => l.by === S.pk).sort((a, b) => b.at - a.at);
  const asked = []; for (const c of Object.values(S.chats)) for (const m of c.msgs) if (m.mine && m.t === 'req') { const l = S.lists[c.pk + ':' + m.lid]; if (l && !asked.includes(l)) asked.push(l); else if (!l) wantList(c.pk, m.lid); }
  $('#view').innerHTML = `<h2 class="ttl">Mis viajes</h2>
   <h4 class="sec">Mis anuncios</h4>${mine.map(l => `${listCard(l, true)}<div class="mbar">${l.closed ? `<button class="btn sm ghost" data-reopen="${l.key}">Volver a abrir</button>` : `<button class="btn sm ghost" data-edit="${l.key}">Editar</button><button class="btn sm ghost" data-close="${l.key}">Cerrar</button>`}${l.taken.length ? `<span class="muted">Con: ${l.taken.map(pk => `<a href="#/chat/${pk}">${esc(nameOf(pk))}</a>`).join(', ')}</span>` : ''}</div>`).join('') || '<p class="empty">Aún no has publicado nada. Entra en un evento y pulsa «+ Publicar».</p>'}
   <h4 class="sec">Plazas que he pedido</h4>${asked.map(l => listCard(l, true)).join('') || '<p class="empty">Todavía no has pedido ninguna plaza.</p>'}`;
  const find = k => S.lists[k];
  document.querySelectorAll('[data-edit]').forEach(b => b.onclick = () => { const l = find(b.dataset.edit); publishModal(l.ev, l.type, l); });
  document.querySelectorAll('[data-close]').forEach(b => b.onclick = async () => { const l = find(b.dataset.close); await publishList({ ...l, closed: true }); toast('Anuncio cerrado.'); });
  document.querySelectorAll('[data-reopen]').forEach(b => b.onclick = async () => { const l = find(b.dataset.reopen); await publishList({ ...l, closed: false }); toast('Anuncio abierto otra vez.'); });
  bindAsk(); wantProfiles(asked.map(l => l.by));
}

function viewChats() {
  const cs = Object.values(S.chats).filter(c => c.msgs.length).sort((a, b) => b.msgs[b.msgs.length - 1].at - a.msgs[a.msgs.length - 1].at);
  $('#view').innerHTML = `<h2 class="ttl">Mensajes</h2>${cs.map(c => { const m = c.msgs[c.msgs.length - 1], u = unreadOf(c);
    return `<a class="crow card" href="#/chat/${c.pk}">${avatar(c.pk)}<span><b>${esc(nameOf(c.pk))}</b><small>${m.mine ? 'Tú: ' : ''}${esc(m.t === 'req' ? 'Petición de plaza' : m.t === 'ok' ? 'Plaza aceptada' : m.t === 'no' ? 'Plaza no aceptada' : m.text).slice(0, 60)}</small></span><span class="cmeta"><small>${fmtTime(m.at)}</small>${u ? `<i>${u}</i>` : ''}</span></a>`; }).join('') || '<p class="empty">Aquí verás las peticiones de plaza y tus chats.</p>'}`;
}
function viewChat(pk) {
  if (!/^[0-9a-f]{64}$/.test(pk)) return (location.hash = '#/msgs');
  const c = S.chats[pk] || { pk, msgs: [] }; wantProfiles([pk]); subRates([pk]); subMine();
  if (c.msgs.length) { S.read[pk] = c.msgs[c.msgs.length - 1].at; ls.set('fr.read', JSON.stringify(S.read)); badge(); }
  const draft = $('#chatIn')?.value || '', focused = document.activeElement?.id === 'chatIn';
  const accepted = c.msgs.some(m => m.t === 'ok'), rated = Object.values(S.rates[pk] || {}).some(r => r.by === S.pk);
  $('#view').innerHTML = `<a class="back" href="#/msgs">‹ Mensajes</a><div class="chathead"><a href="#/u/${pk}" class="who">${avatar(pk)}<span><b>${esc(nameOf(pk))}</b><small>${stars(pk)}</small></span></a>${accepted ? `<button class="btn sm ghost" id="rate">${rated ? 'Cambiar valoración' : 'Valorar'}</button>` : ''}</div>
   <div class="msgs" id="msgs">${c.msgs.map(m => msgHtml(pk, m)).join('') || '<p class="empty">Escribe para empezar.</p>'}</div>
   <form class="composer" id="chatF"><input id="chatIn" maxlength="1000" placeholder="Escribe un mensaje…" autocomplete="off" value="${esc(draft)}"><button class="btn">Enviar</button></form>`;
  const box = $('#msgs'); box.scrollTop = box.scrollHeight; if (focused) $('#chatIn').focus();
  $('#chatF').onsubmit = async e => { e.preventDefault(); const i = $('#chatIn'), t = i.value.trim(); if (!t) return; i.value = ''; await sendMsg(pk, { t: 'msg', text: t }); };
  document.querySelectorAll('[data-acc]').forEach(b => b.onclick = () => answerReq(pk, b.dataset.acc, b.dataset.yes === '1'));
  if ($('#rate')) $('#rate').onclick = () => rateModal(pk);
}
function msgHtml(pk, m) {
  if (m.t === 'msg') return `<div class="msg ${m.mine ? 'me' : ''}"><p>${esc(m.text)}</p><small>${fmtTime(m.at)}</small></div>`;
  const l = S.lists[(m.mine ? pk : S.pk) + ':' + m.lid] || S.lists[(m.mine ? S.pk : pk) + ':' + m.lid], T = l ? TYPES[l.type] : null, ev = l ? S.events[l.ev] : null;
  const what = l ? `${T.name}${ev ? ' · ' + esc(ev.name) : ''} · ${esc(fmtDate(l.date))}` : 'un anuncio';
  if (m.t === 'req') {
    const answered = S.chats[pk].msgs.some(x => x.lid === m.lid && (x.t === 'ok' || x.t === 'no') && x.at >= m.at);
    return `<div class="msg sys ${m.mine ? 'me' : ''}"><p class="reqline">${m.mine ? 'Has pedido' : `<b>${esc(nameOf(pk))}</b> pide`} plaza en ${what}</p>${m.text ? `<p>${esc(m.text)}</p>` : ''}
     ${!m.mine && !answered && l && l.by === S.pk ? `<div class="row"><button class="btn sm ghost" data-acc="${esc(m.lid)}" data-yes="0">Rechazar</button><button class="btn sm" data-acc="${esc(m.lid)}" data-yes="1">Aceptar</button></div>` : ''}<small>${fmtTime(m.at)}</small></div>`;
  }
  return `<div class="msg sys ${m.mine ? 'me' : ''}"><p class="reqline">${m.t === 'ok' ? `${m.mine ? 'Has aceptado' : 'Te ha aceptado'} en ${what}. Quedad por aquí y pagad al veros.` : `${m.mine ? 'Has rechazado' : 'No te ha aceptado'} la petición de ${what}.`}</p><small>${fmtTime(m.at)}</small></div>`;
}
async function answerReq(pk, lid, yes) {
  const l = S.lists[S.pk + ':' + lid]; if (!l) return toast('No encuentro ese anuncio. Espera un momento y vuelve a probar.');
  if (yes && l.type !== 'grupo' && !left(l) && !l.taken.includes(pk)) return toast('Ya no te quedan plazas libres en ese anuncio.');
  await sendMsg(pk, { t: yes ? 'ok' : 'no', lid, lev: l.ev });
  if (yes && !l.taken.includes(pk)) await publishList({ ...l, taken: [...l.taken, pk] });
  toast(yes ? 'Aceptado. Se quita una plaza libre del anuncio.' : 'Petición rechazada.');
}
function rateModal(pk) {
  let n = 5;
  modal(`<h3>Valorar a ${esc(nameOf(pk))}</h3><div class="starpick">${[1, 2, 3, 4, 5].map(i => `<button type="button" data-s="${i}">★</button>`).join('')}</div>
   <label class="fl">Comentario (opcional)<textarea id="rT" maxlength="200" rows="2" placeholder="Puntual, buen rollo…"></textarea></label>
   <div class="row"><button class="btn ghost" id="mNo">Cancelar</button><button class="btn" id="mOk">Guardar</button></div>`);
  const paint = () => document.querySelectorAll('[data-s]').forEach(b => b.classList.toggle('on', +b.dataset.s <= n)); paint();
  document.querySelectorAll('[data-s]').forEach(b => b.onclick = () => { n = +b.dataset.s; paint(); });
  $('#mNo').onclick = closeModal;
  $('#mOk').onclick = async () => { await Pool.publish(sign(K_RATE, [['d', pk], ['p', pk], ['t', TAG]], JSON.stringify({ stars: n, text: $('#rT').value.trim() }))); closeModal(); toast('¡Gracias por valorar!'); };
}
function viewUser(pk) {
  if (!/^[0-9a-f]{64}$/.test(pk)) return (location.hash = '#/');
  wantProfiles([pk]); subRates([pk]); const p = S.profiles[pk] || {}, r = Object.values(S.rates[pk] || {}).sort((a, b) => b.at - a.at);
  $('#view').innerHTML = `<a class="back" href="javascript:history.back()">‹ Volver</a><section class="prof card">${avatar(pk, 'big')}<h2>${esc(nameOf(pk))}</h2><p class="muted">@${esc(p.user || '')}${p.city ? ' · ' + esc(p.city) : ''}</p><p>${stars(pk)}</p>${p.bio ? `<p>${esc(p.bio)}</p>` : ''}
   ${pk !== S.pk ? `<div class="row"><a class="btn" href="#/chat/${pk}">Escribir</a><button class="btn ghost" id="blk">${BLOCK.has(pk) ? 'Desbloquear' : 'Bloquear'}</button></div>` : ''}</section>
   <h4 class="sec">Valoraciones</h4>${r.map(x => `<div class="card rv"><b class="stars">${'★'.repeat(x.stars)}${'☆'.repeat(5 - x.stars)}</b> <span class="muted">de ${esc(nameOf(x.by))}</span>${x.text ? `<p>${esc(x.text)}</p>` : ''}</div>`).join('') || '<p class="empty">Todavía no tiene valoraciones.</p>'}`;
  wantProfiles(r.map(x => x.by));
  if ($('#blk')) $('#blk').onclick = () => { BLOCK.has(pk) ? BLOCK.delete(pk) : BLOCK.add(pk); ls.set('fr.block', JSON.stringify([...BLOCK])); toast(BLOCK.has(pk) ? 'Bloqueado: no verás sus anuncios ni mensajes.' : 'Desbloqueado.'); if (BLOCK.has(pk)) { delete S.chats[pk]; for (const k of Object.keys(S.lists)) if (S.lists[k].by === pk) delete S.lists[k]; } route(); };
}
function viewMe() {
  const p = S.profiles[S.pk] || { name: S.user };
  $('#view').innerHTML = `<h2 class="ttl">Tu perfil</h2><section class="prof card">${avatar(S.pk, 'big')}<p class="muted">@${esc(S.user)}</p><p>${stars(S.pk)}</p></section>
   <div class="card form"><label class="fl">Nombre<input id="mName" maxlength="30" value="${esc(p.name || '')}"></label>
   <label class="fl">Tu ciudad<input id="mCity" maxlength="40" value="${esc(p.city || '')}" placeholder="Para rellenar tus anuncios"></label>
   <label class="fl">Sobre ti<textarea id="mBio" maxlength="200" rows="2" placeholder="Me flipa el techno, soy puntual…">${esc(p.bio || '')}</textarea></label>
   <button class="btn wide" id="mSave">Guardar</button></div>
   <div class="card tips"><b>Viaja con cabeza</b><ul><li>Pagad al veros (en mano o Bizum), nunca por adelantado a desconocidos.</li><li>Mira las valoraciones y habla antes por el chat.</li><li>Si alguien te da mala espina, bloquéalo desde su perfil.</li></ul></div>
   <p class="center"><a href="condiciones.html" target="_blank">Condiciones</a> · <a href="#" id="out">Cerrar sesión</a></p>`;
  $('#mSave').onclick = async () => { await saveProfile({ name: $('#mName').value.trim() || S.user, user: S.user, city: $('#mCity').value.trim(), bio: $('#mBio').value.trim() }); toast('Perfil guardado.'); route(); };
  $('#out').onclick = e => { e.preventDefault(); logout(); };
}

/* ================= Arranque ================= */
Pool.start(); netChanged();
(async () => {
  let s = null; try { s = JSON.parse(ls.get('fr.session') || 'null'); } catch (e) {}
  if (!s || !/^[0-9a-f]{64}$/.test(s.sk || '')) return;
  for (let i = 0; i < 40 && !Pool.connected(); i++) await wait(150);
  await startSession(NT.hexToBytes(s.sk), s.user, true, [], false);
})();
if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
if (/[?&]debug\b/.test(location.search)) window.__fr = { S, Pool };
}
