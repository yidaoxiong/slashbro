'use strict';
const one = (css) => document.querySelector(css);
const pills = Array.from(document.querySelectorAll('[data-group]'));
const cards = Array.from(document.querySelectorAll('a.card'));
const search = one('#search');
const allTitle = one('#all-title').firstChild;
const normalize = text => text.normalize('NFKC').toLowerCase().replace(/[.\s·_-]+/g, '');
const index = cards.map(card => normalize(card.textContent + card.dataset.keys + card.hostname));
let filter = 'all';
function show(group = filter) {
  filter = group;
  const needle = normalize(search.value);
  pills.forEach(btn => {
    const selected = btn.dataset.group === group;
    btn.setAttribute('aria-pressed', String(selected));
    if (selected) allTitle.nodeValue = (needle ? '搜索结果' : group === 'all' ? '全部作品' : btn.textContent) + ' ';
  });
  let count = 0;
  cards.forEach((card, i) => {
    card.hidden = (group !== 'all' && card.dataset.category !== group) || !index[i].includes(needle);
    if (!card.hidden) count++;
  });
  one('#n').textContent = String(count);
  one('.empty').hidden = count > 0;
}
function reset() {
  search.value = '';
  show('all');
}
pills.forEach(btn => btn.addEventListener('click', () => show(btn.dataset.group)));
search.addEventListener('input', () => show());
one('.empty button').addEventListener('click', () => { reset(); search.focus(); });
for (const a of document.querySelectorAll('a[href="#projects"]')) a.addEventListener('click', reset);
document.addEventListener('keydown', e => {
  if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey && !one('#signin').open && document.activeElement !== search) {
    e.preventDefault();
    search.focus();
  }
});
let lastCard;
one('.lucky').addEventListener('click', () => {
  const pool = cards.filter(card => card !== lastCard);
  lastCard = pool[Math.floor(Math.random() * pool.length)];
  lastCard.click();
});

const dialog = one('#signin');
const account = one('.account');
const auth = one('#auth');
const signed = one('#signed');
const message = one('#error');
const reveal = one('.reveal');
const password = auth.elements.password;
const submit = auth.querySelector('[type=submit]');
const logout = one('#logout');
const loginTitle = one('#signin-title');
let who = null, revision = 0;
const web = document.location.hostname === 'www.slashbro.top';
const connected = ['wealth','copilot','english-slashword'];
const params = new URL(location.href).searchParams;
const targetApp = params.get('app');
// Allow known courses only. Never redirect to a URL supplied by the browser.
const lessons = new Map([
  ['chinese-review', ['/', '/?lesson=am', '/?lesson=pm']],
  ['maths-review', ['/', '/pm/', '/exam/']],
  ['math-review', ['/', '/pm/', '/exam/']],
  ['english-review', ['/', '/jan1', '/jan2', '/jan1.html', '/jan2.html']],
]);
const allowed = lessons.get(targetApp);
const back = params.get('back');
const destination = allowed ? (allowed.includes(back) ? back : '/') :
  connected.includes(targetApp) ? '/_account/' : '';
const returnApp = destination ? 'https://' + targetApp + '.slashbro.top' + destination : '';
let returning = Boolean(returnApp) && web;
account.hidden = !web;

function reflect(user) {
  who = user?.username || null;
  account.querySelector('span').textContent = who || '登录';
  loginTitle.textContent = who ? '我的账号' : '登录游乐场';
  one('#help').hidden = !!who;
  one('#signed-info').textContent = who ? '当前账号为 ' + who + '。退出后，使用同一账号的网页也会退出登录。' : '';
  signed.hidden = !who;
  auth.hidden = !!who;
  // These entrances include both a personal profile and the legacy edition.
  for (const card of cards) {
    const name = card.hostname.split('.')[0];
    if (connected.includes(name) && web) {
      // The word trainer also supports offline guest study.
      card.pathname = name === 'english-slashword' && !who ? '/' : '/_account/';
    }
  }
}
async function api(payload) {
  const res = await fetch('/api/auth', {
    method: payload ? 'POST' : 'GET', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
    headers: payload ? { 'Content-Type':'application/json' } : {},
    body: payload ? JSON.stringify(payload) : undefined,
    signal: AbortSignal.timeout(15000),
  });
  if (res.status === 401 || res.status === 400) throw new Error('账号或密码有误，请重新输入。');
  if (res.status === 429) throw new Error('操作过于频繁，请稍后再试。');
  if (!res.ok) throw new Error('账号服务暂时不可用，请稍后再试。');
  return res.json();
}
async function refresh() {
  if (!web) return;
  const n = ++revision;
  try {
    const data = await api();
    if (n === revision) reflect(data.user);
  } catch { if (n === revision) reflect(null); }
}
async function derive(raw,salt) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(raw), 'PBKDF2', false, ['deriveBits']);
  const bytes = Uint8Array.from(atob(salt.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
  const proof = await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',iterations:210000,salt:bytes},key,256);
  return btoa(String.fromCharCode(...new Uint8Array(proof))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function see(open) {
  password.type = open ? 'text' : 'password';
  reveal.setAttribute('aria-pressed', String(open));
  reveal.setAttribute('aria-label', open ? '隐藏密码' : '显示密码');
}
function fail(e) {
  return e?.name === 'Error' ? e.message : '连接失败，请检查网络后再试。';
}
reveal.onclick = () => see(password.type === 'password');
account.onclick = () => {
  message.textContent = '';
  dialog.showModal();
  (who ? logout : auth.elements.username).focus();
};
one('.close').onclick = () => dialog.close();
dialog.addEventListener('close', () => {
  auth.reset(); see(false);
  if(returning && !who){returning=false;history.replaceState(null,'','/');}
});
dialog.addEventListener('click', e => {
  const r = dialog.getBoundingClientRect();
  if (e.target === dialog && (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom)) dialog.close();
});
auth.onsubmit = async e => {
  e.preventDefault();
  if (submit.disabled) return;
  ++revision;
  const username = auth.elements.username.value.trim();
  const raw = password.value;
  submit.disabled = true;
  submit.textContent = '正在登录…';
  message.textContent = '';
  try {
    const challenge = await api({action:'challenge',username});
    if (!dialog.open) return;
    const proof = challenge.scheme === 'client-v1' ? {passwordProof:await derive(raw,challenge.salt)} : {password:raw};
    if (!dialog.open) return;
    const result = await api({action:'login',username,...proof});
    if (!result.user?.username) throw new Error('登录未完成，请重试。');
    ++revision;
    reflect(result.user);
    dialog.close();
    if (returning) location.replace(returnApp);
  } catch (e) {
    message.textContent = fail(e);
    password.select();
  } finally {
    submit.textContent = '登录';
    submit.disabled = false;
  }
};
logout.onclick = async () => {
  ++revision;
  logout.disabled = true;
  try { await api({action:'logout'}); ++revision; reflect(null); dialog.close(); }
  catch(e) { one('#signed-info').textContent = '退出未完成。' + fail(e); }
  finally { logout.disabled = false; }
};
window.addEventListener('pageshow', e => { if (e.persisted) refresh(); });
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && !dialog.open) refresh();
});
reflect(null);
refresh().then(()=>{
  if (!returning) return;
  if (who) location.replace(returnApp);
  else if(!dialog.open) account.click();
});
