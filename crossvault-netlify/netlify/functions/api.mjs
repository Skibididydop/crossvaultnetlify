import { getStore } from '@netlify/blobs';
import { OAuth2Client } from 'google-auth-library';
import crypto from 'node:crypto';

/* ============================================================
   CrossVault API — single Netlify Function, routed at /api
   Storage: Netlify Blobs (no external DB or keys needed).
   All trust-sensitive logic (auth, rep, moderation) is enforced
   here on the server; the browser is never trusted.
   ============================================================ */

const DAY = 86400000;
const CURS = ['robux','rlcredits','csskins','vbucks'];
const COOKIE = 'cv';
const SESSION_DAYS = 30;

/* ---- blob stores (strong consistency for read-after-write) ---- */
const S = (name) => getStore({ name, consistency: 'strong' });
async function getAll(store){
  const { blobs } = await store.list();
  const out = [];
  for (const b of blobs){ const v = await store.get(b.key, { type: 'json' }); if (v) out.push(v); }
  return out;
}

/* ---- passwords (scrypt, salted) ---- */
function hashPw(pw, salt){ return crypto.scryptSync(String(pw), salt, 32).toString('hex'); }
function makePw(pw){ const salt = crypto.randomBytes(16).toString('hex'); return { salt, hash: hashPw(pw, salt) }; }
function checkPw(pw, rec){
  if (!rec || !rec.salt || !rec.hash) return false;
  const h = hashPw(pw, rec.salt);
  try { return crypto.timingSafeEqual(Buffer.from(h), Buffer.from(rec.hash)); } catch { return false; }
}

/* ---- helpers ---- */
const J = (obj, init = {}) =>
  new Response(JSON.stringify(obj), { status: init.status || 200, headers: { 'content-type': 'application/json', ...(init.headers || {}) } });
const err = (msg, status = 400) => J({ error: msg }, { status });
const rid = () => Date.now().toString(36) + crypto.randomBytes(4).toString('hex');
const publicUser = (u) => u && ({ username: u.username, name: u.name, bio: u.bio || '', verified: !!u.verified, rep: u.rep || 0, joined: u.joined, mod: !!u.mod });

/* ---- google sign-in ---- */
let _gc;
const googleClient = () => (_gc || (_gc = new OAuth2Client()));
async function uniqueUsername(email, name){
  let base = String((email && email.split('@')[0]) || name || 'user').toLowerCase().replace(/[^a-z0-9_]/g, '');
  if (base.length < 3) base = 'user' + base;
  base = base.slice(0, 16) || 'user';
  let cand = base, n = 0;
  while (await S('users').get(cand, { type: 'json' })){
    n++; cand = (base + n).slice(0, 20);
    if (n > 9999){ cand = base.slice(0, 12) + rid().slice(0, 6); break; }
  }
  return cand;
}

function getCookie(req, name){
  const c = req.headers.get('cookie') || '';
  const m = c.match(new RegExp('(?:^|; )' + name + '=([^;]+)'));
  return m ? decodeURIComponent(m[1]) : null;
}
function sessionCookie(token, maxAgeSec){
  const parts = [`${COOKIE}=${token}`, 'Path=/', 'HttpOnly', 'Secure', 'SameSite=Lax', `Max-Age=${maxAgeSec}`];
  return parts.join('; ');
}
async function auth(req){
  const token = getCookie(req, COOKIE);
  if (!token) return null;
  const sess = await S('sessions').get(token, { type: 'json' });
  if (!sess) return null;
  const u = await S('users').get(sess.u, { type: 'json' });
  return u || null;
}

/* ---- content filters (server-side, authoritative) ---- */
function containsLink(raw){
  if (!raw) return false;
  const t = raw.replace(/[\u200B-\u200D\uFEFF\u00AD\u2060]/g, '');
  if (/(?:https?|ftp|ftps|file|data|javascript|mailto):/i.test(t)) return true;
  if (/\bwww\.[a-z0-9-]/i.test(t)) return true;
  if (/\[[^\]]*\]\([^)]*\)/.test(t)) return true;
  if (/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(t)) return true;
  const tld = '(?:com|net|org|io|gg|co|me|tv|app|dev|xyz|info|biz|link|site|online|store|shop|club|fun|live|win|vip|pro|top|click|page|ru|uk|us|de|fr|es|it|nl|pl|br|ca|au|jp|kr|cn|tr|ir|in|to|ly|sh|cc|gl|gd|be|tk|ml|ga|cf|nu|st|im|ws|li|fm|am|gy)';
  if (new RegExp('\\b[a-z0-9][a-z0-9-]+\\.' + tld + '\\b', 'i').test(t)) return true;
  if (new RegExp('[a-z0-9][a-z0-9-]+\\s*[\\(\\[\\{]?\\s*(?:dot|d0t|\\.|,)\\s*[\\)\\]\\}]?\\s*' + tld + '\\b', 'i').test(t)) return true;
  if (/\bdiscord\s*(?:\.|dot)?\s*gg\b/i.test(t)) return true;
  return false;
}
const SWEAR_OK = new Set(['fuck','fucks','fucking','fucked','fucker','fuckin','motherfucker','shit','shits','shitty','shitting','shite','ass','asshole','asses','jackass','dumbass','badass','damn','damnit','dammit','goddamn','hell','crap','crappy','piss','pissed','pissing','bitch','bitches','bitching','bastard','bastards','dick','dickhead','dicks','cock','cocks','prick','pricks','bollocks','bugger','wanker','arse','arsehole','twat','tit','tits','titties','boob','boobs','bloody','sod','git','knob','knobhead','douche','douchebag','wtf','stfu','screw','screwed','suck','sucks','sucker','idiot','moron','stupid','dumb','butt','fart','crud','frick','freaking','frickin','heck','darn']);
const BLOCK_B64 = ["YWNyb3RvbW9waGlsaWE=","YW5hbA==","YW5pbGluZ3Vz","YW51cw==","YXBlc2hpdA==","YXNzbXVuY2g=","YXV0b2Vyb3RpYw==","YmFiZWxhbmQ=","YmFuZ2Jyb3M=","YmFuZ2J1cw==","YmFyZWJhY2s=","YmFyZW5ha2Vk","YmFzdGFyZG8=","YmFzdGluYWRv","YmJ3","YmRzbQ==","YmVhbmVy","YmVhbmVycw==","YmVhc3RpYWxpdHk=","YmVzdGlhbGl0eQ==","YmltYm9z","YmlyZGxvY2s=","Ymxvd2pvYg==","Ymx1bXBraW4=","Ym9uZGFnZQ==","Ym9uZXI=","YnVra2FrZQ==","YnVsbGR5a2U=","YnVsbHNoaXQ=","YnVuZ2hvbGU=","YnVzdHk=","YnV0dGNoZWVrcw==","YnV0dGhvbGU=","Y2FtZ2lybA==","Y2Ftc2x1dA==","Y2Ftd2hvcmU=","Y2FycGV0bXVuY2hlcg==","Y2lhbGlz","Y2lyY2xlamVyaw==","Y2xpdA==","Y2xpdG9yaXM=","Y2x1c3RlcmZ1Y2s=","Y29wcm9sYWduaWE=","Y29wcm9waGlsaWE=","Y29ybmhvbGU=","Y29vbg==","Y29vbnM=","Y3JlYW1waWU=","Y3Vt","Y3VtbWluZw==","Y3Vtc2hvdA==","Y3Vtc2hvdHM=","Y3VubmlsaW5ndXM=","Y3VudA==","ZGFya2ll","ZGF0ZXJhcGU=","ZGVlcHRocm9hdA==","ZGVuZHJvcGhpbGlh","ZGlsZG8=","ZGluZ2xlYmVycnk=","ZGluZ2xlYmVycmllcw==","ZG9nZ2llc3R5bGU=","ZG9nZ3lzdHlsZQ==","ZG9sY2V0dA==","ZG9taW5hdGlvbg==","ZG9taW5hdHJpeA==","ZG9tbWVz","ZHZkYQ==","ZWNjaGk=","ZWphY3VsYXRpb24=","ZXJvdGlj","ZXJvdGlzbQ==","ZXNjb3J0","ZXVudWNo","ZmFn","ZmFnZ290","ZmVjYWw=","ZmVsY2g=","ZmVsbGF0aW8=","ZmVsdGNo","ZmVtZG9t","ZmlnZ2luZw==","ZmluZ2VyYmFuZw==","ZmluZ2VyaW5n","ZmlzdGluZw==","Zm9vdGpvYg==","ZnJvdHRpbmc=","ZnVja3RhcmRz","ZnVkZ2VwYWNrZXI=","ZnV0YW5hcmk=","Z2FuZ2Jhbmc=","Z2VuaXRhbHM=","Z29hdGN4","Z29hdHNl","Z29ra3Vu","Z29vZHBvb3A=","Z29yZWdhc20=","Z3JvcGU=","Z3Vybw==","aGFuZGpvYg==","aGFyZGNvcmU=","aGVudGFp","aG9tb2Vyb3RpYw==","aG9ua2V5","aG9va2Vy","aG9ybnk=","aHVtcGluZw==","aW5jZXN0","aW50ZXJjb3Vyc2U=","amFpbGJhaXQ=","amlnYWJvbw==","amlnZ2Fib28=","amlnZ2VyYm9v","aml6eg==","anVnZ3M=","a2lrZQ==","a2luYmFrdQ==","a2lua3N0ZXI=","a2lua3k=","a25vYmJpbmc=","bGl2ZXNleA==","bG9saXRh","bG92ZW1ha2luZw==","bWFzdHVyYmF0ZQ==","bWFzdHVyYmF0aW5n","bWFzdHVyYmF0aW9u","bWlsZg==","bW9uZw==","bXVmZmRpdmluZw==","bmFtYmxh","bmF3YXNoaQ==","bmVncm8=","bmVvbmF6aQ==","bmlnZ2E=","bmlnZ2Vy","bmltcGhvbWFuaWE=","bmlwcGxl","bmlwcGxlcw==","bnNmdw==","bnVkZQ==","bnVkaXR5","bnV0dGVu","bnltcGhv","bnltcGhvbWFuaWE=","b2N0b3B1c3N5","b21vcmFzaGk=","b3JnYXNt","b3JneQ==","cGFlZG9waGlsZQ==","cGFraQ==","cGFudGllcw==","cGFudHk=","cGVkb2JlYXI=","cGVkb3BoaWxl","cGVnZ2luZw==","cGVuaXM=","cGlrZXk=","cGlzc3BpZw==","cGxheWJveQ==","cG9ueXBsYXk=","cG9vZg==","cG9vbg==","cG9vbnRhbmc=","cHVuYW55","cG9vcGNodXRl","cG9ybg==","cG9ybm8=","cG9ybm9ncmFwaHk=","cHRoYw==","cHViZXM=","cHVzc3k=","cXVlYWY=","cXVlZWY=","cXVpbQ==","cmFnaGVhZA==","cmFwZQ==","cmFwaW5n","cmFwaXN0","cmVjdHVt","cmltam9i","cmltbWluZw==","c2FkaXNt","c2FudG9ydW0=","c2NhdA==","c2NobG9uZw==","c2Npc3NvcmluZw==","c2VtZW4=","c2V4","c2V4Y2Ft","c2V4bw==","c2V4eQ==","c2V4dWFs","c2V4dWFsbHk=","c2V4dWFsaXR5","c2hlbWFsZQ==","c2hpYmFyaQ==","c2hpdGJsaW1w","c2hvdGE=","c2hyaW1waW5n","c2tlZXQ=","c2xhbnRleWU=","c2x1dA==","c211dA==","c25hdGNo","c25vd2JhbGxpbmc=","c29kb21pemU=","c29kb215","c3Bhc3RpYw==","c3BpYw==","c3Bsb29nZQ==","c3Bvb2dl","c3B1bms=","c3RyYXBvbg==","c3RyYXBwYWRv","c3dhc3Rpa2E=","c3dpbmdlcg==","dGhyZWVzb21l","dGhyb2F0aW5n","dGh1bWJ6aWxsYQ==","dGl0dHk=","dG9wbGVzcw==","dG9zc2Vy","dG93ZWxoZWFk","dHJhbm55","dHJpYmFkaXNt","dHViZ2lybA==","dHVzaHk=","dHdpbms=","dHdpbmtpZQ==","dW5kcmVzc2luZw==","dXBza2lydA==","dXJvcGhpbGlh","dmFnaW5h","dmlhZ3Jh","dmlicmF0b3I=","dm9yYXJlcGhpbGlh","dm95ZXVy","dm95ZXVyd2Vi","dm95dWVy","dnVsdmE=","d2Fuaw==","d2V0YmFjaw==","d2hvcmU=","d29ybGRzZXg=","eHh4","eWFvaQ==","eWlmZnk=","em9vcGhpbGlh"];
const BLOCKED = BLOCK_B64.map(b => Buffer.from(b, 'base64').toString('utf8')).filter(Boolean);
const LEET = {'4':'a','@':'a','3':'e','1':'i','!':'i','0':'o','5':'s','$':'s','7':'t','+':'t','8':'b','9':'g','2':'z'};
const LEET_RE = new RegExp('[' + Object.keys(LEET).map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('') + ']', 'g');
function normWord(w){
  w = (w || '').toLowerCase().replace(/[\u0300-\u036f\u200B-\u200D\uFEFF\u00AD\u2060]/g, '');
  w = w.replace(LEET_RE, c => LEET[c] || c).replace(/[^a-z]/g, '').replace(/(.)\1{2,}/g, '$1');
  return w;
}
function matchTerm(tk){
  if (!tk || SWEAR_OK.has(tk)) return false;
  for (const b of BLOCKED){
    if (tk === b) return true;
    if (b.length >= 4 && tk.startsWith(b) && tk.length <= b.length + 3) return true;
  }
  return false;
}
function hasSlur(raw){
  if (!raw) return false;
  for (const t of raw.split(/[^\p{L}\p{N}@$!+]+/u)) if (matchTerm(normWord(t))) return true;
  let run = '';
  const flush = () => { if (run.length >= 4) for (const b of BLOCKED) if (b.length >= 4 && run.includes(b)) return true; run = ''; return false; };
  for (const t of raw.split(/\s+/)){ const c = normWord(t); if (c.length === 1) run += c; else if (flush()) return true; }
  return flush();
}

/* ---- one-time seed ---- */
async function seed(){
  const meta = S('meta');
  if (await meta.get('seeded')) return;
  const users = S('users'), ads = S('ads'), trades = S('trades'), vouches = S('vouches'), messages = S('messages');

  const U = [
    ['voidtrader','Void','Long-term cross-trader. Middleman only, proof of funds always ready.',true,760,142,false],
    ['slicemaster','Slice','Knife & glove specialist. Sapphire / ruby gems are my thing.',true,920,308,false],
    ['arc_fn','Arc','Fortnite mains welcome. Quick V-Bucks deals.',false,210,21,false],
    ['octane_o7','Octane','RL credits, fast and fair. Vouches on profile.',true,640,97,false],
    ['pinewood','Pinewood','New here, always happy to use a middleman.',false,95,4,false],
    ['fadeking','Fade King','Fades only. Screenshots & float on request.',true,1050,211,false],
    ['pokelon','Pokelon','CrossVault moderator. I review trade evidence and approve completed trades.',true,500,0,true],
  ];
  for (const [username,name,bio,verified,age,rep,mod] of U){
    await users.setJSON(username, { username, name, bio, verified, joined: Date.now()-DAY*age, rep, mod, pass: makePw('demo') });
  }
  const A = [
    ['voidtrader','robux','25,000','csskins','AWP | Asiimov (FT)','Have proof of funds. MM only, I add nothing.',60*7],
    ['slicemaster','csskins','★ Karambit Doppler','vbucks','13,500','Sapphire, blue gem. V-Bucks gift cards only.',60*41],
    ['arc_fn','vbucks','5,000','rlcredits','4,000','',60*95],
    ['octane_o7','rlcredits','10,000','robux','18,000','Long time trader, vouches on profile.',60*60*3],
    ['pinewood','robux','8,000','vbucks','2,800','First time, happy to use a middleman.',60*60*5],
    ['fadeking','csskins','Glock Fade (FN)','robux','40,000','100% fade, screenshots ready.',60*60*9],
  ];
  for (const [user,offer,offerAmt,want,wantAmt,note,agoSec] of A){
    const id = rid();
    await ads.setJSON(id, { id, user, offer, offerAmt, want, wantAmt, note, t: Date.now()-agoSec*1000, hidden:false });
  }
  const T = [
    ['voidtrader','octane_o7','robux','30,000','rlcredits','16,000',DAY*3,'up','verified'],
    ['voidtrader','fadeking','csskins','AWP Wildfire','robux','52,000',DAY*9,'up','verified'],
    ['voidtrader','arc_fn','vbucks','9,000','robux','25,000',DAY*22,'up','verified'],
    ['octane_o7','voidtrader','rlcredits','16,000','robux','30,000',DAY*3,'up','verified'],
    ['slicemaster','arc_fn','csskins','★ Bayonet Doppler','vbucks','18,000',DAY*5,'up','verified'],
    ['fadeking','voidtrader','robux','52,000','csskins','AWP Wildfire',DAY*9,'up','verified'],
  ];
  for (const [user,w,gaveCur,gaveAmt,gotCur,gotAmt,agoMs,rating,status] of T){
    const id = rid();
    await trades.setJSON(id, { id, user, with:w, gaveCur, gaveAmt, gotCur, gotAmt, t: Date.now()-agoMs, rating, status });
  }
  // one pending submission so the mod queue isn't empty
  const pid = rid();
  await trades.setJSON(pid, { id:pid, user:'arc_fn', with:'pinewood', gaveCur:'vbucks', gaveAmt:'3,000', gotCur:'robux', gotAmt:'8,500',
    t: Date.now()-60*60*4*1000, rating:'up', status:'pending',
    evidence:{ img:null, note:'Used MM "bluefox", screenshots are in the MM server. Both sides confirmed receipt.' },
    ad:{ user:'arc_fn', offer:'vbucks', offerAmt:'3,000', want:'robux', wantAmt:'8,500', note:'', t: Date.now()-60*60*6*1000 } });

  const V = [
    ['voidtrader','octane_o7','Smooth trade, used MM, no issues. Would trade again any day.',DAY*3],
    ['voidtrader','fadeking','Fast and trustworthy, sent exactly on time.',DAY*9],
    ['slicemaster','arc_fn','Legit knife, exactly as described. Top trader.',DAY*5],
    ['octane_o7','voidtrader','Reliable RL trader, vouch from me.',DAY*3],
    ['fadeking','voidtrader','Real fades, no funny business. Recommended.',DAY*9],
  ];
  for (const [forUser,from,text,agoMs] of V){ const id = rid(); await vouches.setJSON(id, { id, forUser, from, text, t: Date.now()-agoMs }); }

  const M = [
    ['octane_o7','voidtrader','Hey, still got the 25k Robux listing up?',DAY+3600000*2],
    ['voidtrader','octane_o7','Yeah still here. You got the RL credits ready?',DAY+3600000*1.5],
    ['octane_o7','voidtrader','Ready when you are. Let\'s grab a middleman from the vouched list.',DAY+3600000],
    ['voidtrader','octane_o7','Perfect. Ping me once you have one and we go.',DAY],
    ['fadeking','voidtrader','Float on the Wildfire was 0.04, sending screenshots in MM.',DAY*9+3600000],
    ['voidtrader','fadeking','Looks clean. MM only, I never go first.',DAY*9],
  ];
  for (const [from,to,text,agoMs] of M){ const id = rid(); await messages.setJSON(id, { id, from, to, text, t: Date.now()-agoMs }); }

  await meta.setJSON('seeded', { at: Date.now() });
}

/* ============================================================
   HANDLER
   ============================================================ */
export default async (req) => {
  if (req.method !== 'POST') return err('POST only', 405);
  try { await seed(); } catch (e) { /* seed races are harmless */ }

  let body = {};
  try { body = await req.json(); } catch {}
  const action = body.action;
  const me = await auth(req);
  const need = () => { if (!me) throw { http: 401, msg: 'Not logged in.' }; };
  const needMod = () => { need(); if (!me.mod) throw { http: 403, msg: 'Moderators only.' }; };

  try {
    switch (action) {

      case 'state': {
        const usersAll = await getAll(S('users'));
        const umap = {}; usersAll.forEach(u => { umap[u.username] = publicUser(u); });
        const ads = (await getAll(S('ads'))).filter(a => !a.hidden).sort((a,b) => b.t - a.t);
        const trades = await getAll(S('trades'));
        // strip evidence image + ad snapshot from the public history feed
        const history = trades.map(t => ({
          id:t.id, user:t.user, with:t.with, gaveCur:t.gaveCur, gaveAmt:t.gaveAmt,
          gotCur:t.gotCur, gotAmt:t.gotAmt, t:t.t, rating:t.rating, status:t.status,
          evidence: t.evidence ? { note: t.evidence.note || '', hasImg: !!(t.evidence && t.evidence.img) } : undefined
        }));
        const vouches = await getAll(S('vouches'));
        let messages = [];
        if (me) messages = (await getAll(S('messages'))).filter(m => m.from === me.username || m.to === me.username);
        return J({ me: publicUser(me), users: umap, ads, history, vouches, messages });
      }

      case 'signup': {
        const username = String(body.username || '').trim().toLowerCase();
        const name = String(body.name || '').trim();
        const pw = String(body.password || '');
        if (!/^[a-z0-9_]{3,20}$/.test(username)) return err('Username: 3–20 chars, letters/numbers/underscore.');
        if (pw.length < 4) return err('Password must be at least 4 characters.');
        if (await S('users').get(username, { type: 'json' })) return err('That username is taken.');
        const user = { username, name: name || username, bio: '', verified: false, joined: Date.now(), rep: 0, mod: false, pass: makePw(pw) };
        await S('users').setJSON(username, user);
        const token = rid() + rid();
        await S('sessions').setJSON(token, { u: username, t: Date.now() });
        return J({ ok: true, me: publicUser(user) }, { headers: { 'set-cookie': sessionCookie(token, SESSION_DAYS*86400) } });
      }

      case 'config': {
        return J({ googleClientId: process.env.GOOGLE_CLIENT_ID || '' });
      }

      case 'google': {
        const cid = process.env.GOOGLE_CLIENT_ID;
        if (!cid) return err('Google sign-in is not configured on this server.', 501);
        const credential = String(body.credential || '');
        if (!credential) return err('Missing Google credential.');
        let payload;
        try {
          const ticket = await googleClient().verifyIdToken({ idToken: credential, audience: cid });
          payload = ticket.getPayload();
        } catch (e) { return err('Could not verify Google sign-in.', 401); }
        if (!payload || !payload.sub) return err('Invalid Google token.', 401);

        const sub = payload.sub;
        const gmap = S('google');
        const link = await gmap.get('sub:' + sub, { type: 'json' });
        let user = link && link.u ? await S('users').get(link.u, { type: 'json' }) : null;
        if (!user) {
          const username = await uniqueUsername(payload.email, payload.name);
          user = { username, name: payload.name || username, bio: '', verified: false,
                   joined: Date.now(), rep: 0, mod: false, google: true, googleSub: sub, email: payload.email || '' };
          await S('users').setJSON(username, user);
          await gmap.setJSON('sub:' + sub, { u: username });
        }
        const token = rid() + rid();
        await S('sessions').setJSON(token, { u: user.username, t: Date.now() });
        return J({ ok: true, me: publicUser(user) }, { headers: { 'set-cookie': sessionCookie(token, SESSION_DAYS*86400) } });
      }

      case 'login': {
        const username = String(body.username || '').trim().toLowerCase();
        const pw = String(body.password || '');
        const user = await S('users').get(username, { type: 'json' });
        if (!user) return err('No account with that username.');
        if (user.google && !user.pass) return err('This account uses Google sign-in — use the Google button.');
        if (!checkPw(pw, user.pass)) return err('Incorrect password.');
        const token = rid() + rid();
        await S('sessions').setJSON(token, { u: username, t: Date.now() });
        return J({ ok: true, me: publicUser(user) }, { headers: { 'set-cookie': sessionCookie(token, SESSION_DAYS*86400) } });
      }

      case 'logout': {
        const token = getCookie(req, COOKIE);
        if (token) await S('sessions').delete(token).catch(() => {});
        return J({ ok: true }, { headers: { 'set-cookie': `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0` } });
      }

      case 'postAd': {
        need();
        const { offer, want } = body;
        const offerAmt = String(body.offerAmt || '').trim();
        const wantAmt = String(body.wantAmt || '').trim();
        const note = String(body.note || '').trim();
        if (!CURS.includes(offer) || !CURS.includes(want)) return err('Invalid currency.');
        if (!offerAmt || !wantAmt) return err('Both amounts are required.');
        if (hasSlur(note)) return err('Please remove slurs from the note.');
        const id = rid();
        await S('ads').setJSON(id, { id, user: me.username, offer, offerAmt, want, wantAmt, note, t: Date.now(), hidden:false });
        return J({ ok: true, id });
      }

      case 'deleteAd': {
        need();
        const ad = await S('ads').get(String(body.id), { type: 'json' });
        if (!ad) return J({ ok: true });
        if (ad.user !== me.username && !me.mod) return err('Not your listing.', 403);
        await S('ads').delete(String(body.id));
        return J({ ok: true });
      }

      case 'report': {
        need();
        const ad = await S('ads').get(String(body.id), { type: 'json' });
        if (!ad) return J({ ok: true });
        ad.hidden = true; ad.reportedBy = me.username; // flagged, not destroyed
        await S('ads').setJSON(String(body.id), ad);
        return J({ ok: true });
      }

      case 'submitTrade': {
        need();
        const ad = await S('ads').get(String(body.adId), { type: 'json' });
        if (!ad) return err('Listing not found.');
        if (ad.user !== me.username) return err('You can only complete your own listing.', 403);
        if (!body.img) return err('Evidence screenshot is required.');
        const note = String(body.note || '').trim();
        if (hasSlur(note)) return err('Please remove slurs from the note.');
        const rating = body.rating === 'down' ? 'down' : 'up';
        const id = rid();
        await S('trades').setJSON(id, {
          id, user: me.username, with: String(body.with || 'unknown').trim().toLowerCase(),
          gaveCur: ad.offer, gaveAmt: ad.offerAmt, gotCur: ad.want, gotAmt: ad.wantAmt,
          t: Date.now(), rating, status: 'pending',
          evidence: { img: String(body.img), note },
          ad: { user: ad.user, offer: ad.offer, offerAmt: ad.offerAmt, want: ad.want, wantAmt: ad.wantAmt, note: ad.note, t: ad.t }
        });
        await S('ads').delete(String(body.adId));
        return J({ ok: true, id });
      }

      case 'vouch': {
        need();
        const forUser = String(body.forUser || '').trim().toLowerCase();
        const text = String(body.text || '').trim();
        if (!text) return err('Vouch text required.');
        if (forUser === me.username) return err("You can't vouch for yourself.");
        if (hasSlur(text)) return err('Please remove slurs from the vouch.');
        const target = await S('users').get(forUser, { type: 'json' });
        if (!target) return err('No such user.');
        const id = rid();
        await S('vouches').setJSON(id, { id, forUser, from: me.username, text, t: Date.now() });
        target.rep = (target.rep || 0) + 1;
        await S('users').setJSON(forUser, target);
        return J({ ok: true });
      }

      case 'editProfile': {
        need();
        const name = String(body.name || '').trim();
        const bio = String(body.bio || '').trim();
        if (hasSlur(name) || hasSlur(bio)) return err('Please remove slurs.');
        me.name = name || me.username; me.bio = bio;
        await S('users').setJSON(me.username, me);
        return J({ ok: true, me: publicUser(me) });
      }

      case 'sendMessage': {
        need();
        const to = String(body.to || '').trim().toLowerCase();
        const text = String(body.text || '').trim();
        if (!text) return err('Empty message.');
        if (!(await S('users').get(to, { type: 'json' }))) return err('No such user.');
        if (containsLink(text)) return err('Links are not allowed.', 422);   // server-enforced
        if (hasSlur(text)) return err('That message contains a blocked term.', 422);
        const id = rid();
        await S('messages').setJSON(id, { id, from: me.username, to, text, t: Date.now() });
        return J({ ok: true, id });
      }

      case 'modQueue': {
        needMod();
        const items = (await getAll(S('trades'))).filter(t => t.status === 'pending').sort((a,b) => a.t - b.t);
        return J({ items });
      }

      case 'modApprove': {
        needMod();
        const t = await S('trades').get(String(body.id), { type: 'json' });
        if (!t || t.status !== 'pending') return err('Not a pending trade.');
        t.status = 'verified'; t.reviewedBy = me.username; t.reviewedAt = Date.now(); delete t.ad;
        await S('trades').setJSON(t.id, t);
        const u = await S('users').get(t.user, { type: 'json' });
        if (u){ u.rep = (u.rep || 0) + (t.rating === 'up' ? 2 : 1); await S('users').setJSON(u.username, u); } // rep granted ONLY here
        return J({ ok: true });
      }

      case 'modReject': {
        needMod();
        const t = await S('trades').get(String(body.id), { type: 'json' });
        if (!t || t.status !== 'pending') return err('Not a pending trade.');
        if (t.ad){ const id = rid(); await S('ads').setJSON(id, { id, ...t.ad, hidden:false }); } // restore listing
        await S('trades').delete(t.id);
        return J({ ok: true });
      }

      default:
        return err('Unknown action.', 404);
    }
  } catch (e) {
    if (e && e.http) return err(e.msg || 'Error', e.http);
    return err('Server error: ' + (e && e.message ? e.message : 'unknown'), 500);
  }
};
