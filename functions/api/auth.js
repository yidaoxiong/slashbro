// Same-origin façade. The existing personal service alone decides which
// accounts are valid, maintains the sessions, and handles old password formats.
const site = 'https://www.slashbro.top';
const upstream = 'https://chinese.slashbro.top/api/auth';
const attrs = '; Domain=slashbro.top; Path=/; HttpOnly; Secure; SameSite=Lax';
const cookie = 'slashbro_session';
const token = /^[a-zA-Z0-9_-]{43}$/;
const base = {
  'Content-Type':'application/json; charset=utf-8', 'Cache-Control':'private, no-store',
  'Referrer-Policy':'no-referrer', 'X-Content-Type-Options':'nosniff',
  'Cross-Origin-Resource-Policy':'same-origin', 'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'",
};
function respond(status=400,data={},session='') {
  const headers = new Headers(base);
  if (session) headers.set('Set-Cookie', session);
  return new Response(JSON.stringify(data),{status,headers});
}
export async function onRequest({request}) {
  try {
    const url = new URL(request.url);
    if (url.origin !== site || url.pathname !== '/api/auth' || url.search) return respond(404);
    const {method}=request;
    if (!['GET','POST'].includes(method)) return respond(405);
    const headers = new Headers({'Accept':'application/json'});
    const existing = (request.headers.get('cookie') || '').split(';').map(p=>p.trim()).find(p=>p.startsWith(cookie+'='))?.slice(cookie.length+1);
    let payload;
    if (method === 'POST') {
      if (request.headers.get('Origin') !== site || !/^application\/json(?:;|$)/i.test(request.headers.get('Content-Type')||'')) return respond(403);
      const size = Number(request.headers.get('Content-Length') || 0);
      if (!request.body || size>4096) return respond(413);
      const reader=request.body.getReader(), bytes=new Uint8Array(4096);
      let offset=0;
      for(;;) {
        const {done,value}=await reader.read();
        if(done)break;
        if(offset+value.length>bytes.length) { await reader.cancel(); return respond(413); }
        bytes.set(value,offset); offset+=value.length;
      }
      let data;
      try{data=JSON.parse(new TextDecoder().decode(bytes.subarray(0,offset)));}catch{return respond()}
      if(!data || !['challenge','login','logout'].includes(data.action))return respond();
      const {action,username}=data;
      payload = {action};
      if (action !== 'logout') {
        if(typeof username !== 'string' || !/^[\w\u4e00-\u9fff-]{3,24}$/.test(username))return respond();
        payload.username = username;
        if(action==='login') {
          if(typeof data.passwordProof==='string' && token.test(data.passwordProof))payload.passwordProof=data.passwordProof;
          else if(typeof data.password==='string' && data.password.length>=1 && data.password.length<=256)payload.password=data.password;
          else return respond();
        }
      }
      headers.set('Content-Type','application/json');
    }
    if(method==='GET' || payload.action==='logout'){
      if (existing && token.test(existing)) headers.set('Cookie',cookie+'='+existing);
      else if (method==='GET') return respond(200,{user:null});
    }
    const response=await fetch(upstream,{
      method, headers, body:payload ? JSON.stringify(payload) : undefined, redirect:'manual',
      cf:{cacheTtl:0,cacheEverything:false},
    });
    if (!response.ok) return respond(response.status===429?429:[400,401,403].includes(response.status)?401:503);
    const result=await response.json();
    if(payload?.action==='challenge'){
      if(result.scheme==='client-v1' && /^[\w-]{16,96}$/.test(result.salt)) return respond(200,{scheme:result.scheme,salt:result.salt});
      return result.scheme==='server-v1'?respond(200,{scheme:result.scheme}):respond(503);
    }
    if(payload?.action==='logout') return result.ok ? respond(200,{ok:true},cookie+'=; Max-Age=0'+attrs) : respond(503);
    const username = result.user?.username;
    const user=typeof username==='string'?{username}:null;
    if(method==='GET')return respond(200,{user});
    const value=response.headers.get('Set-Cookie')?.match(/(?:^|,\s*)slashbro_session=([\w-]{43});/)?.[1];
    if(!value || !user || user.username!==payload.username)return respond(503);
    return respond(200,{user},cookie+'='+value+'; Max-Age=2592000'+attrs);
  } catch {return respond(503)}
}
