'use strict';
// Release number is internal and always increases, even when public labels reset to V.1.
const RELEASE={id:'personal_v1_4_security_keypad_2027',label:'V.1.4',sequence:2027,publishedAt:'2026-12-26T00:00:00Z',script:'app.js?v=personal-v1-4-security-keypad-2027'};
const SCOPE=self.registration.scope, ROOT=new URL('index.html',SCOPE).href;
const PREFIX='mp-managed-release:'+SCOPE+':', META=PREFIX+'control', CACHE=PREFIX+RELEASE.id;
const key=n=>new URL('__mp_update_internal__/'+n,SCOPE).href;
const ASSETS=['manifest.webmanifest','icon-180.png','icon-192.png','icon-512.png','exterior_icon-180.png','exterior_icon-192.png','exterior_icon-512%20(1).png','logo-interior.png','manifest-en.webmanifest','manifest-pt.webmanifest','manifest-fr.webmanifest','manifest-it.webmanifest','manifest-de.webmanifest'];
const delay=30*86400000;
async function read(c,k){const r=await c.match(key(k));return r?await r.json():null;}
async function write(c,k,v){await c.put(key(k),new Response(JSON.stringify(v),{headers:{'Content-Type':'application/json'}}));}
async function getControl(){return await caches.open(META);}
async function chosen(){return await read(await getControl(),'selected');}
async function pref(){return (await read(await getControl(),'auto'))!==false;}
async function select(r){await write(await getControl(),'selected',r);}
async function complete(r){if(!r||typeof r.id!=='string')return false;const c=await caches.open(PREFIX+r.id);return !!(await read(c,'complete')&&await c.match(ROOT)&&await c.match(new URL(r.script,SCOPE).href));}
async function fetchFresh(path){const url=new URL(path,SCOPE);const r=await fetch(url.href,{cache:'no-store'});if(!r.ok)throw Error('Incomplete release: '+path);return r;}
self.addEventListener('install',e=>e.waitUntil((async()=>{
 const page=await fetchFresh('index.html'),script=await fetchFresh(RELEASE.script);
 if(!(await page.clone().text()).includes('<meta name="mp-release" content="'+RELEASE.id+'">')||!(await script.clone().text()).includes('const MP_RELEASE_ID_33='+JSON.stringify(RELEASE.id)+';'))throw Error('Release files do not match');
 const c=await caches.open(CACHE);await c.put(ROOT,page);await c.put(new URL(RELEASE.script,SCOPE).href,script);
 for(const asset of ASSETS){const r=await fetchFresh(asset);await c.put(new URL(asset,SCOPE).href,r);}
 await write(c,'complete',RELEASE);
 // Activation of this worker does not select the staged app version.
})()));
self.addEventListener('activate',e=>e.waitUntil((async()=>{
 if(!await chosen())await select(RELEASE);
 await self.clients.claim();
})()));
async function windows(){return (await self.clients.matchAll({type:'window',includeUncontrolled:true})).filter(c=>c.url.startsWith(SCOPE));}
function due(r){const n=Date.parse(r.publishedAt);return Number.isFinite(n)&&Date.now()>=n+delay;}
function night(){const hour=new Date().getHours();return hour>=2&&hour<5;}
async function status(){return {release:RELEASE,selected:await chosen(),auto:await pref(),due:due(RELEASE),night:night()};}
self.addEventListener('message',e=>{if(!e.ports[0]||!e.source?.url?.startsWith(SCOPE))return;const port=e.ports[0];e.waitUntil((async()=>{try{
 const m=e.data||{};
 if(m.type==='MP_UPDATE_STATUS'){port.postMessage({ok:true,...await status()});return;}
 if(m.type==='MP_UPDATE_AUTO'){await write(await getControl(),'auto',m.enabled===true);port.postMessage({ok:true,...await status()});return;}
 if(m.type==='MP_UPDATE_APPLY'){
  const current=await chosen();if(m.id!==RELEASE.id||!await complete(RELEASE)||current&&current.sequence>RELEASE.sequence)throw Error('not ready');
  if((await windows()).some(c=>c.id!==e.source.id)){port.postMessage({ok:false,reason:'otherWindows'});return;}
  if(m.automatic&&(!await pref()||!due(RELEASE))){port.postMessage({ok:false,reason:'notDue'});return;}
  await select(RELEASE);await self.skipWaiting();port.postMessage({ok:true,...await status()});return;
 }
 port.postMessage({ok:false});
 }catch(err){port.postMessage({ok:false,reason:'error'});}})());});
self.addEventListener('fetch',e=>{const req=e.request,u=new URL(req.url);if(req.method!=='GET'||!u.href.startsWith(SCOPE))return;
 e.respondWith((async()=>{
  let r=await chosen();if(!r||!await complete(r))r=RELEASE;
  if(req.mode==='navigate'&&(u.pathname===new URL(SCOPE).pathname||u.pathname===new URL(ROOT).pathname)){
   // Never wake or reload a running app. A fresh navigation is a safe opportunity.
   if(RELEASE.sequence>r.sequence&&self.navigator.onLine!==false&&await pref()&&due(RELEASE)&&await complete(RELEASE)){
    const others=(await windows()).filter(c=>c.id!==e.clientId);if(!others.length){await select(RELEASE);r=RELEASE;}
   }
   const page=await (await caches.open(PREFIX+r.id)).match(ROOT);return page||fetch(req);
  }
  if(u.pathname===new URL('app.js',SCOPE).pathname&&u.search){
   // Older open pages must receive their own matching script, never the new one.
   for(const name of await caches.keys())if(name.startsWith(PREFIX)&&name!==META){const hit=await (await caches.open(name)).match(req);if(hit)return hit;}
   return Response.error();
  }
  const cache=await caches.open(PREFIX+r.id),hit=await cache.match(req);return hit||fetch(req);
 })());
});
