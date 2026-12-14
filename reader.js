'use strict';
const el=id=>document.getElementById(id);
const utf8=new TextEncoder(), textOf=b=>new TextDecoder().decode(b);
const from64=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')), c=>c.charCodeAt(0));
const root=new URL('.',location.href);
const aborter=new AbortController();
const pages={tree:'family-tree.html',report:'all-lines.html',people:'family-people.html',line:'gerasimenko-line.html',pdf:'all-lines.pdf'};
let linkKey=location.hash.match(/^#k=([\w-]{43})$/)?.[1];
if(location.hash) history.replaceState(null,'',location.pathname);
let unlockKey=null,files=null,current=null,navStack=[],serial=0,timeoutId=null,noticeTimer=null;
const objUrls=new Set();
function own(blob){const url=URL.createObjectURL(blob);objUrls.add(url);return url}
function release(url){if(url){URL.revokeObjectURL(url);objUrls.delete(url)}}
function motif(){
 const svg=el('motif'), point=(r,a)=>[r*Math.cos(a),r*Math.sin(a)].join(' ');
 let drawing='';
 for(let i=0;i<6;i++){
  const n=2**(i+2),r=26+47*i,R=r+41;
  for(let j=0;j<n;j++){
   const a=j*2*Math.PI/n+.007,b=(j+1)*2*Math.PI/n-.007;
   drawing+='<path d="M'+point(r,a)+' L'+point(R,a)+' A'+R+' '+R+' 0 0 1 '+point(R,b)+' L'+point(r,b)+' A'+r+' '+r+' 0 0 0 '+point(r,a)+'Z" stroke="#dcbe86" stroke-width=".75" fill="#e1c48c" fill-opacity="'+((i+j*3)%11===1?.26:.03)+'"/>';
  }
 }
 svg.innerHTML=drawing;
}
motif();
el('secretLine').hidden=!!linkKey;
if(linkKey)el('hint').textContent='Введите логин и пароль для просмотра семейных материалов.';
el('eye').onclick=()=>{
 const fld=el('pass'), hidden=fld.type==='password';
 fld.type=hidden?'text':'password';
 el('eye').setAttribute('aria-label',hidden?'Скрыть пароль':'Показать пароль');
 el('eye').setAttribute('aria-pressed',String(hidden));
};
function notice(s,auto=false){clearTimeout(noticeTimer);el('notice').textContent=s;el('notice').hidden=!s;if(auto)noticeTimer=setTimeout(()=>notice(''),5500)}
function syncSize(){
 const f=el('canvas').querySelector('iframe');
 if(f?.contentWindow)f.contentWindow.postMessage({action:'viewport',width:f.clientWidth},'*');
}
new ResizeObserver(syncSize).observe(el('canvas'));
async function get(path){
 const r=await fetch(new URL(path,root),{signal:aborter.signal,redirect:'error',referrerPolicy:'no-referrer',credentials:'omit',cache:'no-store'});
 if(!r.ok)throw new Error('resource');return new Uint8Array(await r.arrayBuffer());
}
async function unpack(bin,key,context,compressed=false){
 const decrypted=await crypto.subtle.decrypt({name:'AES-GCM',iv:bin.slice(0,12),additionalData:utf8.encode(context)},key,bin.slice(12));
 if(!compressed)return decrypted;
 return new Response(new Blob([decrypted]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer()
}
async function file(name){
 const x=files[name];
 if(!x||!/^vault\/[0-9a-f]{32}\.bin$/.test(x.id))throw Error('resource');
 const bytes=await unpack(await get(x.id),unlockKey,'archive-v1/'+name,x.gzip);
 return new Blob([bytes],{type:x.type});
}
function refreshLock(){if(!unlockKey)return;clearTimeout(timeoutId);timeoutId=setTimeout(logout,30*60*1000)}
function logout(){
 clearTimeout(timeoutId);serial++;aborter.abort();unlockKey=null;files=null;linkKey=null;navStack=[];
 el('canvas').replaceChildren();el('picture').replaceChildren();el('viewer').hidden=true;
 el('enter').reset();el('gate').hidden=false;
 for(const u of objUrls)release(u);
 location.replace(root.href);
}
window.addEventListener('pagehide',()=>{if(unlockKey){el('viewer').hidden=true;el('canvas').replaceChildren();el('picture').replaceChildren();for(const u of objUrls)release(u);unlockKey=null;files=null;}});
window.addEventListener('pageshow',e=>{if(e.persisted)location.replace(root.href)});
el('exit').onclick=logout;
el('enter').onsubmit=async ev=>{
 ev.preventDefault();
 if(el('submit').disabled)return;
 const token=linkKey||el('secret').value.trim().split('#k=').pop();
 const status=el('status');
 if(!/^[A-Za-z0-9_-]{43}$/.test(token)){status.textContent='Нужна персональная ссылка или ключ из приглашения.';return}
 if(!window.crypto?.subtle||!window.DecompressionStream){status.textContent='Откройте ссылку по HTTPS в актуальном браузере.';return}
 el('submit').disabled=true;status.textContent='Открываем архив…';
 try{
  const catalog=await get('vault/index.bin');
  const data=utf8.encode(JSON.stringify([token,el('account').value,el('pass').value]));
  const material=await crypto.subtle.importKey('raw',data,'PBKDF2',false,['deriveKey']);data.fill(0);
  const k=await crypto.subtle.deriveKey({name:'PBKDF2',salt:catalog.slice(0,16),iterations:600000,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['decrypt']);
  const manifest=JSON.parse(textOf(await unpack(catalog.slice(16),k,'archive-v1/index')));
  const raw=from64(manifest.key);
  unlockKey=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
  raw.fill(0);files=manifest.files;linkKey=null;
  el('enter').reset();status.textContent='';el('gate').hidden=true;el('viewer').hidden=false;refreshLock();
  await openFile(pages.tree);
 }catch(e){
  status.textContent=e.name==='OperationError'?'Проверьте логин, пароль и персональную ссылку.':'Не удалось получить архив. Проверьте подключение и повторите вход.';
  el('pass').value='';el('pass').focus()
 }finally{el('submit').disabled=false}
};
async function openFile(route,record=true){
 if(!unlockKey)return;
 refreshLock();
 const [name,anchor]=route.split('#',2),info=files[name];
 if(!Object.hasOwn(files,name)){notice('Вложение отсутствует в комплекте.',true);return}
 const run=++serial;notice('Загрузка…');
 try{
  const b=await file(name);if(run!==serial)return;
  if(info.view){
   const source=await b.text(),fr=document.createElement('iframe');
   if(run!==serial)return;
   fr.setAttribute('sandbox','allow-scripts allow-popups allow-popups-to-escape-sandbox');
   fr.title='Материалы архива';fr.referrerPolicy='no-referrer';
   fr.addEventListener('load',syncSize);
   fr.name=/^[\w-]+$/.test(anchor||'')?anchor:'';
   fr.srcdoc=source;
   if(record&&current&&current!==route)navStack.push(current);
   current=route;el('back').disabled=!navStack.length;
   el('canvas').replaceChildren(fr);
   document.querySelectorAll('nav button').forEach(btn=>btn.setAttribute('aria-current',name===pages[btn.dataset.page]?'page':'false'));
  }else if(info.type.startsWith('image/')){
   const img=new Image();img.alt='Снимок документа';img.src=own(b);
   el('picture').classList.remove('full');el('scale').textContent='Увеличить';
   el('picture').replaceChildren(img);el('download').href=img.src;el('download').download=name.split('/').pop();el('light').showModal()
  }else{
   const url=own(b),a=document.createElement('a');a.download=name.split('/').pop();a.href=url;
   document.body.append(a);a.click();a.remove();setTimeout(()=>release(url),60000);
   notice('Файл подготовлен для скачивания.',true);return;
  }
  notice('')
 }catch(e){if(run===serial)notice('Не удалось открыть документ. Проверьте подключение и повторите попытку.',true)}
}
el('light').onclose=()=>{release(el('download').href);el('download').removeAttribute('href');el('picture').replaceChildren()};
el('close').onclick=()=>el('light').close();
el('scale').onclick=()=>{el('scale').textContent=el('picture').classList.toggle('full')?'По размеру окна':'Увеличить'};
el('back').onclick=()=>{if(navStack.length)openFile(navStack.pop(),false)};
document.querySelectorAll('[data-page]').forEach(btn=>btn.onclick=()=>openFile(pages[btn.dataset.page]));
window.addEventListener('message',async event=>{
 const w=el('canvas').querySelector('iframe')?.contentWindow;
 if(!unlockKey||!w||event.source!==w||!event.data)return;
 const {action,path}=event.data;
 if(action==='active'){refreshLock();return}
 if(typeof path!=='string')return;
 if(action==='open'){openFile(path);return}
 if(action!=='image'||!Object.hasOwn(files,path)||!files[path].type.startsWith('image/'))return;
 try{
  const object=await file(path);if(el('canvas').querySelector('iframe')?.contentWindow===w)w.postMessage({action:'image',path,object},'*');
 }catch(e){if(unlockKey)notice('Снимок недоступен. Попробуйте открыть раздел ещё раз.',true)}
});
