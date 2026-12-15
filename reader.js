'use strict';
const el=id=>document.getElementById(id);
const utf8=new TextEncoder(), textOf=b=>new TextDecoder().decode(b);
const from64=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')), c=>c.charCodeAt(0));
const root=new URL('.',location.href);
const aborter=new AbortController();
const pages={tree:'family-tree.html',evidence:'people-status.html',report:'all-lines.html',people:'family-people.html',line:'gerasimenko-line.html',pdf:'all-lines.pdf'};
let linkKey=location.hash.match(/^#k=([\w-]{43})$/)?.[1];
if(location.hash) history.replaceState(null,'',location.pathname);
let rosterView=null;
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
 clearTimeout(timeoutId);serial++;aborter.abort();forgetAlbum();rosterView=null;unlockKey=null;files=null;linkKey=null;navStack=[];
 el('canvas').replaceChildren();el('picture').replaceChildren();el('viewer').hidden=true;
 el('enter').reset();el('gate').hidden=false;
 for(const u of objUrls)release(u);
 location.replace(root.href);
}
window.addEventListener('pagehide',()=>{if(unlockKey){forgetAlbum();rosterView=null;el('viewer').hidden=true;el('canvas').replaceChildren();el('picture').replaceChildren();for(const u of objUrls)release(u);unlockKey=null;files=null;}});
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
  await prepareAlbum(raw);raw.fill(0);files=manifest.files;linkKey=null;
  el('enter').reset();status.textContent='';el('gate').hidden=true;el('viewer').hidden=false;refreshLock();
  await openFile(pages.tree);
 }catch(e){
  status.textContent=e.name==='OperationError'?'Проверьте логин, пароль и персональную ссылку.':'Не удалось получить архив. Проверьте подключение и повторите вход.';
  el('pass').value='';el('pass').focus()
 }finally{el('submit').disabled=false}
};
async function openFile(route,record=true,restore=null){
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
   fr.title=name===pages.evidence?'Достоверность по людям':name==='evidence.html'?'Проверка отдельных фактов':'Материалы архива';fr.referrerPolicy='no-referrer';
   fr.addEventListener('load',syncSize);
   if(name===pages.evidence&&restore)fr.addEventListener('load',()=>{
    if(unlockKey&&fr===el('canvas').querySelector('iframe'))fr.contentWindow.postMessage({action:'rosterRestore',view:restore},'*')
   },{once:true});
   fr.name=/^[\w-]+$/.test(anchor||'')?anchor:'';
   fr.srcdoc=source;
   if(record&&current&&current!==route)navStack.push({route:current,view:rosterView});
   rosterView=null;
   current=route;el('back').disabled=!navStack.length;
   el('canvas').replaceChildren(fr);
   document.querySelectorAll('nav button').forEach(btn=>btn.setAttribute('aria-current',(name===pages[btn.dataset.page]||(name==='evidence.html'&&btn.dataset.page==='evidence'))?'page':'false'));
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
el('back').onclick=()=>{if(navStack.length){const prior=navStack.pop();openFile(prior.route,false,prior.view)}};
document.querySelectorAll('[data-page]').forEach(btn=>btn.onclick=()=>openFile(pages[btn.dataset.page]));
window.addEventListener('message',async event=>{
 const w=el('canvas').querySelector('iframe')?.contentWindow;
 if(!unlockKey||!w||event.source!==w||!event.data)return;
 const {action,path}=event.data;
 if(action==='active'){refreshLock();return}
 if(action==='rosterView'&&current?.split('#')[0]===pages.evidence){rosterView=event.data.view;return}
 if(typeof path!=='string')return;
 if(action==='open'){openFile(path);return}
 if(action!=='image'||!Object.hasOwn(files,path)||!files[path].type.startsWith('image/'))return;
 try{
  const object=await file(path);if(el('canvas').querySelector('iframe')?.contentWindow===w)w.postMessage({action:'image',path,object},'*');
 }catch(e){if(unlockKey)notice('Снимок недоступен. Попробуйте открыть раздел ещё раз.',true)}
});

// Optional, device-only portraits. Only ciphertext and a random IV are persisted.
let albumDB=null,photoKey=null,photoIds=new Set(),choice=null,preview=null,alive=0;
const allowedId=id=>/^P\d{3,5}$/.test(id);
function tx(kind,run){
 return new Promise((ok,no)=>{
  const t=albumDB.transaction('pictures',kind),r=run(t.objectStore('pictures'));
  t.oncomplete=()=>ok(r.result); t.onabort=t.onerror=()=>no(Error('storage'));
 })
}
async function prepareAlbum(raw){
 try{
  const k=await crypto.subtle.importKey('raw',raw,'HKDF',false,['deriveKey']);
  photoKey=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:utf8.encode('local-portraits-v1'),info:utf8.encode('browser-only')},k,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  albumDB=await new Promise((ok,no)=>{
   const q=indexedDB.open('personal-album-v1',1);
   q.onupgradeneeded=()=>q.result.createObjectStore('pictures');
   q.onsuccess=()=>ok(q.result);q.onerror=q.onblocked=()=>no(Error('storage'))
  });
  photoIds=new Set((await tx('readonly',s=>s.getAllKeys())).filter(allowedId));
 }catch{photoKey=null;albumDB?.close();albumDB=null}
}
function forgetAlbum(){
 alive++;choice=null;photoKey=null;photoIds.clear();albumDB?.close();albumDB=null;
 if(el('album').open)el('album').close()
}
const ctx=(id,iv)=>({name:'AES-GCM',iv,additionalData:utf8.encode('portrait-v1/'+id)});
async function portrait(id){
 const stored=await tx('readonly',s=>s.get(id));if(!stored||!photoKey)return null;
 const data=await crypto.subtle.decrypt(ctx(id,stored.iv),photoKey,stored.data);
 return new Blob([data],{type:stored.type});
}
function answer(target,data){
 if(unlockKey&&target===el('canvas').querySelector('iframe')?.contentWindow)target.postMessage(data,'*')
}
function sendStatus(target){answer(target,{action:'albumInfo',ids:[...photoIds],available:!!photoKey})}
function busy(b){
 for(const name of ['apRemove','apCancel','apFile'])el(name).disabled=b;
 el('apSave').disabled=b||!choice?.file
}
function clearPreview(){
 el('apThumb').removeAttribute('src');el('apThumb').hidden=true;if(preview)release(preview);preview=null;
}
function showPreview(blob){clearPreview();preview=own(blob);el('apThumb').src=preview;el('apThumb').hidden=false}
function startPhoto(target,id,label){
 if(!photoKey||el('album').open)return;
 el('apForm').reset();el('apMsg').textContent='';el('apName').textContent=String(label||id).slice(0,180);
 choice={id,target,file:null};busy(false);el('apRemove').hidden=!photoIds.has(id);
 el('apRemove').textContent='Удалить моё фото';el('album').showModal()
}
el('album').onclose=()=>{alive++;choice=null;clearPreview();el('apForm').reset();el('apName').textContent=''};
el('apCancel').onclick=()=>el('album').close();
el('apFile').onchange=async()=>{
 const f=el('apFile').files[0],ticket=++alive;
 choice.file=null;choice.removing=false;el('apRemove').textContent='Удалить моё фото';clearPreview();busy(false);el('apMsg').textContent='';
 if(!f)return;
 try{
  if(!['image/jpeg','image/webp','image/png'].includes(f.type)||f.size>12*1024*1024)throw Error();
  const head=new Uint8Array(await f.slice(0,12).arrayBuffer());
  if(!(f.type==='image/jpeg'&&head[0]===255&&head[1]===216&&head[2]===255||f.type==='image/png'&&head[0]===137&&textOf(head.slice(1,4))==='PNG'||f.type==='image/webp'&&textOf(head.slice(0,4))==='RIFF'&&textOf(head.slice(8,12))==='WEBP'))throw Error();
  if(ticket!==alive)return;
  showPreview(f);await el('apThumb').decode();if(ticket!==alive)return;
  choice.file=f;busy(false);if(photoIds.has(choice.id))el('apMsg').textContent='После сохранения этот снимок заменит ваше предыдущее фото.'
 }catch{if(ticket===alive){clearPreview();el('apMsg').textContent='Не удалось открыть фото. Выберите JPEG, PNG или WebP до 12 МБ.'}}
};
async function persist(remove){
 const hold=choice;if(!hold||!photoKey)return;
 const {id,file,target}=hold;busy(true);
 try{
  if(remove){await tx('readwrite',s=>s.delete(id));photoIds.delete(id)}
  else{
   const iv=crypto.getRandomValues(new Uint8Array(12));
   const data=await crypto.subtle.encrypt(ctx(id,iv),photoKey,await file.arrayBuffer());
   if(hold!==choice)return;
   await tx('readwrite',s=>s.put({iv,type:file.type,data},id));photoIds.add(id)
  }
  if(hold!==choice)return;
  el('album').close();answer(target,{action:'albumChange',id,added:!remove});
  notice(remove?'Локальное фото удалено.':'Фото сохранено только в этом браузере.',true);refreshLock()
 }catch{busy(false);el('apMsg').textContent='Браузер не смог сохранить изменения. Проверьте доступ к хранилищу и свободное место.'}
}
el('apForm').onsubmit=e=>{e.preventDefault();if(choice?.file&&!el('apSave').disabled)persist(false)};
el('apRemove').onclick=()=>{
 if(!choice.removing){choice.removing=true;el('apMsg').textContent='Удалить снимок из этого браузера? Исходный файл сохранится.';el('apRemove').textContent='Да, удалить';return}
 persist(true)
};
window.addEventListener('message',async e=>{
 const target=e.source;
 if(!unlockKey||!target||target!==el('canvas').querySelector('iframe')?.contentWindow||!e.data||![pages.people,pages.tree].includes(current?.split('#')[0]))return;
 const {action,id,label}=e.data;
 if(action==='albumList'){sendStatus(target);return}
 if(!allowedId(id)||!photoKey)return;
 if(action==='editPortrait'){startPhoto(target,id,label);return}
 if(!['readPortrait','expandPortrait'].includes(action)||!photoIds.has(id))return;
 try{
  const object=await portrait(id);if(!object||!unlockKey||target!==el('canvas').querySelector('iframe')?.contentWindow)return;
  if(action==='readPortrait'){answer(target,{action:'albumImage',object,id});return}
  if(el('light').open)return;
  const image=new Image();image.alt='Ваш снимок';image.src=own(object);
  el('picture').classList.remove('full');el('scale').textContent='Увеличить';
  el('picture').replaceChildren(image);el('download').href=image.src;el('download').download='portrait.'+object.type.split('/')[1];el('light').showModal()
 }catch{notice('Не удалось прочитать локальный снимок.',true)}
});
