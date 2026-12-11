/* Marge : synchronisation entre appareils, chiffrée de bout en bout.
   Les données sont chiffrées sur l'appareil (AES-GCM) avant d'être envoyées.
   Le serveur (Supabase) ne voit que du contenu illisible.
   - Connexion : adresse mail + phrase de passe. Le serveur ne reçoit jamais la phrase de passe,
     seulement une valeur dérivée (PBKDF2) qui ne permet pas de retrouver la clé de chiffrement.
   - Une clé de données (DEK) aléatoire chiffre les notes ; elle est elle-même chiffrée
     (1) avec la phrase de passe et (2) avec une clé de secours. */
(function(){
'use strict';
const SB=window.__MARGE_SB_URL||'https://iddvgkrrfdpwwrlkifry.supabase.co';
const KEY='sb_publishable_eY3oRXe15Ehqd74NlAs9_w_R6gwD-IU';
const LS='marge-sync-v1',DISC='marge-discarded',COPY='marge-lastcopy',NAG='marge-copy-nag';
const ITER=310000,DELAY=window.__MARGE_SYNC_DELAY||4000;
const te=new TextEncoder(),td=new TextDecoder();

/* ---------- état local de la synchro ---------- */
let meta=null;
try{meta=JSON.parse(localStorage.getItem(LS))||null}catch(e){}
const saveMeta=()=>{try{meta?localStorage.setItem(LS,JSON.stringify(meta)):localStorage.removeItem(LS)}catch(e){}};
const connected=()=>!!(meta&&meta.dek);
let status='',busy=false,applying=false,conflictOpen=false,seq=0,timer=null;
const _persist=persist;

/* ---------- utilitaires ---------- */
const b64=u=>{let s='';for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));return btoa(s)};
const unb64=s=>{const r=atob(s),u=new Uint8Array(r.length);for(let i=0;i<r.length;i++)u[i]=r.charCodeAt(i);return u};
const b64u=u=>b64(u).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const aes=raw=>crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
async function seal(key,bytes){const iv=crypto.getRandomValues(new Uint8Array(12));const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,bytes));const o=new Uint8Array(12+ct.length);o.set(iv);o.set(ct,12);return b64(o)}
async function unseal(key,s){const a=unb64(s);return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:a.slice(0,12)},key,a.slice(12)))}
async function kdf(pass,salt){const k=await crypto.subtle.importKey('raw',te.encode(pass),'PBKDF2',false,['deriveBits']);return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:te.encode(salt),iterations:ITER},k,256))}
async function derive(pass,email){const [a,e]=await Promise.all([kdf(pass,'marge|auth|'+email),kdf(pass,'marge|enc|'+email)]);return {auth:b64u(a),kek:await aes(e)}}
const normRec=s=>String(s||'').toUpperCase().replace(/[^A-Z2-7]/g,'');
async function recKey(code){return aes(new Uint8Array(await crypto.subtle.digest('SHA-256',te.encode('marge|rec|'+normRec(code)))))}
function newRec(){const u=crypto.getRandomValues(new Uint8Array(20)),A='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits=0,v=0,o='';for(const x of u){v=(v<<8)|x;bits+=8;while(bits>=5){o+=A[(v>>>(bits-5))&31];bits-=5}v&=(1<<bits)-1}return o.match(/.{4}/g).join('-')}
const dekKey=()=>aes(unb64(meta.dek));
async function encState(){return 'v1.'+await seal(await dekKey(),te.encode(JSON.stringify(S)))}
async function decState(s,key){const k=key||await dekKey();return JSON.parse(td.decode(await unseal(k,String(s).replace(/^v1\./,''))))}
const normEmail=e=>String(e||'').trim().toLowerCase();
const fmtDate=t=>new Date(t).toLocaleString('fr-FR',{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'});
function humanErr(e){
  if(e&&e.net)return 'Pas de connexion internet.';
  const m=String(e&&e.message||'').toLowerCase();
  if(m.includes('invalid login'))return 'Adresse ou phrase de passe incorrecte.';
  if(m.includes('already registered')||(e&&e.code==='user_already_exists'))return 'Un compte existe déjà avec cette adresse : utilise « J’ai déjà un compte ».';
  if(e&&(e.status===429||m.includes('rate limit')))return 'Trop d’essais, réessaie dans quelques minutes.';
  return 'Une erreur est survenue ('+(e&&(e.message||e.status)||'inconnue')+').';
}

/* ---------- appels réseau ---------- */
async function call(method,url,body,tok,prefer){
  const h={apikey:KEY,'Content-Type':'application/json'};
  if(tok)h.Authorization='Bearer '+tok;
  if(prefer)h.Prefer=prefer;
  let r;
  try{r=await fetch(SB+url,{method,headers:h,body:body===undefined?undefined:JSON.stringify(body)})}
  catch(e){const er=new Error('network');er.net=true;throw er}
  const t=await r.text();let j=null;try{j=t?JSON.parse(t):null}catch(e){}
  if(!r.ok){const er=new Error((j&&(j.msg||j.error_description||j.message||j.error))||('HTTP '+r.status));er.status=r.status;er.code=j&&(j.error_code||j.code);throw er}
  return j;
}
function setSession(s){meta.access=s.access_token;meta.refresh=s.refresh_token;meta.exp=Date.now()+(s.expires_in||3600)*1000}
async function token(){
  if(!meta)throw new Error('Pas de session');
  if(Date.now()>meta.exp-60000){
    try{const s=await call('POST','/auth/v1/token?grant_type=refresh_token',{refresh_token:meta.refresh});setSession(s);saveMeta()}
    catch(e){if(e.status===400||e.status===401||e.status===403){meta.needLogin=true;saveMeta();status='login';refreshUI()}throw e}
  }
  return meta.access;
}
const R=async(m,p,b,pf)=>call(m,'/rest/v1/'+p,b,await token(),pf);

/* ---------- moteur de synchro ---------- */
function refreshUI(){
  try{
    if(!document.getElementById('sy-card'))return;
    const a=document.activeElement;if(a&&/INPUT|TEXTAREA|SELECT/.test(a.tagName))return;
    if(typeof sheet!=='undefined'&&sheet)return;
    render();
  }catch(e){}
}
function statusText(){
  if(!meta)return '';
  if(meta.needLogin||status==='login')return 'Reconnexion nécessaire';
  if(status==='syncing')return 'Synchronisation…';
  if(status==='offline')return 'Hors ligne : sera envoyé dès que possible';
  if(status==='error')return 'Erreur de synchronisation, nouvel essai bientôt';
  if(meta.dirty)return 'Modifications en attente';
  return meta.last?'À jour · '+fmtDate(meta.last):'À jour';
}
function markDirty(){
  if(!connected()||applying||meta.needLogin)return;
  meta.dirty=true;seq++;saveMeta();
  clearTimeout(timer);timer=setTimeout(()=>push(),DELAY);
}
function canApply(){
  if(typeof sheet!=='undefined'&&sheet)return false;
  const a=document.activeElement;return !(a&&/INPUT|TEXTAREA|SELECT/.test(a.tagName));
}
function applyState(obj){
  applying=true;
  try{S=obj;ensure();applyTheme();_persist()}finally{applying=false}
  try{sheet=null}catch(e){}
  render();
}
function stash(label,json){try{localStorage.setItem(DISC,JSON.stringify({ts:Date.now(),label,json}))}catch(e){}}
function readDisc(){try{return JSON.parse(localStorage.getItem(DISC))||null}catch(e){return null}}

async function push(){
  if(!connected()||meta.needLogin||busy||conflictOpen)return;
  busy=true;status='syncing';refreshUI();
  const my=seq;
  try{
    const blob=await encState();
    const res=await R('PATCH','vault?user_id=eq.'+meta.uid+'&updated_at=eq.'+encodeURIComponent(meta.rev),{blob},'return=representation');
    if(!res||!res.length){busy=false;status='';await resolveConflict();return}
    meta.rev=res[0].updated_at;meta.last=Date.now();
    if(my===seq)meta.dirty=false;else{clearTimeout(timer);timer=setTimeout(()=>push(),DELAY)}
    saveMeta();status='ok';
  }catch(e){status=e.net?'offline':'error'}
  finally{busy=false;refreshUI()}
}
async function pull(manual){
  if(!connected()||meta.needLogin||busy||conflictOpen)return;
  busy=true;if(manual){status='syncing';refreshUI()}
  try{
    const r=await R('GET','vault?user_id=eq.'+meta.uid+'&select=updated_at');
    if(!r||!r.length){status='error';return}
    if(r[0].updated_at===meta.rev){
      busy=false;
      if(meta.dirty)await push();else{status='ok';meta.last=Date.now();saveMeta()}
      return;
    }
    if(meta.dirty){busy=false;status='';await resolveConflict();return}
    if(!canApply()){status='';return}
    const row=(await R('GET','vault?user_id=eq.'+meta.uid+'&select=blob,updated_at'))[0];
    const obj=await decState(row.blob);
    applyState(obj);meta.rev=row.updated_at;meta.last=Date.now();meta.dirty=false;saveMeta();status='ok';
    toast('Synchronisé');
  }catch(e){status=e.net?'offline':(e.status===401?'login':'error')}
  finally{busy=false;refreshUI()}
}
const syncNow=async()=>{await pull(true);if(connected()&&meta.dirty)await push()};

async function resolveConflict(){
  if(conflictOpen)return;conflictOpen=true;
  const box=modal(`<h2>Deux versions différentes</h2><p class="sub">Des modifications ont été faites sur un autre appareil et sur celui-ci. Laquelle garder ? L’autre est mise de côté et tu pourras la récupérer dans les réglages.</p>
  <div style="display:grid;gap:10px;margin-top:14px"><button class="btn block" id="sy-mine">Garder cet appareil</button><button class="btn ghost block" id="sy-theirs">Reprendre l’autre appareil</button></div><div id="sy-err" class="hint" style="color:var(--danger)"></div>`,true);
  const err=m=>{const e=box.querySelector('#sy-err');if(e)e.textContent=m};
  const done=()=>{conflictOpen=false;closeModal();refreshUI()};
  async function fetchRemote(){const row=(await R('GET','vault?user_id=eq.'+meta.uid+'&select=blob,updated_at'))[0];return {row,obj:await decState(row.blob)}}
  box.querySelector('#sy-mine').onclick=async()=>{
    try{const {row,obj}=await fetchRemote();stash('Version de l’autre appareil',JSON.stringify(obj));meta.rev=row.updated_at;saveMeta();conflictOpen=false;closeModal();await push();toast('Cet appareil a été gardé')}
    catch(e){err(humanErr(e))}
  };
  box.querySelector('#sy-theirs').onclick=async()=>{
    try{const {row,obj}=await fetchRemote();stash('Version de cet appareil',JSON.stringify(S));applyState(obj);meta.rev=row.updated_at;meta.dirty=false;meta.last=Date.now();saveMeta();done();toast('L’autre appareil a été repris')}
    catch(e){err(humanErr(e))}
  };
}

/* ---------- fenêtres ---------- */
function closeModal(){const m=document.getElementById('sy-modal');if(m)m.remove()}
function modal(html,lock){
  closeModal();
  const m=document.createElement('div');m.id='sy-modal';m.className='scrim';m.style.zIndex=60;m.style.alignItems='center';
  m.innerHTML='<div class="sheet" role="dialog" aria-modal="true" style="border-radius:22px;max-width:520px;width:calc(100% - 24px)">'+html+'</div>';
  if(!lock)m.addEventListener('click',e=>{if(e.target===m)closeModal()});
  document.body.appendChild(m);
  return m.querySelector('.sheet');
}
const fld=(id,label,type,extra)=>`<div class="field"><label for="${id}">${label}</label><input id="${id}" type="${type}" ${extra||''}></div>`;
const val=(box,id)=>(box.querySelector('#'+id)||{}).value||'';
function setBusy(box,on,txt){const b=box.querySelector('#sy-go');if(!b)return;b.disabled=on;if(txt)b.dataset.t=b.dataset.t||b.textContent;b.textContent=on?(txt||'Un instant…'):(b.dataset.t||b.textContent)}
const errBox=(box,m)=>{const e=box.querySelector('#sy-err');if(e)e.textContent=m||''};
const PASS_HINT='Choisis une phrase de passe d’au moins 10 caractères, par exemple quatre mots que tu retiendras. Elle ne peut pas être récupérée par mail, c’est ce qui garde tes notes privées.';

function showRecovery(code,after){
  const box=modal(`<h2>Ta clé de secours</h2><p class="sub">Note-la sur papier ou dans ton gestionnaire de mots de passe, <b>pas seulement sur cet appareil</b>. Si tu oublies ta phrase de passe, elle te permettra de retrouver tes notes.</p>
  <div class="sy-key" id="sy-code">${esc(code)}</div>
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:12px"><button class="btn ghost" id="sy-copy">Copier</button><button class="btn ghost" id="sy-print">Imprimer</button></div>
  <label style="display:flex;gap:10px;align-items:center;margin:16px 2px 0;font-weight:600"><input id="sy-ok" type="checkbox" style="width:22px;min-height:22px"> Je l’ai notée dans un endroit sûr</label>
  <button class="btn block" id="sy-go" style="margin-top:14px" disabled>Terminé</button>`,true);
  box.querySelector('#sy-copy').onclick=()=>{(navigator.clipboard?navigator.clipboard.writeText(code):Promise.reject()).then(()=>toast('Copiée')).catch(()=>toast('Copie impossible : recopie-la à la main'))};
  box.querySelector('#sy-print').onclick=()=>window.print();
  box.querySelector('#sy-ok').onchange=e=>{box.querySelector('#sy-go').disabled=!e.target.checked};
  box.querySelector('#sy-go').onclick=()=>{closeModal();if(after)after();refreshUI()};
}

/* création du coffre à partir des données de cet appareil */
async function initVault(uid,kek,dekRaw){
  const rec=newRec();
  const key=await aes(dekRaw);
  const row={user_id:uid,salt:'pbkdf2-sha256;'+ITER+';v1',
    wrapped_key_pw:await seal(kek,dekRaw),
    wrapped_key_recovery:await seal(await recKey(rec),dekRaw),
    blob:'v1.'+await seal(key,te.encode(JSON.stringify(S)))};
  return {rec,row};
}

function openCreate(){
  const box=modal(`<h2>Créer mon compte</h2><p class="sub">Tes notes sont chiffrées sur cet appareil avant d’être envoyées : personne d’autre que toi ne peut les lire.</p>
  ${fld('sy-email','Adresse mail','email','autocomplete="username" autocapitalize="off"')}
  ${fld('sy-pw','Phrase de passe','password','autocomplete="new-password"')}
  ${fld('sy-pw2','Phrase de passe (encore une fois)','password','autocomplete="new-password"')}
  <p class="hint">${PASS_HINT}</p><div id="sy-err" class="hint" style="color:var(--danger)"></div>
  <div style="display:grid;gap:10px;margin-top:14px"><button class="btn block" id="sy-go">Créer mon compte</button><button class="btn ghost block" id="sy-no">Annuler</button></div>`);
  box.querySelector('#sy-no').onclick=closeModal;
  box.querySelector('#sy-go').onclick=async()=>{
    const email=normEmail(val(box,'sy-email')),pw=val(box,'sy-pw');
    if(!/^\S+@\S+\.\S+$/.test(email))return errBox(box,'Adresse mail non valide.');
    if(pw.length<10)return errBox(box,'La phrase de passe doit faire au moins 10 caractères.');
    if(pw!==val(box,'sy-pw2'))return errBox(box,'Les deux phrases de passe sont différentes.');
    errBox(box,'');setBusy(box,true,'Création en cours…');
    try{
      const {auth,kek}=await derive(pw,email);
      const s=await call('POST','/auth/v1/signup',{email,password:auth});
      if(!s||!s.access_token){errBox(box,'La confirmation par mail est encore activée dans Supabase. Désactive « Confirm email », puis réessaie.');setBusy(box,false);return}
      const dekRaw=crypto.getRandomValues(new Uint8Array(32));
      const {rec,row}=await initVault(s.user.id,kek,dekRaw);
      const created=await call('POST','/rest/v1/vault',row,s.access_token,'return=representation');
      meta={email,uid:s.user.id,dek:b64(dekRaw),rev:created[0].updated_at,dirty:false,last:Date.now()};
      setSession(s);saveMeta();
      showRecovery(rec,()=>{toast('Synchronisation activée');startTimers()});
    }catch(e){errBox(box,humanErr(e));setBusy(box,false)}
  };
}

function openLogin(){
  const prefill=meta&&meta.email?meta.email:'';
  const box=modal(`<h2>Me connecter</h2><p class="sub">Retrouve tes notes sur cet appareil.</p>
  ${fld('sy-email','Adresse mail','email','autocomplete="username" autocapitalize="off" value="'+esc(prefill)+'"')}
  ${fld('sy-pw','Phrase de passe','password','autocomplete="current-password"')}
  <div id="sy-err" class="hint" style="color:var(--danger)"></div>
  <div style="display:grid;gap:10px;margin-top:14px"><button class="btn block" id="sy-go">Me connecter</button><button class="btn ghost block" id="sy-forgot">Phrase de passe oubliée</button><button class="btn ghost block" id="sy-no">Annuler</button></div>`);
  box.querySelector('#sy-no').onclick=closeModal;
  box.querySelector('#sy-forgot').onclick=()=>openForgot(val(box,'sy-email'));
  box.querySelector('#sy-go').onclick=async()=>{
    const email=normEmail(val(box,'sy-email')),pw=val(box,'sy-pw');
    if(!email||!pw)return errBox(box,'Remplis l’adresse et la phrase de passe.');
    errBox(box,'');setBusy(box,true,'Connexion…');
    try{
      const {auth,kek}=await derive(pw,email);
      const s=await call('POST','/auth/v1/token?grant_type=password',{email,password:auth});
      const uid=s.user.id;
      const rows=await call('GET','/rest/v1/vault?user_id=eq.'+uid+'&select=*',undefined,s.access_token);
      const prev=meta;
      if(!rows||!rows.length){ /* compte sans coffre : on le crée avec les données de cet appareil */
        const dekRaw=crypto.getRandomValues(new Uint8Array(32));
        const {rec,row}=await initVault(uid,kek,dekRaw);
        const created=await call('POST','/rest/v1/vault',row,s.access_token,'return=representation');
        meta={email,uid,dek:b64(dekRaw),rev:created[0].updated_at,dirty:false,last:Date.now()};setSession(s);saveMeta();
        return showRecovery(rec,()=>{startTimers();toast('Synchronisation activée')});
      }
      const row=rows[0];
      let dekRaw;
      try{dekRaw=await unseal(kek,row.wrapped_key_pw)}catch(e){errBox(box,'Phrase de passe incorrecte.');setBusy(box,false);return}
      const remote=await decState(row.blob,await aes(dekRaw));
      if(prev&&prev.uid===uid&&prev.dek){ /* même compte, on reprend où on en était */
        meta={...prev,email,access:null,needLogin:false};setSession(s);saveMeta();closeModal();status='';startTimers();syncNow();toast('Reconnectée');return;
      }
      const hasLocal=!S.demo&&((S.notes||[]).length||(S.events||[]).length||(S.pupils||[]).length);
      if(hasLocal&&!confirm('Les données de cet appareil seront remplacées par celles de ton compte. Une copie de cet appareil est gardée de côté. Continuer ?')){setBusy(box,false);return}
      if(hasLocal)stash('Version de cet appareil avant connexion',JSON.stringify(S));
      meta={email,uid,dek:b64(dekRaw),rev:row.updated_at,dirty:false,last:Date.now()};setSession(s);saveMeta();
      applyState(remote);closeModal();startTimers();toast('Appareil connecté');refreshUI();
    }catch(e){errBox(box,humanErr(e));setBusy(box,false)}
  };
}

function openForgot(email0){
  const box=modal(`<h2>Phrase de passe oubliée</h2><p class="sub">On t’envoie un lien par mail. Il te faudra aussi ta <b>clé de secours</b> pour choisir une nouvelle phrase de passe. Sans elle, les données du compte ne peuvent pas être récupérées.</p>
  ${fld('sy-email','Adresse mail','email','autocomplete="username" autocapitalize="off" value="'+esc(email0||'')+'"')}
  <div id="sy-err" class="hint" style="color:var(--danger)"></div>
  <div style="display:grid;gap:10px;margin-top:14px"><button class="btn block" id="sy-go">Envoyer le lien</button><button class="btn ghost block" id="sy-no">Retour</button></div>`);
  box.querySelector('#sy-no').onclick=openLogin;
  box.querySelector('#sy-go').onclick=async()=>{
    const email=normEmail(val(box,'sy-email'));if(!email)return errBox(box,'Indique ton adresse mail.');
    setBusy(box,true,'Envoi…');
    try{await call('POST','/auth/v1/recover',{email});errBox(box,'');box.querySelector('#sy-err').style.color='var(--ink)';box.querySelector('#sy-err').textContent='Si un compte existe, un mail vient de partir. Ouvre le lien qu’il contient.';setBusy(box,false)}
    catch(e){errBox(box,humanErr(e));setBusy(box,false)}
  };
}

/* arrivée par le lien du mail de réinitialisation */
async function openRecoveryFromLink(){
  const p=new URLSearchParams(location.hash.slice(1));
  const tok=p.get('access_token'),ref=p.get('refresh_token');
  try{history.replaceState(null,'',location.pathname+location.search)}catch(e){}
  if(!tok)return;
  let user;
  try{user=await call('GET','/auth/v1/user',undefined,tok)}catch(e){return toast('Lien expiré : redemande un mail')}
  const email=normEmail(user.email);
  const box=modal(`<h2>Nouvelle phrase de passe</h2><p class="sub">Compte : <b>${esc(email)}</b>. Entre ta clé de secours et choisis une nouvelle phrase de passe.</p>
  ${fld('sy-code','Clé de secours','text','autocapitalize="characters" autocomplete="off" placeholder="XXXX-XXXX-…"')}
  ${fld('sy-pw','Nouvelle phrase de passe','password','autocomplete="new-password"')}
  ${fld('sy-pw2','Nouvelle phrase de passe (encore une fois)','password','autocomplete="new-password"')}
  <p class="hint">${PASS_HINT}</p><div id="sy-err" class="hint" style="color:var(--danger)"></div>
  <div style="display:grid;gap:10px;margin-top:14px"><button class="btn block" id="sy-go">Valider</button><button class="btn ghost block" id="sy-no">Annuler</button></div>`,true);
  box.querySelector('#sy-no').onclick=closeModal;
  box.querySelector('#sy-go').onclick=async()=>{
    const pw=val(box,'sy-pw');
    if(normRec(val(box,'sy-code')).length!==32)return errBox(box,'La clé de secours fait 32 caractères (8 groupes de 4).');
    if(pw.length<10)return errBox(box,'La phrase de passe doit faire au moins 10 caractères.');
    if(pw!==val(box,'sy-pw2'))return errBox(box,'Les deux phrases de passe sont différentes.');
    errBox(box,'');setBusy(box,true,'Un instant…');
    try{
      const rows=await call('GET','/rest/v1/vault?user_id=eq.'+user.id+'&select=*',undefined,tok);
      if(!rows.length)throw new Error('Aucune donnée trouvée pour ce compte.');
      let dekRaw;
      try{dekRaw=await unseal(await recKey(val(box,'sy-code')),rows[0].wrapped_key_recovery)}catch(e){errBox(box,'Clé de secours incorrecte.');setBusy(box,false);return}
      const {auth,kek}=await derive(pw,email);
      await call('PUT','/auth/v1/user',{password:auth},tok);
      const upd=await call('PATCH','/rest/v1/vault?user_id=eq.'+user.id,{wrapped_key_pw:await seal(kek,dekRaw)},tok,'return=representation');
      const remote=await decState(rows[0].blob,await aes(dekRaw));
      stash('Version de cet appareil avant réinitialisation',JSON.stringify(S));
      meta={email,uid:user.id,dek:b64(dekRaw),rev:upd[0].updated_at,dirty:false,last:Date.now(),access:tok,refresh:ref,exp:Date.now()+3500000};
      saveMeta();applyState(remote);closeModal();startTimers();
      toast('Nouvelle phrase de passe enregistrée. Reconnecte tes autres appareils avec elle.');
    }catch(e){errBox(box,humanErr(e));setBusy(box,false)}
  };
}

function openChangePass(){
  const box=modal(`<h2>Changer ma phrase de passe</h2><p class="sub">Tes notes ne changent pas. Les autres appareils devront se reconnecter avec la nouvelle phrase de passe.</p>
  ${fld('sy-pw','Nouvelle phrase de passe','password','autocomplete="new-password"')}
  ${fld('sy-pw2','Nouvelle phrase de passe (encore une fois)','password','autocomplete="new-password"')}
  <p class="hint">${PASS_HINT}</p><div id="sy-err" class="hint" style="color:var(--danger)"></div>
  <div style="display:grid;gap:10px;margin-top:14px"><button class="btn block" id="sy-go">Changer</button><button class="btn ghost block" id="sy-no">Annuler</button></div>`);
  box.querySelector('#sy-no').onclick=closeModal;
  box.querySelector('#sy-go').onclick=async()=>{
    const pw=val(box,'sy-pw');
    if(pw.length<10)return errBox(box,'La phrase de passe doit faire au moins 10 caractères.');
    if(pw!==val(box,'sy-pw2'))return errBox(box,'Les deux phrases de passe sont différentes.');
    setBusy(box,true,'Un instant…');errBox(box,'');
    try{
      await pull(true);
      if(meta.dirty||conflictOpen){errBox(box,'Synchronise d’abord cet appareil, puis réessaie.');setBusy(box,false);return}
      const rows=await R('GET','vault?user_id=eq.'+meta.uid+'&select=wrapped_key_pw');
      const oldWrap=rows[0].wrapped_key_pw,dekRaw=unb64(meta.dek);
      const {auth,kek}=await derive(pw,meta.email);
      const upd=await R('PATCH','vault?user_id=eq.'+meta.uid+'&updated_at=eq.'+encodeURIComponent(meta.rev),{wrapped_key_pw:await seal(kek,dekRaw)},'return=representation');
      if(!upd.length){errBox(box,'Une modification vient d’arriver d’un autre appareil. Réessaie.');setBusy(box,false);return}
      try{await call('PUT','/auth/v1/user',{password:auth},await token())}
      catch(e){await R('PATCH','vault?user_id=eq.'+meta.uid,{wrapped_key_pw:oldWrap});throw e}
      meta.rev=upd[0].updated_at;saveMeta();closeModal();toast('Phrase de passe changée');refreshUI();
    }catch(e){errBox(box,humanErr(e));setBusy(box,false)}
  };
}

async function newRecovery(){
  if(!confirm('Créer une nouvelle clé de secours ? L’ancienne ne fonctionnera plus.'))return;
  try{
    await pull(true);
    if(meta.dirty||conflictOpen)return toast('Synchronise d’abord cet appareil');
    const rec=newRec();
    const upd=await R('PATCH','vault?user_id=eq.'+meta.uid+'&updated_at=eq.'+encodeURIComponent(meta.rev),{wrapped_key_recovery:await seal(await recKey(rec),unb64(meta.dek))},'return=representation');
    if(!upd.length)return toast('Une modification vient d’arriver d’un autre appareil, réessaie');
    meta.rev=upd[0].updated_at;saveMeta();showRecovery(rec);
  }catch(e){toast(humanErr(e))}
}

async function openHistory(){
  const box=modal('<h2>Versions précédentes</h2><p class="sub">Une version est gardée toutes les 6 heures environ. Choisis celle à retrouver : ta version actuelle est mise de côté.</p><div id="sy-list" class="hint">Chargement…</div><button class="btn ghost block" id="sy-no" style="margin-top:14px">Fermer</button>');
  box.querySelector('#sy-no').onclick=closeModal;
  try{
    const list=await R('GET','vault_history?select=id,created_at&order=created_at.desc&limit=60');
    const el=box.querySelector('#sy-list');
    if(!list.length){el.textContent='Aucune version pour l’instant : la première apparaît après quelques heures d’utilisation.';return}
    el.innerHTML='<div style="display:grid;gap:8px">'+list.map(v=>`<button class="btn ghost block" data-h="${esc(v.id)}" style="justify-content:space-between">${esc(fmtDate(v.created_at))}<span style="color:var(--accent)">Restaurer</span></button>`).join('')+'</div>';
    el.querySelectorAll('[data-h]').forEach(b=>b.onclick=async()=>{
      try{
        const r=(await R('GET','vault_history?id=eq.'+encodeURIComponent(b.dataset.h)+'&select=blob'))[0];
        const obj=await decState(r.blob);
        if(!confirm('Revenir à la version du '+b.textContent.replace('Restaurer','').trim()+' ?'))return;
        stash('Version avant retour en arrière',JSON.stringify(S));
        applyState(obj);markDirty();closeModal();toast('Version restaurée');refreshUI();
      }catch(e){toast(humanErr(e))}
    });
  }catch(e){const el=box.querySelector('#sy-list');if(el)el.textContent=humanErr(e)}
}

function restoreDiscarded(){
  const d=readDisc();if(!d)return;
  if(!confirm('Récupérer « '+d.label+' » du '+fmtDate(d.ts)+' ? La version actuelle sera mise de côté.'))return;
  try{const obj=JSON.parse(d.json);stash('Version avant récupération',JSON.stringify(S));applyState(obj);markDirty();toast('Version récupérée');refreshUI()}catch(e){toast('Version illisible')}
}
function signOut(){
  if(!confirm('Cet appareil ne sera plus synchronisé. Tes notes restent sur cet appareil. Continuer ?'))return;
  meta=null;saveMeta();status='';clearTimeout(timer);toast('Appareil déconnecté');refreshUI();
}
async function deleteServer(){
  if(!confirm('Supprimer toutes tes données du serveur ? Elles resteront sur cet appareil, mais ne seront plus synchronisées ni sauvegardées. Cette action est définitive.'))return;
  try{
    await R('DELETE','vault_history?user_id=eq.'+meta.uid);
    await R('DELETE','vault?user_id=eq.'+meta.uid);
    meta=null;saveMeta();status='';clearTimeout(timer);toast('Données supprimées du serveur');refreshUI();
  }catch(e){toast(humanErr(e))}
}

/* ---------- carte dans Réglages > Données ---------- */
window.syncCard=function(){
  if(!connected()){
    return `<div class="card" id="sy-card" style="margin-bottom:14px"><div class="setrow"><div class="main"><b>Synchroniser mes appareils</b><small>Retrouve tes notes sur ton téléphone, ta tablette et ton ordinateur. Tout est chiffré : seule toi peux les lire.</small></div></div>
    <div style="display:grid;gap:10px;padding:0 14px 14px"><button class="btn block" data-act="syCreate">Créer mon compte</button><button class="btn ghost block" data-act="syLogin">J’ai déjà un compte</button></div></div>`;
  }
  const d=readDisc();
  return `<div class="card" id="sy-card" style="margin-bottom:14px"><div class="setrow"><div class="main"><b>Synchronisation</b><small>${esc(meta.email)}<br>${esc(statusText())}</small></div></div>
  <div style="display:grid;gap:10px;padding:0 14px 14px">
  ${meta.needLogin?'<button class="btn block" data-act="syLogin">Me reconnecter</button>':'<button class="btn block" data-act="sySync">Synchroniser maintenant</button>'}
  <button class="btn ghost block" data-act="syHist">Revenir à une version précédente</button>
  ${d?`<button class="btn ghost block" data-act="syDisc">Récupérer « ${esc(d.label)} » (${esc(fmtDate(d.ts))})</button>`:''}
  <button class="btn ghost block" data-act="syPass">Changer ma phrase de passe</button>
  <button class="btn ghost block" data-act="syRec">Nouvelle clé de secours</button>
  <button class="btn ghost block" data-act="syOut">Déconnecter cet appareil</button>
  <button class="btn danger block" data-act="syDel">Supprimer mes données du serveur</button></div></div>`;
};
Object.assign(ACT,{syCreate:openCreate,syLogin:openLogin,sySync:()=>syncNow(),syHist:openHistory,syDisc:restoreDiscarded,syPass:openChangePass,syRec:newRecovery,syOut:signOut,syDel:deleteServer});

/* ---------- branchements ---------- */
persist=function(){_persist.apply(this,arguments);markDirty()};
const _export=ACT.export;
ACT.export=async function(){await _export.apply(this,arguments);try{localStorage.setItem(COPY,String(Date.now()))}catch(e){}};

const _reset=ACT.reset;
ACT.reset=function(){
  if(connected()){
    if(!confirm('Attention : tes appareils sont synchronisés. « Tout effacer » vide aussi tes autres appareils. Une version de secours est gardée de côté. Continuer ?'))return;
    stash('Version avant « Tout effacer »',JSON.stringify(S));
  }
  return _reset.apply(this,arguments);
};
window.__syOn=connected;

let timersOn=false;
function startTimers(){
  if(timersOn)return;timersOn=true;
  setInterval(()=>{if(!document.hidden)pull()},45000);
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)pull();else if(meta&&meta.dirty)push()});
  window.addEventListener('online',()=>pull());
}
function nag(){
  try{
    if(S.demo)return;
    const last=+localStorage.getItem(COPY)||0,seen=+localStorage.getItem(NAG)||0,now=Date.now();
    if(now-last>7*864e5&&now-seen>864e5){localStorage.setItem(NAG,String(now));setTimeout(()=>toast('Pense à enregistrer une copie de tes données (Réglages › Données)'),2500)}
  }catch(e){}
}
const st=document.createElement('style');
st.textContent='.sy-key{font:600 17px/1.7 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:1px;text-align:center;background:var(--soft);border-radius:14px;padding:16px;margin-top:12px;word-break:break-all;user-select:all;-webkit-user-select:all}@media print{body>*:not(#sy-modal){display:none!important}#sy-modal{position:static!important;background:none!important;display:block!important}#sy-modal .btn,#sy-modal label,#sy-modal input{display:none!important}}';
document.head.appendChild(st);

function init(){
  if(location.hash.indexOf('type=recovery')>=0)return openRecoveryFromLink();
  if(connected()){startTimers();pull()}
  nag();
}
window.__sy={meta:()=>meta,pull,push,syncNow,status:()=>status};
setTimeout(init,300);
})();
