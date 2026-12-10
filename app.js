if (location.origin === 'https://1957roberto.github.io' && !location.pathname.startsWith('/mis-plegarias-pastores/')) throw new Error('Paquete destinado a BETA');


/* Mis plegarias - paso 190: núcleo criptográfico experimental, no integrado en UI.
 * No usa red, no guarda contraseñas ni PIN. La clave maestra vive en RAM.
 * No confundir un PIN corto con la contraseña de la bóveda.
 */
(function (root) {
  'use strict';
  const FORMAT = 'mis-plegarias-pastores-vault';
  const ITERATIONS = 600000;
  const MAX = 32 * 1024 * 1024;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder('utf-8', {fatal:true});
  const bytes = n => crypto.getRandomValues(new Uint8Array(n));
  const hex = a => Array.from(a, x => x.toString(16).padStart(2,'0')).join('');
  function unhex(s, length) {
    if (typeof s !== 'string' || s.length % 2 || !/^[0-9a-f]+$/.test(s) ||
        (length !== undefined && s.length !== length*2) || s.length > MAX*2) throw Error('Formato inválido');
    const result = new Uint8Array(s.length/2);
    for(let i=0;i<result.length;i++) result[i]=parseInt(s.slice(i*2,i*2+2),16);
    return result;
  }
  const aad = (id, purpose) => encoder.encode(`${FORMAT}:1:${id}:${purpose}`);
  const aes = (raw, usage) => crypto.subtle.importKey('raw',raw,'AES-GCM',false,usage);
  function passwordOK(s) { return typeof s==='string' && Array.from(s).length>=12 && s.length<=1024; }
  async function passKey(s,salt) {
    if (!passwordOK(s)) throw Error('Contraseña inválida');
    const material=await crypto.subtle.importKey('raw',encoder.encode(s),'PBKDF2',false,['deriveKey']);
    return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:ITERATIONS},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  }
  async function seal(key, data, id, purpose) {
    const iv=bytes(12);
    const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(id,purpose),tagLength:128},key,data);
    return {iv:hex(iv),data:hex(new Uint8Array(encrypted))};
  }
  async function open(key, box, id, purpose) {
    return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:unhex(box.iv,12),additionalData:aad(id,purpose),tagLength:128},key,unhex(box.data)));
  }
  function validateRecords(r) {
    if (!r || !Array.isArray(r.prayers) || !Array.isArray(r.gratitudes)) throw Error('Registros inválidos');
    for(const list of [r.prayers,r.gratitudes]) {
      if (!list.every(x=>x && typeof x.id==='string' && typeof x.text==='string') || new Set(list.map(x=>x.id)).size!==list.length) throw Error('Registros inválidos o duplicados');
    }
    for(const x of r.prayers) {photos17(x.photos);title18(x.title);audio18(x.audio);}
    return r;
  }
  function validateEnvelope(e) {
    if (!e || e.format!==FORMAT || e.version!==1 || e.iterations!==ITERATIONS) throw Error('Formato inválido');
    unhex(e.id,16); unhex(e.salt,16);
    for(const name of ['passwordWrap','recoveryWrap','records']) {
      if (!e[name]) throw Error('Formato inválido');
      unhex(e[name].iv,12);
      if(name==='records') { if(unhex(e[name].data).length<16) throw Error('Formato inválido'); }
      else unhex(e[name].data,48);
    }
    return e;
  }
  async function sealRecords(key,records,id) {
    const data=encoder.encode(JSON.stringify(validateRecords(records)));
    if(data.length>MAX-16) throw Error('Datos demasiado grandes');
    try { return await seal(key,data,id,'records'); } finally { data.fill(0); }
  }
  async function readRecords(key,e) {
    const clear=await open(key,e.records,e.id,'records');
    try { return validateRecords(JSON.parse(decoder.decode(clear))); } finally { clear.fill(0); }
  }
  async function create(records,password) {
    if (!passwordOK(password)) throw Error('Contraseña inválida');
    const raw=bytes(32), recovery=bytes(32), salt=bytes(16), id=hex(bytes(16));
    try {
      const key=await aes(raw,['encrypt','decrypt']);
      const passwordWrap=await seal(await passKey(password,salt),raw,id,'password');
      const recoveryWrap=await seal(await aes(recovery,['encrypt']),raw,id,'recovery');
      const envelope={format:FORMAT,version:1,iterations:ITERATIONS,id,salt:hex(salt),passwordWrap,recoveryWrap,records:await sealRecords(key,records,id)};
      return {envelope,recoveryCode:hex(recovery).match(/.{8}/g).join('-')};
    } finally { raw.fill(0); recovery.fill(0); }
  }
  async function unwrap(e, credential, method) {
    validateEnvelope(e);
    if(method==='password') return open(await passKey(credential,unhex(e.salt,16)),e.passwordWrap,e.id,'password');
    if(method!=='recovery' || typeof credential!=='string') throw Error('Credencial inválida');
    const recovery=unhex(credential.toLowerCase().replace(/[\s-]/g,''),32);
    try { return await open(await aes(recovery,['decrypt']),e.recoveryWrap,e.id,'recovery'); } finally { recovery.fill(0); }
  }
  async function unlock(e,credential,method='password') {
    const raw=await unwrap(e,credential,method);
    try {
      let key=await aes(raw,['encrypt','decrypt']);
      const records=await readRecords(key,e);
      // Opaque handle: no raw key returned. Releasing handle drops references; JS cannot guarantee RAM wiping.
      let closed=false;
      const session={records, async encrypt(next) {
        if(closed) throw Error('Bóveda cerrada');
        const box=await sealRecords(key,next,e.id);
        if(closed) throw Error('Bóveda cerrada');
        return {...e,records:box};
      },close(){closed=true;key=null;session.records=null;}};
      return session;
    } finally { raw.fill(0); }
  }
  async function resetPassword(e,credential,newPassword,method='recovery') {
    if(!passwordOK(newPassword)) throw Error('Contraseña inválida');
    const raw=await unwrap(e,credential,method);
    try {
      // Authenticate the records before issuing a replacement envelope.
      await readRecords(await aes(raw,['decrypt']),e);
      const salt=bytes(16);
      const passwordWrap=await seal(await passKey(newPassword,salt),raw,e.id,'password');
      return {...e,salt:hex(salt),passwordWrap};
    } finally { raw.fill(0); }
  }
  root.MPVault=Object.freeze({create,unlock,resetPassword,validateEnvelope});
})(globalThis);


;

/* Paso 191: almacenamiento experimental. No se activa desde la aplicación pública.
 * IndexedDB almacena un único sobre cifrado; compare-and-swap evita sobrescrituras
 * concurrentes. La migración no elimina los originales: requiere confirmación separada.
 */
(function(root){
 'use strict';
 
 const DB='mis-plegarias-pastores-db-v1', STORE='vault', ID='primary';
 function dbOpen(){return new Promise((resolve,reject)=>{
   const req=indexedDB.open(DB,1);
   req.onupgradeneeded=()=>req.result.createObjectStore(STORE);
   req.onerror=()=>reject(req.error);
   req.onblocked=()=>reject(Error('Base bloqueada'));
   req.onsuccess=()=>{const db=req.result;db.onversionchange=()=>db.close();resolve(db);};
 });}
 async function read(){const db=await dbOpen();try{return await new Promise((resolve,reject)=>{
   const tx=db.transaction(STORE,'readonly');const req=tx.objectStore(STORE).get(ID);
   tx.oncomplete=()=>resolve(req.result||null);tx.onabort=()=>reject(tx.error||Error('Lectura abortada'));tx.onerror=()=>{};
 });}finally{db.close();}}
 async function cas(expected,envelope){const db=await dbOpen();try{return await new Promise((resolve,reject)=>{
   const tx=db.transaction(STORE,'readwrite');const store=tx.objectStore(STORE);const req=store.get(ID);let error;let next;
   req.onsuccess=()=>{try{
     const current=req.result||null;
     if((current?.revision??null)!==expected)throw Error('Conflicto: los datos cambiaron en otra sesión');
     next={revision:crypto.randomUUID(),envelope};store.put(next,ID);
   }catch(e){error=e;tx.abort();}};
   tx.oncomplete=()=>resolve(next);tx.onabort=()=>reject(error||tx.error||Error('Guardado abortado'));tx.onerror=()=>{};
 });}finally{db.close();}}
 async function erase(expected){
   const db=await dbOpen();try{return await new Promise((resolve,reject)=>{
     const tx=db.transaction(STORE,'readwrite'),store=tx.objectStore(STORE),req=store.get(ID);let error;
     req.onsuccess=()=>{try{if(!req.result||req.result.revision!==expected)throw Error('Conflict');store.delete(ID);}catch(e){error=e;tx.abort();}};
     tx.oncomplete=()=>resolve();tx.onabort=()=>reject(error||tx.error||Error('Reset aborted'));tx.onerror=()=>{};
   });}finally{db.close();}
 }
 async function prepare(password,records){
   const current=await read(); if(current && !current.envelope?.free)throw Error('Ya existe una bóveda'); if(current?.envelope?.free) records=current.envelope.records;
   const {envelope,recoveryCode}=await root.MPVault.create(records,password);
   const verified=await root.MPVault.unlock(envelope,password);
   try{if(JSON.stringify(verified.records)!==JSON.stringify(records))throw Error('Verificación fallida');}finally{verified.close();}
   return {envelope,recoveryCode,vaultId:envelope.id,expected:current?.revision??null};
 }
 async function confirmPrepared(prepared,code){
   if(!prepared?.envelope)throw Error('No hay bóveda preparada');
   const envelope=prepared.envelope;
   const verified=await root.MPVault.unlock(envelope,code,'recovery');
   try { return await cas(prepared.expected??null,envelope); } finally { verified.close(); }
 }

 async function open(credential,method='password'){
   const saved=await read();if(!saved)throw Error('No hay bóveda');
   let session=await root.MPVault.unlock(saved.envelope,credential,method),revision=saved.revision,closed=false,busy=false;
   const handle={get records(){if(closed)throw Error('Bóveda cerrada');return structuredClone(session.records);},
     async save(records){
       if(closed||busy)throw Error('Sesión no disponible');busy=true;
       try{const snapshot=structuredClone(records);const envelope=await session.encrypt(snapshot);
         if(closed)throw Error('Bóveda cerrada');
         const next=await cas(revision,envelope);revision=next.revision;
         // La clave se conserva en la sesión; actualizar solo la copia de trabajo.
         if(!closed)session.records=snapshot;
         return next.revision;
       }finally{busy=false;}
     } ,async erase(password){if(closed||busy)throw Error('Closed');busy=true;try{const saved=await read();if(!saved||saved.revision!==revision)throw Error('Conflict');const proof=await root.MPVault.unlock(saved.envelope,password);proof.close();await erase(revision);}finally{busy=false;}},close(){closed=true;session.close();}};
   return handle;
 }
 async function reset(credential,password,method='recovery'){
   const saved=await read();if(!saved)throw Error('No hay bóveda');
   const updated=await root.MPVault.resetPassword(saved.envelope,credential,password,method);
   return (await cas(saved.revision,updated)).revision;
 }
 root.MPVaultStore=Object.freeze({resetRevision:async()=>{const r=await read();return r?.revision??null;},discardLocked:async(expected)=>{if(typeof expected!=='string'||!expected)throw Error('No revision');await erase(expected);},mode:async()=>{const r=await read();return !r?"new":r.envelope?.free===true?"free":"protected";},createFree:()=>cas(null,{free:true,records:{prayers:[],gratitudes:[],pin:null}}),openFree:async()=>{const r=await read();if(!r?.envelope?.free)throw Error("Not free");let revision=r.revision,records=r.envelope.records,closed=false;return {free:true,get records(){if(closed)throw Error("Closed");return structuredClone(records);},async save(next){if(closed)throw Error("Closed");const copy=structuredClone(next);const saved=await cas(revision,{free:true,records:copy});revision=saved.revision;records=copy;} ,async erase(credential){if(closed)throw Error('Closed');if(records.pin&&!await pinMatches(credential,records.pin))throw Error('Authentication');await erase(revision);},close(){closed=true;records=null;}};},prepare,confirmPrepared,open,reset,exists:async()=>Boolean(await read())});
})(globalThis);


;

'use strict';
const pilotMap = new Map();
const releaseOrigin=false;
const preferenceKey=k=>releaseOrigin?k:'mp-pastores-v1-'+k;
const pilotPrefs={getItem:k=>{try{return localStorage.getItem(preferenceKey(k))??pilotMap.get(k)??null;}catch{return pilotMap.get(k)??null;}},setItem:(k,v)=>{pilotMap.set(k,String(v));try{localStorage.setItem(preferenceKey(k),String(v));}catch{}}};
let pilotSession=null,pilotBusy=false,pilotRecovery='',pilotPrepared=null,pilotLast=Date.now();
let pilotPin=null,pilotQuick=false,pilotPinFails=0,pilotPinMode=null;


;

'use strict'; 

function ajustarLetra(valor) {
  const porcentaje = Number(valor);
  document.documentElement.style.fontSize = porcentaje + '%';
  document.getElementById('fontSizeValue').textContent = porcentaje + '%';
  pilotPrefs.setItem('mp-font-size', String(porcentaje));
}

document.addEventListener('DOMContentLoaded', () => {
  const control = document.getElementById('fontSize');
  if (!control) return;

  const guardado = Number(pilotPrefs.getItem('mp-font-size'));
  const inicial = guardado >= 100 && guardado <= 180 ? guardado : 100;

  control.value = inicial;
  ajustarLetra(inicial);

  control.addEventListener('input', () => {
    ajustarLetra(control.value);
  });
});

const dict={
es:{share:"Compartir",sharePreview:"Vista previa del mensaje",shareConfirm:"Revisé el texto y deseo compartirlo",shareInvite:"Incluir invitación a conocer Mis plegarias",shareSend:"Compartir ahora",shareCopied:"Mensaje copiado. Pegalo donde quieras compartirlo.",shareFail:"No fue posible compartir el mensaje.",name:'Mis plegarias',tagline:'Un espacio personal para recordar mis peticiones a Dios.',new:'＋ Nueva plegaria',my:'Mis plegarias',answered:'Peticiones atendidas',settings:'Configuración',
aboutTitle:'Acerca de Mis plegarias',
write:'Escribir una plegaria',back:'Volver',dictate:"Tocá el micrófono del teclado de tu teléfono y expresá tu plegaria en voz alta. Tu dispositivo convertirá tus palabras en texto. Podrás revisarlo, corregirlo y guardarlo. Mis plegarias guarda el texto, no tu voz.",dictateTitle:"También podés dictar tu plegaria",aboutDictate:"El dictado depende del teclado y de la configuración de tu dispositivo. Puede requerir conexión a Internet y el proveedor del teclado o del sistema puede procesar tu voz. Mis plegarias recibe y guarda únicamente el texto.",placeholder:'Escribí aquí tu plegaria...',save:'Guardar',cancel:'Cancelar',prayer:'Plegaria',
gratitude:'Agradecimiento',fontSizeLabel:"Tamaño de letra",gratitudePrompt:
'¿Querés añadir un agradecimiento? (Opcional)',edit:'Editar',mark:'Marcar atendida',unmark:'Marcar pendiente',delete:'Eliminar plegaria',language:'Idioma',privacy:'Versión de prueba: las plegarias se guardan en el almacenamiento local del navegador, sin cifrado adicional. No escribas información muy sensible hasta que incorporemos protección y respaldo.',offline:'La aplicación puede funcionar sin conexión después de cargarse por primera vez desde un sitio seguro.',invite:'Invitación opcional',channel:'Reflexiones y mensajes de esperanza: El pastor terrenal que continúa (WhatsApp).',channelOpen:'Visitar el canal de WhatsApp',noads:'Sin anuncios · Sin cuentas · Compartir solo si vos lo decidís',pending:'En oración',done:'Atendida',empty:'Todavía no hay plegarias aquí.',confirm:'¿Eliminar definitivamente esta plegaria?',unsaved:'¿Descartar los cambios sin guardar?'},
en:{share:"Share",sharePreview:"Message preview",shareConfirm:"I reviewed the text and want to share it",shareInvite:"Include invitation to My Prayers",shareSend:"Share now",shareCopied:"Message copied. Paste it where you want to share.",shareFail:"Unable to share the message.",name:'My Prayers',tagline:'A personal space to remember my prayers to God.',new:'＋ New prayer',my:'My prayers',answered:'Answered prayers',settings:'Settings',
aboutTitle:'About My Prayers',
write:'Write a prayer',back:'Back',dictate:"Tap the microphone on your phone keyboard and say your prayer aloud. Your device converts your words into text. You can review, edit and save it. Mis plegarias saves text, not your voice.",dictateTitle:"You can also dictate your prayer",aboutDictate:"Dictation depends on your keyboard and device settings. It may require an internet connection, and your keyboard or system provider may process your voice. Mis plegarias receives and saves only text.",placeholder:'Write your prayer here...',save:'Save',cancel:'Cancel',prayer:'Prayer',gratitude:'Gratitude',
fontSizeLabel:"Font size",
gratitudePrompt:'Would you like to add a note of thanks? (Optional)',edit:'Edit',mark:'Mark answered',unmark:'Mark pending',delete:'Delete prayer',language:'Language',privacy:'Test version: prayers are stored in your browser locally, without additional encryption. Avoid very sensitive information until protection and backups are added.',offline:'This app can work offline after its first load from a secure website.',invite:'Optional invitation',channel:'Reflections and messages of hope: El pastor terrenal que continúa (WhatsApp).',channelOpen:'Visit the WhatsApp channel',noads:'No ads · No accounts · Sharing only by choice',pending:'In prayer',done:'Answered',empty:'No prayers here yet.',confirm:'Permanently delete this prayer?',unsaved:'Discard unsaved changes?'},
pt:{share:"Compartilhar",sharePreview:"Prévia da mensagem",shareConfirm:"Revisei o texto e desejo compartilhá-lo",shareInvite:"Incluir convite para conhecer o aplicativo",shareSend:"Compartilhar agora",shareCopied:"Mensagem copiada. Cole onde desejar.",shareFail:"Não foi possível compartilhar.",name:'Minhas orações',tagline:'Um espaço pessoal para recordar meus pedidos a Deus.',new:'＋ Nova oração',my:'Minhas orações',answered:'Orações atendidas',settings:'Configurações',
aboutTitle:'Sobre Minhas Orações',
write:'Escrever uma oração',back:'Voltar',dictate:"Toque no microfone do teclado do celular e faça sua oração em voz alta. Seu dispositivo converterá suas palavras em texto. Você poderá revisar, corrigir e salvar. Mis plegarias salva o texto, não sua voz.",dictateTitle:"Você também pode ditar sua oração",aboutDictate:"O ditado depende do teclado e das configurações do dispositivo. Pode exigir internet, e o fornecedor do teclado ou do sistema pode processar sua voz. Mis plegarias recebe e salva apenas o texto.",placeholder:'Escreva sua oração aqui...',save:'Salvar',cancel:'Cancelar',prayer:'Oração',gratitude:'Gratidão',
fontSizeLabel:"Tamanho da letra",
gratitudePrompt:'Deseja acrescentar um agradecimento? (Opcional)',edit:'Editar',mark:'Marcar como atendida',unmark:'Marcar como pendente',delete:'Excluir oração',language:'Idioma',privacy:'Versão de teste: as orações ficam no armazenamento local do navegador, sem criptografia adicional. Evite dados muito sensíveis até adicionarmos proteção e backup.',offline:'O aplicativo pode funcionar offline após o primeiro acesso seguro.',invite:'Convite opcional',channel:'Reflexões e mensagens de esperança: El pastor terrenal que continúa (WhatsApp).',channelOpen:'Visitar o canal do WhatsApp',noads:'Sem anúncios · Sem contas · Sem compartilhar orações',pending:'Em oração',done:'Atendida',empty:'Ainda não há orações aqui.',confirm:'Excluir esta oração permanentemente?',unsaved:'Descartar alterações não salvas?'},
fr:{share:"Partager",sharePreview:"Aperçu du message",shareConfirm:"J’ai vérifié le texte et souhaite le partager",shareInvite:"Inclure une invitation à découvrir l’application",shareSend:"Partager maintenant",shareCopied:"Message copié. Collez-le où vous le souhaitez.",shareFail:"Impossible de partager le message.",name:'Mes prières',tagline:'Un espace personnel pour me souvenir de mes prières à Dieu.',new:'＋ Nouvelle prière',my:'Mes prières',answered:'Prières exaucées',settings:'Paramètres',
aboutTitle:'À propos de Mes Prières',
write:'Écrire une prière',back:'Retour',dictate:"Touchez le microphone du clavier de votre téléphone et exprimez votre prière à voix haute. Votre appareil convertira vos paroles en texte. Vous pourrez le relire, le corriger et l’enregistrer. Mis plegarias conserve le texte, pas votre voix.",dictateTitle:"Vous pouvez aussi dicter votre prière",aboutDictate:"La dictée dépend du clavier et des réglages de votre appareil. Elle peut nécessiter Internet et le fournisseur du clavier ou du système peut traiter votre voix. Mis plegarias reçoit et conserve uniquement le texte.",placeholder:'Écrivez votre prière ici...',save:'Enregistrer',cancel:'Annuler',prayer:'Prière',gratitude:'Remerciement',
fontSizeLabel:"Taille du texte",
gratitudePrompt:'Ajouter un remerciement ? (Facultatif)',edit:'Modifier',mark:'Marquer comme exaucée',unmark:'Marquer en attente',delete:'Supprimer la prière',language:'Langue',privacy:'Version de test : les prières sont conservées localement dans le navigateur, sans chiffrement supplémentaire. Évitez les données très sensibles avant la mise en place de protections et de sauvegardes.',offline:'Cette application peut fonctionner hors ligne après son premier chargement sécurisé.',invite:'Invitation facultative',channel:'Réflexions et messages d’espoir : El pastor terrenal que continúa (WhatsApp).',channelOpen:'Visiter la chaîne WhatsApp',noads:'Sans publicité · Sans compte · Sans partage',pending:'En prière',done:'Exaucée',empty:'Aucune prière pour le moment.',confirm:'Supprimer définitivement cette prière ?',unsaved:'Ignorer les modifications non enregistrées ?'},
it:{share:"Condividi",sharePreview:"Anteprima del messaggio",shareConfirm:"Ho verificato il testo e desidero condividerlo",shareInvite:"Includi invito a conoscere l’app",shareSend:"Condividi ora",shareCopied:"Messaggio copiato. Incollalo dove vuoi.",shareFail:"Impossibile condividere il messaggio.",name:'Le mie preghiere',tagline:'Uno spazio personale per ricordare le mie preghiere a Dio.',new:'＋ Nuova preghiera',my:'Le mie preghiere',answered:'Preghiere esaudite',settings:'Impostazioni',
aboutTitle:'Informazioni su Le Mie Preghiere',
write:'Scrivi una preghiera',back:'Indietro',dictate:"Tocca il microfono della tastiera del telefono e pronuncia la tua preghiera ad alta voce. Il dispositivo convertirà le tue parole in testo. Potrai rileggerlo, correggerlo e salvarlo. Mis plegarias salva il testo, non la tua voce.",dictateTitle:"Puoi anche dettare la tua preghiera",aboutDictate:"La dettatura dipende dalla tastiera e dalle impostazioni del dispositivo. Può richiedere Internet e il fornitore della tastiera o del sistema può elaborare la tua voce. Mis plegarias riceve e salva solo il testo.",placeholder:'Scrivi qui la tua preghiera...',save:'Salva',cancel:'Annulla',prayer:'Preghiera',gratitude:'Ringraziamento',
fontSizeLabel:"Dimensione del testo",
gratitudePrompt:'Vuoi aggiungere un ringraziamento? (Facoltativo)',edit:'Modifica',mark:'Segna come esaudita',unmark:'Segna come in attesa',delete:'Elimina preghiera',language:'Lingua',privacy:'Versione di prova: le preghiere sono memorizzate localmente nel browser, senza crittografia aggiuntiva. Evita dati molto sensibili finché non aggiungeremo protezione e backup.',offline:'L’app può funzionare offline dopo il primo caricamento sicuro.',invite:'Invito facoltativo',channel:'Riflessioni e messaggi di speranza: El pastor terrenal que continúa (WhatsApp).',channelOpen:'Visita il canale WhatsApp',noads:'Senza pubblicità · Senza account · Senza condivisione',pending:'In preghiera',done:'Esaudita',empty:'Non ci sono ancora preghiere.',confirm:'Eliminare definitivamente questa preghiera?',unsaved:'Ignorare le modifiche non salvate?'},
de:{share:"Teilen",sharePreview:"Nachrichtenvorschau",shareConfirm:"Ich habe den Text geprüft und möchte ihn teilen",shareInvite:"Einladung zur App hinzufügen",shareSend:"Jetzt teilen",shareCopied:"Nachricht kopiert. Füge sie am gewünschten Ort ein.",shareFail:"Teilen nicht möglich.",name:'Meine Gebete',tagline:'Ein persönlicher Ort, um mich an meine Gebete zu Gott zu erinnern.',new:'＋ Neues Gebet',my:'Meine Gebete',answered:'Erhörte Gebete',settings:'Einstellungen',
aboutTitle:'Über Meine Gebete',
write:'Gebet schreiben',back:'Zurück',dictate:"Tippe auf das Mikrofon der Handytastatur und sprich dein Gebet laut aus. Dein Gerät wandelt deine Worte in Text um. Du kannst ihn prüfen, korrigieren und speichern. Mis plegarias speichert den Text, nicht deine Stimme.",dictateTitle:"Du kannst dein Gebet auch diktieren",aboutDictate:"Die Diktierfunktion hängt von der Tastatur und den Geräteeinstellungen ab. Sie kann Internet erfordern; der Tastatur- oder Systemanbieter kann deine Stimme verarbeiten. Mis plegarias empfängt und speichert nur Text.",placeholder:'Schreibe hier dein Gebet...',save:'Speichern',cancel:'Abbrechen',prayer:'Gebet',gratitude:'Dankbarkeit',
fontSizeLabel:"Schriftgröße",
gratitudePrompt:'Möchtest du einen Dank hinzufügen? (Optional)',edit:'Bearbeiten',mark:'Als erhört markieren',unmark:'Als offen markieren',delete:'Gebet löschen',language:'Sprache',privacy:'Testversion: Gebete werden lokal im Browser ohne zusätzliche Verschlüsselung gespeichert. Vermeide sehr sensible Daten, bis Schutz und Sicherungen ergänzt wurden.',offline:'Die App kann nach dem ersten sicheren Laden offline funktionieren.',invite:'Freiwillige Einladung',channel:'Gedanken und Hoffnungsbotschaften: El pastor terrenal que continúa (WhatsApp).',channelOpen:'WhatsApp-Kanal besuchen',noads:'Keine Werbung · Keine Konten · Kein Teilen',pending:'Im Gebet',done:'Erhört',empty:'Hier sind noch keine Gebete.',confirm:'Dieses Gebet endgültig löschen?',unsaved:'Ungespeicherte Änderungen verwerfen?'}};
const aboutTranslations = {
  es: {
    aboutSubtitle: "Un espacio personal de oración",
    aboutIntro: "Mis plegarias fue creada para ayudarte a registrar tus peticiones a Dios, recordar sus respuestas y conservar los motivos de gratitud que surgen a lo largo de tu vida.",
    aboutPurpose: "Su propósito es fortalecer la vida de oración, cultivar la memoria espiritual y reconocer la fidelidad de Dios en las experiencias cotidianas.",
    aboutPrivacyTitle: "Privacidad y confidencialidad",
    aboutPrivacy: "Tus plegarias y agradecimientos se almacenan exclusivamente en este dispositivo. La aplicación no requiere crear una cuenta ni envía el contenido de tus oraciones a servidores externos.",
    aboutImportant: "Importante:",
    aboutWarning: "Los registros podrían perderse si se eliminan los datos del navegador o se restablece el dispositivo. La protección de acceso mediante reconocimiento facial está pendiente de implementación.",
    aboutAuthorTitle: "Autoría y derechos",
    aboutAuthor: "Conocido como «El pastor terrenal que continúa»",
    aboutRights: "Todos los derechos reservados.",
    aboutLegal: "Queda prohibida la reproducción, modificación o distribución no autorizada de esta aplicación, salvo las excepciones previstas por la ley."
  },
  en: {
    aboutSubtitle: "A personal space for prayer",
    aboutIntro: "My Prayers was created to help you record your requests to God, remember His answers and preserve the reasons for gratitude throughout your life.",
    aboutPurpose: "Its purpose is to strengthen your prayer life, cultivate spiritual memory and recognize God's faithfulness in everyday experiences.",
    aboutPrivacyTitle: "Privacy and confidentiality",
    aboutPrivacy: "Your prayers and expressions of gratitude are stored exclusively on this device. No account is required, and the app does not send your prayers to external servers.",
    aboutImportant: "Important:",
    aboutWarning: "Records may be lost if browser data is deleted or the device is reset. Facial recognition access protection has not yet been implemented.",
    aboutAuthorTitle: "Authorship and rights",
    aboutAuthor: "Known as «El pastor terrenal que continúa»",
    aboutRights: "All rights reserved.",
    aboutLegal: "Unauthorized reproduction, modification or distribution of this application is prohibited, except as permitted by law."
  },
  pt: {
    aboutSubtitle: "Um espaço pessoal de oração",
    aboutIntro: "Minhas Orações foi criado para ajudar você a registrar seus pedidos a Deus, recordar Suas respostas e conservar os motivos de gratidão ao longo da vida.",
    aboutPurpose: "Seu propósito é fortalecer a vida de oração, cultivar a memória espiritual e reconhecer a fidelidade de Deus nas experiências cotidianas.",
    aboutPrivacyTitle: "Privacidade e confidencialidade",
    aboutPrivacy: "Suas orações e agradecimentos são armazenados exclusivamente neste dispositivo. O aplicativo não exige uma conta nem envia suas orações a servidores externos.",
    aboutImportant: "Importante:",
    aboutWarning: "Os registros podem ser perdidos se os dados do navegador forem apagados ou o dispositivo for redefinido. A proteção por reconhecimento facial ainda não foi implementada.",
    aboutAuthorTitle: "Autoria e direitos",
    aboutAuthor: "Conhecido como «El pastor terrenal que continúa»",
    aboutRights: "Todos os direitos reservados.",
    aboutLegal: "É proibida a reprodução, modificação ou distribuição não autorizada deste aplicativo, salvo as exceções previstas em lei."
  },
  fr: {
    aboutSubtitle: "Un espace personnel de prière",
    aboutIntro: "Mes Prières a été créé pour vous aider à noter vos demandes à Dieu, à vous souvenir de Ses réponses et à conserver vos motifs de gratitude tout au long de votre vie.",
    aboutPurpose: "Son objectif est de fortifier la vie de prière, de cultiver la mémoire spirituelle et de reconnaître la fidélité de Dieu au quotidien.",
    aboutPrivacyTitle: "Vie privée et confidentialité",
    aboutPrivacy: "Vos prières et remerciements sont conservés exclusivement sur cet appareil. Aucun compte n’est nécessaire et vos prières ne sont pas envoyées à des serveurs externes.",
    aboutImportant: "Important :",
    aboutWarning: "Les données peuvent être perdues si celles du navigateur sont effacées ou si l’appareil est réinitialisé. La protection par reconnaissance faciale n’est pas encore disponible.",
    aboutAuthorTitle: "Auteur et droits",
    aboutAuthor: "Connu sous le nom de «El pastor terrenal que continúa»",
    aboutRights: "Tous droits réservés.",
    aboutLegal: "Toute reproduction, modification ou distribution non autorisée de cette application est interdite, sauf exceptions prévues par la loi."
  },
  it: {
    aboutSubtitle: "Uno spazio personale di preghiera",
    aboutIntro: "Le mie preghiere è stata creata per aiutarti a registrare le tue richieste a Dio, ricordare le Sue risposte e conservare i motivi di gratitudine nel corso della vita.",
    aboutPurpose: "Il suo scopo è rafforzare la vita di preghiera, coltivare la memoria spirituale e riconoscere la fedeltà di Dio nella vita quotidiana.",
    aboutPrivacyTitle: "Privacy e riservatezza",
    aboutPrivacy: "Le tue preghiere e i tuoi ringraziamenti sono conservati esclusivamente su questo dispositivo. Non è necessario un account e le preghiere non vengono inviate a server esterni.",
    aboutImportant: "Importante:",
    aboutWarning: "I dati potrebbero andare persi se vengono cancellati i dati del browser o ripristinato il dispositivo. La protezione tramite riconoscimento facciale non è ancora disponibile.",
    aboutAuthorTitle: "Autore e diritti",
    aboutAuthor: "Conosciuto come «El pastor terrenal que continúa»",
    aboutRights: "Tutti i diritti riservati.",
    aboutLegal: "È vietata la riproduzione, modifica o distribuzione non autorizzata di questa applicazione, salvo le eccezioni previste dalla legge."
  },
  de: {
    aboutSubtitle: "Ein persönlicher Raum für Gebet",
    aboutIntro: "Meine Gebete wurde entwickelt, um dir zu helfen, deine Bitten an Gott festzuhalten, dich an Seine Antworten zu erinnern und Gründe zur Dankbarkeit zu bewahren.",
    aboutPurpose: "Die App soll das Gebetsleben stärken, das geistliche Gedächtnis fördern und Gottes Treue im Alltag bewusst machen.",
    aboutPrivacyTitle: "Datenschutz und Vertraulichkeit",
    aboutPrivacy: "Deine Gebete und Danksagungen werden ausschließlich auf diesem Gerät gespeichert. Ein Benutzerkonto ist nicht erforderlich. Die Gebete werden nicht an externe Server übertragen.",
    aboutImportant: "Wichtig:",
    aboutWarning: "Beim Löschen der Browserdaten oder Zurücksetzen des Geräts können die Einträge verloren gehen. Der Zugangsschutz durch Gesichtserkennung ist noch nicht verfügbar.",
    aboutAuthorTitle: "Urheberschaft und Rechte",
    aboutAuthor: "Bekannt als «El pastor terrenal que continúa»",
    aboutRights: "Alle Rechte vorbehalten.",
    aboutLegal: "Die unbefugte Vervielfältigung, Änderung oder Verbreitung dieser Anwendung ist untersagt, außer in gesetzlich vorgesehenen Fällen."
  }
};

Object.keys(aboutTranslations).forEach(code => {
  Object.assign(dict[code], aboutTranslations[code]);
});
const homeTranslations = {
  es: {
    answeredDesc: "Recuerda las respuestas de Dios a tus plegarias.",
    gratitudesTitle: "Agradecimientos espontáneos",
    gratitudesDesc: "Agradece a Dios por las bendiciones recibidas, aun sin haberlas pedido."
  },
  en: {
    answeredDesc: "Remember God's answers to your prayers.",
    gratitudesTitle: "Spontaneous thanksgiving",
    gratitudesDesc: "Thank God for the blessings received, even without asking for them."
  },
  pt: {
    answeredDesc: "Lembre-se das respostas de Deus às suas orações.",
    gratitudesTitle: "Agradecimentos espontâneos",
    gratitudesDesc: "Agradeça a Deus pelas bênçãos recebidas, mesmo sem tê-las pedido."
  },
  fr: {
    answeredDesc: "Souvenez-vous des réponses de Dieu à vos prières.",
    gratitudesTitle: "Remerciements spontanés",
    gratitudesDesc: "Remerciez Dieu pour les bénédictions reçues, même sans les avoir demandées."
  },
  it: {
    answeredDesc: "Ricorda le risposte di Dio alle tue preghiere.",
    gratitudesTitle: "Ringraziamenti spontanei",
    gratitudesDesc: "Ringrazia Dio per le benedizioni ricevute, anche senza averle chieste."
  },
  de: {
    answeredDesc: "Erinnere dich an Gottes Antworten auf deine Gebete.",
    gratitudesTitle: "Spontane Danksagungen",
    gratitudesDesc: "Danke Gott für die empfangenen Segnungen, auch wenn du nicht darum gebeten hast."
  }
};

Object.keys(homeTranslations).forEach(code => {
  Object.assign(dict[code], homeTranslations[code]);
});let gratitudes = [];
const gratitudeTranslations = {
  es: {
    gratitudeTitleLabel: "Título",
    gratitudeTitlePlaceholder: "Motivo de gratitud",
    gratitudeDateLabel: "Fecha",
    gratitudeTextLabel: "Mi agradecimiento a Dios",
    gratitudeTextPlaceholder: "Hoy quiero agradecer a Dios por...",
    gratitudeSave: "Guardar agradecimiento",
    gratitudeView: "Ver mis agradecimientos",
    gratitudeListTitle: "Mis agradecimientos"
  },
  en: {
    gratitudeTitleLabel: "Title",
    gratitudeTitlePlaceholder: "Reason for gratitude",
    gratitudeDateLabel: "Date",
    gratitudeTextLabel: "My gratitude to God",
    gratitudeTextPlaceholder: "Today I want to thank God for...",
    gratitudeSave: "Save thanksgiving",
    gratitudeView: "View my thanksgivings",
    gratitudeListTitle: "My thanksgivings"
  },
  pt: {
    gratitudeTitleLabel: "Título",
    gratitudeTitlePlaceholder: "Motivo de gratidão",
    gratitudeDateLabel: "Data",
    gratitudeTextLabel: "Minha gratidão a Deus",
    gratitudeTextPlaceholder: "Hoje quero agradecer a Deus por...",
    gratitudeSave: "Salvar agradecimento",
    gratitudeView: "Ver meus agradecimentos",
    gratitudeListTitle: "Meus agradecimentos"
  },
  fr: {
    gratitudeTitleLabel: "Titre",
    gratitudeTitlePlaceholder: "Motif de gratitude",
    gratitudeDateLabel: "Date",
    gratitudeTextLabel: "Ma gratitude envers Dieu",
    gratitudeTextPlaceholder: "Aujourd’hui, je remercie Dieu pour...",
    gratitudeSave: "Enregistrer le remerciement",
    gratitudeView: "Voir mes remerciements",
    gratitudeListTitle: "Mes remerciements"
  },
  it: {
    gratitudeTitleLabel: "Titolo",
    gratitudeTitlePlaceholder: "Motivo di gratitudine",
    gratitudeDateLabel: "Data",
    gratitudeTextLabel: "La mia gratitudine a Dio",
    gratitudeTextPlaceholder: "Oggi voglio ringraziare Dio per...",
    gratitudeSave: "Salva ringraziamento",
    gratitudeView: "Vedi i miei ringraziamenti",
    gratitudeListTitle: "I miei ringraziamenti"
  },
  de: {
    gratitudeTitleLabel: "Titel",
    gratitudeTitlePlaceholder: "Grund zur Dankbarkeit",
    gratitudeDateLabel: "Datum",
    gratitudeTextLabel: "Mein Dank an Gott",
    gratitudeTextPlaceholder: "Heute möchte ich Gott danken für...",
    gratitudeSave: "Danksagung speichern",
    gratitudeView: "Meine Danksagungen ansehen",
    gratitudeListTitle: "Meine Danksagungen"
  }
};

Object.keys(gratitudeTranslations).forEach(code => {
  Object.assign(dict[code], gratitudeTranslations[code]);
});
dict.es.viewAllFull = "Ver todas completas";
const messageTranslations = {
  es: {
    gratitudeRequired: "Completá el título, la fecha y el agradecimiento.",
    gratitudeSaved: "Agradecimiento guardado correctamente.",
    gratitudeError: "No se pudo guardar el agradecimiento.",
    gratitudeExit: "¿Salir sin guardar el agradecimiento?",
    storageError: "No se pudo guardar. Revisá el espacio disponible."
  },
  en: {
    gratitudeRequired: "Please complete the title, date and thanksgiving.",
    gratitudeSaved: "Thanksgiving saved successfully.",
    gratitudeError: "Unable to save the thanksgiving.",
    gratitudeExit: "Exit without saving your thanksgiving?",
    storageError: "Unable to save. Check the available storage space."
  },
  pt: {
    gratitudeRequired: "Preencha o título, a data e o agradecimento.",
    gratitudeSaved: "Agradecimento salvo com sucesso.",
    gratitudeError: "Não foi possível salvar o agradecimento.",
    gratitudeExit: "Sair sem salvar o agradecimento?",
    storageError: "Não foi possível salvar. Verifique o espaço disponível."
  },
  fr: {
    gratitudeRequired: "Veuillez renseigner le titre, la date et le remerciement.",
    gratitudeSaved: "Remerciement enregistré avec succès.",
    gratitudeError: "Impossible d’enregistrer le remerciement.",
    gratitudeExit: "Quitter sans enregistrer le remerciement ?",
    storageError: "Impossible d’enregistrer. Vérifiez l’espace disponible."
  },
  it: {
    gratitudeRequired: "Completa il titolo, la data e il ringraziamento.",
    gratitudeSaved: "Ringraziamento salvato correttamente.",
    gratitudeError: "Impossibile salvare il ringraziamento.",
    gratitudeExit: "Uscire senza salvare il ringraziamento?",
    storageError: "Impossibile salvare. Controlla lo spazio disponibile."
  },
  de: {
    gratitudeRequired: "Bitte Titel, Datum und Danksagung eingeben.",
    gratitudeSaved: "Danksagung erfolgreich gespeichert.",
    gratitudeError: "Die Danksagung konnte nicht gespeichert werden.",
    gratitudeExit: "Ohne Speichern der Danksagung verlassen?",
    storageError: "Speichern nicht möglich. Prüfe den verfügbaren Speicherplatz."
  }
};

Object.keys(messageTranslations).forEach(code => {
  Object.assign(dict[code], messageTranslations[code]);
});
dict.en.viewAllFull = "View all full prayers";
dict.pt.viewAllFull = "Ver todas na íntegra";
dict.fr.viewAllFull = "Voir toutes les prières en entier";
dict.it.viewAllFull = "Leggi tutte le preghiere per intero";
dict.de.viewAllFull = "Alle Gebete vollständig anzeigen";let gratitudeEditingId = null;
async function guardarAgradecimiento() {
  if (!pilotSession || pilotBusy) return;
  const titulo = document.getElementById('gratitudeTitle').value.trim();
  const fecha = document.getElementById('gratitudeDate').value;
  const texto = document.getElementById('gratitudeText').value.trim();

  if (!titulo || !fecha || !texto) {
    alert(t('gratitudeRequired'));
    return;
  }

const anterior = gratitudes.find(g => g.id === gratitudeEditingId);

const registro = {
  id: anterior ? anterior.id : crypto.randomUUID(),
  created: anterior
    ? (anterior.created || Number(anterior.id) || Date.now())
    : Date.now(),
  title: titulo,
  date: fecha,
  text: texto
};

const actualizadas = anterior
  ? gratitudes.map(g => g.id === gratitudeEditingId ? registro : g)
  : [...gratitudes, registro];

  try {
    await pilotCommit(entries, actualizadas);
gratitudeEditingId = null;
   actualizarModoAgradecimiento();
   alert(t('gratitudeSaved'));
    
document.getElementById('gratitudeTitle').value = '';

document.getElementById('gratitudeText').value = '';

  } catch (error) {
 alert(t('gratitudeError'));
  }
}

document.getElementById('saveGratitude').addEventListener('click', guardarAgradecimiento);

document.getElementById('gratitudes').addEventListener('click', () => {
  show('gratitudeEditor');
});

document.querySelector('#gratitudeEditor [data-back]').addEventListener('click', (event) => {
  event.stopImmediatePropagation();
  const titulo = document.getElementById('gratitudeTitle').value.trim();
  const texto = document.getElementById('gratitudeText').value.trim();

 if ((titulo || texto) && !confirm(t('gratitudeExit'))) {
    return;
  }
gratitudeEditingId = null;
document.getElementById('gratitudeTitle').value = '';
document.getElementById('gratitudeText').value = '';
  show('home');
});

function mostrarAgradecimientos() {
  const contenedor = document.getElementById('gratitudeItems');
  contenedor.replaceChildren();

const ordenados = [...gratitudes].sort((a, b) =>
  b.date.localeCompare(a.date) ||
  (b.created || Number(b.id) || 0) -
  (a.created || Number(a.id) || 0)
);


ordenados.forEach(agradecimiento => {
  const tarjeta = document.createElement('div');
  tarjeta.className = 'card';

  const titulo = document.createElement('h3');
  titulo.textContent = agradecimiento.title;

  const fecha = document.createElement('p');
 fecha.textContent = new Date(agradecimiento.date + 'T00:00:00').toLocaleDateString(lang, {
  day: 'numeric',
  month: 'long',
  year: 'numeric'
});
const momento = agradecimiento.created || Number(agradecimiento.id);

if (Number.isFinite(momento) && momento > 0) {
  fecha.textContent += ' · ' + new Date(momento).toLocaleTimeString(lang, {
    hour: '2-digit',
    minute: '2-digit'
  });
}
  const texto = document.createElement('p');
  texto.textContent = agradecimiento.text;
  texto.style.whiteSpace = 'pre-wrap';

  const acciones = document.createElement('div');
acciones.className = 'row';
acciones.style.marginTop = '12px';

const botonEditar = document.createElement('button');
botonEditar.className = 'btn small';
botonEditar.textContent = t('edit');
botonEditar.onclick = () => editarAgradecimiento(agradecimiento.id);

const botonEliminar = document.createElement('button');
botonEliminar.className = 'btn small danger';
botonEliminar.textContent = t('gratitudeDelete');
botonEliminar.onclick = () => eliminarAgradecimiento(agradecimiento.id);

acciones.append(botonEditar, botonEliminar);

tarjeta.append(titulo, fecha, texto, acciones);
  contenedor.appendChild(tarjeta);
});
}
function editarAgradecimiento(id) {
  const registro = gratitudes.find(g => g.id === id);
  if (!registro) return;

  gratitudeEditingId = id;

  $('gratitudeTitle').value = registro.title;
  $('gratitudeText').value = registro.text;

  const partes = registro.date.split('-');
  $('gratitudeYear').value = Number(partes[0]);
  $('gratitudeMonth').value = Number(partes[1]);

  actualizarCalendario();

  $('gratitudeDay').value = Number(partes[2]);

  actualizarCalendario();

  show('gratitudeEditor');
}
async function eliminarAgradecimiento(id) {
  if (!pilotSession || pilotBusy) return;
  if (!confirm(t('gratitudeDeleteConfirm'))) return;

  const actualizadas = gratitudes.filter(g => g.id !== id);

  try {
    await pilotCommit(entries, actualizadas);

    if (gratitudeEditingId === id) {
      gratitudeEditingId = null;
      $('gratitudeTitle').value = '';
      $('gratitudeText').value = '';
    }

    mostrarAgradecimientos();
  } catch (error) {
    alert(t('gratitudeError'));
  }
}
const gratitudeActionTranslations = {
  es: {
    gratitudeDelete: "Eliminar",
    gratitudeDeleteConfirm: "¿Eliminar definitivamente este agradecimiento?"
  },
  en: {
    gratitudeDelete: "Delete",
    gratitudeDeleteConfirm: "Permanently delete this thanksgiving?"
  },
  pt: {
    gratitudeDelete: "Excluir",
    gratitudeDeleteConfirm: "Excluir definitivamente este agradecimento?"
  },
  fr: {
    gratitudeDelete: "Supprimer",
    gratitudeDeleteConfirm: "Supprimer définitivement ce remerciement ?"
  },
  it: {
    gratitudeDelete: "Elimina",
    gratitudeDeleteConfirm: "Eliminare definitivamente questo ringraziamento?"
  },
  de: {
    gratitudeDelete: "Löschen",
    gratitudeDeleteConfirm: "Diese Danksagung endgültig löschen?"
  }
};

Object.keys(gratitudeActionTranslations).forEach(code => {
  Object.assign(dict[code], gratitudeActionTranslations[code]);
});
document.getElementById('viewGratitudes').addEventListener('click', () => {
  mostrarAgradecimientos();
  show('gratitudeList');
});

document.getElementById('backGratitudes').addEventListener('click', () => {
  show('gratitudeEditor');
});

// V16: categories live with prayers in the same local/encrypted record.
const catDefaults16=['personal','family','friends','contacts'].map(k=>({id:'preset-'+k,name:''}));
function isChurch(c){return typeof c?.id==='string'&&c.id.startsWith('church-');}
function churchCount(cats){return cats.filter(isChurch).length;}
function checkChurchLimit(cats){if(churchCount(cats)>20)throw Error('Congregation limit');return cats;}
function catNormalize16(value, legacyDefaults=true){
 if(value===undefined)return legacyDefaults?structuredClone(catDefaults16):[];
 if(!Array.isArray(value)||value.length>10000)throw Error('Invalid categories');checkChurchLimit(value);
 const seen=new Set();return value.map(c=>{if(!c||typeof c.id!=='string'||!c.id||c.id.length>256||seen.has(c.id)||typeof c.name!=='string'||c.name.length>80||(!c.name.trim()&&!catDefaults16.some(x=>x.id===c.id)))throw Error('Invalid category');seen.add(c.id);return {id:c.id,name:c.name.trim(),...(c.photo?{photo:photos17([c.photo])[0]}:{})};});
}
let categories16=[], categoryFilter16='', originalCat16='';
function catId16(e){return categories16.some(c=>c.id===e?.categoryId)?e.categoryId:'';}
function catMatches16(e){const id=catId16(e),church=isChurch({id});if(pastorArea==='church')return church&&id===categoryFilter16;return !church&&(!categoryFilter16||(categoryFilter16==='@none'?!id:id===categoryFilter16));}
const $=id=>document.getElementById(id);let preference=pilotPrefs.getItem('mp-language')||'auto';if(!['auto','es','en','pt','fr','it','de'].includes(preference))preference='es';let lang='es';let entries=[];let page='home',editing=null,selected=null,filter='all',original='';
function language(){const detected=(navigator.languages||[navigator.language||'es']).map(x=>x.split('-')[0]);return preference==='auto'?(detected.find(x=>dict[x])||'es'):preference}
function t(k){return dict[lang][k]||dict.es[k]||k}
const taglineLines={
  es:["Mis peticiones y","agradecimientos a Dios."],
  en:["My requests and","thanks to God."],
  pt:["Meus pedidos e","agradecimentos a Deus."],
  fr:["Mes demandes et","mes remerciements à Dieu."],
  it:["Le mie richieste e","i miei ringraziamenti a Dio."],
  de:["Meine Bitten und","mein Dank an Gott."]
};
function translate(){lang=language();document.documentElement.lang=lang;const lines=taglineLines[lang]||taglineLines.es;$('taglineFirst').textContent=lines[0];$('taglineSecond').textContent=lines[1];document.querySelectorAll('[data-i]').forEach(el=>el.textContent=t(el.dataset.i));document.querySelectorAll('[data-placeholder]').forEach(el=>el.placeholder=t(el.dataset.placeholder));$('language').value=preference;document.title=t('name');if(page==='listing')renderList();if(page==='detail')renderDetail()}
function show(next){page=next;document.querySelectorAll('main section').forEach(s=>s.classList.toggle('hidden',s.id!==next));window.scrollTo(0,0)}
function startEditor(id=null){editing=id;const entry=entries.find(x=>x.id===id);original=entry?.text||'';$('body').value=original;loadDraft18(entry);photoDraft17=photos17(entry?.photos);photoOriginal17=JSON.stringify(photoDraft17);photoEpoch17++;photoPending17=false;$('photoInput17').value='';photoRender17();originalCat16=entry?catId16(entry):'';catSelect16($('catEditor16'),false,originalCat16);show('editor');$('body').focus()}
function list(which){filter=which;renderList();show('listing')}
function renderList(){const target=$('items');target.replaceChildren();$('listTitle').textContent=filter==='answered'?t('answered'):t('my');catListControls16();const filtered=entries.filter(x=>(filter!=='answered'||x.answered)&&catMatches16(x)).sort((a,b)=>b.created-a.created);if(!filtered.length){const p=document.createElement('p');p.className='muted';p.textContent=t('empty');target.append(p);return}for(const e of filtered){const b=document.createElement('button');b.className='card entry';const status=document.createElement('span');status.className='pill';status.textContent=e.answered?t('done'):t('pending');const p=document.createElement('p');p.textContent=e.text;const heading=document.createElement('strong');heading.textContent=titleLabel18(e);const head=document.createElement('div');head.className='prayerHead18';head.append(heading);const cover=photos17(e.photos)[0];if(cover){const im=photoImage17(cover);im.className='photoThumb17';head.append(im);}b.append(head);const date=document.createElement('div');date.className='muted';date.textContent=prayerDate14(e);b.append(date,status);const category=categories16.find(c=>c.id===catId16(e));if(category){const label=document.createElement('div');label.className='muted';label.textContent=catName16(category);b.append(label);}b.append(p);if(e.audio){const a=document.createElement('span');a.className='muted audioMeta18';a.textContent='♫ '+t('audioSaved181')+' · '+t('audioListen181');b.append(a);}b.onclick=()=>{selected=e.id;renderDetail();show('detail')};target.append(b)}}

function verTodasLasPlegarias() {
  const contenedor = document.getElementById('items');
  contenedor.replaceChildren();

  const ordenadas = entries.filter(x => (filter !== 'answered' || x.answered)&&catMatches16(x)).sort(
    (a, b) => new Date(b.created) - new Date(a.created)
  );

  ordenadas.forEach(plegaria => {
    const tarjeta = document.createElement('div');
    tarjeta.className = 'card';

    const titulo = document.createElement('h3');
    titulo.textContent = titleLabel18(plegaria);

    const texto = document.createElement('p');
    texto.textContent = plegaria.text || '';
    texto.style.whiteSpace = 'pre-wrap';

    const head=document.createElement('div');head.className='prayerHead18';head.append(titulo);const ph=document.createElement('div');ph.className='photoColumn18';photoDisplay17(ph,plegaria.photos);head.append(ph);tarjeta.append(head);const date=document.createElement('p');date.className='muted';date.textContent=prayerDate14(plegaria);tarjeta.append(date);const category=categories16.find(c=>c.id===catId16(plegaria));if(category){const label=document.createElement('p');label.className='muted';label.textContent=catName16(category);tarjeta.append(label);}tarjeta.append(texto);audioDisplay18(tarjeta,plegaria.audio);
    contenedor.appendChild(tarjeta);
  });

  show('listing');
}

document.getElementById('verTodas').addEventListener('click', verTodasLasPlegarias);

function renderDetail(){const e=entries.find(x=>x.id===selected);if(!e)return list('all');$('detailTitle18').textContent=titleLabel18(e);for(const a of $('audioDetail18').querySelectorAll('audio'))a.pause();$('audioDetail18').replaceChildren();audioDisplay18($('audioDetail18'),e.audio);$('detailDate').textContent=prayerDate14(e);$('catDetail16').textContent=categories16.find(c=>c.id===catId16(e))?catName16(categories16.find(c=>c.id===catId16(e))):t('catNone16');$('detailStatus').textContent=e.answered?t('done'):t('pending');$('detailText').textContent=e.text;$('photoDetail17').replaceChildren();photoDisplay17($('photoDetail17'),e.photos);$('toggle').textContent=e.answered?t('unmark'):t('mark');$('detailThanks').classList.toggle('hidden',!e.thanks);$('thanksText').textContent=e.thanks||'';$('thanksForm').classList.toggle('hidden',!e.answered);$('thanksInput').value=e.thanks||''}
function back(){if(page==='editor'&&($('body').value!==original||$('catEditor16').value!==originalCat16||JSON.stringify(photoDraft17)!==photoOriginal17||photoPending17||draftChanged18())&&!confirm(t('unsaved')))return;show('home')}
$('new').onclick=()=>startEditor();
$('all').onclick=()=>{categoryFilter16='';list('all');}; $('answered').onclick=()=>{categoryFilter16='';list('answered');};
$('settings').onclick=()=>show('preferences');
document.querySelectorAll('[data-back]').forEach(x=>x.onclick=back);
$('language').onchange=e=>{preference=e.target.value;pilotPrefs.setItem('mp-language',preference);translate()};
$('save').onclick=async()=>{
  if(!pilotSession||pilotBusy)return;
  const text=$('body').value.trim(),title=title18($('prayerTitle18').value.trim());if(photoPending17||audioBusy18||record18)return;if(!text&&!audioDraft18){alert(t('requestRequired18'));return;}
  const next=structuredClone(entries);
  const categoryId=$('catEditor16').value;if(pastorArea==='church'&&(!isChurch({id:categoryId})||!categories16.some(c=>c.id===categoryId))){alert(t('pastorEmpty'));return;}if(pastorArea!=='church'&&isChurch({id:categoryId}))return;
  if(editing){const e=next.find(x=>x.id===editing);if(!e)return;e.text=text;e.categoryId=categoryId;e.photos=photos17(photoDraft17);e.title=title;if(audioDraft18)e.audio=audio18(audioDraft18);else delete e.audio;}
  else next.push({id:crypto.randomUUID(),text,created:Date.now(),answered:false,thanks:'',categoryId,photos:photos17(photoDraft17),title,...(audioDraft18?{audio:audio18(audioDraft18)}:{})});
  try{if(new TextEncoder().encode(JSON.stringify({prayers:next,gratitudes,categories:categories16})).length>15*1024*1024){alert(t('mediaSpace18'));return;}await pilotCommit(next,gratitudes);photoClear17();editing=null;categoryFilter16=categoryId||'@none';list('all');}catch{alert(t('storageError'));}
};
$('backList').onclick=()=>list(filter);$('edit').onclick=()=>startEditor(selected);
$('toggle').onclick=async()=>{
  if(!pilotSession||pilotBusy)return;const next=structuredClone(entries),e=next.find(x=>x.id===selected);if(!e)return;e.answered=!e.answered;
  try{await pilotCommit(next,gratitudes);renderDetail();}catch{alert(t('storageError'));}
};
$('saveThanks').onclick=async()=>{
  if(!pilotSession||pilotBusy)return;const next=structuredClone(entries),e=next.find(x=>x.id===selected);if(!e)return;e.thanks=$('thanksInput').value.trim();
  try{await pilotCommit(next,gratitudes);renderDetail();}catch{alert(t('storageError'));}
};
$('delete').onclick=async()=>{
  if(!pilotSession||pilotBusy||!confirm(t('confirm')))return;
  try{await pilotCommit(entries.filter(x=>x.id!==selected),gratitudes);selected=null;list(filter);}catch{alert(t('storageError'));}
};
translate();
document.getElementById('settings').before(document.getElementById('gratitudes'));
function actualizarCalendario() {
  const dia = $('gratitudeDay');
  const mes = $('gratitudeMonth');
  const anio = $('gratitudeYear');
  const fecha = $('gratitudeDate');

  if (!dia || !mes || !anio || !fecha) return;

  const hoy = new Date();
  const d = Number(dia.value) || hoy.getDate();
  const m = Number(mes.value) || hoy.getMonth() + 1;
  const a = Number(anio.value) || Math.max(2020,Math.min(2050,hoy.getFullYear()));

  const etiquetas = {
    es: ['Día', 'Mes', 'Año'],
    en: ['Day', 'Month', 'Year'],
    pt: ['Dia', 'Mês', 'Ano'],
    fr: ['Jour', 'Mois', 'Année'],
    it: ['Giorno', 'Mese', 'Anno'],
    de: ['Tag', 'Monat', 'Jahr']
  };

  const nombres = etiquetas[lang] || etiquetas.es;
  dia.setAttribute('aria-label', nombres[0]);
  mes.setAttribute('aria-label', nombres[1]);
  anio.setAttribute('aria-label', nombres[2]);

  mes.replaceChildren();
  anio.replaceChildren();
  dia.replaceChildren();

  for (let i = 1; i <= 12; i++) {
    const nombre = new Intl.DateTimeFormat(lang, {
      month: 'long'
    }).format(new Date(2026, i - 1, 1));

    mes.add(new Option(nombre, i));
  }

for (let i = 2050; i >= 2020; i--) {
    anio.add(new Option(i, i));
  }

  mes.value = m;
  anio.value = a;

  const maximo = new Date(a, m, 0).getDate();

  for (let i = 1; i <= maximo; i++) {
    dia.add(new Option(i, i));
  }

  dia.value = Math.min(d, maximo);

  fecha.value =
    anio.value + '-' +
    mes.value.padStart(2, '0') + '-' +
    dia.value.padStart(2, '0');

  dia.onchange = actualizarCalendario;
  mes.onchange = actualizarCalendario;
  anio.onchange = actualizarCalendario;
}

const translateAntesCalendario = translate;

translate = function() {
  translateAntesCalendario();
  actualizarCalendario();
};

$('gratitudes').addEventListener(
  'click', actualizarCalendario
);

actualizarCalendario();
const editModeTranslations = {
  es: ["Editar agradecimiento", "Guardar cambios", "Cancelar edición"],
  en: ["Edit thanksgiving", "Save changes", "Cancel editing"],
  pt: ["Editar agradecimento", "Salvar alterações", "Cancelar edição"],
  fr: ["Modifier le remerciement", "Enregistrer les modifications", "Annuler la modification"],
  it: ["Modifica ringraziamento", "Salva modifiche", "Annulla modifica"],
  de: ["Danksagung bearbeiten", "Änderungen speichern", "Bearbeitung abbrechen"]
};

function actualizarModoAgradecimiento() {
  const editando = gratitudeEditingId !== null;
  const textos = editModeTranslations[lang] || editModeTranslations.es;
  const encabezado = document.querySelector('#gratitudeEditor h2');

  encabezado.textContent = editando
    ? textos[0] : t('gratitudesTitle');

  $('saveGratitude').textContent = editando
    ? textos[1] : t('gratitudeSave');

  const cancelar = $('cancelGratitudeEdit');

  if (cancelar) {
    cancelar.textContent = textos[2];
    cancelar.classList.toggle('hidden', !editando);
  }

  $('viewGratitudes').classList.toggle('hidden', editando);
}

const editarOriginal = editarAgradecimiento;

editarAgradecimiento = function(id) {
  editarOriginal(id);
  actualizarModoAgradecimiento();
};

$('cancelGratitudeEdit')?.addEventListener('click', () => {
  const registro = gratitudes.find(g => g.id === gratitudeEditingId);

  const cambios = registro && (
    $('gratitudeTitle').value !== registro.title ||
    $('gratitudeText').value !== registro.text ||
    $('gratitudeDate').value !== registro.date
  );

  if (cambios && !confirm(t('gratitudeExit'))) return;

  gratitudeEditingId = null;
  $('gratitudeTitle').value = '';
  $('gratitudeText').value = '';

  actualizarModoAgradecimiento();
  mostrarAgradecimientos();
  show('gratitudeList');
});



$('gratitudes').addEventListener('click', actualizarModoAgradecimiento);

document.querySelector('#gratitudeEditor [data-back]')
  .addEventListener('click', () => {
    setTimeout(actualizarModoAgradecimiento, 0);
  }, true);

const translateAntesModoEdicion = translate;

translate = function() {
  translateAntesModoEdicion();
  actualizarModoAgradecimiento();
};

actualizarModoAgradecimiento();


;

'use strict';
const sec270Words={"es": {"sec270_0": "Espacio personal de oración", "sec270_1": "Privacidad local.", "sec270_2": "Tus registros se protegen en este dispositivo. Conservá tu contraseña y el código de recuperación.", "sec270_3": "Comprobando almacenamiento…", "sec270_4": "Crear bóveda cifrada", "sec270_5": "Elegí una contraseña de al menos 12 caracteres.", "sec270_6": "Contraseña de la bóveda", "sec270_7": "Confirmar contraseña", "sec270_8": "Crear bóveda", "sec270_9": "Código de recuperación", "sec270_10": "Guardá el código fuera de la aplicación antes de continuar.", "sec270_11": "Mis plegarias · Tarjeta de recuperación", "sec270_12": "Guardá este código en un lugar privado, separado del dispositivo. Permite recuperar la bóveda si olvidás la contraseña. No lo compartas.", "sec270_13": "Imprimir tarjeta", "sec270_14": "Guardar tarjeta (texto sin cifrar)", "sec270_15": "Si guardás el archivo, cualquiera que tenga acceso a él podrá leer el código. No lo guardes en una carpeta compartida ni sincronizada.", "sec270_16": "Volvé a introducir el código de recuperación", "sec270_17": "Confirmar y cerrar bóveda", "sec270_18": "Acceso protegido", "sec270_19": "Desbloquear", "sec270_20": "Olvidé la contraseña", "sec270_21": "Olvidé mi PIN", "sec270_22": "Acceso rápido con PIN", "sec270_23": "Código personal", "sec270_24": "Usar contraseña de la bóveda", "sec270_25": "Restablecer código personal", "sec270_26": "Si olvidaste tu PIN, podés elegir uno nuevo con la contraseña de la bóveda. Tus registros se conservarán.", "sec270_27": "Contraseña de la bóveda", "sec270_28": "Cantidad de dígitos del nuevo PIN", "sec270_29": "4 dígitos", "sec270_30": "6 dígitos", "sec270_31": "Nuevo PIN", "sec270_32": "Confirmar nuevo PIN", "sec270_33": "Restablecer PIN", "sec270_34": "Olvidé también la contraseña", "sec270_35": "Cancelar", "sec270_36": "Recuperar acceso", "sec270_37": "Código de recuperación", "sec270_38": "Nueva contraseña", "sec270_39": "Confirmar nueva contraseña", "sec270_40": "Restablecer contraseña", "sec270_41": "Seguridad de acceso", "sec270_42": "El PIN permite volver a una sesión abierta. Al cerrar completamente la bóveda se requiere la contraseña larga. El PIN no es la clave de cifrado.", "sec270_43": "Establecer código personal", "sec270_44": "Cambiar código personal", "sec270_45": "Desactivar PIN", "sec270_46": "PIN vigente", "sec270_47": "Cantidad de dígitos", "sec270_48": "Confirmar PIN", "sec270_49": "Confirmar", "sec270_50": "Seguridad local", "sec270_51": "Bloquear con PIN", "sec270_52": "Cerrar y bloquear", "sec270_53": "Tus registros permanecen en este dispositivo.", "sec270_54": "PIN activado · {n} dígitos", "sec270_55": "PIN desactivado", "sec270_56": "Introducí tu PIN de {n} dígitos.", "sec270_57": "Bóveda cerrada.", "sec270_58": "Introducí dos contraseñas iguales de al menos 12 caracteres.", "sec270_59": "Bóveda cifrada creada y verificada.", "sec270_60": "No se pudo crear la bóveda. Si ya existe, recargá el archivo para abrirla.", "sec270_61": "El código de recuperación no coincide.", "sec270_62": "No se pudo desbloquear: contraseña incorrecta o problema con la bóveda.", "sec270_63": "Introducí tu código de recuperación.", "sec270_64": "Contraseña restablecida. Desbloqueá con la nueva.", "sec270_65": "No se pudo recuperar la bóveda. Revisá el código y el almacenamiento.", "sec270_66": "Introducí dos PIN iguales de la longitud elegida.", "sec270_67": "PIN incorrecto.", "sec270_68": "Configuración guardada.", "sec270_69": "No se pudo guardar la configuración.", "sec270_70": "Sesión bloqueada.", "sec270_71": "Por seguridad, ingresá la contraseña de la bóveda.", "sec270_72": "Introducí la contraseña de la bóveda para elegir un PIN nuevo.", "sec270_73": "Usá el código de recuperación que guardaste.", "sec270_74": "PIN restablecido. Abrí la bóveda con tu contraseña; después podrás usar el nuevo PIN.", "sec270_75": "No se pudo restablecer el PIN. Verificá la contraseña de la bóveda.", "sec270_76": "Se inició la descarga de la tarjeta. Guardala en un lugar privado.", "sec270_77": "Lista para crear una bóveda cifrada.", "sec270_78": "No hay acceso al almacenamiento cifrado. Abrí la aplicación en un navegador compatible, sin modo privado.", "sec270_79": "Guardá este código en privado. No lo compartas."}, "en": {"sec270_0": "A personal space for prayer", "sec270_1": "Local privacy.", "sec270_2": "Your records are protected on this device. Keep your password and recovery code safe.", "sec270_3": "Checking storage…", "sec270_4": "Create encrypted vault", "sec270_5": "Choose a password of at least 12 characters.", "sec270_6": "Vault password", "sec270_7": "Confirm password", "sec270_8": "Create vault", "sec270_9": "Recovery code", "sec270_10": "Keep the code outside the app before continuing.", "sec270_11": "My Prayers · Recovery card", "sec270_12": "Keep this code private and separate from the device. It can recover your vault if you forget the password. Do not share it.", "sec270_13": "Print card", "sec270_14": "Save card (unencrypted text)", "sec270_15": "Anyone with access to the saved file can read the code. Do not save it in a shared or synced folder.", "sec270_16": "Enter the recovery code again", "sec270_17": "Confirm and close vault", "sec270_18": "Protected access", "sec270_19": "Unlock", "sec270_20": "Forgot my password", "sec270_21": "Forgot my PIN", "sec270_22": "Quick PIN access", "sec270_23": "Personal PIN", "sec270_24": "Use vault password", "sec270_25": "Reset personal PIN", "sec270_26": "If you forgot your PIN, use the vault password to choose a new one. Your records will be kept.", "sec270_27": "Vault password", "sec270_28": "New PIN length", "sec270_29": "4 digits", "sec270_30": "6 digits", "sec270_31": "New PIN", "sec270_32": "Confirm new PIN", "sec270_33": "Reset PIN", "sec270_34": "I also forgot my password", "sec270_35": "Cancel", "sec270_36": "Recover access", "sec270_37": "Recovery code", "sec270_38": "New password", "sec270_39": "Confirm new password", "sec270_40": "Reset password", "sec270_41": "Access security", "sec270_42": "Use your PIN to unlock an open session. After closing the vault, use the vault password. The PIN is not the encryption key.", "sec270_43": "Set personal PIN", "sec270_44": "Change personal PIN", "sec270_45": "Disable PIN", "sec270_46": "Current PIN", "sec270_47": "Number of digits", "sec270_48": "Confirm PIN", "sec270_49": "Confirm", "sec270_50": "Local security", "sec270_51": "Lock with PIN", "sec270_52": "Close and lock", "sec270_53": "Your records stay on this device.", "sec270_54": "PIN enabled · {n} digits", "sec270_55": "PIN disabled", "sec270_56": "Enter your {n}-digit PIN.", "sec270_57": "Vault closed.", "sec270_58": "Enter two matching passwords of at least 12 characters.", "sec270_59": "Encrypted vault created and verified.", "sec270_60": "Could not create the vault. If it already exists, reload the file to open it.", "sec270_61": "The recovery code does not match.", "sec270_62": "Unable to unlock: incorrect password or vault problem.", "sec270_63": "Enter your recovery code.", "sec270_64": "Password reset. Unlock with the new password.", "sec270_65": "Could not recover the vault. Check the code and storage.", "sec270_66": "Enter two matching PINs of the selected length.", "sec270_67": "Incorrect PIN.", "sec270_68": "Settings saved.", "sec270_69": "Could not save settings.", "sec270_70": "Session locked.", "sec270_71": "For security, enter the vault password.", "sec270_72": "Enter the vault password to choose a new PIN.", "sec270_73": "Use the recovery code you saved.", "sec270_74": "PIN reset. Open the vault with your password; then you can use the new PIN.", "sec270_75": "Could not reset the PIN. Check the vault password.", "sec270_76": "Card download started. Keep it in a private place.", "sec270_77": "Ready to create an encrypted vault.", "sec270_78": "Encrypted storage is unavailable. Open the app in a compatible browser outside private mode.", "sec270_79": "Keep this code private. Do not share it."}, "pt": {"sec270_0": "Um espaço pessoal de oração", "sec270_1": "Privacidade local.", "sec270_2": "Seus registros são protegidos neste dispositivo. Guarde a senha e o código de recuperação.", "sec270_3": "Verificando armazenamento…", "sec270_4": "Criar cofre criptografado", "sec270_5": "Escolha uma senha de pelo menos 12 caracteres.", "sec270_6": "Senha do cofre", "sec270_7": "Confirmar senha", "sec270_8": "Criar cofre", "sec270_9": "Código de recuperação", "sec270_10": "Guarde o código fora do aplicativo antes de continuar.", "sec270_11": "Minhas orações · Cartão de recuperação", "sec270_12": "Guarde o código em um local privado, separado do dispositivo. Ele recupera o cofre se você esquecer a senha. Não o compartilhe.", "sec270_13": "Imprimir cartão", "sec270_14": "Salvar cartão (texto não criptografado)", "sec270_15": "Quem tiver acesso ao arquivo salvo poderá ler o código. Não o guarde em pasta compartilhada ou sincronizada.", "sec270_16": "Digite novamente o código de recuperação", "sec270_17": "Confirmar e fechar cofre", "sec270_18": "Acesso protegido", "sec270_19": "Desbloquear", "sec270_20": "Esqueci a senha", "sec270_21": "Esqueci meu PIN", "sec270_22": "Acesso rápido com PIN", "sec270_23": "Código pessoal", "sec270_24": "Usar senha do cofre", "sec270_25": "Redefinir código pessoal", "sec270_26": "Se esqueceu seu PIN, use a senha do cofre para escolher outro. Seus registros serão mantidos.", "sec270_27": "Senha do cofre", "sec270_28": "Quantidade de dígitos do novo PIN", "sec270_29": "4 dígitos", "sec270_30": "6 dígitos", "sec270_31": "Novo PIN", "sec270_32": "Confirmar novo PIN", "sec270_33": "Redefinir PIN", "sec270_34": "Também esqueci a senha", "sec270_35": "Cancelar", "sec270_36": "Recuperar acesso", "sec270_37": "Código de recuperação", "sec270_38": "Nova senha", "sec270_39": "Confirmar nova senha", "sec270_40": "Redefinir senha", "sec270_41": "Segurança de acesso", "sec270_42": "Use o PIN para desbloquear uma sessão aberta. Após fechar o cofre, use a senha do cofre. O PIN não é a chave de criptografia.", "sec270_43": "Definir código pessoal", "sec270_44": "Alterar código pessoal", "sec270_45": "Desativar PIN", "sec270_46": "PIN atual", "sec270_47": "Quantidade de dígitos", "sec270_48": "Confirmar PIN", "sec270_49": "Confirmar", "sec270_50": "Segurança local", "sec270_51": "Bloquear com PIN", "sec270_52": "Fechar e bloquear", "sec270_53": "Seus registros permanecem neste dispositivo.", "sec270_54": "PIN ativado · {n} dígitos", "sec270_55": "PIN desativado", "sec270_56": "Digite seu PIN de {n} dígitos.", "sec270_57": "Cofre fechado.", "sec270_58": "Digite duas senhas iguais com pelo menos 12 caracteres.", "sec270_59": "Cofre criptografado criado e verificado.", "sec270_60": "Não foi possível criar o cofre. Se já existir, recarregue o arquivo para abri-lo.", "sec270_61": "O código de recuperação não coincide.", "sec270_62": "Não foi possível desbloquear: senha incorreta ou problema no cofre.", "sec270_63": "Digite seu código de recuperação.", "sec270_64": "Senha redefinida. Desbloqueie com a nova senha.", "sec270_65": "Não foi possível recuperar o cofre. Verifique o código e o armazenamento.", "sec270_66": "Digite dois PINs iguais com a quantidade de dígitos escolhida.", "sec270_67": "PIN incorreto.", "sec270_68": "Configuração salva.", "sec270_69": "Não foi possível salvar a configuração.", "sec270_70": "Sessão bloqueada.", "sec270_71": "Por segurança, digite a senha do cofre.", "sec270_72": "Digite a senha do cofre para escolher um novo PIN.", "sec270_73": "Use o código de recuperação que guardou.", "sec270_74": "PIN redefinido. Abra o cofre com sua senha; depois use o novo PIN.", "sec270_75": "Não foi possível redefinir o PIN. Verifique a senha do cofre.", "sec270_76": "Download do cartão iniciado. Guarde-o em local privado.", "sec270_77": "Pronto para criar um cofre criptografado.", "sec270_78": "Armazenamento criptografado indisponível. Abra em um navegador compatível, fora do modo privado.", "sec270_79": "Guarde este código em privado. Não o compartilhe."}, "fr": {"sec270_0": "Un espace personnel de prière", "sec270_1": "Confidentialité locale.", "sec270_2": "Vos données sont protégées sur cet appareil. Conservez votre mot de passe et votre code de récupération.", "sec270_3": "Vérification du stockage…", "sec270_4": "Créer un coffre chiffré", "sec270_5": "Choisissez un mot de passe d’au moins 12 caractères.", "sec270_6": "Mot de passe du coffre", "sec270_7": "Confirmer le mot de passe", "sec270_8": "Créer le coffre", "sec270_9": "Code de récupération", "sec270_10": "Conservez le code hors de l’application avant de continuer.", "sec270_11": "Mes prières · Carte de récupération", "sec270_12": "Conservez ce code en lieu privé, séparé de l’appareil. Il permet de récupérer le coffre si vous oubliez le mot de passe. Ne le partagez pas.", "sec270_13": "Imprimer la carte", "sec270_14": "Enregistrer la carte (texte non chiffré)", "sec270_15": "Toute personne ayant accès au fichier enregistré peut lire le code. Ne le placez pas dans un dossier partagé ou synchronisé.", "sec270_16": "Saisissez à nouveau le code de récupération", "sec270_17": "Confirmer et fermer le coffre", "sec270_18": "Accès protégé", "sec270_19": "Déverrouiller", "sec270_20": "Mot de passe oublié", "sec270_21": "Code PIN oublié", "sec270_22": "Accès rapide par PIN", "sec270_23": "Code personnel", "sec270_24": "Utiliser le mot de passe du coffre", "sec270_25": "Réinitialiser le code personnel", "sec270_26": "Si vous avez oublié votre PIN, utilisez le mot de passe du coffre pour en choisir un nouveau. Vos données seront conservées.", "sec270_27": "Mot de passe du coffre", "sec270_28": "Nombre de chiffres du nouveau PIN", "sec270_29": "4 chiffres", "sec270_30": "6 chiffres", "sec270_31": "Nouveau PIN", "sec270_32": "Confirmer le nouveau PIN", "sec270_33": "Réinitialiser le PIN", "sec270_34": "J’ai aussi oublié le mot de passe", "sec270_35": "Annuler", "sec270_36": "Récupérer l’accès", "sec270_37": "Code de récupération", "sec270_38": "Nouveau mot de passe", "sec270_39": "Confirmer le nouveau mot de passe", "sec270_40": "Réinitialiser le mot de passe", "sec270_41": "Sécurité d’accès", "sec270_42": "Le PIN déverrouille une session ouverte. Après fermeture du coffre, utilisez son mot de passe. Le PIN n’est pas la clé de chiffrement.", "sec270_43": "Définir un code personnel", "sec270_44": "Modifier le code personnel", "sec270_45": "Désactiver le PIN", "sec270_46": "PIN actuel", "sec270_47": "Nombre de chiffres", "sec270_48": "Confirmer le PIN", "sec270_49": "Confirmer", "sec270_50": "Sécurité locale", "sec270_51": "Verrouiller avec le PIN", "sec270_52": "Fermer et verrouiller", "sec270_53": "Vos données restent sur cet appareil.", "sec270_54": "PIN activé · {n} chiffres", "sec270_55": "PIN désactivé", "sec270_56": "Saisissez votre PIN à {n} chiffres.", "sec270_57": "Coffre fermé.", "sec270_58": "Saisissez deux mots de passe identiques d’au moins 12 caractères.", "sec270_59": "Coffre chiffré créé et vérifié.", "sec270_60": "Impossible de créer le coffre. S’il existe déjà, rechargez le fichier pour l’ouvrir.", "sec270_61": "Le code de récupération ne correspond pas.", "sec270_62": "Déverrouillage impossible : mot de passe incorrect ou problème du coffre.", "sec270_63": "Saisissez votre code de récupération.", "sec270_64": "Mot de passe réinitialisé. Déverrouillez avec le nouveau.", "sec270_65": "Impossible de récupérer le coffre. Vérifiez le code et le stockage.", "sec270_66": "Saisissez deux PIN identiques de la longueur choisie.", "sec270_67": "PIN incorrect.", "sec270_68": "Paramètres enregistrés.", "sec270_69": "Impossible d’enregistrer les paramètres.", "sec270_70": "Session verrouillée.", "sec270_71": "Pour votre sécurité, saisissez le mot de passe du coffre.", "sec270_72": "Saisissez le mot de passe du coffre pour choisir un nouveau PIN.", "sec270_73": "Utilisez le code de récupération que vous avez conservé.", "sec270_74": "PIN réinitialisé. Ouvrez le coffre avec votre mot de passe ; vous pourrez ensuite utiliser le nouveau PIN.", "sec270_75": "Impossible de réinitialiser le PIN. Vérifiez le mot de passe du coffre.", "sec270_76": "Téléchargement de la carte lancé. Conservez-la en lieu sûr.", "sec270_77": "Prêt à créer un coffre chiffré.", "sec270_78": "Stockage chiffré indisponible. Ouvrez dans un navigateur compatible, hors navigation privée.", "sec270_79": "Gardez ce code confidentiel. Ne le partagez pas."}, "it": {"sec270_0": "Uno spazio personale di preghiera", "sec270_1": "Privacy locale.", "sec270_2": "I dati sono protetti su questo dispositivo. Conserva password e codice di recupero.", "sec270_3": "Verifica della memoria…", "sec270_4": "Crea cassaforte cifrata", "sec270_5": "Scegli una password di almeno 12 caratteri.", "sec270_6": "Password della cassaforte", "sec270_7": "Conferma password", "sec270_8": "Crea cassaforte", "sec270_9": "Codice di recupero", "sec270_10": "Conserva il codice fuori dall’app prima di continuare.", "sec270_11": "Le mie preghiere · Scheda di recupero", "sec270_12": "Conserva il codice in un luogo privato, separato dal dispositivo. Permette di recuperare la cassaforte se dimentichi la password. Non condividerlo.", "sec270_13": "Stampa scheda", "sec270_14": "Salva scheda (testo non cifrato)", "sec270_15": "Chiunque acceda al file salvato può leggere il codice. Non salvarlo in una cartella condivisa o sincronizzata.", "sec270_16": "Inserisci di nuovo il codice di recupero", "sec270_17": "Conferma e chiudi cassaforte", "sec270_18": "Accesso protetto", "sec270_19": "Sblocca", "sec270_20": "Ho dimenticato la password", "sec270_21": "Ho dimenticato il PIN", "sec270_22": "Accesso rapido con PIN", "sec270_23": "Codice personale", "sec270_24": "Usa password della cassaforte", "sec270_25": "Reimposta codice personale", "sec270_26": "Se hai dimenticato il PIN, usa la password della cassaforte per sceglierne uno nuovo. I tuoi dati saranno conservati.", "sec270_27": "Password della cassaforte", "sec270_28": "Numero di cifre del nuovo PIN", "sec270_29": "4 cifre", "sec270_30": "6 cifre", "sec270_31": "Nuovo PIN", "sec270_32": "Conferma nuovo PIN", "sec270_33": "Reimposta PIN", "sec270_34": "Ho dimenticato anche la password", "sec270_35": "Annulla", "sec270_36": "Recupera accesso", "sec270_37": "Codice di recupero", "sec270_38": "Nuova password", "sec270_39": "Conferma nuova password", "sec270_40": "Reimposta password", "sec270_41": "Sicurezza di accesso", "sec270_42": "Il PIN sblocca una sessione aperta. Dopo aver chiuso la cassaforte, usa la relativa password. Il PIN non è la chiave di cifratura.", "sec270_43": "Imposta codice personale", "sec270_44": "Modifica codice personale", "sec270_45": "Disattiva PIN", "sec270_46": "PIN attuale", "sec270_47": "Numero di cifre", "sec270_48": "Conferma PIN", "sec270_49": "Conferma", "sec270_50": "Sicurezza locale", "sec270_51": "Blocca con PIN", "sec270_52": "Chiudi e blocca", "sec270_53": "I tuoi dati restano su questo dispositivo.", "sec270_54": "PIN attivato · {n} cifre", "sec270_55": "PIN disattivato", "sec270_56": "Inserisci il PIN di {n} cifre.", "sec270_57": "Cassaforte chiusa.", "sec270_58": "Inserisci due password identiche di almeno 12 caratteri.", "sec270_59": "Cassaforte cifrata creata e verificata.", "sec270_60": "Impossibile creare la cassaforte. Se esiste già, ricarica il file per aprirla.", "sec270_61": "Il codice di recupero non coincide.", "sec270_62": "Impossibile sbloccare: password errata o problema della cassaforte.", "sec270_63": "Inserisci il codice di recupero.", "sec270_64": "Password reimpostata. Sblocca con la nuova password.", "sec270_65": "Impossibile recuperare la cassaforte. Controlla il codice e la memoria.", "sec270_66": "Inserisci due PIN identici della lunghezza scelta.", "sec270_67": "PIN errato.", "sec270_68": "Impostazioni salvate.", "sec270_69": "Impossibile salvare le impostazioni.", "sec270_70": "Sessione bloccata.", "sec270_71": "Per sicurezza, inserisci la password della cassaforte.", "sec270_72": "Inserisci la password della cassaforte per scegliere un nuovo PIN.", "sec270_73": "Usa il codice di recupero che hai conservato.", "sec270_74": "PIN reimpostato. Apri la cassaforte con la password; poi potrai usare il nuovo PIN.", "sec270_75": "Impossibile reimpostare il PIN. Verifica la password della cassaforte.", "sec270_76": "Download della scheda avviato. Conservala in un luogo privato.", "sec270_77": "Pronto a creare una cassaforte cifrata.", "sec270_78": "Memoria cifrata non disponibile. Apri in un browser compatibile fuori dalla modalità privata.", "sec270_79": "Mantieni privato questo codice. Non condividerlo."}, "de": {"sec270_0": "Ein persönlicher Raum für Gebet", "sec270_1": "Lokaler Datenschutz.", "sec270_2": "Deine Einträge werden auf diesem Gerät geschützt. Bewahre Passwort und Wiederherstellungscode sicher auf.", "sec270_3": "Speicher wird geprüft…", "sec270_4": "Verschlüsselten Tresor erstellen", "sec270_5": "Wähle ein Passwort mit mindestens 12 Zeichen.", "sec270_6": "Tresorpasswort", "sec270_7": "Passwort bestätigen", "sec270_8": "Tresor erstellen", "sec270_9": "Wiederherstellungscode", "sec270_10": "Bewahre den Code außerhalb der App auf, bevor du fortfährst.", "sec270_11": "Meine Gebete · Wiederherstellungskarte", "sec270_12": "Bewahre diesen Code privat und getrennt vom Gerät auf. Er ermöglicht die Wiederherstellung des Tresors, falls du das Passwort vergisst. Teile ihn nicht.", "sec270_13": "Karte drucken", "sec270_14": "Karte speichern (unverschlüsselter Text)", "sec270_15": "Wer Zugriff auf die gespeicherte Datei hat, kann den Code lesen. Speichere sie nicht in einem freigegebenen oder synchronisierten Ordner.", "sec270_16": "Wiederherstellungscode erneut eingeben", "sec270_17": "Bestätigen und Tresor schließen", "sec270_18": "Geschützter Zugang", "sec270_19": "Entsperren", "sec270_20": "Passwort vergessen", "sec270_21": "PIN vergessen", "sec270_22": "Schnellzugriff mit PIN", "sec270_23": "Persönliche PIN", "sec270_24": "Tresorpasswort verwenden", "sec270_25": "Persönliche PIN zurücksetzen", "sec270_26": "Wenn du deine PIN vergessen hast, kannst du mit dem Tresorpasswort eine neue wählen. Deine Einträge bleiben erhalten.", "sec270_27": "Tresorpasswort", "sec270_28": "Anzahl der Ziffern der neuen PIN", "sec270_29": "4 Ziffern", "sec270_30": "6 Ziffern", "sec270_31": "Neue PIN", "sec270_32": "Neue PIN bestätigen", "sec270_33": "PIN zurücksetzen", "sec270_34": "Auch das Passwort vergessen", "sec270_35": "Abbrechen", "sec270_36": "Zugang wiederherstellen", "sec270_37": "Wiederherstellungscode", "sec270_38": "Neues Passwort", "sec270_39": "Neues Passwort bestätigen", "sec270_40": "Passwort zurücksetzen", "sec270_41": "Zugangsschutz", "sec270_42": "Die PIN entsperrt eine offene Sitzung. Nach dem Schließen des Tresors benötigst du das Tresorpasswort. Die PIN ist nicht der Verschlüsselungsschlüssel.", "sec270_43": "Persönliche PIN festlegen", "sec270_44": "Persönliche PIN ändern", "sec270_45": "PIN deaktivieren", "sec270_46": "Aktuelle PIN", "sec270_47": "Anzahl der Ziffern", "sec270_48": "PIN bestätigen", "sec270_49": "Bestätigen", "sec270_50": "Lokale Sicherheit", "sec270_51": "Mit PIN sperren", "sec270_52": "Schließen und sperren", "sec270_53": "Deine Einträge bleiben auf diesem Gerät.", "sec270_54": "PIN aktiviert · {n} Ziffern", "sec270_55": "PIN deaktiviert", "sec270_56": "Gib deine {n}-stellige PIN ein.", "sec270_57": "Tresor geschlossen.", "sec270_58": "Gib zwei gleiche Passwörter mit mindestens 12 Zeichen ein.", "sec270_59": "Verschlüsselter Tresor erstellt und geprüft.", "sec270_60": "Tresor konnte nicht erstellt werden. Falls er bereits existiert, lade die Datei neu.", "sec270_61": "Der Wiederherstellungscode stimmt nicht überein.", "sec270_62": "Entsperren fehlgeschlagen: falsches Passwort oder Tresorproblem.", "sec270_63": "Gib deinen Wiederherstellungscode ein.", "sec270_64": "Passwort zurückgesetzt. Entsperre mit dem neuen Passwort.", "sec270_65": "Tresor konnte nicht wiederhergestellt werden. Prüfe Code und Speicher.", "sec270_66": "Gib zwei gleiche PINs mit der gewählten Länge ein.", "sec270_67": "Falsche PIN.", "sec270_68": "Einstellungen gespeichert.", "sec270_69": "Einstellungen konnten nicht gespeichert werden.", "sec270_70": "Sitzung gesperrt.", "sec270_71": "Gib aus Sicherheitsgründen das Tresorpasswort ein.", "sec270_72": "Gib das Tresorpasswort ein, um eine neue PIN zu wählen.", "sec270_73": "Verwende den aufbewahrten Wiederherstellungscode.", "sec270_74": "PIN zurückgesetzt. Öffne den Tresor mit deinem Passwort; danach kannst du die neue PIN verwenden.", "sec270_75": "PIN konnte nicht zurückgesetzt werden. Prüfe das Tresorpasswort.", "sec270_76": "Kartendownload gestartet. Bewahre sie privat auf.", "sec270_77": "Bereit zum Erstellen eines verschlüsselten Tresors.", "sec270_78": "Verschlüsselter Speicher nicht verfügbar. Öffne die App in einem kompatiblen Browser außerhalb des Privatmodus.", "sec270_79": "Bewahre diesen Code privat auf. Teile ihn nicht."}};
const sec270Keys={"Prueba integrada · Paso 258": "sec270_0", "Solo datos ficticios.": "sec270_1", "Esta prueba es independiente de la aplicación publicada y de la prueba anterior. No uses tu PIN ni tu contraseña real.": "sec270_2", "Comprobando almacenamiento…": "sec270_3", "Crear bóveda de prueba": "sec270_4", "Se crearán una plegaria y un agradecimiento ficticios. Usá una frase de prueba de al menos 12 caracteres.": "sec270_5", "Contraseña de prueba": "sec270_6", "Confirmar contraseña": "sec270_7", "Crear bóveda": "sec270_8", "Código de recuperación de prueba": "sec270_9", "Copialo y guardalo fuera de esta página para la prueba de recuperación. No es el código del paso anterior.": "sec270_10", "Mis plegarias · Tarjeta de recuperación": "sec270_11", "Guardá este código en un lugar privado, separado del dispositivo. Permite recuperar la bóveda si olvidás la contraseña. No lo compartas. Esta tarjeta es de una prueba ficticia.": "sec270_12", "Imprimir tarjeta": "sec270_13", "Guardar tarjeta (texto sin cifrar)": "sec270_14", "Si guardás el archivo, cualquiera que tenga acceso a él podrá leer el código. No lo guardes en una carpeta compartida ni sincronizada.": "sec270_15", "Volvé a introducir el código de recuperación": "sec270_16", "Confirmar y cerrar bóveda": "sec270_17", "Acceso protegido": "sec270_18", "Desbloquear": "sec270_19", "Olvidé la contraseña": "sec270_20", "Olvidé mi PIN": "sec270_21", "Acceso rápido con PIN": "sec270_22", "Código personal": "sec270_23", "Usar contraseña de la bóveda": "sec270_24", "Restablecer código personal": "sec270_25", "Si olvidaste tu PIN, podés elegir uno nuevo con la contraseña de la bóveda. Tus registros se conservarán.": "sec270_26", "Contraseña de la bóveda": "sec270_27", "Cantidad de dígitos del nuevo PIN": "sec270_28", "4 dígitos": "sec270_29", "6 dígitos": "sec270_30", "Nuevo PIN": "sec270_31", "Confirmar nuevo PIN": "sec270_32", "Restablecer PIN": "sec270_33", "Olvidé también la contraseña": "sec270_34", "Cancelar": "sec270_35", "Recuperar acceso": "sec270_36", "Código de recuperación": "sec270_37", "Nueva contraseña de prueba": "sec270_38", "Confirmar nueva contraseña": "sec270_39", "Restablecer contraseña": "sec270_40", "Seguridad de acceso": "sec270_41", "El PIN permite volver a una sesión abierta. Al cerrar completamente la bóveda se requiere la contraseña larga. El PIN no es la clave de cifrado.": "sec270_42", "Establecer código personal": "sec270_43", "Cambiar código personal": "sec270_44", "Desactivar PIN": "sec270_45", "PIN vigente": "sec270_46", "Cantidad de dígitos": "sec270_47", "Confirmar PIN": "sec270_48", "Confirmar": "sec270_49", "PRUEBA FICTICIA · 258": "sec270_50", "Bloquear con PIN": "sec270_51", "Cerrar y bloquear": "sec270_52", "Solo registros ficticios. Esta prueba no accede a la aplicación publicada.": "sec270_53", "PIN activado · {n} dígitos": "sec270_54", "PIN desactivado": "sec270_55", "Introducí tu PIN de {n} dígitos.": "sec270_56", "Bóveda cerrada.": "sec270_57", "Introducí dos contraseñas iguales de al menos 12 caracteres.": "sec270_58", "Bóveda cifrada creada y verificada.": "sec270_59", "No se pudo crear la bóveda. Si ya existe, recargá el archivo para abrirla.": "sec270_60", "El código de recuperación no coincide.": "sec270_61", "No se pudo desbloquear: contraseña incorrecta o problema con la bóveda.": "sec270_62", "Introducí el código de recuperación de esta prueba.": "sec270_63", "Contraseña restablecida. Desbloqueá con la nueva.": "sec270_64", "No se pudo recuperar la bóveda. Revisá el código y el almacenamiento.": "sec270_65", "Introducí dos PIN iguales de la longitud elegida.": "sec270_66", "PIN incorrecto.": "sec270_67", "Configuración guardada.": "sec270_68", "No se pudo guardar la configuración.": "sec270_69", "Sesión bloqueada.": "sec270_70", "Por seguridad, ingresá la contraseña de la bóveda.": "sec270_71", "Introducí la contraseña de la bóveda para elegir un PIN nuevo.": "sec270_72", "Usá el código de recuperación que guardaste.": "sec270_73", "PIN restablecido. Abrí la bóveda con tu contraseña; después podrás usar el nuevo PIN.": "sec270_74", "No se pudo restablecer el PIN. Verificá la contraseña de la bóveda.": "sec270_75", "Se inició la descarga de la tarjeta. Guardala en un lugar privado.": "sec270_76", "Lista para crear una bóveda ficticia.": "sec270_77", "No hay acceso al almacenamiento cifrado en este visor. Abrí el HTML descargado en Chrome.": "sec270_78", "Guardá este código en privado. No lo compartas.": "sec270_79"};
for(const l of Object.keys(sec270Words))Object.assign(dict[l],sec270Words[l]);
function sec270(s,n){const k=sec270Keys[s];return (k?t(k):s).replace('{n}',String(n??''));}
let sec270Status='Comprobando almacenamiento…',sec270Notice='';
const pilotStatus=s=>{sec270Status=s;$('pilotStatus').textContent=sec270(s);};
function sec270SetNotice(s){sec270Notice=s;$('pilotPinNotice').textContent=sec270(s);}

const pilotView=id=>{for(const e of $('pilotGate').querySelectorAll('section'))e.hidden=e.id!==id;window.scrollTo(0,0);};
const pilotClearSecrets=()=>{for(const id of ['pilotPass1','pilotPass2','pilotAckCode','pilotPass','pilotResetCode','pilotResetPass','pilotResetConfirm','forgotPinPassword','forgotPinNew','forgotPinConfirm'])$(id).value='';};
function pilotScrub(){
  entries=[];gratitudes=[];categories16=[];categoryFilter16='';originalCat16='';for(const id of ['catEditor16','catFilter16','catManage16','catDetail16'])$(id).replaceChildren();original='';editing=null;selected=null;gratitudeEditingId=null;filter='all';
  for(const id of ['body','gratitudeTitle','gratitudeText','thanksInput'])$(id).value='';
  for(const id of ['items','gratitudeItems','detailText','thanksText','detailDate','detailStatus'])$(id).replaceChildren();
  $('pilotApp').hidden=true;$('pilotApp').inert=true;$('pilotGate').hidden=false;window.scrollTo(0,0);
  pilotRecovery='';pilotPrepared=null;$('pilotRecoveryCode').textContent='';pilotClearSecrets();
  actualizarModoAgradecimiento();show('home');pilotPinCancelForm();
}
function pilotLock(){
 if(pilotBusy)return;
 if(pilotSession){pilotSession.close();pilotSession=null;}
 pilotPin=null;pilotQuick=false;pilotPinFails=0;pilotScrub();pilotView('pilotLocked');pilotStatus('Bóveda cerrada.');
}
function pilotEnter(session){
  pilotSession=session;const r=session.records;entries=r.prayers;gratitudes=r.gratitudes;categories16=catNormalize16(r.categories);categoryFilter16='';pilotPin=checkPinConfig(r.pin);pilotQuick=false;pilotPinFails=0;pilotPinRender();
  pilotClearSecrets();pilotLast=Date.now();$('pilotGate').hidden=true;$('pilotApp').hidden=false;$('pilotApp').inert=false;show('home');
}
async function pilotCommit(prayers,thanks,cats=categories16){
  if(!pilotSession||pilotQuick||pilotBusy)throw Error('Sesión no disponible');
  pilotBusy=true;$('pilotApp').inert=true;
  try{
    const next={prayers:structuredClone(prayers),gratitudes:structuredClone(thanks),categories:catNormalize16(cats),pin:pilotPin};
    await pilotSession.save(next);
    entries=next.prayers;gratitudes=next.gratitudes;categories16=next.categories;
  }finally{pilotBusy=false;pilotLast=Date.now();$('pilotApp').inert=!pilotSession;}
}
async function pilotRun(fn, error){
  if(pilotBusy)return;pilotBusy=true;const buttons=$('pilotGate').querySelectorAll('button');buttons.forEach(b=>b.disabled=true);
  try{await fn();}catch(e){pilotStatus(error);console.error('Error de acceso:',e.name);}
  finally{pilotBusy=false;buttons.forEach(b=>b.disabled=false);}
}
function pilotPassword(a,b){return a===b&&Array.from(a).length>=12&&a.length<=1024;}
$('pilotCreate').onclick=()=>{
 const p=$('pilotPass1').value,q=$('pilotPass2').value;
 if(!pilotPassword(p,q)){pilotStatus('Introducí dos contraseñas iguales de al menos 12 caracteres.');return;}
 pilotRun(async()=>{pilotClearSecrets();const now=Date.now(), date=new Date(now);const stamp=[date.getFullYear(),String(date.getMonth()+1).padStart(2,'0'),String(date.getDate()).padStart(2,'0')].join('-');
 const initial=releaseReadLegacy();if((initial.prayers.length||initial.gratitudes.length)&&!confirm(t('migrationAsk').replace('{p}',initial.prayers.length).replace('{g}',initial.gratitudes.length))){pilotStatus('');return;} const r=await MPVaultStore.prepare(p,initial);pilotPrepared=r;$('recoveryIdentity').textContent=r.vaultId+' · '+new Date().toLocaleDateString(language());
 pilotRecovery=r.recoveryCode;$('pilotRecoveryCode').textContent=pilotRecovery;pilotView('pilotRecovery');pilotStatus('vaultPrepared304');},'No se pudo crear la bóveda. Si ya existe, recargá el archivo para abrirla.');
};
$('pilotAck').onclick=()=>{const norm=s=>s.toLowerCase().replace(/[\s-]/g,'');const code=$('pilotAckCode').value;if(!pilotPrepared||!pilotRecovery||norm(code)!==norm(pilotRecovery)){pilotStatus('El código de recuperación no coincide.');return;}pilotRun(async()=>{await MPVaultStore.confirmPrepared(pilotPrepared,code);pilotPrepared=null;pilotRecovery='';$('pilotRecoveryCode').textContent='';pilotClearSecrets();pilotView('pilotLocked');pilotStatus('Bóveda cerrada.');$('cancelEnable').hidden=true;$('freeSecurity').hidden=true;document.querySelector('#pilotApp [data-i=sec270_50]').hidden=false;$('pilotPinSettings').hidden=false;$('pilotLock').hidden=false;},'vaultSaveError304');};
$('pilotUnlock').onclick=()=>pilotRun(async()=>{const pass=$('pilotPass').value;pilotClearSecrets();pilotEnter(await MPVaultStore.open(pass));},'No se pudo desbloquear: contraseña incorrecta o problema con la bóveda.');
$('pilotPass').addEventListener('keydown',e=>{if(e.key==='Enter')$('pilotUnlock').click();});
$('pilotRecover').onclick=()=>{pilotClearSecrets();pilotView('pilotReset');pilotStatus('Introducí el código de recuperación de esta prueba.');};
$('pilotResetCancel').onclick=pilotLock;
$('pilotResetDo').onclick=()=>{const code=$('pilotResetCode').value,p=$('pilotResetPass').value,q=$('pilotResetConfirm').value;if(!pilotPassword(p,q)){pilotStatus('Introducí dos contraseñas iguales de al menos 12 caracteres.');return;}pilotRun(async()=>{pilotClearSecrets();await MPVaultStore.reset(code,p);retryWrite13(0,0);pilotView('pilotLocked');pilotStatus('Contraseña restablecida. Desbloqueá con la nueva.');},'No se pudo recuperar la bóveda. Revisá el código y el almacenamiento.');};
$('pilotLock').onclick=pilotLock;
function pilotIdle(){if(!pilotBusy&&pilotSession&&(!pilotSession.free||pilotPin)&&!pilotQuick&&Date.now()-pilotLast>=300000)pilotPin?pilotQuickLock():pilotLock();}
for(const ev of ['pointerdown','keydown','input','scroll'])document.addEventListener(ev,()=>{pilotIdle();if(pilotSession&&!pilotQuick)pilotLast=Date.now();},{capture:true,passive:true});
setInterval(pilotIdle,1000);document.addEventListener('visibilitychange',pilotIdle);window.addEventListener('focus',pilotIdle);
// PIN local al registro cifrado; la sesión rápida retiene la clave en memoria.
const pinValid=(v,n)=>[4,6].includes(n)&&typeof v==='string'&&v.length===n&&/^[0-9]+$/.test(v);
const pinHex=a=>Array.from(a,x=>x.toString(16).padStart(2,'0')).join('');
function checkPinConfig(p){if(p==null)return null;if(![4,6].includes(p.length)||!/^([0-9a-f]{32})$/.test(p.salt)||!/^([0-9a-f]{64})$/.test(p.hash))throw Error('PIN dañado');return p;}
async function pinHash(v,salt){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(v),'PBKDF2',false,['deriveBits']);return pinHex(new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:Uint8Array.from(salt.match(/../g),x=>parseInt(x,16)),iterations:600000},key,256)));}
async function pinMake(v,n){if(!pinValid(v,n))throw Error('PIN inválido');const salt=pinHex(crypto.getRandomValues(new Uint8Array(16)));return {length:n,salt,hash:await pinHash(v,salt)};}
async function pinMatches(v,p){return !!p&&pinValid(v,p.length)&&await pinHash(v,p.salt)===p.hash;}
function pilotPinCancelForm(){for(const id of ['pilotOldPin','pilotNewPin','pilotConfirmPin','pilotPinInput'])$(id).value='';$('pilotPinForm').hidden=true;pilotPinMode=null;sec270SetNotice('');}
function pilotPinRender(){ $('pilotPinState').textContent=pilotPin?sec270('PIN activado · {n} dígitos',pilotPin.length):sec270('PIN desactivado');$('pilotPinSetup').textContent=sec270(pilotPin?'Cambiar código personal':'Establecer código personal');$('pilotPinDisable').hidden=!pilotPin;$('forgotPinSettings').hidden=!pilotPin;$('pilotQuickLock').hidden=!pilotPin; }
function pilotPinLengths(){const n=Number($('pilotPinLength').value);for(const id of ['pilotNewPin','pilotConfirmPin']){$(id).maxLength=n;$(id).value='';}}
function pilotPinForm(mode){if(!pilotSession||pilotQuick||pilotBusy)return;pilotPinCancelForm();pilotPinMode=mode;$('pilotOldWrap').hidden=!pilotPin;$('pilotNewWrap').hidden=mode==='disable';$('pilotPinForm').hidden=false;$('pilotPinLength').value=String(pilotPin?.length||4);$('pilotOldPin').maxLength=pilotPin?.length||6;pilotPinLengths();}
for(const id of ['pilotOldPin','pilotNewPin','pilotConfirmPin','pilotPinInput'])$(id).addEventListener('input',e=>{e.target.value=e.target.value.replace(/[^0-9]/g,'').slice(0,e.target.maxLength>0?e.target.maxLength:6);});
$('pilotPinLength').onchange=pilotPinLengths;$('pilotPinSetup').onclick=()=>pilotPinForm('set');$('pilotPinDisable').onclick=()=>pilotPinForm('disable');$('pilotPinCancel').onclick=pilotPinCancelForm;
$('pilotPinSave').onclick=async()=>{if(pilotBusy||pilotQuick||!pilotSession||!pilotPinMode)return;const mode=pilotPinMode,old=$('pilotOldPin').value,n=Number($('pilotPinLength').value),v=$('pilotNewPin').value,q=$('pilotConfirmPin').value;
 if(mode==='set'&&(!pinValid(v,n)||v!==q)){sec270SetNotice('Introducí dos PIN iguales de la longitud elegida.');return;}
 pilotBusy=true;$('pilotApp').inert=true;let forceClose=false;
 try{if(pilotPin&&!await pinMatches(old,pilotPin)){pilotPinFails++;forceClose=pilotPinFails>=5;$('pilotOldPin').value='';sec270SetNotice('PIN incorrecto.');return;}
 const next=mode==='disable'?null:await pinMake(v,n);if(next&&pilotSession.free){const code=pinHex(crypto.getRandomValues(new Uint8Array(16)));next.recovery=await pinHash(code,next.salt);if(!await showPinRecoveryCard(code))return;}await pilotSession.save({prayers:entries,gratitudes:gratitudes,categories:categories16,pin:next});pilotPin=next;pilotPinFails=0;pilotPinCancelForm();pilotPinRender();sec270SetNotice('Configuración guardada.');
 }catch{sec270SetNotice('No se pudo guardar la configuración.');}finally{pilotBusy=false;$('pilotApp').inert=false;pilotLast=Date.now();if(forceClose){if(pilotSession?.free)freeLock(pilotSession);else pilotLock();}}};
function pilotQuickLock(){if(!pilotSession||!pilotPin||pilotBusy||pilotQuick)return;pilotQuick=true;pilotScrub();$('pilotPinInput').maxLength=pilotPin.length;$('pilotPinHint').textContent=sec270('Introducí tu PIN de {n} dígitos.',pilotPin.length);pilotView('pilotPinGate');pilotStatus('Sesión bloqueada.');$('pilotPinInput').focus({preventScroll:true});window.scrollTo(0,0);}
$('pilotQuickLock').onclick=pilotQuickLock;$('pilotPinFull').onclick=pilotLock;
$('pilotPinUnlock').onclick=async()=>{if(!pilotQuick||!pilotSession||pilotBusy)return;if(pilotSession?.free&&Date.now()<freeCooldown){pilotStatus(t('freeWait'));return;}const v=$('pilotPinInput').value;$('pilotPinInput').value='';pilotBusy=true;$('pilotPinUnlock').disabled=true;$('pilotPinFull').disabled=true;$('forgotPinQuick').disabled=true;let close=false;
 try{if(await pinMatches(v,pilotPin)){if(pilotSession.free)enterFree(pilotSession);else pilotEnter(pilotSession);pilotStatus('');}else{pilotPinFails++;close=pilotPinFails>=5;pilotStatus('PIN incorrecto.');}}catch{close=true;}finally{pilotBusy=false;$('pilotPinUnlock').disabled=false;$('pilotPinFull').disabled=false;$('forgotPinQuick').disabled=false;if(close){if(pilotSession?.free){freeCooldown=Date.now()+300000;try{localStorage.setItem(preferenceKey('free-pin-until'),String(freeCooldown));}catch{}pilotStatus(t('freeWait'));}else{pilotLock();pilotStatus('Por seguridad, ingresá la contraseña de la bóveda.');}}}};
$('pilotPinInput').addEventListener('keydown',e=>{if(e.key==='Enter')$('pilotPinUnlock').click();});
// Paso 228: restablecimiento del PIN con autenticación fuerte y tarjeta local.
function forgotPinLengths(){const n=Number($('forgotPinLength').value);for(const id of ['forgotPinNew','forgotPinConfirm']){$(id).value='';$(id).maxLength=n;}}
$('forgotPinLength').onchange=forgotPinLengths;
for(const id of ['forgotPinNew','forgotPinConfirm'])$(id).addEventListener('input',e=>{e.target.value=e.target.value.replace(/[^0-9]/g,'').slice(0,e.target.maxLength);});
function openForgotPin(){if(pilotBusy)return;pilotLock();$('forgotPinLength').value='4';forgotPinLengths();pilotView('forgotPinPanel');pilotStatus('Introducí la contraseña de la bóveda para elegir un PIN nuevo.');$('forgotPinPassword').focus();}
for(const id of ['forgotPinLocked','forgotPinQuick','forgotPinSettings'])$(id).onclick=openForgotPin;
$('forgotPinCancel').onclick=pilotLock;
$('forgotPinPass').onclick=()=>{pilotClearSecrets();pilotView('pilotReset');pilotStatus('Usá el código de recuperación que guardaste.');};
$('forgotPinDo').onclick=()=>{
 if(pilotBusy||pilotSession)return;
 const p=$('forgotPinPassword').value,n=Number($('forgotPinLength').value),v=$('forgotPinNew').value,q=$('forgotPinConfirm').value;
 if(!pinValid(v,n)||v!==q){pilotStatus('Introducí dos PIN iguales de la longitud elegida.');return;}
 pilotRun(async()=>{pilotClearSecrets();const session=await MPVaultStore.open(p);try{const records=session.records;records.pin=await pinMake(v,n);await session.save(records);}finally{session.close();}pilotView('pilotLocked');pilotStatus('PIN restablecido. Abrí la bóveda con tu contraseña; después podrás usar el nuevo PIN.');},'No se pudo restablecer el PIN. Verificá la contraseña de la bóveda.');
};
$('printRecovery').onclick=()=>{if(!pilotRecovery||pilotBusy)return;document.body.classList.add('print-recovery');try{window.print();}finally{document.body.classList.remove('print-recovery');}};
$('downloadRecovery').onclick=()=>{if(!pilotRecovery||pilotBusy)return;const text=sec270('Mis plegarias · Tarjeta de recuperación')+' · '+$('recoveryIdentity').textContent+'\n\n'+pilotRecovery+'\n\n'+sec270('Guardá este código en privado. No lo compartas.')+'\n';const url=URL.createObjectURL(new Blob([text],{type:'text/plain;charset=utf-8'}));const a=document.createElement('a');a.href=url;a.download='mis-plegarias-pastores-tarjeta-'+(pilotPrepared?.vaultId||'local')+'-'+new Date().toLocaleDateString('sv-SE')+'-'+new Date().toTimeString().slice(0,8).replace(/:/g,'-')+'.txt';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);pilotStatus('Se inició la descarga de la tarjeta. Guardala en un lugar privado.');};
// Initial entry is handled by welcomeBoot163 after all handlers are installed.


;

// Feedback: explicitly opt-in, no access to prayer data, no automatic network requests.
const feedbackTranslations = {"es": {"fbTitle": "Opiniones y sugerencias", "fbIntro": "Tu opinión nos importa.", "fbRate": "¿Cómo evaluás nuestra aplicación?", "fbImprove": "¿Cómo podemos mejorar?", "fbPlaceholder": "Escribí tu sugerencia aquí...", "fbPrivacy": "Solo se incluirán la evaluación y la sugerencia. No se adjuntarán tus plegarias ni tus agradecimientos. El correo mostrará tu dirección al destinatario.", "fbPreview": "Revisar evaluación", "fbTo": "Destinatario:", "fbOpenMail": "Abrir correo", "fbMailHelp": "Se abrirá tu aplicación de correo. Revisá y enviá el mensaje desde allí. Si no se abre, copiá el texto.", "fbCopy": "Copiar mensaje", "fbCopied": "Mensaje copiado.", "fbCopyFail": "No se pudo copiar. Seleccioná y copiá el texto de la vista previa.", "fbSubject": "Evaluación de Mis plegarias", "fbRatingLabel": "Evaluación", "fbSuggestionLabel": "Sugerencia", "fbNoRating": "Sin calificación", "fbStarOne": "estrella", "fbStarMany": "estrellas", "fbSelect": "Elegí las estrellas (opcional)", "fbCount": "caracteres"}, "en": {"fbTitle": "Feedback and suggestions", "fbIntro": "Your opinion matters to us.", "fbRate": "How would you rate our app?", "fbImprove": "How can we improve?", "fbPlaceholder": "Write your suggestion here...", "fbPrivacy": "Only your rating and suggestion will be included. Your prayers and thanksgivings will not be attached. The recipient will see your email address.", "fbPreview": "Review feedback", "fbTo": "Recipient:", "fbOpenMail": "Open email", "fbMailHelp": "Your email app will open. Review and send the message there. If it does not open, copy the text.", "fbCopy": "Copy message", "fbCopied": "Message copied.", "fbCopyFail": "Could not copy. Select and copy the preview text.", "fbSubject": "My Prayers feedback", "fbRatingLabel": "Rating", "fbSuggestionLabel": "Suggestion", "fbNoRating": "Not rated", "fbStarOne": "star", "fbStarMany": "stars", "fbSelect": "Select stars (optional)", "fbCount": "characters"}, "pt": {"fbTitle": "Opiniões e sugestões", "fbIntro": "Sua opinião é importante para nós.", "fbRate": "Como você avalia nosso aplicativo?", "fbImprove": "Como podemos melhorar?", "fbPlaceholder": "Escreva sua sugestão aqui...", "fbPrivacy": "Somente a avaliação e a sugestão serão incluídas. Suas orações e agradecimentos não serão anexados. O destinatário verá seu endereço de e-mail.", "fbPreview": "Revisar avaliação", "fbTo": "Destinatário:", "fbOpenMail": "Abrir e-mail", "fbMailHelp": "Seu aplicativo de e-mail será aberto. Revise e envie a mensagem por lá. Se não abrir, copie o texto.", "fbCopy": "Copiar mensagem", "fbCopied": "Mensagem copiada.", "fbCopyFail": "Não foi possível copiar. Selecione e copie o texto da prévia.", "fbSubject": "Avaliação de Minhas Orações", "fbRatingLabel": "Avaliação", "fbSuggestionLabel": "Sugestão", "fbNoRating": "Sem avaliação", "fbStarOne": "estrela", "fbStarMany": "estrelas", "fbSelect": "Selecione as estrelas (opcional)", "fbCount": "caracteres"}, "fr": {"fbTitle": "Avis et suggestions", "fbIntro": "Votre avis compte pour nous.", "fbRate": "Comment évaluez-vous notre application ?", "fbImprove": "Comment pouvons-nous nous améliorer ?", "fbPlaceholder": "Écrivez votre suggestion ici...", "fbPrivacy": "Seuls votre note et votre suggestion seront incluses. Vos prières et remerciements ne seront pas joints. Le destinataire verra votre adresse e-mail.", "fbPreview": "Vérifier votre avis", "fbTo": "Destinataire :", "fbOpenMail": "Ouvrir la messagerie", "fbMailHelp": "Votre messagerie s’ouvrira. Vérifiez et envoyez le message depuis celle-ci. Si elle ne s’ouvre pas, copiez le texte.", "fbCopy": "Copier le message", "fbCopied": "Message copié.", "fbCopyFail": "Impossible de copier. Sélectionnez et copiez le texte de l’aperçu.", "fbSubject": "Avis sur Mes Prières", "fbRatingLabel": "Note", "fbSuggestionLabel": "Suggestion", "fbNoRating": "Sans note", "fbStarOne": "étoile", "fbStarMany": "étoiles", "fbSelect": "Sélectionnez des étoiles (facultatif)", "fbCount": "caractères"}, "it": {"fbTitle": "Opinioni e suggerimenti", "fbIntro": "La tua opinione è importante per noi.", "fbRate": "Come valuti la nostra applicazione?", "fbImprove": "Come possiamo migliorare?", "fbPlaceholder": "Scrivi qui il tuo suggerimento...", "fbPrivacy": "Saranno inclusi solo la valutazione e il suggerimento. Le tue preghiere e i ringraziamenti non saranno allegati. Il destinatario vedrà il tuo indirizzo e-mail.", "fbPreview": "Rivedi la valutazione", "fbTo": "Destinatario:", "fbOpenMail": "Apri e-mail", "fbMailHelp": "Si aprirà la tua app di posta. Controlla e invia il messaggio da lì. Se non si apre, copia il testo.", "fbCopy": "Copia messaggio", "fbCopied": "Messaggio copiato.", "fbCopyFail": "Impossibile copiare. Seleziona e copia il testo dell’anteprima.", "fbSubject": "Valutazione di Le mie preghiere", "fbRatingLabel": "Valutazione", "fbSuggestionLabel": "Suggerimento", "fbNoRating": "Nessuna valutazione", "fbStarOne": "stella", "fbStarMany": "stelle", "fbSelect": "Seleziona le stelle (facoltativo)", "fbCount": "caratteri"}, "de": {"fbTitle": "Meinungen und Vorschläge", "fbIntro": "Deine Meinung ist uns wichtig.", "fbRate": "Wie bewertest du unsere App?", "fbImprove": "Wie können wir uns verbessern?", "fbPlaceholder": "Schreibe hier deinen Vorschlag...", "fbPrivacy": "Nur deine Bewertung und dein Vorschlag werden aufgenommen. Deine Gebete und Danksagungen werden nicht angehängt. Der Empfänger sieht deine E-Mail-Adresse.", "fbPreview": "Bewertung prüfen", "fbTo": "Empfänger:", "fbOpenMail": "E-Mail öffnen", "fbMailHelp": "Deine E-Mail-App wird geöffnet. Prüfe und sende die Nachricht dort. Falls sie nicht geöffnet wird, kopiere den Text.", "fbCopy": "Nachricht kopieren", "fbCopied": "Nachricht kopiert.", "fbCopyFail": "Kopieren nicht möglich. Markiere und kopiere den Vorschautext.", "fbSubject": "Bewertung von Meine Gebete", "fbRatingLabel": "Bewertung", "fbSuggestionLabel": "Vorschlag", "fbNoRating": "Keine Bewertung", "fbStarOne": "Stern", "fbStarMany": "Sterne", "fbSelect": "Sterne auswählen (optional)", "fbCount": "Zeichen"}};
for (const code of Object.keys(feedbackTranslations)) Object.assign(dict[code], feedbackTranslations[code]);
const feedbackMailOptions={"es": {"fbOpenGmail": "Abrir Gmail", "fbOpenMail": "Otra aplicación de correo", "fbMailHelp": "Elegí Gmail en el navegador u otra aplicación de correo. Revisá el mensaje y envialo desde allí. Gmail requiere Internet y una cuenta de Google; si preferís, copiá el mensaje."}, "en": {"fbOpenGmail": "Open Gmail", "fbOpenMail": "Other email app", "fbMailHelp": "Choose Gmail in your browser or another email app. Review and send the message there. Gmail requires internet access and a Google account; you can also copy the message."}, "pt": {"fbOpenGmail": "Abrir Gmail", "fbOpenMail": "Outro aplicativo de e-mail", "fbMailHelp": "Escolha o Gmail no navegador ou outro aplicativo de e-mail. Revise e envie a mensagem por lá. O Gmail requer internet e uma conta Google; se preferir, copie a mensagem."}, "fr": {"fbOpenGmail": "Ouvrir Gmail", "fbOpenMail": "Autre application de messagerie", "fbMailHelp": "Choisissez Gmail dans le navigateur ou une autre messagerie. Vérifiez et envoyez le message depuis celle-ci. Gmail nécessite Internet et un compte Google ; vous pouvez aussi copier le message."}, "it": {"fbOpenGmail": "Apri Gmail", "fbOpenMail": "Altra app di posta", "fbMailHelp": "Scegli Gmail nel browser o un’altra app di posta. Controlla e invia il messaggio da lì. Gmail richiede Internet e un account Google; puoi anche copiare il messaggio."}, "de": {"fbOpenGmail": "Gmail öffnen", "fbOpenMail": "Andere E-Mail-App", "fbMailHelp": "Wähle Gmail im Browser oder eine andere E-Mail-App. Prüfe und sende die Nachricht dort. Gmail benötigt Internet und ein Google-Konto; du kannst die Nachricht auch kopieren."}};
for(const code of Object.keys(feedbackMailOptions)) Object.assign(dict[code],feedbackMailOptions[code]);
let feedbackStars=0;
const feedbackRecipient='misplegarias@gmail.com';
const feedbackStarButtons=Array.from(document.querySelectorAll('[data-feedback-star]'));
const feedbackLimit=v=>Array.from(v).slice(0,100).join('');
function feedbackBody(){
 const msg=feedbackLimit($('feedbackText').value).trim();
 const parts=[];
 if(feedbackStars)parts.push(t('fbRatingLabel')+': '+feedbackStars+'/5 '+ '★'.repeat(feedbackStars));
 if(msg)parts.push(t('fbSuggestionLabel')+': '+msg);
 return parts.join('\n\n');
}
function feedbackUpdate(hidePreview=false){
 const input=$('feedbackText');const limited=feedbackLimit(input.value);if(input.value!==limited)input.value=limited;
 $('feedbackCount').textContent=Array.from(limited).length+' / 100 '+t('fbCount');
 $('feedbackStars').setAttribute('aria-label',t('fbRate'));
 feedbackStarButtons.forEach(b=>{const n=Number(b.dataset.feedbackStar);b.textContent=n<=feedbackStars?'★':'☆';b.setAttribute('aria-pressed',String(n===feedbackStars));b.setAttribute('aria-label',n+' '+t(n===1?'fbStarOne':'fbStarMany'));});
 $('feedbackRating').textContent=feedbackStars?feedbackStars+' / 5 '+t(feedbackStars===1?'fbStarOne':'fbStarMany'):t('fbSelect');
 $('feedbackPreviewBtn').disabled=!feedbackBody();
 if(hidePreview){$('feedbackGmail').removeAttribute('href');$('feedbackPreview').hidden=true;$('feedbackPreviewText').textContent='';$('feedbackNotice').textContent='';}
 else if(!$('feedbackPreview').hidden)$('feedbackPreviewText').textContent=feedbackBody();
}
function feedbackReset(){feedbackStars=0;$('feedbackText').value='';feedbackUpdate(true);}
feedbackStarButtons.forEach(b=>b.addEventListener('click',()=>{const n=Number(b.dataset.feedbackStar);feedbackStars=feedbackStars===n?0:n;feedbackUpdate(true);}));
$('feedbackText').addEventListener('input',()=>feedbackUpdate(true));
$('feedbackPreviewBtn').onclick=()=>{if(!feedbackBody()||!pilotSession||pilotQuick)return;$('feedbackPreviewText').textContent=feedbackBody();$('feedbackGmail').href=feedbackGmailUrl();$('feedbackPreview').hidden=false;$('feedbackNotice').textContent='';};
function feedbackMailto(){return 'mailto:'+feedbackRecipient+'?subject='+encodeURIComponent(t('fbSubject'))+'&body='+encodeURIComponent(feedbackBody());}
function feedbackGmailUrl(){const url=new URL('https://mail.google.com/mail/u/0/');url.search=new URLSearchParams({view:'cm',fs:'1',to:feedbackRecipient,su:t('fbSubject'),body:feedbackBody()}).toString();return url.href;}
$('feedbackGmail').addEventListener('click',event=>{if(!pilotSession||pilotQuick||$('feedbackPreview').hidden||!feedbackBody()){event.preventDefault();return;}$('feedbackGmail').href=feedbackGmailUrl();});
$('feedbackMail').onclick=()=>{if(!pilotSession||pilotQuick||$('feedbackPreview').hidden||!feedbackBody())return;window.location.href=feedbackMailto();};
$('feedbackCopy').onclick=async()=>{if(!pilotSession||pilotQuick||$('feedbackPreview').hidden||!feedbackBody())return;try{await navigator.clipboard.writeText(feedbackBody());if(pilotSession&&!pilotQuick&&!$('feedbackPreview').hidden)$('feedbackNotice').textContent=t('fbCopied');}catch{if(pilotSession&&!pilotQuick)$('feedbackNotice').textContent=t('fbCopyFail');}};
$('feedbackCancel').onclick=feedbackReset;
const feedbackOriginalScrub=pilotScrub;pilotScrub=function(){feedbackReset();feedbackOriginalScrub();};
const feedbackOriginalTranslate=translate;translate=function(){feedbackOriginalTranslate();feedbackUpdate(true);};
translate();

// Voluntary recommendation; only the fixed public URL is shared.
const recommendationTranslations = {"es": {"recTitle": "Compartí una bendición", "recInvite": "Si te gustó esta aplicación y te fue útil, compartila con tus familiares y amigos.", "recFree": "Mis plegarias es gratuita.", "recShare": "Compartir Mis plegarias", "recCopy": "Copiar enlace", "recCopied": "Enlace copiado.", "recManual": "Seleccioná y copiá el enlace.", "recNoads": "Sin anuncios · Sin suscripciones · Sin cuentas obligatorias.", "recPrivacy": "Solo se comparte el enlace público de la aplicación.", "recLink": "Enlace público"}, "en": {"recTitle": "Share a blessing", "recInvite": "If you liked this app and found it useful, share it with your family and friends.", "recFree": "My Prayers is free.", "recShare": "Share My Prayers", "recCopy": "Copy link", "recCopied": "Link copied.", "recManual": "Select and copy the link.", "recNoads": "No ads · No subscriptions · No account required.", "recPrivacy": "Only the public app link is shared.", "recLink": "Public link"}, "pt": {"recTitle": "Compartilhe uma bênção", "recInvite": "Se você gostou deste aplicativo e ele foi útil, compartilhe-o com seus familiares e amigos.", "recFree": "Minhas Orações é gratuito.", "recShare": "Compartilhar Minhas Orações", "recCopy": "Copiar link", "recCopied": "Link copiado.", "recManual": "Selecione e copie o link.", "recNoads": "Sem anúncios · Sem assinaturas · Sem conta obrigatória.", "recPrivacy": "Somente o link público do aplicativo é compartilhado.", "recLink": "Link público"}, "fr": {"recTitle": "Partagez une bénédiction", "recInvite": "Si cette application vous a plu et vous a été utile, partagez-la avec votre famille et vos amis.", "recFree": "Mes Prières est gratuite.", "recShare": "Partager Mes Prières", "recCopy": "Copier le lien", "recCopied": "Lien copié.", "recManual": "Sélectionnez et copiez le lien.", "recNoads": "Sans publicité · Sans abonnement · Sans compte obligatoire.", "recPrivacy": "Seul le lien public de l’application est partagé.", "recLink": "Lien public"}, "it": {"recTitle": "Condividi una benedizione", "recInvite": "Se questa app ti è piaciuta e ti è stata utile, condividila con familiari e amici.", "recFree": "Le mie preghiere è gratuita.", "recShare": "Condividi Le mie preghiere", "recCopy": "Copia link", "recCopied": "Link copiato.", "recManual": "Seleziona e copia il link.", "recNoads": "Senza pubblicità · Senza abbonamenti · Nessun account obbligatorio.", "recPrivacy": "Viene condiviso solo il link pubblico dell’app.", "recLink": "Link pubblico"}, "de": {"recTitle": "Teile einen Segen", "recInvite": "Wenn dir diese App gefällt und sie dir geholfen hat, teile sie mit deiner Familie und deinen Freunden.", "recFree": "Meine Gebete ist kostenlos.", "recShare": "Meine Gebete teilen", "recCopy": "Link kopieren", "recCopied": "Link kopiert.", "recManual": "Markiere und kopiere den Link.", "recNoads": "Keine Werbung · Keine Abonnements · Kein Konto erforderlich.", "recPrivacy": "Nur der öffentliche App-Link wird geteilt.", "recLink": "Öffentlicher Link"}};
for(const code of Object.keys(recommendationTranslations)) Object.assign(dict[code], recommendationTranslations[code]);
const recommendationUrl='https://1957roberto.github.io/mis-plegarias-pastores/';
const recommendationWhatsAppLabels={"es": "Compartir por WhatsApp", "en": "Share via WhatsApp", "pt": "Compartilhar pelo WhatsApp", "fr": "Partager sur WhatsApp", "it": "Condividi su WhatsApp", "de": "Über WhatsApp teilen"};
for(const code of Object.keys(recommendationWhatsAppLabels)) dict[code].recWhatsApp=recommendationWhatsAppLabels[code];
function recommendationWhatsAppUrl(){return 'https://wa.me/?text='+encodeURIComponent(recommendationUrl);}
$('recommendWhatsApp').href=recommendationWhatsAppUrl();
$('recommendWhatsApp').addEventListener('click',event=>{if(!recommendationAllowed())event.preventDefault();});
function recommendationAllowed(){return !!pilotSession && !pilotQuick;}
function recommendationReset(){ $('recommendStatus').textContent=''; $('recommendLink').hidden=true; $('recommendLink').setAttribute('aria-label',t('recLink')); }
async function recommendationCopy(){
  if(!recommendationAllowed())return;
  try{await navigator.clipboard.writeText(recommendationUrl);if(recommendationAllowed())$('recommendStatus').textContent=t('recCopied');}
  catch{if(!recommendationAllowed())return;$('recommendLink').hidden=false;$('recommendLink').focus();$('recommendLink').select();$('recommendStatus').textContent=t('recManual');}
}
$('recommendCopy').onclick=recommendationCopy;
$('recommendShare').onclick=async()=>{
  if(!recommendationAllowed())return;
  if(typeof navigator.share==='function'){
    try{await navigator.share({url:recommendationUrl});return;}
    catch(error){if(error?.name==='AbortError')return;}
  }
  await recommendationCopy();
};
const recommendationOriginalScrub=pilotScrub;pilotScrub=function(){recommendationReset();recommendationOriginalScrub();};
const recommendationOriginalTranslate=translate;translate=function(){recommendationOriginalTranslate();recommendationReset();};
translate();

;


// Encrypted portable backup, distinct from vault and PIN credentials.
const MPBackup=(()=>{
 const F='mis-plegarias-pastores-portable-backup', LIMIT=32*1024*1024;
 function valid(r){
  const time=n=>Number.isFinite(n)&&n>0&&n<=8640000000000000;
  const id=x=>typeof x==='string'&&x.length>0&&x.length<=256;
  const str=x=>typeof x==='string';
  const date=x=>{if(!str(x)||!/^\d{4}-\d{2}-\d{2}$/.test(x))return false;const d=new Date(x+'T00:00:00Z');return Number.isFinite(+d)&&d.toISOString().slice(0,10)===x;};
  if(!r||!Array.isArray(r.prayers)||!Array.isArray(r.gratitudes))throw Error('Invalid records');
  if(!r.prayers.every(x=>x&&id(x.id)&&str(x.text)&&time(x.created)&&typeof x.answered==='boolean'&&(x.thanks===undefined||str(x.thanks)))||!r.gratitudes.every(x=>x&&id(x.id)&&str(x.title)&&str(x.text)&&date(x.date)&&(x.created===undefined||time(x.created))))throw Error('Invalid records');
  for(const a of [r.prayers,r.gratitudes])if(new Set(a.map(x=>x.id)).size!==a.length)throw Error('Duplicate IDs');
  const cats=catNormalize16(r.categories,false);const ids=new Set(cats.map(c=>c.id));
  return {categories:cats,prayers:r.prayers.map(x=>({id:x.id,text:x.text,created:x.created,answered:x.answered,thanks:x.thanks??'',categoryId:ids.has(x.categoryId)?x.categoryId:'',...(x.photos===undefined?{}:{photos:photos17(x.photos)}),...(x.title===undefined?{}:{title:title18(x.title)}),...(x.audio===undefined?{}:{audio:audio18(x.audio)})})),gratitudes:r.gratitudes.map(x=>({id:x.id,title:x.title,text:x.text,date:x.date,...(x.created===undefined?{}:{created:x.created})}))};
 }
 async function create(r,p){const clean=valid(r);const {envelope}=await MPVault.create(clean,p);const result={format:F,version:1,envelope};if(JSON.stringify(await read(result,p))!==JSON.stringify(clean))throw Error('Verification');if(JSON.stringify(result).length>LIMIT)throw Error('File too large');return result;}
 async function read(b,p){if(!b||b.format!==F||b.version!==1||!b.envelope||typeof b.envelope.records?.data!=='string'||b.envelope.records.data.length>LIMIT)throw Error('Invalid backup');const h=await MPVault.unlock(b.envelope,p);try{return valid(h.records);}finally{h.close();}}
 function merge(current,incoming){const a=valid(current),b=valid(incoming);const combine=(x,y)=>{const m=new Map(x.map(v=>[v.id,v]));for(const v of y)if(!m.has(v.id))m.set(v.id,v);return [...m.values()];};return {categories:checkChurchLimit(combine(a.categories,b.categories)),prayers:combine(a.prayers,b.prayers),gratitudes:combine(a.gratitudes,b.gratitudes)};}
 return Object.freeze({create,read,merge,LIMIT,valid});
})();
const bkKeys=['bkTitle','bkIntro','bkExport','bkImport','bkPassword','bkConfirm','bkCreateHelp','bkRestoreHelp','bkInvalid','bkMismatch','bkDownloaded','bkRestored','bkError','bkAsk','bkTooLarge','bkNoChange'];
const bkWords={
es:['Respaldo local cifrado','Guardá una copia cifrada de tus plegarias y agradecimientos. Conservá el archivo y su contraseña por separado.','Crear copia de seguridad','Restaurar copia de seguridad','Contraseña del respaldo','Confirmar contraseña','Elegí una contraseña independiente de al menos 12 caracteres. Sin ella no podrás recuperar esta copia.','Introducí la contraseña con la que creaste este respaldo.','Usá una contraseña de al menos 12 caracteres.','Las contraseñas no coinciden.','Se inició la descarga. Conservá el archivo en un lugar privado.','Registros recuperados correctamente.','No se pudo completar la operación. Revisá el archivo, la contraseña y el almacenamiento.','¿Agregar los registros faltantes? Los actuales se conservarán.','El archivo es demasiado grande.','No hay registros nuevos para incorporar.'],
en:['Encrypted local backup','Keep an encrypted copy of your prayers and thanksgivings. Store the file and password separately.','Create backup','Restore backup','Backup password','Confirm password','Choose a separate password of at least 12 characters. You will need it to recover this backup.','Enter the password used to create this backup.','Use a password of at least 12 characters.','The passwords do not match.','Download started. Keep the file private.','Records restored successfully.','Unable to complete the operation. Check the file, password and storage.','Add missing records? Existing records will be kept.','The file is too large.','No new records to import.'],
pt:['Backup local criptografado','Guarde uma cópia criptografada das suas orações e agradecimentos. Guarde o arquivo e a senha separadamente.','Criar backup','Restaurar backup','Senha do backup','Confirmar senha','Escolha uma senha independente com pelo menos 12 caracteres. Ela será necessária para recuperar o backup.','Digite a senha usada para criar este backup.','Use uma senha com pelo menos 12 caracteres.','As senhas não coincidem.','Download iniciado. Guarde o arquivo em local privado.','Registros recuperados com sucesso.','Não foi possível concluir. Verifique o arquivo, a senha e o armazenamento.','Adicionar registros ausentes? Os atuais serão mantidos.','O arquivo é muito grande.','Não há novos registros para importar.'],
fr:['Sauvegarde locale chiffrée','Conservez une copie chiffrée de vos prières et remerciements. Gardez le fichier et le mot de passe séparément.','Créer une sauvegarde','Restaurer une sauvegarde','Mot de passe de sauvegarde','Confirmer le mot de passe','Choisissez un mot de passe distinct d’au moins 12 caractères. Il sera nécessaire pour restaurer cette copie.','Saisissez le mot de passe utilisé pour créer cette sauvegarde.','Utilisez un mot de passe d’au moins 12 caractères.','Les mots de passe ne correspondent pas.','Téléchargement lancé. Gardez le fichier en lieu sûr.','Données restaurées avec succès.','Opération impossible. Vérifiez le fichier, le mot de passe et le stockage.','Ajouter les données manquantes ? Les données actuelles seront conservées.','Le fichier est trop volumineux.','Aucune nouvelle donnée à importer.'],
it:['Backup locale cifrato','Conserva una copia cifrata delle preghiere e dei ringraziamenti. Conserva il file e la password separatamente.','Crea backup','Ripristina backup','Password del backup','Conferma password','Scegli una password separata di almeno 12 caratteri. Servirà per recuperare il backup.','Inserisci la password usata per creare questo backup.','Usa una password di almeno 12 caratteri.','Le password non coincidono.','Download avviato. Conserva il file in un luogo privato.','Dati ripristinati correttamente.','Operazione non riuscita. Controlla file, password e memoria.','Aggiungere i dati mancanti? I dati attuali saranno conservati.','Il file è troppo grande.','Nessun nuovo dato da importare.'],
de:['Verschlüsselte lokale Sicherung','Bewahre eine verschlüsselte Kopie deiner Gebete und Danksagungen auf. Bewahre Datei und Passwort getrennt auf.','Sicherung erstellen','Sicherung wiederherstellen','Sicherungspasswort','Passwort bestätigen','Wähle ein separates Passwort mit mindestens 12 Zeichen. Es wird zur Wiederherstellung benötigt.','Gib das Passwort ein, mit dem die Sicherung erstellt wurde.','Verwende ein Passwort mit mindestens 12 Zeichen.','Die Passwörter stimmen nicht überein.','Download gestartet. Bewahre die Datei privat auf.','Einträge erfolgreich wiederhergestellt.','Vorgang fehlgeschlagen. Prüfe Datei, Passwort und Speicher.','Fehlende Einträge hinzufügen? Vorhandene Einträge bleiben erhalten.','Die Datei ist zu groß.','Keine neuen Einträge zum Importieren.']};
for(const code of Object.keys(bkWords))bkKeys.forEach((k,i)=>dict[code][k]=bkWords[code][i]);
const bkV10={"es": ["Protegé tus plegarias", "Conservá tus peticiones y agradecimientos, incluso si perdés o cambiás tu teléfono.", "Guardar mis plegarias", "Recuperar mis plegarias", "Guardá una copia de todas tus plegarias en un archivo protegido.", "Recuperá tus plegarias sin eliminar las que ya tenés.", "Introducí tu contraseña de la copia (al menos 12 caracteres).", "Guardar mi copia", "Buscar mi copia guardada", "Archivo elegido: ", "Cambiar contraseña para nuevas copias", "Las copias anteriores conservan su contraseña original.", "Se incorporaron {p} plegarias y {g} agradecimientos. Se conservaron los registros anteriores.", "La descarga se inició. Guardá el archivo fuera del teléfono si querés protegerte de su pérdida."], "en": ["Protect your prayers", "Keep your prayers and thanks even if you lose or replace your phone.", "Save my prayers", "Recover my prayers", "Save a protected copy of all your prayers.", "Recover your prayers without deleting existing ones.", "Enter your copy password (at least 12 characters).", "Save my copy", "Find my saved copy", "Selected file: ", "Change password for new copies", "Older copies retain their original password.", "Added {p} prayers and {g} thanksgivings. Existing records were kept.", "Download started. Keep the file outside your phone to protect against loss."], "pt": ["Proteja suas orações", "Conserve suas orações e agradecimentos mesmo se perder ou trocar o celular.", "Guardar minhas orações", "Recuperar minhas orações", "Guarde uma cópia protegida de todas as orações.", "Recupere suas orações sem apagar as atuais.", "Digite a senha da cópia (mínimo de 12 caracteres).", "Guardar minha cópia", "Buscar minha cópia guardada", "Arquivo escolhido: ", "Alterar senha para novas cópias", "As cópias anteriores mantêm a senha original.", "Foram adicionadas {p} orações e {g} agradecimentos. Os registros anteriores foram mantidos.", "Download iniciado. Guarde o arquivo fora do celular para evitar perdas."], "fr": ["Protégez vos prières", "Conservez vos prières et remerciements même si vous perdez ou changez de téléphone.", "Enregistrer mes prières", "Récupérer mes prières", "Enregistrez une copie protégée de vos prières.", "Récupérez vos prières sans supprimer les anciennes.", "Saisissez le mot de passe de la copie (12 caractères minimum).", "Enregistrer ma copie", "Rechercher ma copie", "Fichier choisi : ", "Changer le mot de passe des nouvelles copies", "Les anciennes copies gardent leur mot de passe initial.", "{p} prières et {g} remerciements ajoutés. Les données précédentes sont conservées.", "Téléchargement lancé. Gardez le fichier hors du téléphone pour éviter sa perte."], "it": ["Proteggi le tue preghiere", "Conserva preghiere e ringraziamenti anche se perdi o cambi telefono.", "Salva le mie preghiere", "Recupera le mie preghiere", "Salva una copia protetta delle tue preghiere.", "Recupera le preghiere senza eliminare quelle presenti.", "Inserisci la password della copia (almeno 12 caratteri).", "Salva la mia copia", "Cerca la mia copia", "File scelto: ", "Cambia password per le nuove copie", "Le copie precedenti mantengono la password originale.", "Aggiunte {p} preghiere e {g} ringraziamenti. I dati precedenti sono conservati.", "Download avviato. Conserva il file fuori dal telefono per evitare perdite."], "de": ["Schütze deine Gebete", "Bewahre Gebete und Dank auch bei Verlust oder Wechsel des Handys.", "Meine Gebete speichern", "Meine Gebete wiederherstellen", "Speichere eine geschützte Kopie deiner Gebete.", "Stelle Gebete wieder her, ohne vorhandene zu löschen.", "Gib das Passwort der Kopie ein (mindestens 12 Zeichen).", "Meine Kopie speichern", "Meine Kopie suchen", "Gewählte Datei: ", "Passwort für neue Kopien ändern", "Ältere Kopien behalten ihr ursprüngliches Passwort.", "{p} Gebete und {g} Danksagungen hinzugefügt. Vorhandene Einträge blieben erhalten.", "Download gestartet. Bewahre die Datei außerhalb des Handys auf."]};
const bkV10Keys=["bkTitle", "bkIntro", "bkExport", "bkImport", "bkSaveHint", "bkRecoverHint", "bkOnce", "bkSaveCopy", "bkFind", "bkChosen", "bkChange", "bkOld", "bkCount", "bkDownloaded"];
for(const c of Object.keys(bkV10))bkV10Keys.forEach((k,i)=>dict[c][k]=bkV10[c][i]);
let bkMode=null,bkSelected=null,bkChanging=false;
const bkFirst=()=>bkChanging||pilotPrefs.getItem("backup-created-v10")!=="1";
const bkAllowed=()=>!!pilotSession&&!pilotQuick&&!pilotBusy;
function bkReset(){bkMode=null;bkSelected=null;bkChanging=false;$("bkChosen").textContent="";for(const id of ['bkPassword','bkConfirm','bkFile'])$(id).value='';$('bkPanel').hidden=true;$('bkStatus').textContent='';}
function bkRender(){if(!bkMode)return;const exp=bkMode==='export';$('bkHelp').textContent=t(exp?(bkFirst()?'bkCreateHelp':'bkOnce'):'bkRestoreHelp');$('bkConfirmWrap').hidden=!exp||!bkFirst();$('bkExecute').textContent=t(exp?'bkSaveCopy':'bkImport');$('bkExecute').hidden=!exp&&!bkSelected;$('bkPasswordWrap').hidden=!exp&&!bkSelected;$('bkFind').hidden=exp;$('bkChange').hidden=!exp||bkFirst();$('bkOld').hidden=!bkChanging;$('bkChosen').textContent=bkSelected?t('bkChosen')+bkSelected.name:'';}
function bkOpen(mode){bkMode=mode;bkRender();$('bkPanel').hidden=false;if(mode==='export')$('bkPassword').focus();}
$('bkExport').onclick=()=>{if(!bkAllowed())return;bkReset();bkOpen('export');};
$('bkImport').onclick=()=>{if(!bkAllowed())return;bkReset();bkOpen('import');};
$('bkFind').onclick=()=>{if(!bkAllowed())return;$('bkFile').value='';$('bkFile').click();};
$('bkChange').onclick=()=>{bkChanging=true;$('bkPassword').value='';bkRender();};
$('bkFile').onchange=()=>{if(!bkAllowed())return;const f=$('bkFile').files[0];if(!f)return;if(f.size>MPBackup.LIMIT){$('bkStatus').textContent=t('bkTooLarge');return;}bkSelected=f;bkRender();$('bkPassword').focus();};
$('bkCancel').onclick=bkReset;
$('bkExecute').onclick=async()=>{
 if(!bkAllowed()||!bkMode)return;const mode=bkMode,file=bkSelected,p=$('bkPassword').value,q=$('bkConfirm').value;
 if(Array.from(p).length<12||p.length>1024){$('bkStatus').textContent=t('bkInvalid');return;}
 if(mode==='export'&&bkFirst()&&p!==q){$('bkStatus').textContent=t('bkMismatch');return;}
 $('bkPassword').value='';$('bkConfirm').value='';pilotBusy=true;$('pilotApp').inert=true;
 let msg='bkError',counts=null;
 try{
  const current={...pilotSession.records,categories:categories16};
  if(mode==='export'){
   const b=await MPBackup.create(current,p);bkReset();bkPrepare20(b);msg='bkReady20';
  }else{
   if(!file||file.size>MPBackup.LIMIT)throw Error('Invalid file');const incoming=await MPBackup.read(JSON.parse(await file.text()),p);const merged=MPBackup.merge(current,incoming);
   if(merged.prayers.length===current.prayers.length&&merged.gratitudes.length===current.gratitudes.length&&merged.categories.length===current.categories.length){msg='bkNoChange';}
   else {await pilotSession.save({...merged,pin:pilotPin});entries=merged.prayers;gratitudes=merged.gratitudes;categories16=merged.categories;counts={p:merged.prayers.length-current.prayers.length,g:merged.gratitudes.length-current.gratitudes.length};msg='bkCount';}
  }
  if(mode!=='export')bkReset();
 }catch(e){console.error('Backup:',e.name);}
 finally{pilotBusy=false;pilotLast=Date.now();$('pilotApp').inert=!pilotSession;$('bkStatus').textContent=msg?(counts?t(msg).replace('{p}',counts.p).replace('{g}',counts.g):t(msg)):'';}
};
const bkOriginalScrub=pilotScrub;pilotScrub=function(){bkReset();bkOriginalScrub();};
const bkOriginalTranslate=translate;translate=function(){bkOriginalTranslate();bkRender();};translate();


;

const sec270BeforeTranslate=translate;
translate=function(){sec270BeforeTranslate();pilotPinRender();pilotStatus(sec270Status);sec270SetNotice(sec270Notice);if(pilotPin)$('pilotPinHint').textContent=sec270('Introducí tu PIN de {n} dígitos.',pilotPin.length);};
translate();

;

const reveal286={es:'Mostrar contraseña',en:'Show password',pt:'Mostrar senha',fr:'Afficher le mot de passe',it:'Mostra password',de:'Passwort anzeigen'};
for(const l of Object.keys(reveal286))dict[l].showPassword286=reveal286[l];
for(const c of document.querySelectorAll('[data-reveal]'))c.addEventListener('change',()=>{$(c.dataset.reveal).type=c.checked?'text':'password';});
const clearBefore286=pilotClearSecrets;
// pilotClearSecrets is const, so reset presentation on transitions and when fields are emptied.
const gate286=$('pilotGate');
function hideSecrets286(){for(const c of document.querySelectorAll('[data-reveal]')){c.checked=false;$(c.dataset.reveal).type='password';}}
const observer286=new MutationObserver(hideSecrets286);
for(const section of gate286.querySelectorAll('section'))observer286.observe(section,{attributes:true,attributeFilter:['hidden']});
observer286.observe(gate286,{attributes:true,attributeFilter:['hidden']});
$('gateLanguage').onchange=e=>{preference=e.target.value;pilotPrefs.setItem('mp-language',preference);translate();};
const translateBefore286=translate;translate=function(){translateBefore286();$('gateLanguage').value=preference;};translate();

;

function releaseReadLegacy(){return {prayers:[],gratitudes:[]};}
const migrationWords={
 es:['¿Copiar {p} plegarias y {g} agradecimientos anteriores a la nueva bóveda? Los originales se conservarán.','Hay registros anteriores sin cifrar en el navegador. Esta versión no los elimina. No borres datos hasta verificar una copia de seguridad cifrada.','Los datos locales pueden perderse si se borran los datos del navegador. Conservá un respaldo cifrado y tu código de recuperación.'],
 en:['Copy {p} existing prayers and {g} thanksgivings into the new vault? The originals will be kept.','Unencrypted legacy records remain in the browser. This version does not delete them. Do not erase data until you verify an encrypted backup.','Local data may be lost if browser data is cleared. Keep an encrypted backup and your recovery code.'],
 pt:['Copiar {p} orações e {g} agradecimentos anteriores para o novo cofre? Os originais serão mantidos.','Há registros anteriores sem criptografia no navegador. Esta versão não os exclui. Não apague dados antes de verificar um backup criptografado.','Os dados locais podem ser perdidos ao limpar o navegador. Guarde um backup criptografado e seu código de recuperação.'],
 fr:['Copier {p} prières et {g} remerciements existants dans le nouveau coffre ? Les originaux seront conservés.','Des données anciennes non chiffrées restent dans le navigateur. Cette version ne les supprime pas. Ne les effacez pas avant de vérifier une sauvegarde chiffrée.','Les données locales peuvent être perdues si les données du navigateur sont effacées. Conservez une sauvegarde chiffrée et votre code de récupération.'],
 it:['Copiare {p} preghiere e {g} ringraziamenti precedenti nella nuova cassaforte? Gli originali saranno conservati.','Nel browser rimangono dati precedenti non cifrati. Questa versione non li elimina. Non cancellare dati prima di verificare un backup cifrato.','I dati locali possono andare persi cancellando i dati del browser. Conserva un backup cifrato e il codice di recupero.'],
 de:['{p} vorhandene Gebete und {g} Danksagungen in den neuen Tresor kopieren? Die Originale bleiben erhalten.','Unverschlüsselte Altdaten befinden sich noch im Browser. Diese Version löscht sie nicht. Lösche keine Daten, bevor eine verschlüsselte Sicherung geprüft wurde.','Lokale Daten können beim Löschen der Browserdaten verloren gehen. Bewahre eine verschlüsselte Sicherung und deinen Wiederherstellungscode auf.']};
for(const l of Object.keys(migrationWords)){const [a,b,c]=migrationWords[l];Object.assign(dict[l],{migrationAsk:a,migrationNotice:b,aboutWarning:c});}
const previewWarnings={"es": "Versión BETA · Evaluación. Usá datos no sensibles hasta completar las pruebas.", "en": "BETA · Evaluation. Use non-sensitive data until testing is complete.", "pt": "Versão BETA · Avaliação. Use dados não sensíveis até concluir os testes.", "fr": "Version BÊTA · Évaluation. Utilisez des données non sensibles jusqu’à la fin des tests.", "it": "Versione BETA · Valutazione. Usa dati non sensibili fino al termine dei test.", "de": "BETA · Testversion. Verwende bis zum Abschluss der Tests keine sensiblen Daten."};
function releaseNotice(){for(const e of document.querySelectorAll('.releasePreviewNotice')){e.hidden=releaseOrigin;e.textContent=previewWarnings[lang]||previewWarnings.es;}const n=$('releaseLegacyNotice');let exists=false;try{exists=releaseOrigin&&(localStorage.getItem('mp-prayers')!==null||localStorage.getItem('mp-gratitudes')!==null);}catch{exists=releaseOrigin;}n.hidden=!exists;n.textContent=t('migrationNotice');}
function releaseShareMessage(){const e=entries.find(x=>x.id===selected);return e?(e.answered?t('answeredShare13')+'\n\n':'')+(e.title?e.title+'\n\n':'')+e.text+($('shareInvitation').checked?'\n\n'+t('name')+' — '+recommendationUrl:''):'';}
function releaseShareUpdate(){$('shareText').textContent=releaseShareMessage();$('shareSend').disabled=!$('shareConsent').checked;}
function releaseShareClear(){$('sharePreview').classList.add('hidden');$('shareText').textContent='';$('shareConsent').checked=false;$('shareInvitation').checked=false;$('shareSend').disabled=true;}
$('shareOpen').onclick=()=>{if(!pilotSession||pilotQuick||pilotBusy)return;releaseShareClear();$('sharePreview').classList.remove('hidden');releaseShareUpdate();};
$('shareClose').onclick=releaseShareClear;$('shareInvitation').onchange=releaseShareUpdate;$('shareConsent').onchange=releaseShareUpdate;
$('shareSend').onclick=async()=>{if(!pilotSession||pilotQuick||pilotBusy||$('sharePreview').classList.contains('hidden')||!$('shareConsent').checked)return;const text=releaseShareMessage();if(!text)return;try{if(navigator.share){await navigator.share({text});}else if(navigator.clipboard?.writeText){await navigator.clipboard.writeText(text);alert(t('shareCopied'));}else alert(t('shareFail'));}catch(e){if(e.name!=='AbortError')alert(t('shareFail'));}};
const releaseBeforeRender=renderDetail;renderDetail=function(){releaseShareClear();releaseBeforeRender();};
const releaseBeforeScrub=pilotScrub;pilotScrub=function(){releaseShareClear();releaseBeforeScrub();};
const releaseBeforeTranslate=translate;translate=function(){releaseBeforeTranslate();releaseNotice();if(!$('sharePreview').classList.contains('hidden'))releaseShareUpdate();};translate();
if(releaseOrigin&&'serviceWorker' in navigator)navigator.serviceWorker.register('./sw.js').catch(e=>console.error('Offline:',e.name));

;
const release304Words={
 es:['Autoría','Bóveda preparada y verificada. Guardá la tarjeta y confirmá el código para guardar la bóveda.','No se pudo guardar la bóveda. Conservá la tarjeta y volvé a intentar.'],
 en:['Author','Vault prepared and verified. Save the card and confirm the code to save the vault.','Could not save the vault. Keep the card and try again.'],
 pt:['Autoria','Cofre preparado e verificado. Guarde o cartão e confirme o código para salvar o cofre.','Não foi possível salvar o cofre. Guarde o cartão e tente novamente.'],
 fr:['Auteur','Coffre préparé et vérifié. Conservez la carte et confirmez le code pour enregistrer le coffre.','Impossible d’enregistrer le coffre. Conservez la carte et réessayez.'],
 it:['Autore','Cassaforte preparata e verificata. Conserva la scheda e conferma il codice per salvare la cassaforte.','Impossibile salvare la cassaforte. Conserva la scheda e riprova.'],
 de:['Autor','Tresor vorbereitet und geprüft. Bewahre die Karte auf und bestätige den Code, um den Tresor zu speichern.','Tresor konnte nicht gespeichert werden. Bewahre die Karte auf und versuche es erneut.']};
for(const l of Object.keys(release304Words)){const [a,b,c]=release304Words[l];Object.assign(dict[l],{creditLabel304:a,vaultPrepared304:b,vaultSaveError304:c});}
sec270Keys.vaultPrepared304='vaultPrepared304';sec270Keys.vaultSaveError304='vaultSaveError304';
translate();


// Enable sharing only from the intended published beta.
const betaPublished=location.origin==='https://1957roberto.github.io' && location.pathname.startsWith('/mis-plegarias-pastores/');
if(!betaPublished){for(const id of ['recommendShare','recommendCopy'])$(id).disabled=true;$('recommendWhatsApp').removeAttribute('href');$('recommendWhatsApp').setAttribute('aria-disabled','true');}
if(location.protocol==='https:'&&'serviceWorker' in navigator)navigator.serviceWorker.register('./sw.js').catch(e=>console.error('Offline:',e.name));

// Optional protection: free records are local, not encrypted.
const welcomeWords={
es:['¡Bienvenido!','Un lugar para guardar tus peticiones, recordar las respuestas de Dios y expresar tu gratitud.','Comenzar','Sin contraseña, quien tenga acceso al dispositivo podría leer tus registros. Activá la protección desde Configuración.','Activar protección cifrada'],
en:['Welcome!','A place to keep your prayers, remember God’s answers and express gratitude.','Begin','Without a password, anyone with access to your device may read your records. Enable protection in Settings.','Enable encrypted protection'],
pt:['Bem-vindo!','Um lugar para guardar seus pedidos, lembrar as respostas de Deus e expressar gratidão.','Começar','Sem senha, quem tiver acesso ao dispositivo poderá ler seus registros. Ative a proteção nas configurações.','Ativar proteção criptografada'],
fr:['Bienvenue !','Un espace pour garder vos prières, vous souvenir des réponses de Dieu et exprimer votre gratitude.','Commencer','Sans mot de passe, toute personne ayant accès à votre appareil pourrait lire vos données. Activez la protection dans les paramètres.','Activer la protection chiffrée'],
it:['Benvenuto!','Uno spazio per custodire le tue preghiere, ricordare le risposte di Dio ed esprimere gratitudine.','Inizia','Senza password, chi accede al dispositivo potrebbe leggere i tuoi dati. Attiva la protezione nelle impostazioni.','Attiva la protezione cifrata'],
de:['Willkommen!','Ein Ort für deine Gebete, Gottes Antworten und deine Dankbarkeit.','Beginnen','Ohne Passwort können Personen mit Gerätezugriff deine Einträge lesen. Aktiviere den Schutz in den Einstellungen.','Verschlüsselung aktivieren']};
for(const l of Object.keys(welcomeWords))['welcomeTitle','welcomeText','welcomeStart','freeNotice','enableVault'].forEach((k,i)=>dict[l][k]=welcomeWords[l][i]);
function enterFree(session){pilotEnter(session);$('freeSecurity').hidden=false;document.querySelector('#pilotApp [data-i=sec270_50]').hidden=true;$('pilotPinSettings').hidden=false;$('pilotLock').hidden=true;$('cancelEnable').hidden=true;}
$('welcomeStart').onclick=()=>pilotRun(async()=>{await MPVaultStore.createFree();enterFree(await MPVaultStore.openFree());},'No se pudo crear la bóveda. Si ya existe, recargá el archivo para abrirla.');
$('enableVault').onclick=()=>{if(!pilotSession?.free||pilotBusy)return;pilotSession.close();pilotSession=null;pilotScrub();$('cancelEnable').hidden=false;pilotView('pilotSetup');pilotStatus('');};
$('cancelEnable').onclick=()=>pilotRun(async()=>{pilotClearSecrets();pilotPrepared=null;pilotRecovery='';$('pilotRecoveryCode').textContent='';enterFree(await MPVaultStore.openFree());},'No se pudo desbloquear: contraseña incorrecta o problema con la bóveda.');
translate();

const freePinWords={
es:['Código de acceso personal','Bóveda cifrada','El PIN limita el acceso desde la aplicación, pero no cifra tus registros.','Protegé tus registros con una contraseña y un código de recuperación.','Crear una bóveda','Guardá este código de recuperación del PIN en privado.','¿Guardaste el código de recuperación?','Introducí el código de recuperación del PIN.','Código incorrecto.','Esperá cinco minutos antes de volver a intentar.'],
en:['Personal access code','Encrypted vault','The PIN restricts access through the app but does not encrypt records.','Protect your records with a password and recovery code.','Create a vault','Keep this PIN recovery code private.','Have you saved the recovery code?','Enter your PIN recovery code.','Incorrect code.','Wait five minutes before trying again.'],
pt:['Código de acesso pessoal','Cofre criptografado','O PIN limita o acesso pelo aplicativo, mas não criptografa os registros.','Proteja seus registros com senha e código de recuperação.','Criar um cofre','Guarde este código de recuperação do PIN em privado.','Você guardou o código de recuperação?','Digite o código de recuperação do PIN.','Código incorreto.','Aguarde cinco minutos antes de tentar novamente.'],
fr:['Code d’accès personnel','Coffre chiffré','Le PIN limite l’accès dans l’application mais ne chiffre pas les données.','Protégez vos données avec un mot de passe et un code de récupération.','Créer un coffre','Conservez ce code de récupération du PIN en privé.','Avez-vous conservé le code de récupération ?','Saisissez le code de récupération du PIN.','Code incorrect.','Attendez cinq minutes avant de réessayer.'],
it:['Codice di accesso personale','Cassaforte cifrata','Il PIN limita l’accesso nell’app ma non cifra i dati.','Proteggi i dati con una password e un codice di recupero.','Crea una cassaforte','Conserva in privato questo codice di recupero del PIN.','Hai conservato il codice di recupero?','Inserisci il codice di recupero del PIN.','Codice errato.','Attendi cinque minuti prima di riprovare.'],
de:['Persönlicher Zugangscode','Verschlüsselter Tresor','Die PIN beschränkt den App-Zugang, verschlüsselt aber keine Einträge.','Schütze deine Einträge mit Passwort und Wiederherstellungscode.','Tresor erstellen','Bewahre diesen PIN-Wiederherstellungscode privat auf.','Hast du den Wiederherstellungscode gespeichert?','Gib den PIN-Wiederherstellungscode ein.','Falscher Code.','Warte fünf Minuten vor dem nächsten Versuch.']};
for(const l of Object.keys(freePinWords))['personalHeading','vaultHeading','freePinExplain','vaultExplain','enableVault','freeRecoverySave','freeRecoveryConfirm','freeRecoveryAsk','freeRecoveryWrong','freeWait'].forEach((k,i)=>dict[l][k]=freePinWords[l][i]);
let freeCooldown=0;try{freeCooldown=Number(localStorage.getItem(preferenceKey('free-pin-until')))||0;}catch{}
function freeLock(session){pilotSession=session;pilotPin=checkPinConfig(session.records.pin);pilotQuick=true;pilotScrub();$('pilotPinInput').maxLength=pilotPin.length;$('pilotPinHint').textContent=sec270('Introducí tu PIN de {n} dígitos.',pilotPin.length);$('pilotPinFull').hidden=true;pilotView('pilotPinGate');pilotStatus('Sesión bloqueada.');}
const previousQuick=pilotQuickLock;pilotQuickLock=function(){if(pilotSession?.free&&!pilotBusy&&!pilotQuick&&pilotPin)freeLock(pilotSession);else previousQuick();};$('pilotQuickLock').onclick=pilotQuickLock;
const previousForgot=$('forgotPinQuick').onclick;$('forgotPinQuick').onclick=async()=>{if(!pilotSession?.free)return previousForgot();if(pilotBusy||Date.now()<freeCooldown)return;await recoverFreePin();};
const previousPinRender=pilotPinRender;pilotPinRender=function(){previousPinRender();const free=!!pilotSession?.free;document.querySelector('[data-i="sec270_42"]').textContent=t(free?'freePinExplain':'sec270_42');$('forgotPinSettings').hidden=free||!pilotPin;$('pilotPinFull').hidden=free;};
const previousTranslateFree=translate;translate=function(){previousTranslateFree();pilotPinRender();};translate();

// Recovery presentation; no changes to vault encryption.
const recoveryUI = {"es": ["Copiar código de recuperación", "Código copiado.", "No se pudo copiar. Seleccioná el código manualmente.", "Renovar código de recuperación del PIN", "Guardé el código", "Recuperar PIN", "Código de recuperación del PIN", "Nuevo PIN", "Confirmar nuevo PIN", "El código anterior dejará de funcionar al confirmar."], "en": ["Copy recovery code", "Code copied.", "Unable to copy. Select the code manually.", "Renew PIN recovery code", "I saved the code", "Recover PIN", "PIN recovery code", "New PIN", "Confirm new PIN", "The old code will stop working after confirmation."], "pt": ["Copiar código de recuperação", "Código copiado.", "Não foi possível copiar. Selecione o código manualmente.", "Renovar código de recuperação do PIN", "Guardei o código", "Recuperar PIN", "Código de recuperação do PIN", "Novo PIN", "Confirmar novo PIN", "O código anterior deixará de funcionar após a confirmação."], "fr": ["Copier le code de récupération", "Code copié.", "Impossible de copier. Sélectionnez le code manuellement.", "Renouveler le code de récupération du PIN", "J’ai conservé le code", "Récupérer le PIN", "Code de récupération du PIN", "Nouveau PIN", "Confirmer le nouveau PIN", "L’ancien code cessera de fonctionner après confirmation."], "it": ["Copia codice di recupero", "Codice copiato.", "Impossibile copiare. Seleziona il codice manualmente.", "Rinnova codice di recupero del PIN", "Ho conservato il codice", "Recupera PIN", "Codice di recupero del PIN", "Nuovo PIN", "Conferma nuovo PIN", "Il vecchio codice non funzionerà più dopo la conferma."], "de": ["Wiederherstellungscode kopieren", "Code kopiert.", "Kopieren nicht möglich. Code manuell auswählen.", "PIN-Wiederherstellungscode erneuern", "Ich habe den Code gespeichert", "PIN wiederherstellen", "PIN-Wiederherstellungscode", "Neue PIN", "Neue PIN bestätigen", "Der alte Code ist nach Bestätigung ungültig."]};
for(const l of Object.keys(recoveryUI))['rCopy','rCopied','rCopyFail','rRenew','rSaved','rRecover','rCode','rNew','rConfirm','rWarning'].forEach((k,i)=>dict[l][k]=recoveryUI[l][i]);
const rd=$('pinRecoveryDialog');
function rButton(label,fn){const b=document.createElement('button');b.type='button';b.className='btn';b.textContent=t(label);b.onclick=fn;return b;}
function rText(tag,text){const e=document.createElement(tag);e.textContent=text;rd.append(e);return e;}
function rInput(label,mode='text'){const l=rText('label',t(label));const e=document.createElement('input');e.type='password';e.inputMode=mode;e.autocomplete='off';l.append(e);return e;}
async function rCopy(code,status){try{await navigator.clipboard.writeText(code);status.textContent=t('rCopied');}catch{status.textContent=t('rCopyFail');}}
function rDialog(build){return new Promise(resolve=>{rd.replaceChildren();let value=false;rd.onclose=()=>{rd.replaceChildren();resolve(value);};const finish=v=>{value=v;rd.close();};build(finish);rd.showModal();});}
function showPinRecoveryCard(code){return rDialog(finish=>{rText('h2',t('rCode'));rText('p',t('freeRecoverySave'));rText('p',t('rWarning'));const display=rText('p',code);display.id='pinRecoveryDisplay';const status=rText('p','');rd.append(rButton('rCopy',()=>rCopy(code,status)),rButton('rSaved',()=>finish(true)),rButton('cancel',()=>finish(false)));});}
async function recoverFreePin(){if(!pilotQuick||!pilotSession?.free||pilotBusy)return;pilotBusy=true;try{const result=await rDialog(finish=>{rText('h2',t('rRecover'));const code=rInput('rCode');const pin=rInput('rNew','numeric');const again=rInput('rConfirm','numeric');rd.append(rButton('save',()=>finish({code:code.value,pin:pin.value,again:again.value})),rButton('cancel',()=>finish(false)));});if(!result)return;if(!pilotPin.recovery||await pinHash(result.code.trim().toLowerCase(),pilotPin.salt)!==pilotPin.recovery){pilotStatus(t('freeRecoveryWrong'));return;}if(!pinValid(result.pin,result.pin.length)||result.pin!==result.again){pilotStatus(sec270('Introducí dos PIN iguales de la longitud elegida.'));return;}const next=await pinMake(result.pin,result.pin.length);const code=pinHex(crypto.getRandomValues(new Uint8Array(16)));next.recovery=await pinHash(code,next.salt);if(!await showPinRecoveryCard(code))return;const records=pilotSession.records;records.pin=next;await pilotSession.save(records);enterFree(pilotSession);pilotStatus('');}catch{pilotStatus(t('storageError'));}finally{pilotBusy=false;}}
const renew=rButton('rRenew',async()=>{if(!pilotSession?.free||pilotQuick||pilotBusy||!pilotPin)return;pilotBusy=true;try{const old=await rDialog(finish=>{rText('h2',t('rRenew'));const input=rInput('sec270_46','numeric');rd.append(rButton('sec270_49',()=>finish(input.value)),rButton('cancel',()=>finish(false)));});if(!old)return;if(!await pinMatches(old,pilotPin)){sec270SetNotice('PIN incorrecto.');return;}const code=pinHex(crypto.getRandomValues(new Uint8Array(16)));const next={...pilotPin,recovery:await pinHash(code,pilotPin.salt)};if(!await showPinRecoveryCard(code))return;const records=pilotSession.records;records.pin=next;await pilotSession.save(records);pilotPin=next;sec270SetNotice('Configuración guardada.');}catch{sec270SetNotice('No se pudo guardar la configuración.');}finally{pilotBusy=false;pilotLast=Date.now();}});renew.id='renewPinRecovery';$('forgotPinSettings').after(renew);
const copyVault=rButton('rCopy',()=>{if(pilotRecovery&&!pilotBusy)rCopy(pilotRecovery,copyStatus);});const copyStatus=document.createElement('p');copyStatus.setAttribute('role','status');$('printRecovery').before(copyVault,copyStatus);
const rOldRender=pilotPinRender;pilotPinRender=function(){rOldRender();renew.hidden=!pilotSession?.free||!pilotPin;};const rOldTranslate=translate;translate=function(){rOldTranslate();renew.textContent=t('rRenew');copyVault.textContent=t('rCopy');copyStatus.textContent='';};translate();

// V12: localized channel notice and optional random backup password.
const v12Words={es:['Por ahora, el canal está disponible en español. Próximamente esperamos ofrecerlo en los demás idiomas.','Sugerir contraseña','Compartir por WhatsApp'],en:['The channel is currently available in Spanish. We hope to offer it in other languages soon.','Suggest password','Share via WhatsApp'],pt:['Por enquanto, o canal está disponível em espanhol. Esperamos oferecê-lo em outros idiomas em breve.','Sugerir senha','Compartilhar pelo WhatsApp'],fr:['La chaîne est actuellement disponible en espagnol. Nous espérons la proposer bientôt dans les autres langues.','Suggérer un mot de passe','Partager sur WhatsApp'],it:['Per ora il canale è disponibile in spagnolo. Speriamo di offrirlo presto nelle altre lingue.','Suggerisci password','Condividi su WhatsApp'],de:['Der Kanal ist derzeit auf Spanisch verfügbar. Wir hoffen, ihn bald auch in anderen Sprachen anzubieten.','Passwort vorschlagen','Über WhatsApp teilen']};
for(const l of Object.keys(v12Words))['channelLanguage','bkSuggest','recWhatsApp'].forEach((k,i)=>dict[l][k]=v12Words[l][i]);
const year12=Math.max(2026,new Date().getFullYear());$('copyrightYears').textContent=year12===2026?'2026':'2026–'+year12;
const render12=bkRender;bkRender=function(){render12();$('bkSuggest').hidden=!(bkMode==='export'&&bkFirst());};
$('bkSuggest').onclick=()=>{if(!bkAllowed()||bkMode!=='export'||!bkFirst())return;const p=Array.from(crypto.getRandomValues(new Uint8Array(12)),x=>x.toString(16).padStart(2,'0')).join('');$('bkPassword').value=p;$('bkConfirm').value=p;$('bkPassword').type='text';$('bkPassword').focus();$('bkPassword').select();};
const reset12=bkReset;bkReset=function(){reset12();$('bkPassword').type='password';};
const wa12=document.createElement('button');wa12.className='btn';wa12.type='button';wa12.dataset.i='recWhatsApp';$('shareSend').parentElement.after(wa12);wa12.onclick=()=>{if(!pilotSession||pilotQuick||pilotBusy||!$('shareConsent').checked||$('sharePreview').classList.contains('hidden'))return;location.href='https://wa.me/?text='+encodeURIComponent(releaseShareMessage());};
const update12=releaseShareUpdate;releaseShareUpdate=function(){update12();wa12.disabled=!$('shareConsent').checked;};$('shareConsent').onchange=releaseShareUpdate; $('shareInvitation').onchange=releaseShareUpdate;wa12.disabled=true;
translate();

// V13: stable numeric record reference, localized sharing and vault retry delay.
// V14: display the original creation date; keep record IDs unchanged.
function prayerDate14(e){return new Date(e.created).toLocaleDateString(lang,{year:'numeric',month:'2-digit',day:'2-digit'});}
const words13={es:['Mi petición a Dios ha sido atendida.','Demasiados intentos. Esperá {s} segundos o recuperá tu contraseña.','Contraseña incorrecta o bóveda no disponible. Intentos restantes: {n}.','Elegí el archivo de tu copia guardada. Luego escribí su contraseña.'],en:['God has answered my prayer.','Too many attempts. Wait {s} seconds or recover your password.','Incorrect password or vault unavailable. Attempts remaining: {n}.','Choose your saved backup file, then enter its password.'],pt:['Meu pedido a Deus foi atendido.','Muitas tentativas. Aguarde {s} segundos ou recupere sua senha.','Senha incorreta ou cofre indisponível. Tentativas restantes: {n}.','Escolha o arquivo da cópia salva e digite a senha.'],fr:['Ma prière à Dieu a été exaucée.','Trop de tentatives. Attendez {s} secondes ou récupérez votre mot de passe.','Mot de passe incorrect ou coffre indisponible. Tentatives restantes : {n}.','Choisissez votre fichier de sauvegarde puis saisissez son mot de passe.'],it:['La mia preghiera a Dio è stata esaudita.','Troppi tentativi. Attendi {s} secondi o recupera la password.','Password errata o cassaforte non disponibile. Tentativi rimasti: {n}.','Scegli il file della copia salvata e inserisci la password.'],de:['Mein Gebet zu Gott wurde erhört.','Zu viele Versuche. Warte {s} Sekunden oder stelle dein Passwort wieder her.','Falsches Passwort oder Tresor nicht verfügbar. Verbleibende Versuche: {n}.','Wähle deine Sicherungsdatei und gib ihr Passwort ein.']};
for(const l of Object.keys(words13))['answeredShare13','vaultWait13','vaultFail13','backupGuide13'].forEach((k,i)=>dict[l][k]=words13[l][i]);
const retryKey13='vault-retries-v13';
function retryRead13(){try{return JSON.parse(pilotPrefs.getItem(retryKey13)||'{}')||{};}catch{return {};}}
function retryWrite13(n,until){pilotPrefs.setItem(retryKey13,JSON.stringify({n,until}));}
function retryWait13(){return Math.max(0,Math.ceil(((retryRead13().until||0)-Date.now())/1000));}
$('pilotUnlock').onclick=()=>{if(pilotBusy)return;const wait=retryWait13();if(wait){pilotClearSecrets();pilotStatus(t('vaultWait13').replace('{s}',wait));return;}const p=$('pilotPass').value;if(!p)return;pilotRun(async()=>{pilotClearSecrets();try{const session=await MPVaultStore.open(p);retryWrite13(0,0);pilotEnter(session);}catch{const n=(retryRead13().until?0:retryRead13().n||0)+1;retryWrite13(n,n>=5?Date.now()+60000:0);pilotStatus(n>=5?t('vaultWait13').replace('{s}',60):t('vaultFail13').replace('{n}',5-n));}},'No se pudo desbloquear: contraseña incorrecta o problema con la bóveda.');};
const bkRender13=bkRender;bkRender=function(){bkRender13();if(bkMode==='import'){$('bkGuide13').hidden=false;$('bkGuide13').textContent=t('backupGuide13');}else $('bkGuide13').hidden=true;};
const bkReset13=bkReset;bkReset=function(){bkReset13();$('bkGuide13').hidden=true;};
translate();

// V15: return to welcome and authenticated, revision-checked reset.
const v15Words={"es": {"v15Home": "Volver al inicio", "v15HomeHint": "Regresá a la bienvenida sin borrar tus registros.", "v15Reset": "Comenzar desde cero", "v15ResetHint": "Elimina las plegarias, agradecimientos y protección de este dispositivo.", "v15Returning": "Tus registros están guardados. Tu protección de acceso se conserva.", "v15Continue": "Continuar", "v15Confirm1": "Se eliminarán definitivamente tus plegarias, agradecimientos y configuración de seguridad de esta instalación. Guardá antes una copia de seguridad. ¿Querés continuar?", "v15Confirm2": "Última confirmación: esta acción no se puede deshacer. ¿Confirmás el borrado completo?", "v15Auth": "Confirmá tu credencial para restablecer la aplicación.", "v15Error": "No se pudo restablecer la aplicación. No vuelvas a intentar sin comprobar tus registros.", "v15AuthFail": "Credencial incorrecta o datos modificados en otra sesión.", "v15OpenError": "No se pudo abrir la aplicación. Volvé a cargar la página."}, "en": {"v15Home": "Back to home", "v15HomeHint": "Return to the welcome screen without deleting your records.", "v15Reset": "Start from scratch", "v15ResetHint": "Deletes prayers, thanksgivings and access protection on this device.", "v15Returning": "Your records are saved. Your access protection is preserved.", "v15Continue": "Continue", "v15Confirm1": "Your prayers, thanksgivings and security settings in this installation will be permanently deleted. Save a backup first. Continue?", "v15Confirm2": "Final confirmation: this cannot be undone. Confirm complete deletion?", "v15Auth": "Confirm your credential to reset the app.", "v15Error": "The app could not be reset. Check your records before trying again.", "v15AuthFail": "Incorrect credential or records changed in another session.", "v15OpenError": "Could not open the app. Reload the page."}, "pt": {"v15Home": "Voltar ao início", "v15HomeHint": "Volte à tela de boas-vindas sem apagar seus registros.", "v15Reset": "Começar do zero", "v15ResetHint": "Apaga as orações, os agradecimentos e a proteção de acesso neste dispositivo.", "v15Returning": "Seus registros estão salvos. A proteção de acesso será mantida.", "v15Continue": "Continuar", "v15Confirm1": "Suas orações, seus agradecimentos e as configurações de segurança desta instalação serão apagados definitivamente. Salve uma cópia de segurança antes. Deseja continuar?", "v15Confirm2": "Última confirmação: esta ação não pode ser desfeita. Confirma a exclusão completa?", "v15Auth": "Confirme sua credencial para redefinir o aplicativo.", "v15Error": "Não foi possível redefinir o aplicativo. Verifique seus registros antes de tentar novamente.", "v15AuthFail": "Credencial incorreta ou registros alterados em outra sessão.", "v15OpenError": "Não foi possível abrir o aplicativo. Recarregue a página."}, "fr": {"v15Home": "Retour à l’accueil", "v15HomeHint": "Revenez à l’écran d’accueil sans supprimer vos données.", "v15Reset": "Repartir de zéro", "v15ResetHint": "Supprime les prières, les remerciements et la protection d’accès sur cet appareil.", "v15Returning": "Vos données sont enregistrées. Votre protection d’accès est conservée.", "v15Continue": "Continuer", "v15Confirm1": "Vos prières, remerciements et paramètres de sécurité de cette installation seront définitivement supprimés. Enregistrez d’abord une sauvegarde. Continuer ?", "v15Confirm2": "Dernière confirmation : cette action est irréversible. Confirmez-vous la suppression complète ?", "v15Auth": "Confirmez votre identifiant secret pour réinitialiser l’application.", "v15Error": "Impossible de réinitialiser l’application. Vérifiez vos données avant de réessayer.", "v15AuthFail": "Identifiant secret incorrect ou données modifiées dans une autre session.", "v15OpenError": "Impossible d’ouvrir l’application. Rechargez la page."}, "it": {"v15Home": "Torna all’inizio", "v15HomeHint": "Torna alla schermata di benvenuto senza cancellare i tuoi dati.", "v15Reset": "Ricomincia da zero", "v15ResetHint": "Cancella le preghiere, i ringraziamenti e la protezione di accesso su questo dispositivo.", "v15Returning": "I tuoi dati sono salvati. La protezione di accesso viene mantenuta.", "v15Continue": "Continua", "v15Confirm1": "Le preghiere, i ringraziamenti e le impostazioni di sicurezza di questa installazione saranno cancellati definitivamente. Salva prima una copia di sicurezza. Continuare?", "v15Confirm2": "Ultima conferma: questa operazione è irreversibile. Confermi la cancellazione completa?", "v15Auth": "Conferma la tua credenziale per ripristinare l’app.", "v15Error": "Impossibile ripristinare l’app. Controlla i tuoi dati prima di riprovare.", "v15AuthFail": "Credenziale errata o dati modificati in un’altra sessione.", "v15OpenError": "Impossibile aprire l’app. Ricarica la pagina."}, "de": {"v15Home": "Zurück zum Start", "v15HomeHint": "Kehre zum Begrüßungsbildschirm zurück, ohne deine Einträge zu löschen.", "v15Reset": "Neu beginnen", "v15ResetHint": "Löscht Gebete, Danksagungen und Zugangsschutz auf diesem Gerät.", "v15Returning": "Deine Einträge sind gespeichert. Dein Zugangsschutz bleibt erhalten.", "v15Continue": "Weiter", "v15Confirm1": "Deine Gebete, Danksagungen und Sicherheitseinstellungen dieser Installation werden endgültig gelöscht. Erstelle zuerst eine Sicherungskopie. Fortfahren?", "v15Confirm2": "Letzte Bestätigung: Dies kann nicht rückgängig gemacht werden. Alles löschen?", "v15Auth": "Bestätige deine Zugangsdaten, um die App zurückzusetzen.", "v15Error": "Die App konnte nicht zurückgesetzt werden. Prüfe deine Einträge vor einem weiteren Versuch.", "v15AuthFail": "Falsche Zugangsdaten oder Einträge wurden in einer anderen Sitzung geändert.", "v15OpenError": "Die App konnte nicht geöffnet werden. Lade die Seite neu."}};
for(const l of Object.keys(v15Words))Object.assign(dict[l],v15Words[l]);
let returning15=false;
function welcomeLabels15(){
 $('welcomeStart').textContent=t('welcomeStart');
 document.querySelector('#welcome [data-i="freeNotice"]').textContent=t(returning15?'v15Returning':'freeNotice');
}
const translate15=translate;translate=function(){translate15();welcomeLabels15();};
// Reopen according to the persisted security mode, never bypass a lock.
$('welcomeStart').onclick=()=>pilotRun(async()=>{
 const mode=await MPVaultStore.mode();returning15=false;welcomeLabels15();
 if(mode==='protected'){pilotBusy=false;pilotLock();pilotBusy=true;return;}
 if(mode==='new')await MPVaultStore.createFree();
 const session=await MPVaultStore.openFree();
 if(session.records.pin)freeLock(session);else enterFree(session);
},t('v15OpenError'));
$('v15Home').onclick=()=>{
 if(!pilotSession||pilotBusy||pilotQuick)return;
 bkReset();pilotSession.close();pilotSession=null;pilotPin=null;pilotPinFails=0;pilotQuick=false;
 pilotScrub();returning15=true;welcomeLabels15();pilotView('welcome');pilotStatus('');
};
$('v15Reset').onclick=async()=>{
 if(!pilotSession||pilotBusy||pilotQuick)return;
 if(!confirm(t('v15Confirm1'))||!confirm(t('v15Confirm2')))return;
 const session=pilotSession, protectedVault=!session.free, needsPin=!!pilotPin&&session.free;
 if(protectedVault&&retryWait13()){alert(t('vaultWait13').replace('{s}',retryWait13()));return;}
 if(needsPin&&Date.now()<freeCooldown){alert(t('freeWait'));return;}
 let authenticated=false, erased=false, forceLock=false;
 pilotBusy=true;$('pilotApp').inert=true;
 try{
  let credential='';
  if(protectedVault||needsPin){
   const result=await rDialog(finish=>{rText('h2',t('v15Auth'));const input=rInput(protectedVault?'sec270_6':'sec270_46',needsPin?'numeric':'text');if(needsPin)input.maxLength=pilotPin.length;rd.append(rButton('v15Reset',()=>finish({value:input.value})),rButton('cancel',()=>finish(false)));});
   if(!result)return;credential=result.value;
  }
  if(protectedVault||needsPin){
   try{
    if(protectedVault){const proof=await MPVaultStore.open(credential);proof.close();retryWrite13(0,0);}
    else if(!await pinMatches(credential,pilotPin))throw Error('Authentication');
   }catch{
    if(protectedVault){const n=(retryRead13().until?0:retryRead13().n||0)+1;retryWrite13(n,n>=5?Date.now()+60000:0);forceLock=n>=5;}
    else{pilotPinFails++;forceLock=pilotPinFails>=5;if(forceLock){freeCooldown=Date.now()+300000;try{localStorage.setItem(preferenceKey('free-pin-until'),String(freeCooldown));}catch{}}}
    alert(t('v15AuthFail'));return;
   }
  }
  authenticated=true;await session.erase(credential);erased=true;credential='';
  session.close();pilotSession=null;pilotPin=null;pilotQuick=false;pilotPinFails=0;
  // Clear only preferences belonging to this beta; preserve language and other applications.
  for(const k of ['mp-font-size','backup-created-v10','free-pin-until',retryKey13]){pilotMap.delete(k);try{localStorage.removeItem(preferenceKey(k));}catch{}}
  location.reload();
 }catch{alert(t('v15Error'));if(erased)location.reload();}
 finally{pilotBusy=false;$('pilotApp').inert=!pilotSession;pilotLast=Date.now();if(forceLock&&pilotSession){if(pilotSession.free)freeLock(pilotSession);else pilotLock();}}
};
// Always hide free-mode actions when entering a protected vault.
const enter15=pilotEnter;pilotEnter=function(session){enter15(session);$('freeSecurity').hidden=!session.free;document.querySelector('#pilotApp [data-i=sec270_50]').hidden=!!session.free;$('pilotLock').hidden=!!session.free;};
translate();

// V16 category interface — labels are localized; custom names remain as entered.
const catWords16={
 es:['Categoría','Todas las categorías','Sin categoría','Personales','Familiares','Amigos','Conocidos','Crear categoría','Renombrar','Eliminar categoría','Nombre de la categoría (máximo 80 caracteres)','Ya existe una categoría con ese nombre.','¿Eliminar esta categoría? Sus plegarias se conservarán sin categoría.','Administrar categorías','Elegí una categoría o dejá la plegaria sin clasificar.','Ingresá un nombre válido.'],
 en:['Category','All categories','Uncategorized','Personal','Family','Friends','Acquaintances','Create category','Rename','Delete category','Category name (up to 80 characters)','A category with this name already exists.','Delete this category? Its prayers will be kept uncategorized.','Manage categories','Choose a category or leave the prayer uncategorized.','Enter a valid name.'],
 pt:['Categoria','Todas as categorias','Sem categoria','Pessoais','Familiares','Amigos','Conhecidos','Criar categoria','Renomear','Excluir categoria','Nome da categoria (até 80 caracteres)','Já existe uma categoria com esse nome.','Excluir esta categoria? Suas orações serão mantidas sem categoria.','Gerenciar categorias','Escolha uma categoria ou deixe a oração sem categoria.','Digite um nome válido.'],
 fr:['Catégorie','Toutes les catégories','Sans catégorie','Personnelles','Famille','Amis','Connaissances','Créer une catégorie','Renommer','Supprimer la catégorie','Nom de la catégorie (80 caractères maximum)','Une catégorie porte déjà ce nom.','Supprimer cette catégorie ? Ses prières seront conservées sans catégorie.','Gérer les catégories','Choisissez une catégorie ou laissez la prière sans catégorie.','Saisissez un nom valide.'],
 it:['Categoria','Tutte le categorie','Senza categoria','Personali','Familiari','Amici','Conoscenti','Crea categoria','Rinomina','Elimina categoria','Nome della categoria (massimo 80 caratteri)','Esiste già una categoria con questo nome.','Eliminare questa categoria? Le preghiere saranno conservate senza categoria.','Gestisci categorie','Scegli una categoria o lascia la preghiera senza categoria.','Inserisci un nome valido.'],
 de:['Kategorie','Alle Kategorien','Ohne Kategorie','Persönlich','Familie','Freunde','Bekannte','Kategorie erstellen','Umbenennen','Kategorie löschen','Kategoriename (maximal 80 Zeichen)','Eine Kategorie mit diesem Namen existiert bereits.','Diese Kategorie löschen? Ihre Gebete bleiben ohne Kategorie erhalten.','Kategorien verwalten','Wähle eine Kategorie oder lasse das Gebet ohne Kategorie.','Gib einen gültigen Namen ein.']};
const catKeys16=['catLabel16','catAll16','catNone16','catpersonal16','catfamily16','catfriends16','catcontacts16','catCreate16','catRename16','catDelete16','catPrompt16','catDuplicate16','catConfirm16','catManageLabel16','catHelp16','catInvalid16'];
for(const [l,words] of Object.entries(catWords16))catKeys16.forEach((k,i)=>dict[l][k]=words[i]);
function catName16(c){return c.name||t('cat'+c.id.slice(7)+'16');}
function catOption16(select,id,label){const o=document.createElement('option');o.value=id;o.textContent=label;select.append(o);}
function catSelect16(select,filtering,value){select.replaceChildren();if(pastorArea!=='church'){if(filtering)catOption16(select,'',t('catAll16'));catOption16(select,filtering?'@none':'',t('catNone16'));}for(const c of categories16.filter(c=>isChurch(c)===(pastorArea==='church')))catOption16(select,c.id,catName16(c));select.value=value;if(select.selectedIndex<0)select.selectedIndex=0;}
function catListControls16(){catSelect16($('catFilter16'),true,categoryFilter16);categoryFilter16=$('catFilter16').value;const manage=$('catManage16');manage.replaceChildren();for(const c of categories16.filter(c=>isChurch(c)===(pastorArea==='church'))){const row=document.createElement('div');row.className='card';const name=document.createElement('strong');name.textContent=catName16(c);name.style.overflowWrap='anywhere';const actions=document.createElement('div');actions.className='row';actions.style.marginTop='8px';const rename=rButton('catRename16',()=>catChange16('rename',c.id));const del=rButton('catDelete16',()=>catChange16('delete',c.id));del.classList.add('danger');rename.classList.add('small');del.classList.add('small');actions.append(rename,del);row.append(name,actions);manage.append(row);}}
async function catChange16(mode,id){if(!pilotSession||pilotBusy||pilotQuick)return;const found=categories16.find(c=>c.id===id);if(mode!=='create'&&!found)return;let next=structuredClone(categories16),prayers=structuredClone(entries);let newId='';if(mode==='delete'){if(!confirm(t('catConfirm16')))return;next=next.filter(c=>c.id!==id);for(const e of prayers)if(e.categoryId===id)e.categoryId='';}else{const input=prompt(t('catPrompt16'),found?catName16(found):'');if(input===null)return;const name=input.trim();if(!name||name.length>80){alert(t('catInvalid16'));return;}if(next.some(c=>c.id!==id&&isChurch(c)===(pastorArea==='church')&&catName16(c).toLocaleLowerCase(lang)===name.toLocaleLowerCase(lang))){alert(t('catDuplicate16'));return;}if(mode==='create'){if(pastorArea==='church'&&churchCount(next)>=20){alert(t('pastorLimit'));return;}newId=(pastorArea==='church'?'church-':'')+crypto.randomUUID();next.push({id:newId,name});}else next.find(c=>c.id===id).name=name;}
 try{await pilotCommit(prayers,gratitudes,next);if(page==='editor'){catSelect16($('catEditor16'),false,newId||$('catEditor16').value);}else if(page!=='pastorDashboard'){if(categoryFilter16===id&&mode==='delete')categoryFilter16='';renderList();}}catch{alert(t('storageError'));}}
$('catFilter16').onchange=e=>{categoryFilter16=e.target.value;renderList();};
$('catCreate16').onclick=()=>catChange16('create');$('catEditorCreate16').onclick=()=>catChange16('create');
const catTranslate16=translate;translate=function(){catTranslate16();if(page==='editor')catSelect16($('catEditor16'),false,$('catEditor16').value);};
// V17.1: native button with explicit accessible panel state.
function catManageOpen171(open){
 $('catManageToggle171').setAttribute('aria-expanded',String(Boolean(open)));
 $('catManagePanel171').hidden=!open;
}
$('catManageToggle171').onclick=()=>{catManageOpen171($('catManageToggle171').getAttribute('aria-expanded')!=='true');};
const catScrub16=pilotScrub;pilotScrub=function(){catScrub16();catManageOpen171(false);};
translate();

// V16.2: explicit destructive reset from a locked beta, never unlocks or reads records.
const lockedResetWords162={"es": ["Solo si no podés recuperar el acceso: esta opción borra todos los registros de esta instalación sin desbloquearlos. No se pueden recuperar sin una copia de seguridad válida.", "Para confirmar el borrado definitivo, escribí BORRAR.", "BORRAR", "No se realizó el borrado."], "en": ["Only if you cannot recover access: this deletes all records in this installation without unlocking them. They cannot be recovered without a valid backup.", "To confirm permanent deletion, type DELETE.", "DELETE", "Nothing was deleted."], "pt": ["Somente se não puder recuperar o acesso: esta opção apaga todos os registros desta instalação sem desbloqueá-los. Não será possível recuperá-los sem uma cópia de segurança válida.", "Para confirmar a exclusão definitiva, digite APAGAR.", "APAGAR", "Nada foi apagado."], "fr": ["Uniquement si vous ne pouvez pas récupérer l’accès : cette option supprime toutes les données de cette installation sans les déverrouiller. Sans sauvegarde valide, elles seront irrécupérables.", "Pour confirmer la suppression définitive, saisissez EFFACER.", "EFFACER", "Aucune donnée n’a été supprimée."], "it": ["Solo se non puoi recuperare l’accesso: questa opzione cancella tutti i dati di questa installazione senza sbloccarli. Non saranno recuperabili senza una copia di sicurezza valida.", "Per confermare la cancellazione definitiva, digita CANCELLA.", "CANCELLA", "Nessun dato è stato cancellato."], "de": ["Nur wenn du den Zugang nicht wiederherstellen kannst: Diese Option löscht alle Einträge dieser Installation, ohne sie zu entsperren. Ohne gültige Sicherung sind sie nicht wiederherstellbar.", "Gib zur Bestätigung der endgültigen Löschung LÖSCHEN ein.", "LÖSCHEN", "Es wurde nichts gelöscht."]};
for(const [l,w] of Object.entries(lockedResetWords162))['lockedHint162','lockedPrompt162','lockedToken162','lockedCanceled162'].forEach((k,i)=>dict[l][k]=w[i]);
async function lockedReset162(){
 if(releaseOrigin||pilotBusy||$('pilotGate').hidden||($('pilotLocked').hidden&&$('pilotPinGate').hidden))return;
 await pilotRun(async()=>{
  const revision=await MPVaultStore.resetRevision();if(!revision)throw Error('Missing record');
  if(!confirm(t('lockedHint162')+'\n\n'+t('v15Confirm1')))return;
  const answer=prompt(t('lockedPrompt162'));if(answer===null)return;
  if(answer.trim()!==t('lockedToken162')){alert(t('lockedCanceled162'));return;}
  await MPVaultStore.discardLocked(revision);
  if(pilotSession){pilotSession.close();pilotSession=null;}
  for(const k of ['mp-font-size','backup-created-v10','free-pin-until',retryKey13]){pilotMap.delete(k);try{localStorage.removeItem(preferenceKey(k));}catch{}}
  location.reload();
 },t('v15Error'));
}
for(const id of ['lockedReset162','pinReset162']){$(id).onclick=lockedReset162;$(id).hidden=releaseOrigin;}
translate();

// V16.3: welcome on every fresh launch, before opening any record.
async function welcomeBoot163(){
 $('welcomeStart').disabled=true;
 pilotView('welcome');
 try{
  if(!crypto.subtle||!indexedDB)throw Error('Unavailable');
  const mode=await MPVaultStore.mode();
  returning15=mode!=='new';welcomeLabels15();pilotStatus('');
  $('welcomeStart').disabled=false;
 }catch{pilotStatus(t('sec270_78'));}
}
// V17: optional local JPEG attachments; no network or original metadata.
const photoWords17={
 es:['Fotografías (opcional)','Añadir fotografía','Quitar fotografía','Ampliar fotografía','Reducir fotografía','Hasta 3 fotos por plegaria. Se comprimen automáticamente a un máximo de 100 KB cada una.','Preparando fotografía…','No se pudo abrir o comprimir la fotografía. Probá otra imagen.','Máximo 3 fotografías por plegaria.','El espacio para guardar y respaldar las fotos es limitado. Quitá alguna fotografía.','Fotografía adjunta'],
 en:['Photos (optional)','Add photo','Remove photo','Enlarge photo','Reduce photo','Up to 3 photos per prayer. Automatically compressed to at most 100 KB each.','Preparing photo…','Could not open or compress the photo. Try another image.','Maximum 3 photos per prayer.','Space for saving and backing up photos is limited. Remove a photo.','Attached photo'],
 pt:['Fotos (opcional)','Adicionar foto','Remover foto','Ampliar foto','Reduzir foto','Até 3 fotos por oração. Compressão automática a no máximo 100 KB por foto.','Preparando foto…','Não foi possível abrir ou comprimir a foto. Tente outra imagem.','Máximo de 3 fotos por oração.','O espaço para guardar e fazer backup das fotos é limitado. Remova uma foto.','Foto anexada'],
 fr:['Photos (facultatif)','Ajouter une photo','Retirer la photo','Agrandir la photo','Réduire la photo','Jusqu’à 3 photos par prière. Compression automatique à 100 Ko maximum par photo.','Préparation de la photo…','Impossible d’ouvrir ou de compresser la photo. Essayez une autre image.','Maximum 3 photos par prière.','L’espace de stockage et de sauvegarde des photos est limité. Retirez une photo.','Photo jointe'],
 it:['Foto (facoltativo)','Aggiungi foto','Rimuovi foto','Ingrandisci foto','Riduci foto','Fino a 3 foto per preghiera. Compressione automatica a massimo 100 KB per foto.','Preparazione foto…','Impossibile aprire o comprimere la foto. Prova un’altra immagine.','Massimo 3 foto per preghiera.','Lo spazio per salvare le foto e il backup è limitato. Rimuovi una foto.','Foto allegata'],
 de:['Fotos (optional)','Foto hinzufügen','Foto entfernen','Foto vergrößern','Foto verkleinern','Bis zu 3 Fotos pro Gebet. Automatische Komprimierung auf höchstens 100 KB pro Foto.','Foto wird vorbereitet…','Foto konnte nicht geöffnet oder komprimiert werden. Versuche ein anderes Bild.','Höchstens 3 Fotos pro Gebet.','Der Speicherplatz für Fotos und Sicherungen ist begrenzt. Entferne ein Foto.','Angehängtes Foto']};
const photoKeys17=['photoTitle17','photoAdd17','photoRemove17','photoZoom17','photoShrink17','photoHint17','photoBusy17','photoError17','photoMax17','photoSpace17','photoAlt17'];
for(const [l,w] of Object.entries(photoWords17))photoKeys17.forEach((k,i)=>dict[l][k]=w[i]);
function photos17(value){
 if(value===undefined)return [];
 if(!Array.isArray(value)||value.length>3)throw Error('Invalid photos');
 return value.map(v=>{if(typeof v!=='string'||!/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(v))throw Error('Invalid photo');const b=v.slice(23);if(b.length>133336||b.length%4!==0)throw Error('Photo too large');const size=b.length/4*3-(b.endsWith('==')?2:b.endsWith('=')?1:0);if(size>100000||!b.startsWith('/9j/'))throw Error('Invalid JPEG');return v;});
}
let photoDraft17=[],photoOriginal17='[]',photoEpoch17=0,photoPending17=false;
function photoImage17(src){const img=document.createElement('img');img.src=src;img.alt=t('photoAlt17');img.loading='lazy';return img;}
function photoDisplay17(target,photos){for(const src of photos17(photos)){const b=document.createElement('button');b.type='button';b.className='btn photoView17';b.setAttribute('aria-label',t('photoZoom17'));b.setAttribute('aria-expanded','false');b.append(photoImage17(src));b.onclick=()=>{const open=b.classList.toggle('expanded17');b.setAttribute('aria-expanded',String(open));b.setAttribute('aria-label',t(open?'photoShrink17':'photoZoom17'));};target.append(b);}}
function photoRender17(){const root=$('photoDraft17');root.replaceChildren();for(const [i,src] of photoDraft17.entries()){const wrap=document.createElement('div');wrap.className='photoEdit17';photoDisplay17(wrap,[src]);const b=rButton('photoRemove17',()=>{if(photoPending17||!pilotSession||pilotQuick)return;photoDraft17.splice(i,1);photoRender17();});b.classList.add('danger');wrap.append(b);root.append(wrap);} $('photoAdd17').disabled=photoPending17||photoDraft17.length>=3;$('save').disabled=photoPending17||audioBusy18||!!record18;$('photoStatus17').textContent=photoPending17?t('photoBusy17'):'';}
function photoClear17(){photoEpoch17++;photoDraft17=[];photoOriginal17='[]';photoPending17=false;$('photoInput17').value='';$('photoDetail17').replaceChildren();photoRender17();}
async function compressPhoto17(file){
 if(!file||file.size>30*1024*1024||!file.type.startsWith('image/'))throw Error('Invalid image');
 const url=URL.createObjectURL(file);const im=new Image();
 try{await new Promise((resolve,reject)=>{im.onload=resolve;im.onerror=reject;im.src=url;});if(!im.naturalWidth||!im.naturalHeight||im.naturalWidth*im.naturalHeight>80000000)throw Error('Invalid dimensions');
 const c=document.createElement('canvas');let scale=Math.min(1,800/Math.max(im.naturalWidth,im.naturalHeight));
 for(let i=0;i<8;i++){c.width=Math.max(1,Math.round(im.naturalWidth*scale));c.height=Math.max(1,Math.round(im.naturalHeight*scale));const ctx=c.getContext('2d');ctx.fillStyle='#fff';ctx.fillRect(0,0,c.width,c.height);ctx.drawImage(im,0,0,c.width,c.height);for(const q of [.82,.68,.54,.4]){const out=c.toDataURL('image/jpeg',q);try{return photos17([out])[0];}catch{}}scale*=.75;}throw Error('Compression');
 }finally{URL.revokeObjectURL(url);}
}
$('photoAdd17').onclick=()=>{if(pilotSession&&!pilotQuick&&!photoPending17&&photoDraft17.length<3)$('photoInput17').click();};
$('photoInput17').onchange=async()=>{const f=$('photoInput17').files[0];$('photoInput17').value='';if(!f||!pilotSession||pilotQuick||page!=='editor'||photoPending17)return;if(photoDraft17.length>=3){alert(t('photoMax17'));return;}const token=photoEpoch17;photoPending17=true;photoRender17();try{const photo=await compressPhoto17(f);if(token===photoEpoch17&&pilotSession&&!pilotQuick&&page==='editor')photoDraft17.push(photo);}catch{if(token===photoEpoch17&&page==='editor')alert(t('photoError17'));}finally{if(token===photoEpoch17){photoPending17=false;photoRender17();}}};
const photoScrub17=pilotScrub;pilotScrub=function(){photoClear17();photoScrub17();};
const photoShow17=show;show=function(next){if(page==='editor'&&next!=='editor')photoClear17();photoShow17(next);};
const photoTranslate17=translate;translate=function(){photoTranslate17();photoRender17();};

// V18: optional title and local audio, with editable text. No remote transcription.
const words18={
es:['Título (opcional)','Nombre o motivo','Pedido de oración','Audio (opcional)','Añadir audio','Grabar audio','Detener grabación','Un audio por plegaria, hasta 2 MB y 5 minutos.','Escuchá el audio y escribí o dictá un resumen en el pedido de oración. No se transcribe automáticamente.','Quitar audio','Grabando…','Preparando audio…','No se pudo abrir o grabar el audio. Comprobá el formato, tamaño, duración o permiso de micrófono.','Escribí un pedido o añadí un audio.','Se alcanzó el límite de almacenamiento para respaldos. Quitá algún archivo adjunto o guardá una copia antes de liberar espacio.','Al compartir se envía solo el texto, no las fotos ni el audio.','Plegaria sin título'],
en:['Title (optional)','Name or reason','Prayer request','Audio (optional)','Add audio','Record audio','Stop recording','One audio per prayer, up to 2 MB and 5 minutes.','Listen to the audio and type or dictate a summary in the prayer request. No automatic transcription.','Remove audio','Recording…','Preparing audio…','Unable to open or record audio. Check format, size, duration or microphone permission.','Enter a request or add audio.','The backup storage limit has been reached. Remove an attachment or back up before freeing space.','Sharing sends text only, not photos or audio.','Untitled prayer'],
pt:['Título (opcional)','Nome ou motivo','Pedido de oração','Áudio (opcional)','Adicionar áudio','Gravar áudio','Parar gravação','Um áudio por oração, até 2 MB e 5 minutos.','Ouça o áudio e escreva ou dite um resumo no pedido de oração. Sem transcrição automática.','Remover áudio','Gravando…','Preparando áudio…','Não foi possível abrir ou gravar o áudio. Verifique o formato, tamanho, duração ou permissão do microfone.','Escreva um pedido ou adicione áudio.','Limite de armazenamento para backup atingido. Remova um anexo ou faça um backup antes de liberar espaço.','O compartilhamento envia apenas texto, sem fotos ou áudio.','Oração sem título'],
fr:['Titre (facultatif)','Nom ou motif','Demande de prière','Audio (facultatif)','Ajouter un audio','Enregistrer un audio','Arrêter l’enregistrement','Un audio par prière, jusqu’à 2 Mo et 5 minutes.','Écoutez l’audio puis écrivez ou dictez un résumé dans la demande. Pas de transcription automatique.','Retirer l’audio','Enregistrement…','Préparation de l’audio…','Impossible d’ouvrir ou d’enregistrer l’audio. Vérifiez le format, la taille, la durée ou l’autorisation du microphone.','Saisissez une demande ou ajoutez un audio.','Limite de stockage des sauvegardes atteinte. Retirez une pièce jointe ou sauvegardez avant de libérer de l’espace.','Le partage envoie uniquement le texte, sans photos ni audio.','Prière sans titre'],
it:['Titolo (facoltativo)','Nome o motivo','Richiesta di preghiera','Audio (facoltativo)','Aggiungi audio','Registra audio','Interrompi registrazione','Un audio per preghiera, fino a 2 MB e 5 minuti.','Ascolta l’audio e scrivi o detta un riassunto nella richiesta. Nessuna trascrizione automatica.','Rimuovi audio','Registrazione…','Preparazione audio…','Impossibile aprire o registrare l’audio. Verifica formato, dimensione, durata o autorizzazione del microfono.','Scrivi una richiesta o aggiungi un audio.','Limite di spazio per i backup raggiunto. Rimuovi un allegato o esegui un backup prima di liberare spazio.','La condivisione invia solo il testo, non foto o audio.','Preghiera senza titolo'],
de:['Titel (optional)','Name oder Anliegen','Gebetsanliegen','Audio (optional)','Audio hinzufügen','Audio aufnehmen','Aufnahme beenden','Eine Audiodatei pro Gebet, bis 2 MB und 5 Minuten.','Höre die Aufnahme an und schreibe oder diktiere eine Zusammenfassung im Gebetsanliegen. Keine automatische Transkription.','Audio entfernen','Aufnahme läuft…','Audio wird vorbereitet…','Audio konnte nicht geöffnet oder aufgenommen werden. Prüfe Format, Größe, Dauer oder Mikrofonberechtigung.','Gib ein Anliegen ein oder füge Audio hinzu.','Speicherlimit für Sicherungen erreicht. Entferne einen Anhang oder erstelle vor dem Freigeben von Speicher eine Sicherung.','Beim Teilen wird nur Text gesendet, keine Fotos oder Audiodateien.','Gebet ohne Titel']};
const keys18=['title18','titleHint18','request18','audioTitle18','audioAdd18','audioRecord18','audioStop18','audioLimit18','audioSummary18','audioRemove18','audioRecording18','audioPreparing18','audioError18','requestRequired18','mediaSpace18','shareTextOnly18','untitled18'];
for(const [l,w] of Object.entries(words18))keys18.forEach((k,i)=>dict[l][k]=w[i]);

// V18.1: localized audio actions and explicit import instructions.
const words181={"es": ["Importar audio de WhatsApp o archivo", "En WhatsApp Web, abrí el menú del mensaje de voz y elegí Descargar, si aparece. En el teléfono, usá Compartir y guardalo en Archivos si está disponible. Después tocá este botón y elegí el archivo descargado.", "Audio preparado. Tocá Guardar para conservarlo en la plegaria.", "Audio guardado", "Escuchar audio", "Pausar audio", "No se pudo reproducir el audio en este dispositivo.", "Iniciar grabación", "Detener grabación"], "en": ["Import WhatsApp audio or file", "In WhatsApp Web, open the voice message menu and choose Download if available. On your phone, use Share and save to Files if available. Then tap this button and choose the saved file.", "Audio ready. Tap Save to keep it with the prayer.", "Saved audio", "Listen to audio", "Pause audio", "Could not play the audio on this device.", "Start recording", "Stop recording"], "pt": ["Importar áudio do WhatsApp ou arquivo", "No WhatsApp Web, abra o menu da mensagem de voz e escolha Baixar, se disponível. No celular, use Compartilhar e salve em Arquivos, se disponível. Depois toque neste botão e selecione o arquivo salvo.", "Áudio pronto. Toque em Salvar para guardá-lo na oração.", "Áudio salvo", "Ouvir áudio", "Pausar áudio", "Não foi possível reproduzir o áudio neste dispositivo.", "Iniciar gravação", "Parar gravação"], "fr": ["Importer un audio WhatsApp ou un fichier", "Dans WhatsApp Web, ouvrez le menu du message vocal et choisissez Télécharger, si disponible. Sur le téléphone, utilisez Partager et enregistrez dans Fichiers si possible. Touchez ensuite ce bouton et choisissez le fichier enregistré.", "Audio prêt. Touchez Enregistrer pour le conserver avec la prière.", "Audio enregistré", "Écouter l’audio", "Mettre en pause", "Impossible de lire l’audio sur cet appareil.", "Démarrer l’enregistrement", "Arrêter l’enregistrement"], "it": ["Importa audio da WhatsApp o file", "In WhatsApp Web, apri il menu del messaggio vocale e scegli Scarica, se disponibile. Sul telefono, usa Condividi e salva in File se possibile. Poi tocca questo pulsante e scegli il file salvato.", "Audio pronto. Tocca Salva per conservarlo nella preghiera.", "Audio salvato", "Ascolta audio", "Metti in pausa", "Impossibile riprodurre l’audio su questo dispositivo.", "Avvia registrazione", "Interrompi registrazione"], "de": ["WhatsApp-Audio oder Datei importieren", "Öffne in WhatsApp Web das Menü der Sprachnachricht und wähle Herunterladen, falls verfügbar. Nutze am Handy Teilen und speichere die Datei, falls möglich. Tippe danach hier und wähle die gespeicherte Datei.", "Audio bereit. Tippe auf Speichern, um es beim Gebet zu behalten.", "Audio gespeichert", "Audio anhören", "Audio pausieren", "Audio kann auf diesem Gerät nicht abgespielt werden.", "Aufnahme starten", "Aufnahme beenden"]};
const keys181=["audioAdd18", "audioImportHelp181", "audioReady181", "audioSaved181", "audioListen181", "audioPause181", "audioPlayError181", "audioRecord18", "audioStop18"];
for(const [l,w] of Object.entries(words181))keys181.forEach((k,i)=>dict[l][k]=w[i]);
function title18(v){if(v===undefined)return '';if(typeof v!=='string'||v.length>120)throw Error('Invalid title');return v;}
function titleLabel18(e){return title18(e.title).trim()||t('untitled18');}
const audioTypes18=new Set(['audio/webm','audio/ogg','audio/mp4','audio/mpeg','audio/wav','audio/x-wav','audio/aac','audio/x-m4a','audio/opus']);
function audio18(v){if(v===undefined||v===null)return null;if(typeof v!=='object'||typeof v.data!=='string'||!audioTypes18.has(v.type)||!Number.isFinite(v.duration)||v.duration<=0||v.duration>300.5)throw Error('Invalid audio');const p='data:'+v.type+';base64,';if(!v.data.startsWith(p))throw Error('Invalid type');const b=v.data.slice(p.length);if(!b||b.length>2666668||b.length%4||!/^[A-Za-z0-9+/]+={0,2}$/.test(b)||b.length/4*3-(b.endsWith('==')?2:b.endsWith('=')?1:0)>2000000)throw Error('Audio too large');return {type:v.type,data:v.data,duration:v.duration};}
let audioDraft18=null,audioOriginal18=null,titleOriginal18='',audioBusy18=false,record18=null,audioEpoch18=0;
function audioDisplay18(target,v){const a=audio18(v);if(!a)return;const panel=document.createElement('div');panel.className='audioPlayer181';const label=document.createElement('strong');label.textContent=t(target.id==='audioDraft18'?'audioReady181':'audioSaved181');const el=document.createElement('audio');el.controls=true;el.preload='none';el.src=a.data;el.setAttribute('aria-label',t('audioListen181'));const button=rButton('audioListen181',()=>{if(el.paused){for(const other of document.querySelectorAll('audio'))if(other!==el)other.pause();el.play().catch(()=>alert(t('audioPlayError181')));}else el.pause();});el.onplay=()=>button.textContent='❚❚ '+t('audioPause181');el.onpause=el.onended=()=>button.textContent='▶ '+t('audioListen181');button.textContent='▶ '+t('audioListen181');panel.append(label,button,el);target.append(panel);}
function audioControls18(){const b=$('audioRecord18');b.textContent=(record18?'■ ':'● ')+t(record18?'audioStop18':'audioRecord18');b.disabled=(audioBusy18&&!record18)||!!audioDraft18;$('audioAdd18').disabled=audioBusy18||!!record18||!!audioDraft18;$('save').disabled=photoPending17||audioBusy18||!!record18;$('audioStatus18').textContent=record18?t('audioRecording18'):audioBusy18?t('audioPreparing18'):audioDraft18?t('audioReady181'):'';}
function audioRender18(){const target=$('audioDraft18');for(const a of target.querySelectorAll('audio'))a.pause();target.replaceChildren();if(audioDraft18){audioDisplay18(target,audioDraft18);const b=rButton('audioRemove18',()=>{if(audioBusy18||record18)return;audioDraft18=null;audioRender18();});b.classList.add('danger');target.append(b);}audioControls18();}
function stopRecord18(){if(!record18)return;const r=record18;if(r.rec.state!=='inactive')r.rec.stop();}
function clearAudio18(){for(const a of document.querySelectorAll('audio'))a.pause();audioEpoch18++;if(record18){const r=record18;record18=null;clearTimeout(r.timer);if(r.rec.state!=='inactive')r.rec.stop();r.stream.getTracks().forEach(x=>x.stop());}audioBusy18=false;audioDraft18=null;audioOriginal18=null;titleOriginal18='';$('prayerTitle18').value='';$('audioInput18').value='';$('audioDetail18').replaceChildren();$('detailTitle18').textContent='';audioRender18();}
function loadDraft18(e){clearAudio18();titleOriginal18=title18(e?.title);$('prayerTitle18').value=titleOriginal18;audioDraft18=audio18(e?.audio);audioOriginal18=audioDraft18;audioRender18();}
function draftChanged18(){return $('prayerTitle18').value!==titleOriginal18||audioDraft18!==audioOriginal18||audioBusy18||!!record18;}
function detectType18(blob,name=''){let type=blob.type.split(';')[0].toLowerCase();if(type==='audio/opus'||type==='application/ogg'||type==='audio/x-ogg')type='audio/ogg';if(type==='audio/x-mp3'||type==='audio/mp3')type='audio/mpeg';if(type==='audio/m4a'||type==='audio/x-m4a'||type==='video/mp4')type='audio/mp4';if(!audioTypes18.has(type)){const ext=name.toLowerCase().split('.').pop();type=({opus:'audio/ogg',ogg:'audio/ogg',m4a:'audio/mp4',mp4:'audio/mp4',mp3:'audio/mpeg',wav:'audio/wav',aac:'audio/aac',webm:'audio/webm'})[ext];}if(!audioTypes18.has(type))throw Error('Unsupported type');return type;}
async function makeAudio18(blob,name='',durationHint){if(!blob.size||blob.size>2000000)throw Error('Size');const type=detectType18(blob,name),file=new Blob([blob],{type});let duration=durationHint;const url=URL.createObjectURL(file);const player=document.createElement('audio');try{const measured=await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('Audio timeout')),8000);player.onloadedmetadata=()=>{clearTimeout(timer);resolve(player.duration);};player.onerror=()=>{clearTimeout(timer);reject(Error('Audio decode'));};player.preload='metadata';player.src=url;});if(Number.isFinite(measured))duration=measured;else if(!Number.isFinite(duration)){duration=await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('Duration')),5000);player.ontimeupdate=()=>{if(Number.isFinite(player.duration)){clearTimeout(timer);resolve(player.duration);}};try{player.currentTime=1e9;}catch{clearTimeout(timer);reject(Error('Duration'));}});}}finally{player.removeAttribute('src');player.load();URL.revokeObjectURL(url);}const data=await new Promise((resolve,reject)=>{const reader=new FileReader();reader.onload=()=>resolve(reader.result);reader.onerror=reject;reader.readAsDataURL(file);});return audio18({type,data,duration});}
function editorActive18(token){return token===audioEpoch18&&!!pilotSession&&!pilotQuick&&page==='editor';}
$('audioAdd18').onclick=()=>{if(pilotSession&&!pilotQuick&&!audioBusy18&&!record18&&!audioDraft18)$('audioInput18').click();};
$('audioInput18').onchange=async()=>{const f=$('audioInput18').files[0];$('audioInput18').value='';if(!f||!pilotSession||pilotQuick||audioBusy18||record18||audioDraft18)return;const token=audioEpoch18;audioBusy18=true;audioControls18();try{const a=await makeAudio18(f,f.name);if(editorActive18(token))audioDraft18=a;}catch{if(editorActive18(token))alert(t('audioError18'));}finally{if(editorActive18(token)){audioBusy18=false;audioRender18();}}};
$('audioRecord18').onclick=async()=>{if(record18){stopRecord18();return;}if(!pilotSession||pilotQuick||audioBusy18||audioDraft18){return;}const token=audioEpoch18;audioBusy18=true;audioControls18();let stream;try{if(!navigator.mediaDevices?.getUserMedia||!window.MediaRecorder)throw Error('Unsupported');stream=await navigator.mediaDevices.getUserMedia({audio:true});if(!editorActive18(token)){stream.getTracks().forEach(x=>x.stop());return;}const mime=['audio/webm;codecs=opus','audio/mp4','audio/ogg;codecs=opus'].find(x=>MediaRecorder.isTypeSupported(x));const rec=new MediaRecorder(stream,{...(mime?{mimeType:mime}:{}),audioBitsPerSecond:32000});const r={rec,stream,chunks:[],bytes:0,start:performance.now(),timer:null};record18=r;rec.ondataavailable=e=>{if(e.data.size){r.chunks.push(e.data);r.bytes+=e.data.size;if(r.bytes>1900000&&rec.state!=='inactive')rec.stop();}};rec.onstop=async()=>{clearTimeout(r.timer);stream.getTracks().forEach(x=>x.stop());if(!editorActive18(token))return;record18=null;audioControls18();try{const a=await makeAudio18(new Blob(r.chunks,{type:rec.mimeType}),'',Math.min(300,(performance.now()-r.start)/1000));if(editorActive18(token))audioDraft18=a;}catch{if(editorActive18(token))alert(t('audioError18'));}finally{if(editorActive18(token)){audioBusy18=false;audioRender18();}}};rec.onerror=()=>{if(rec.state!=='inactive')rec.stop();};rec.start(500);r.timer=setTimeout(stopRecord18,299000);audioControls18();}catch{stream?.getTracks().forEach(x=>x.stop());if(editorActive18(token)){record18=null;audioBusy18=false;audioRender18();alert(t('audioError18'));}}};
const scrub18=pilotScrub;pilotScrub=function(){clearAudio18();scrub18();};
const show18=show;show=function(next){if(page==='editor'&&next!=='editor')clearAudio18();if(next!=='detail'){for(const a of $('audioDetail18').querySelectorAll('audio'))a.pause();$('audioDetail18').replaceChildren();}if(next!=='listing')for(const a of $('items').querySelectorAll('audio')){a.pause();}show18(next);};
const translate18=translate;translate=function(){translate18();if(page==='editor')audioRender18();};
translate();welcomeBoot163();

// V18.2: direct audio actions on home, list and existing prayer.
function openAudio182(id,kind){
 if(!pilotSession||pilotBusy||pilotQuick)return;
 if(id!==null&&!entries.some(e=>e.id===id))return;
 startEditor(id);
 const control=$(kind==='record'?'audioRecord18':'audioAdd18');
 control.focus({preventScroll:true});
 control.scrollIntoView({block:'center'});
 if(!control.disabled)control.click();
}
for(const prefix of ['home','list','detail']){
 $(prefix+'Record182').onclick=()=>openAudio182(prefix==='detail'?selected:null,'record');
 $(prefix+'Import182').onclick=()=>openAudio182(prefix==='detail'?selected:null,'import');
}
const renderDetail182=renderDetail;renderDetail=function(){renderDetail182();const e=entries.find(x=>x.id===selected);$('detailAudio182').hidden=!e||!!e.audio;};
// Keep the new audio controls visible when opening the editor normally.
const startEditor182=startEditor;startEditor=function(id=null){startEditor182(id);$('prayerTitle18').focus({preventScroll:true});window.scrollTo(0,0);};

// V19 experimental: transcribe only via explicitly on-device recognition.
// No remote fallback, no audio upload, no change to stored schema.
const transWords19={
es:['Transcripción local (experimental)','Idioma del audio','Solo en navegadores compatibles. Puede requerir descargar un paquete de idioma. El audio se procesa en el dispositivo; no se usa reconocimiento en la nube.','Transcribir audio','Cancelar transcripción','Revisá y editá el texto obtenido','Añadir al pedido','Reemplazar pedido','Tu navegador o este idioma todavía no admite transcripción local. Podés escuchar el audio y escribir un resumen.','¿Descargar el paquete de idioma del navegador para transcribir localmente?','Preparando transcripción local…','Transcribiendo…','Transcripción terminada. Revisá el texto antes de guardarlo.','Resultado posiblemente incompleto. Revisá el audio y el texto.','No se pudo transcribir localmente. El audio original se conserva.','Transcripción cancelada.','¿Reemplazar el pedido escrito por este texto?','El pedido superaría los 20.000 caracteres. Acortá el texto.','Escuchá el audio y escribí un resumen, o probá la transcripción local.','No se reconoció texto. El audio se conserva.','Transcribir audio guardado'],
en:['Local transcription (experimental)','Audio language','Compatible browsers only. A language pack may need downloading. Audio is processed on the device; cloud recognition is not used.','Transcribe audio','Cancel transcription','Review and edit the recognized text','Add to request','Replace request','This browser or language does not support local transcription yet. Listen and write a summary.','Download the browser language pack for local transcription?','Preparing local transcription…','Transcribing…','Transcription complete. Review the text before saving.','Possibly incomplete result. Review the audio and text.','Local transcription failed. The original audio is kept.','Transcription canceled.','Replace the written request with this text?','The request would exceed 20,000 characters. Shorten the text.','Listen and write a summary, or try local transcription.','No text recognized. The audio is kept.','Transcribe saved audio'],
pt:['Transcrição local (experimental)','Idioma do áudio','Somente em navegadores compatíveis. Pode ser necessário baixar um pacote de idioma. O áudio é processado no dispositivo, sem reconhecimento na nuvem.','Transcrever áudio','Cancelar transcrição','Revise e edite o texto obtido','Adicionar ao pedido','Substituir pedido','Este navegador ou idioma ainda não oferece transcrição local. Ouça o áudio e escreva um resumo.','Baixar o pacote de idioma do navegador para transcrição local?','Preparando transcrição local…','Transcrevendo…','Transcrição concluída. Revise o texto antes de salvar.','Resultado possivelmente incompleto. Revise o áudio e o texto.','Não foi possível transcrever localmente. O áudio original foi mantido.','Transcrição cancelada.','Substituir o pedido escrito por este texto?','O pedido ultrapassaria 20.000 caracteres. Encurte o texto.','Ouça o áudio e escreva um resumo, ou tente a transcrição local.','Nenhum texto reconhecido. O áudio foi mantido.','Transcrever áudio salvo'],
fr:['Transcription locale (expérimentale)','Langue de l’audio','Uniquement sur les navigateurs compatibles. Un module linguistique peut devoir être téléchargé. L’audio est traité sur l’appareil, sans reconnaissance dans le cloud.','Transcrire l’audio','Annuler la transcription','Relisez et modifiez le texte obtenu','Ajouter à la demande','Remplacer la demande','Ce navigateur ou cette langue ne permet pas encore la transcription locale. Écoutez et rédigez un résumé.','Télécharger le module linguistique du navigateur pour la transcription locale ?','Préparation de la transcription locale…','Transcription en cours…','Transcription terminée. Relisez le texte avant de l’enregistrer.','Résultat potentiellement incomplet. Vérifiez l’audio et le texte.','Échec de la transcription locale. L’audio original est conservé.','Transcription annulée.','Remplacer la demande écrite par ce texte ?','La demande dépasserait 20 000 caractères. Raccourcissez le texte.','Écoutez et rédigez un résumé, ou essayez la transcription locale.','Aucun texte reconnu. L’audio est conservé.','Transcrire l’audio enregistré'],
it:['Trascrizione locale (sperimentale)','Lingua dell’audio','Solo nei browser compatibili. Potrebbe essere necessario scaricare un pacchetto linguistico. L’audio viene elaborato sul dispositivo, senza riconoscimento nel cloud.','Trascrivi audio','Annulla trascrizione','Rivedi e modifica il testo ottenuto','Aggiungi alla richiesta','Sostituisci richiesta','Questo browser o questa lingua non supporta ancora la trascrizione locale. Ascolta e scrivi un riassunto.','Scaricare il pacchetto linguistico del browser per la trascrizione locale?','Preparazione della trascrizione locale…','Trascrizione in corso…','Trascrizione completata. Rivedi il testo prima di salvare.','Risultato potenzialmente incompleto. Controlla audio e testo.','Trascrizione locale non riuscita. L’audio originale viene conservato.','Trascrizione annullata.','Sostituire la richiesta scritta con questo testo?','La richiesta supererebbe 20.000 caratteri. Accorcia il testo.','Ascolta e scrivi un riassunto, oppure prova la trascrizione locale.','Nessun testo riconosciuto. L’audio viene conservato.','Trascrivi audio salvato'],
de:['Lokale Transkription (experimentell)','Audiosprache','Nur in kompatiblen Browsern. Ein Sprachpaket muss eventuell heruntergeladen werden. Audio wird auf dem Gerät verarbeitet, ohne Cloud-Spracherkennung.','Audio transkribieren','Transkription abbrechen','Erkannten Text prüfen und bearbeiten','Zum Anliegen hinzufügen','Anliegen ersetzen','Dieser Browser oder diese Sprache unterstützt lokale Transkription noch nicht. Höre das Audio an und schreibe eine Zusammenfassung.','Sprachpaket des Browsers für lokale Transkription herunterladen?','Lokale Transkription wird vorbereitet…','Transkription läuft…','Transkription fertig. Prüfe den Text vor dem Speichern.','Möglicherweise unvollständig. Prüfe Audio und Text.','Lokale Transkription fehlgeschlagen. Das Originalaudio bleibt erhalten.','Transkription abgebrochen.','Geschriebenes Anliegen durch diesen Text ersetzen?','Das Anliegen würde 20.000 Zeichen überschreiten. Kürze den Text.','Höre das Audio an und schreibe eine Zusammenfassung oder versuche die lokale Transkription.','Kein Text erkannt. Das Audio bleibt erhalten.','Gespeichertes Audio transkribieren']};
const transKeys19=['transTitle19','transLangLabel19','transPrivacy19','transStart19','transCancel19','transReview19','transApply19','transReplace19','transUnsupported19','transInstall19','transPrepare19','transWorking19','transDone19','transPartial19','transError19','transCanceled19','transConfirm19','transLength19','audioSummary18','transEmpty19','transSaved19'];
for(const [l,w] of Object.entries(transWords19))transKeys19.forEach((k,i)=>dict[l][k]=w[i]);
let transJob19=null,transStatusKey19='',transSource19=null;
const transLangs19={es:'es-ES',en:'en-US',pt:'pt-BR',fr:'fr-FR',it:'it-IT',de:'de-DE'};
function transStatus19(k){transStatusKey19=k;$('transStatus19').textContent=k?t(k):'';}
function transUI19(){const has=!!audioDraft18;$('transPanel19').hidden=!has;$('transStart19').disabled=!has||!!transJob19||audioBusy18||!!record18;$('transLang19').disabled=!!transJob19;$('transCancel19').hidden=!transJob19;}
function transDispose19(j,abort=true){if(!j)return;clearTimeout(j.timer);clearTimeout(j.stopTimer);if(abort&&j.rec){try{j.rec.abort();}catch{}}try{j.src?.stop();}catch{}j.stream?.getTracks().forEach(tr=>tr.stop());j.ctx?.close().catch(()=>{});}
function transCancel19(clear=false){const j=transJob19;transJob19=null;transDispose19(j);if(clear){$('transText19').value='';$('transResult19').hidden=true;transStatus19('');transSource19=null;}else transStatus19('transCanceled19');transUI19();}
function transActive19(j){return transJob19===j&&editorActive18(j.epoch)&&audioDraft18===j.audio;}
function transFinish19(j,k,showText=false){if(!transActive19(j))return;transJob19=null;transDispose19(j);const text=j.results.filter(Boolean).join(' ').trim().slice(0,20000);if(showText&&text){$('transText19').value=text;$('transResult19').hidden=false;transSource19=j.audio;}transStatus19(showText&&!text?'transEmpty19':k);transUI19();}
$('transStart19').onclick=async()=>{
 if(!pilotSession||pilotQuick||pilotBusy||page!=='editor'||!audioDraft18||transJob19||audioBusy18||record18)return;
 const S=window.SpeechRecognition||window.webkitSpeechRecognition;let rec;
 try{if(!S||typeof S.available!=='function'||typeof S.install!=='function')throw Error('Unavailable');rec=new S();if(!('processLocally' in rec))throw Error('Unavailable');rec.processLocally=true;if(rec.processLocally!==true)throw Error('Unavailable');}catch{transStatus19('transUnsupported19');return;}
 const AC=window.AudioContext||window.webkitAudioContext;if(!AC){transStatus19('transUnsupported19');return;}
 const j={epoch:audioEpoch18,audio:audioDraft18,rec,results:[],ctx:null,src:null,stream:null,ended:false,timer:null,stopTimer:null};transJob19=j;transStatus19('transPrepare19');transUI19();
 try{
  // Resume synchronously under the user gesture; connect only to a private media stream, never to speakers.
  j.ctx=new AC();await j.ctx.resume();if(!transActive19(j))return;
  const options={langs:[$('transLang19').value],processLocally:true};let available=await S.available(options);if(!transActive19(j))return;
  if(available==='unavailable'){transFinish19(j,'transUnsupported19');return;}
  if(available!=='available'){if(!confirm(t('transInstall19'))){transCancel19();return;}if(!await S.install(options)||!transActive19(j)){if(transActive19(j))transFinish19(j,'transError19');return;}available=await S.available(options);if(!transActive19(j))return;if(available!=='available'){transFinish19(j,'transError19');return;}}
  const base64=j.audio.data.split(',')[1];const bytes=Uint8Array.from(atob(base64),c=>c.charCodeAt(0));const buffer=await j.ctx.decodeAudioData(bytes.buffer);if(!transActive19(j))return;
  const dest=j.ctx.createMediaStreamDestination();j.stream=dest.stream;j.src=j.ctx.createBufferSource();j.src.buffer=buffer;j.src.connect(dest);const track=j.stream.getAudioTracks()[0];if(!track||track.readyState!=='live')throw Error('Track unavailable');
  rec.lang=options.langs[0];rec.continuous=true;rec.interimResults=false;
  rec.onresult=e=>{if(!transActive19(j))return;for(let i=e.resultIndex;i<e.results.length;i++){if(e.results[i].isFinal)j.results[i]=e.results[i][0].transcript;}};
  rec.onstart=()=>{if(!transActive19(j))return;transStatus19('transWorking19');try{j.src.start();}catch{transFinish19(j,'transError19');}};
  rec.onerror=()=>transFinish19(j,j.results.some(Boolean)?'transPartial19':'transError19',j.results.some(Boolean));
  rec.onend=()=>transFinish19(j,j.ended?'transDone19':'transPartial19',true);
  j.src.onended=()=>{if(!transActive19(j))return;j.ended=true;j.stopTimer=setTimeout(()=>{if(transActive19(j))try{rec.stop();}catch{transFinish19(j,'transPartial19',true);}},1000);};
  j.timer=setTimeout(()=>transFinish19(j,'transPartial19',true),Math.ceil(buffer.duration*1000)+20000);
  // Never call start() without the audio track or with processLocally=false.
  rec.start(track);
 }catch{if(transActive19(j))transFinish19(j,'transError19');}
};
$('transCancel19').onclick=()=>transCancel19();
function transApply19(replace){if(!pilotSession||pilotQuick||pilotBusy||page!=='editor'||transJob19||$('transResult19').hidden||transSource19!==audioDraft18)return;const text=$('transText19').value.trim();if(!text)return;const old=$('body').value;const result=replace?text:[old.trim(),text].filter(Boolean).join('\n\n');if(result.length>20000){alert(t('transLength19'));return;}if(replace&&old.trim()&&!confirm(t('transConfirm19')))return;$('body').value=result;$('body').focus();$('body').scrollIntoView({block:'center'});}
$('transApply19').onclick=()=>transApply19(false);$('transReplace19').onclick=()=>transApply19(true);
const audioRenderBefore19=audioRender18;audioRender18=function(){if((transJob19&&transJob19.audio!==audioDraft18)||(transSource19&&transSource19!==audioDraft18))transCancel19(true);audioRenderBefore19();transUI19();};
const clearAudioBefore19=clearAudio18;clearAudio18=function(){transCancel19(true);clearAudioBefore19();};
const startEditorBefore19=startEditor;startEditor=function(id=null){startEditorBefore19(id);$('transLang19').value=transLangs19[lang]||'es-ES';transUI19();};
const renderDetailBefore19=renderDetail;renderDetail=function(){renderDetailBefore19();const e=entries.find(x=>x.id===selected);if(e?.audio){const b=rButton('transSaved19',()=>{startEditor(e.id);$('transPanel19').scrollIntoView({block:'center'});});$('audioDetail18').append(b);}};
const translateBefore19=translate;translate=function(){translateBefore19();transStatus19(transStatusKey19);transUI19();};
translate();

// V20: explicit local backup handoff, compatibility guidance, pastoral links.
const words20={"es": ["Copia cifrada preparada", "Guardar en Archivos / Compartir", "Descargar archivo JSON", "Tocá Guardar en Archivos / Compartir y elegí «Guardar en Archivos» si aparece. Preferí En mi iPhone para mantenerla local. Si no está disponible, usá Descargar. Buscá luego el archivo por su nombre en Archivos.", "Se abrió el sistema para compartir. Comprobá que el archivo esté en la carpeta elegida.", "Descarga solicitada. Verificá el archivo en Descargas o Archivos; todavía no se confirma que se haya guardado.", "Este dispositivo no permite compartir este tipo de archivo. Usá Descargar archivo JSON.", "No se pudo compartir o descargar el archivo. Volvé a intentar.", "Preparar copia cifrada", "Elegí tu respaldo (.json o .txt) en Archivos o Descargas y escribí su contraseña. Las copias anteriores son compatibles.", "En iPhone: mantené pulsado el audio de WhatsApp, elegí Reenviar y después Compartir (si aparece). Guardalo en Archivos → En mi iPhone. Volvé aquí, tocá Importar audio y elegí el archivo. En PC, descargalo desde WhatsApp Web. Si no aparece Compartir, WhatsApp no permite exportarlo por esta vía.", "Este navegador no admite la transcripción local de archivos. Conservá el audio, escuchalo y redactá un resumen. Si WhatsApp muestra una transcripción, podés leerla y resumirla aquí. No enviamos tus audios a servidores.", "Escribir resumen", "ATENCIÓN PASTORAL DE URGENCIA", "Si necesitás oración, orientación espiritual o acompañamiento pastoral, podés buscar una iglesia cercana y solicitar ayuda.", "Encuentre una iglesia — Sudamérica", "Directorio internacional adventista", "Recursos externos gratuitos de la Iglesia Adventista del Séptimo Día. Requieren Internet; no garantizan atención inmediata. Ante una emergencia médica o de seguridad, llamá a los servicios locales de emergencia. Mis plegarias no envía tus registros ni solicita tu ubicación.", "La copia es válida. No se añadieron registros porque ya están guardados.", "El audio puede escucharse y el pedido puede escribirse o dictarse con el teclado. La transcripción automática local depende del navegador."], "en": ["Encrypted backup ready", "Save to Files / Share", "Download JSON file", "Tap Save to Files / Share and choose Save to Files if available. Choose On My iPhone to keep it local. Otherwise use Download. Then look for the file by name in Files.", "The system share sheet opened. Check that the file is in your chosen folder.", "Download requested. Check Downloads or Files; saving has not yet been confirmed.", "This device cannot share this file type. Use Download JSON file.", "Could not share or download the file. Try again.", "Prepare encrypted backup", "Choose your backup (.json or .txt) in Files or Downloads and enter its password. Older backups are compatible.", "On iPhone, press and hold the WhatsApp voice message, choose Forward, then Share if available. Save to Files → On My iPhone. Return here, tap Import audio and choose the file. On PC, download from WhatsApp Web. If Share is absent, WhatsApp does not allow export this way.", "This browser does not support local file transcription. Keep the audio, listen and write a summary. If WhatsApp shows a transcript, read it and summarize it here. We do not send your audio to servers.", "Write a summary", "URGENT PASTORAL SUPPORT", "If you need prayer, spiritual guidance or pastoral support, you can find a nearby church and ask for help.", "Find a church — South America", "International Adventist directory", "Free external resources of the Seventh-day Adventist Church. Internet required; immediate assistance is not guaranteed. For medical or safety emergencies, call local emergency services. My Prayers does not send your records or request your location.", "The backup is valid. No records were added because they are already saved.", "You can listen to the audio and write or dictate the request with your keyboard. Automatic local transcription depends on the browser."], "pt": ["Backup criptografado preparado", "Salvar em Arquivos / Compartilhar", "Baixar arquivo JSON", "Toque em Salvar em Arquivos / Compartilhar e escolha Salvar em Arquivos, se disponível. Prefira No Meu iPhone para manter o arquivo local. Caso contrário, use Baixar. Depois procure o arquivo pelo nome em Arquivos.", "O menu de compartilhamento foi aberto. Confira se o arquivo está na pasta escolhida.", "Download solicitado. Confira o arquivo em Downloads ou Arquivos; o salvamento ainda não foi confirmado.", "Este dispositivo não permite compartilhar esse tipo de arquivo. Use Baixar arquivo JSON.", "Não foi possível compartilhar ou baixar o arquivo. Tente novamente.", "Preparar backup criptografado", "Escolha seu backup (.json ou .txt) em Arquivos ou Downloads e digite a senha. Os backups anteriores são compatíveis.", "No iPhone, mantenha pressionado o áudio do WhatsApp, escolha Encaminhar e depois Compartilhar, se disponível. Salve em Arquivos → No Meu iPhone. Volte aqui, toque em Importar áudio e selecione o arquivo. No computador, baixe pelo WhatsApp Web. Se Compartilhar não aparecer, o WhatsApp não permite exportar por esse caminho.", "Este navegador não permite a transcrição local de arquivos de áudio. Mantenha o áudio, ouça e escreva um resumo. Se o WhatsApp mostrar uma transcrição, leia e resuma aqui. Não enviamos seus áudios a servidores.", "Escrever resumo", "ATENDIMENTO PASTORAL DE URGÊNCIA", "Se você precisa de oração, orientação espiritual ou acompanhamento pastoral, pode encontrar uma igreja próxima e solicitar ajuda.", "Encontre uma igreja — América do Sul", "Diretório adventista internacional", "Recursos externos gratuitos da Igreja Adventista do Sétimo Dia. Exigem internet; não garantem atendimento imediato. Em emergências médicas ou de segurança, ligue para os serviços locais de emergência. Minhas Orações não envia seus registros nem solicita sua localização.", "O backup é válido. Nenhum registro foi adicionado porque já está salvo.", "Você pode ouvir o áudio e escrever ou ditar o pedido pelo teclado. A transcrição automática local depende do navegador."], "fr": ["Sauvegarde chiffrée prête", "Enregistrer dans Fichiers / Partager", "Télécharger le fichier JSON", "Touchez Enregistrer dans Fichiers / Partager, puis Enregistrer dans Fichiers si disponible. Choisissez Sur mon iPhone pour un stockage local. Sinon, téléchargez le fichier. Recherchez ensuite son nom dans Fichiers.", "Le menu de partage a été ouvert. Vérifiez le fichier dans le dossier choisi.", "Téléchargement demandé. Vérifiez le fichier dans Téléchargements ou Fichiers ; son enregistrement n’est pas encore confirmé.", "Cet appareil ne permet pas de partager ce type de fichier. Téléchargez le fichier JSON.", "Impossible de partager ou de télécharger le fichier. Réessayez.", "Préparer la sauvegarde chiffrée", "Choisissez votre sauvegarde (.json ou .txt) dans Fichiers ou Téléchargements et saisissez son mot de passe. Les anciennes sauvegardes sont compatibles.", "Sur iPhone, maintenez le message vocal WhatsApp enfoncé, choisissez Transférer puis Partager, si disponible. Enregistrez dans Fichiers → Sur mon iPhone. Revenez ici, touchez Importer un audio et choisissez le fichier. Sur ordinateur, téléchargez-le dans WhatsApp Web. Si Partager est absent, WhatsApp ne permet pas cette exportation.", "Ce navigateur ne permet pas la transcription locale des fichiers audio. Conservez l’audio, écoutez-le et rédigez un résumé. Si WhatsApp affiche une transcription, lisez-la et résumez-la ici. Vos audios ne sont pas envoyés à des serveurs.", "Rédiger un résumé", "ACCOMPAGNEMENT PASTORAL URGENT", "Si vous avez besoin de prière, de conseils spirituels ou d’accompagnement pastoral, vous pouvez trouver une église proche et demander de l’aide.", "Trouver une église — Amérique du Sud", "Annuaire adventiste international", "Ressources externes gratuites de l’Église adventiste du septième jour. Connexion Internet requise ; aucune prise en charge immédiate garantie. En cas d’urgence médicale ou de danger, appelez les secours locaux. Mes Prières ne transmet pas vos données et ne demande pas votre position.", "La sauvegarde est valide. Aucun élément ajouté, car les données sont déjà enregistrées.", "Vous pouvez écouter l’audio et écrire ou dicter votre demande avec le clavier. La transcription automatique locale dépend du navigateur."], "it": ["Backup cifrato pronto", "Salva in File / Condividi", "Scarica file JSON", "Tocca Salva in File / Condividi e scegli Salva su File, se disponibile. Preferisci Su iPhone per conservarlo in locale. Altrimenti scarica il file. Poi cercalo per nome in File.", "Il menu di condivisione è stato aperto. Controlla il file nella cartella scelta.", "Download richiesto. Controlla il file in Download o File; il salvataggio non è ancora confermato.", "Questo dispositivo non consente di condividere questo tipo di file. Usa Scarica file JSON.", "Impossibile condividere o scaricare il file. Riprova.", "Prepara backup cifrato", "Scegli il backup (.json o .txt) in File o Download e inserisci la password. I backup precedenti sono compatibili.", "Su iPhone tieni premuto il messaggio vocale WhatsApp, scegli Inoltra e poi Condividi, se disponibile. Salva in File → Su iPhone. Torna qui, tocca Importa audio e scegli il file. Su PC scaricalo da WhatsApp Web. Se Condividi non compare, WhatsApp non consente questa esportazione.", "Questo browser non supporta la trascrizione locale di file audio. Conserva l’audio, ascoltalo e scrivi un riassunto. Se WhatsApp mostra una trascrizione, leggila e riassumila qui. Non inviamo i tuoi audio a server.", "Scrivi un riassunto", "ASSISTENZA PASTORALE URGENTE", "Se hai bisogno di preghiera, orientamento spirituale o sostegno pastorale, puoi trovare una chiesa vicina e chiedere aiuto.", "Trova una chiesa — Sud America", "Elenco avventista internazionale", "Risorse esterne gratuite della Chiesa avventista del settimo giorno. Richiedono Internet; non garantiscono assistenza immediata. Per emergenze mediche o di sicurezza, chiama i servizi di emergenza locali. Le mie preghiere non invia i tuoi dati né richiede la posizione.", "Il backup è valido. Nessun dato aggiunto perché è già salvato.", "Puoi ascoltare l’audio e scrivere o dettare la richiesta con la tastiera. La trascrizione automatica locale dipende dal browser."], "de": ["Verschlüsselte Sicherung bereit", "In Dateien sichern / Teilen", "JSON-Datei herunterladen", "Tippe auf In Dateien sichern / Teilen und wähle In Dateien sichern, falls verfügbar. Wähle Auf meinem iPhone für lokale Speicherung. Sonst lade die Datei herunter. Suche anschließend in Dateien nach dem Dateinamen.", "Das Teilen-Menü wurde geöffnet. Prüfe die Datei im gewählten Ordner.", "Download angefordert. Prüfe Downloads oder Dateien; das Speichern ist noch nicht bestätigt.", "Dieses Gerät unterstützt das Teilen dieses Dateityps nicht. Lade die JSON-Datei herunter.", "Datei konnte nicht geteilt oder heruntergeladen werden. Versuche es erneut.", "Verschlüsselte Sicherung vorbereiten", "Wähle deine Sicherung (.json oder .txt) in Dateien oder Downloads und gib das Passwort ein. Ältere Sicherungen sind kompatibel.", "Auf dem iPhone halte die WhatsApp-Sprachnachricht gedrückt, wähle Weiterleiten und dann Teilen, falls verfügbar. Sichere sie in Dateien → Auf meinem iPhone. Kehre zurück, tippe auf Audio importieren und wähle die Datei. Am PC lade sie über WhatsApp Web herunter. Fehlt Teilen, erlaubt WhatsApp diesen Export nicht.", "Dieser Browser unterstützt keine lokale Transkription von Audiodateien. Behalte die Aufnahme, höre sie an und schreibe eine Zusammenfassung. Falls WhatsApp ein Transkript zeigt, lies es und fasse es hier zusammen. Wir senden deine Audios nicht an Server.", "Zusammenfassung schreiben", "DRINGENDE SEELSORGERISCHE HILFE", "Wenn du Gebet, geistliche Orientierung oder seelsorgerische Begleitung brauchst, kannst du eine Gemeinde in deiner Nähe suchen und um Hilfe bitten.", "Gemeinde finden — Südamerika", "Internationales adventistisches Verzeichnis", "Kostenlose externe Angebote der Kirche der Siebenten-Tags-Adventisten. Internet erforderlich; sofortige Hilfe ist nicht garantiert. Bei medizinischen Notfällen oder Gefahr wende dich an den örtlichen Notruf. Meine Gebete sendet keine Einträge und fragt deinen Standort nicht ab.", "Die Sicherung ist gültig. Es wurden keine Einträge hinzugefügt, da sie bereits gespeichert sind.", "Du kannst die Aufnahme anhören und das Anliegen schreiben oder über die Tastatur diktieren. Die automatische lokale Transkription hängt vom Browser ab."]};
const keys20=["bkReady20", "bkShare20", "bkDownload20", "bkGuide20", "bkShared20", "bkRequested20", "bkUnsupported20", "bkTransferError20", "bkPrepareLabel20", "backupGuide13", "audioImportHelp181", "transFallback20", "transSummary20", "pastoralTitle20", "pastoralText20", "pastoralSouth20", "pastoralWorld20", "pastoralNote20", "bkNoChange", "audioSummary18"];
for(const [l,w] of Object.entries(words20))keys20.forEach((k,i)=>dict[l][k]=w[i]);

let bkPreparedFile20=null,bkPreparedJSON20=null,bkStatusKey20='';
function bkMessage20(k){bkStatusKey20=k;$('bkStatus').textContent=t(k);}
function bkClear20(){bkPreparedFile20=null;bkPreparedJSON20=null;bkStatusKey20='';$('bkPrepared20').hidden=true;$('bkName20').textContent='';}
function bkPrepare20(b){
 const stamp=new Date().toLocaleDateString('sv-SE')+'-'+new Date().toTimeString().slice(0,8).replace(/:/g,'-');
 const name='mis-plegarias-pastores-respaldo-'+stamp;
 const data=JSON.stringify(b);
 bkPreparedJSON20=new File([data],name+'.json',{type:'application/json'});
 // Text is a broadly supported share type on iOS; payload remains the same encrypted JSON.
 bkPreparedFile20=new File([data],name+'.txt',{type:'text/plain'});
 $('bkName20').textContent=bkPreparedFile20.name+' / .json';$('bkPrepared20').hidden=false;
 let supported=false;try{supported=!!navigator.share&&!!navigator.canShare?.({files:[bkPreparedFile20]});}catch{}
 $('bkShare20').hidden=!supported;
 bkStatusKey20='bkReady20';
}
const bkResetBefore20=bkReset;bkReset=function(){bkClear20();bkResetBefore20();};
const bkRenderBefore20=bkRender;bkRender=function(){bkRenderBefore20();if(bkMode==='export')$('bkExecute').textContent=t('bkPrepareLabel20');};
$('bkShare20').onclick=async()=>{
 if(!bkAllowed()||!bkPreparedFile20)return;const f=bkPreparedFile20;
 try{if(!navigator.share||!navigator.canShare?.({files:[f]})){bkMessage20('bkUnsupported20');return;}
  await navigator.share({files:[f]});if(bkPreparedFile20===f&&bkAllowed()){pilotPrefs.setItem('backup-created-v10','1');bkMessage20('bkShared20');}
 }catch(e){if(e.name!=='AbortError'&&bkPreparedFile20===f&&bkAllowed())bkMessage20('bkTransferError20');}
};
$('bkDownload20').onclick=()=>{
 if(!bkAllowed()||!bkPreparedJSON20)return;let url;
 try{url=URL.createObjectURL(bkPreparedJSON20);const a=document.createElement('a');a.href=url;a.download=bkPreparedJSON20.name;document.body.append(a);a.click();a.remove();pilotPrefs.setItem('backup-created-v10','1');bkMessage20('bkRequested20');setTimeout(()=>URL.revokeObjectURL(url),120000);}
 catch{if(url)URL.revokeObjectURL(url);bkMessage20('bkTransferError20');}
};
$('bkClose20').onclick=()=>{bkClear20();$('bkStatus').textContent='';};
const showBefore20=show;show=function(next){if(page==='preferences'&&next!=='preferences'){bkReset();}showBefore20(next);};
function canTrans20(){try{const S=window.SpeechRecognition||window.webkitSpeechRecognition;return !!S&&typeof S.available==='function'&&typeof S.install==='function'&&'processLocally' in new S();}catch{return false;}}
const transUIBefore20=transUI19;transUI19=function(){transUIBefore20();const unavailable=!canTrans20();$('transFallback20').hidden=!audioDraft18||!unavailable;if(unavailable)$('transStart19').disabled=true;};
$('transSummary20').onclick=()=>{if(page==='editor'&&pilotSession&&!pilotQuick){$('body').focus();$('body').scrollIntoView({block:'center'});}};
const translateBefore20=translate;translate=function(){translateBefore20();if(bkStatusKey20)$('bkStatus').textContent=t(bkStatusKey20);};
translate();

// V20.1: optional encrypted/plain backups.
const bkWords201={"es": ["Copia de seguridad", "Conservá tus plegarias, fotografías, audios y agradecimientos en un archivo. Elegí si querés protegerlo con contraseña.", "Prepará una copia y elegí dónde guardarla.", "Guardar con contraseña", "Guardar sin contraseña", "Recomendamos la copia protegida para información privada.", "Atención: una copia sin contraseña no está cifrada. Cualquiera que acceda al archivo podrá leer tus plegarias, fotos y audios. Guardala en un lugar privado.", "Confirmo que guardé mi contraseña en un lugar seguro, separado del archivo.", "Copiar contraseña", "Contraseña copiada. Guardala en un lugar seguro.", "No se pudo copiar. Seleccioná y copiá la contraseña manualmente.", "Copia sin contraseña preparada", "Copia sin contraseña: no necesitás una clave.", "Copia cifrada: introducí la contraseña con la que la guardaste.", "El archivo no es una copia válida de Mis plegarias.", "Elegir dónde guardar", "Archivo guardado. Podés recuperarlo desde el lugar que elegiste.", "PC: buscá en Descargas o en la carpeta que elegiste. En Chrome, Ctrl + J muestra las descargas.", "Android: abrí Archivos o Mis archivos y buscá en Descargas.", "iPhone/iPad: elegí Guardar en Archivos, preferentemente En mi iPhone/iPad; buscá allí o en iCloud Drive > Descargas.", "Buscá en Descargas o en la carpeta elegida al guardar.", "¿Preparar una copia SIN cifrado? Su contenido podrá ser leído por quien tenga acceso al archivo.", "Confirmá que guardaste la contraseña antes de continuar.", "Recuperar sin contraseña", "No se pudo guardar en el lugar elegido. Podés intentar Descargar o Compartir.", "Elegí dónde guardar la copia. Después verificá que el archivo exista.", "Primero elegí el archivo guardado (.json o .txt). La contraseña solo se pedirá si está cifrado.", "Copia cifrada preparada"], "en": ["Backup", "Keep your prayers, photos, audio and thanks in a file. Choose whether to password-protect it.", "Prepare a copy and choose where to save it.", "Save with password", "Save without password", "We recommend a protected backup for private information.", "Warning: an unprotected backup is not encrypted. Anyone with access can read your prayers, photos and audio. Keep it private.", "I confirm I saved my password securely, separately from the file.", "Copy password", "Password copied. Keep it safe.", "Could not copy. Select and copy the password manually.", "Unprotected backup ready", "Unprotected backup: no password required.", "Encrypted backup: enter the password used to save it.", "This is not a valid My Prayers backup.", "Choose where to save", "File saved. You can recover it from the chosen location.", "PC: check Downloads or your chosen folder. In Chrome, Ctrl + J shows downloads.", "Android: open Files or My Files and check Downloads.", "iPhone/iPad: choose Save to Files, preferably On My iPhone/iPad; look there or in iCloud Drive > Downloads.", "Look in Downloads or the folder selected when saving.", "Prepare an UNENCRYPTED backup? Anyone with file access can read it.", "Confirm you saved the password before continuing.", "Restore without password", "Could not save to the selected location. Try Download or Share.", "Choose where to save your backup. Then verify the file exists.", "First select the saved file (.json or .txt). A password is required only if encrypted.", "Encrypted backup ready"], "pt": ["Cópia de segurança", "Guarde suas orações, fotos, áudios e agradecimentos em um arquivo. Escolha se deseja protegê-lo com senha.", "Prepare uma cópia e escolha onde salvá-la.", "Salvar com senha", "Salvar sem senha", "Recomendamos a cópia protegida para informações privadas.", "Atenção: uma cópia sem senha não é criptografada. Quem tiver acesso ao arquivo poderá ler suas orações, fotos e áudios. Guarde-a em local privado.", "Confirmo que guardei minha senha em local seguro, separado do arquivo.", "Copiar senha", "Senha copiada. Guarde-a em segurança.", "Não foi possível copiar. Selecione e copie a senha manualmente.", "Cópia sem senha preparada", "Cópia sem senha: não é necessário informar uma senha.", "Cópia criptografada: digite a senha usada ao salvá-la.", "O arquivo não é uma cópia válida de Minhas Orações.", "Escolher onde salvar", "Arquivo salvo. Você pode recuperá-lo no local escolhido.", "PC: procure em Downloads ou na pasta escolhida. No Chrome, Ctrl + J mostra os downloads.", "Android: abra Arquivos ou Meus Arquivos e procure em Downloads.", "iPhone/iPad: escolha Salvar em Arquivos, de preferência No Meu iPhone/iPad; procure lá ou em iCloud Drive > Downloads.", "Procure em Downloads ou na pasta escolhida ao salvar.", "Preparar uma cópia SEM criptografia? Quem tiver acesso ao arquivo poderá ler seu conteúdo.", "Confirme que guardou a senha antes de continuar.", "Recuperar sem senha", "Não foi possível salvar no local escolhido. Tente Baixar ou Compartilhar.", "Escolha onde salvar a cópia. Depois verifique se o arquivo existe.", "Primeiro escolha o arquivo salvo (.json ou .txt). A senha só será pedida se estiver criptografado.", "Cópia criptografada preparada"], "fr": ["Sauvegarde", "Conservez vos prières, photos, audios et remerciements dans un fichier. Choisissez de le protéger ou non par mot de passe.", "Préparez une copie et choisissez où l’enregistrer.", "Enregistrer avec mot de passe", "Enregistrer sans mot de passe", "Nous recommandons une sauvegarde protégée pour les données privées.", "Attention : une copie sans mot de passe n’est pas chiffrée. Toute personne ayant accès au fichier peut consulter vos prières, photos et audios. Conservez-la en lieu sûr.", "Je confirme avoir conservé mon mot de passe en lieu sûr, séparément du fichier.", "Copier le mot de passe", "Mot de passe copié. Conservez-le en lieu sûr.", "Copie impossible. Sélectionnez et copiez le mot de passe manuellement.", "Sauvegarde sans mot de passe prête", "Sauvegarde non protégée : aucun mot de passe requis.", "Sauvegarde chiffrée : saisissez le mot de passe utilisé lors de sa création.", "Ce fichier n’est pas une sauvegarde valide de Mes Prières.", "Choisir où enregistrer", "Fichier enregistré. Vous pouvez le récupérer à l’emplacement choisi.", "PC : cherchez dans Téléchargements ou dans le dossier choisi. Dans Chrome, Ctrl + J affiche les téléchargements.", "Android : ouvrez Fichiers ou Mes fichiers et cherchez dans Téléchargements.", "iPhone/iPad : choisissez Enregistrer dans Fichiers, de préférence Sur mon iPhone/iPad ; cherchez à cet endroit ou dans iCloud Drive > Téléchargements.", "Cherchez dans Téléchargements ou dans le dossier choisi.", "Préparer une copie NON CHIFFRÉE ? Toute personne ayant accès au fichier pourra le lire.", "Confirmez avoir conservé le mot de passe avant de continuer.", "Restaurer sans mot de passe", "Enregistrement impossible à cet emplacement. Essayez Télécharger ou Partager.", "Choisissez où enregistrer la sauvegarde, puis vérifiez que le fichier existe.", "Sélectionnez d’abord le fichier (.json ou .txt). Le mot de passe ne sera demandé que si le fichier est chiffré.", "Sauvegarde chiffrée prête"], "it": ["Copia di sicurezza", "Conserva preghiere, foto, audio e ringraziamenti in un file. Scegli se proteggerlo con una password.", "Prepara una copia e scegli dove salvarla.", "Salva con password", "Salva senza password", "Consigliamo una copia protetta per le informazioni private.", "Attenzione: una copia senza password non è cifrata. Chiunque acceda al file può leggere preghiere, foto e audio. Conservala in un luogo privato.", "Confermo di aver conservato la password in un luogo sicuro, separatamente dal file.", "Copia password", "Password copiata. Conservala al sicuro.", "Impossibile copiare. Seleziona e copia la password manualmente.", "Copia senza password pronta", "Copia non protetta: non serve una password.", "Copia cifrata: inserisci la password usata per salvarla.", "Il file non è una copia valida di Le mie preghiere.", "Scegli dove salvare", "File salvato. Puoi recuperarlo dalla posizione scelta.", "PC: cerca in Download o nella cartella scelta. In Chrome, Ctrl + J mostra i download.", "Android: apri File o Archivio e cerca in Download.", "iPhone/iPad: scegli Salva su File, preferibilmente Su iPhone/iPad; cerca lì o in iCloud Drive > Download.", "Cerca in Download o nella cartella scelta.", "Preparare una copia NON CIFRATA? Chi accede al file potrà leggerlo.", "Conferma di aver conservato la password prima di continuare.", "Ripristina senza password", "Impossibile salvare nella posizione scelta. Prova Scarica o Condividi.", "Scegli dove salvare la copia, poi verifica che il file esista.", "Scegli prima il file (.json o .txt). La password verrà richiesta solo se cifrato.", "Copia cifrata pronta"], "de": ["Sicherungskopie", "Bewahre Gebete, Fotos, Audios und Danksagungen in einer Datei auf. Wähle, ob du sie mit einem Passwort schützen möchtest.", "Bereite eine Kopie vor und wähle den Speicherort.", "Mit Passwort speichern", "Ohne Passwort speichern", "Für private Daten empfehlen wir eine geschützte Sicherung.", "Achtung: Eine Kopie ohne Passwort ist nicht verschlüsselt. Wer Zugriff auf die Datei hat, kann deine Gebete, Fotos und Audios einsehen. Bewahre sie privat auf.", "Ich bestätige, dass ich mein Passwort sicher und getrennt von der Datei aufbewahre.", "Passwort kopieren", "Passwort kopiert. Bewahre es sicher auf.", "Kopieren nicht möglich. Markiere und kopiere das Passwort manuell.", "Ungeschützte Sicherung bereit", "Ungeschützte Sicherung: kein Passwort erforderlich.", "Verschlüsselte Sicherung: Gib das beim Speichern verwendete Passwort ein.", "Die Datei ist keine gültige Sicherung von Meine Gebete.", "Speicherort auswählen", "Datei gespeichert. Du kannst sie am gewählten Ort wiederfinden.", "PC: Suche in Downloads oder im gewählten Ordner. In Chrome zeigt Strg + J die Downloads an.", "Android: Öffne Dateien oder Eigene Dateien und suche in Downloads.", "iPhone/iPad: Wähle In Dateien sichern, möglichst Auf meinem iPhone/iPad; suche dort oder in iCloud Drive > Downloads.", "Suche in Downloads oder im gewählten Ordner.", "Eine UNVERSCHLÜSSELTE Kopie erstellen? Wer Zugriff auf die Datei hat, kann sie lesen.", "Bestätige vor dem Fortfahren, dass du das Passwort aufbewahrt hast.", "Ohne Passwort wiederherstellen", "Speichern am gewählten Ort fehlgeschlagen. Versuche Herunterladen oder Teilen.", "Wähle den Speicherort und prüfe anschließend, ob die Datei vorhanden ist.", "Wähle zuerst die gespeicherte Datei (.json oder .txt). Nur verschlüsselte Dateien benötigen ein Passwort.", "Verschlüsselte Sicherung bereit"]};
const bkKeys201=["bkTitle", "bkIntro", "bkSaveHint", "bkProtected201", "bkPlain201", "bkChoice201", "bkWarning201", "bkAck201", "bkCopy201", "bkCopied201", "bkCopyFail201", "bkPlainReady201", "bkPlainType201", "bkProtectedType201", "bkInvalidFile201", "bkChooseLocation201", "bkSaved201", "bkLocationPC201", "bkLocationAndroid201", "bkLocationIOS201", "bkLocationOther201", "bkConfirmPlain201", "bkAckRequired201", "bkRestorePlain201", "bkPickError201", "bkGuide20", "backupGuide13", "bkReady20"];
for(const [l,w] of Object.entries(bkWords201))bkKeys201.forEach((k,i)=>dict[l][k]=w[i]);
for(const [l,v] of Object.entries({es:'Preparar copia',en:'Prepare backup',pt:'Preparar cópia',fr:'Préparer la sauvegarde',it:'Prepara copia',de:'Sicherung vorbereiten'}))dict[l].bkPrepareLabel20=v;
const plainFormat201='mis-plegarias-pastores-portable-backup-plain';
function backupKind201(b){
 if(!b||b.version!==1)throw Error('Invalid backup');
 if(b.format===plainFormat201){MPBackup.valid(b.records);return 'plain';}
 if(b.format==='mis-plegarias-pastores-portable-backup'){MPVault.validateEnvelope(b.envelope);return 'encrypted';}
 throw Error('Invalid backup');
}
function backupPlain201(records){const b={format:plainFormat201,version:1,records:MPBackup.valid(records)};if(new TextEncoder().encode(JSON.stringify(b)).length>MPBackup.LIMIT)throw Error('Too large');return b;}
async function backupRead201(b,p){return backupKind201(b)==='plain'?MPBackup.valid(b.records):MPBackup.read(b,p);}
let bkChoice201='',bkInput201=null,bkKind201='',bkPreparedKind201='',bkPickEpoch201=0,bkResult201='';
function bkDevice201(){const ua=navigator.userAgent||'';if(/iPhone|iPad|iPod/i.test(ua)||(navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1))return 'bkLocationIOS201';if(/Android/i.test(ua))return 'bkLocationAndroid201';if(/Windows|Macintosh|Linux|CrOS/i.test(ua))return 'bkLocationPC201';return 'bkLocationOther201';}
const bkReset201=bkReset;bkReset=function(){bkReset201();bkPickEpoch201++;bkChoice201='';bkInput201=null;bkKind201='';bkPreparedKind201='';bkResult201='';$('bkReveal201').checked=false;$('bkAck201').checked=false;$('bkPassword').type='password';$('bkConfirm').type='password';$('bkModes201').hidden=true;$('bkWarning201').hidden=true;$('bkType201').hidden=true;$('bkPasswordTools201').hidden=true;};
function bkMsg201(k){bkResult201='';bkMessage20(k);}
function bkLocate201(){const msg=t(bkDevice201());$('bkFindHelp201').textContent=msg;$('bkLocation201').textContent=t('bkGuide20')+' '+msg;}
function bkPreparedRender201(){if(!bkPreparedJSON20)return;const key=bkPreparedKind201==='plain'?'bkPlainReady201':'bkReady20';$('bkReadyLabel201').dataset.i=key;$('bkReadyLabel201').textContent=t(key);$('bkChooseLocation201').hidden=typeof window.showSaveFilePicker!=='function';$('bkPreparedWarning201').hidden=bkPreparedKind201!=='plain';$('bkWarning201').hidden=true;}
bkRender=function(){
 bkLocate201();bkPreparedRender201();if(!bkMode)return;
 const exp=bkMode==='export',encrypted=exp?bkChoice201==='encrypted':bkKind201==='encrypted',plain=exp?bkChoice201==='plain':bkKind201==='plain';
 $('bkModes201').hidden=!exp;$('bkProtected201').setAttribute('aria-pressed',String(exp&&encrypted));$('bkPlain201').setAttribute('aria-pressed',String(exp&&plain));
 $('bkWarning201').hidden=!(exp&&plain);$('bkType201').hidden=exp||!bkKind201;$('bkType201').textContent=t(plain?'bkPlainType201':'bkProtectedType201');
 $('bkGuide13').hidden=exp;$('bkGuide13').textContent=t('backupGuide13');$('bkFind').hidden=exp;
 $('bkChosen').textContent=bkSelected?t('bkChosen')+bkSelected.name:'';
 $('bkPasswordWrap').hidden=!encrypted;$('bkHelp').textContent=t(exp?'bkCreateHelp':'bkRestoreHelp');$('bkConfirmWrap').hidden=!(exp&&encrypted);$('bkSuggest').hidden=!(exp&&encrypted);$('bkPasswordTools201').hidden=!(exp&&encrypted);$('bkChange').hidden=true;$('bkOld').hidden=true;
 $('bkExecute').hidden=!(encrypted||plain);$('bkExecute').textContent=t(exp?'bkPrepareLabel20':plain?'bkRestorePlain201':'bkImport');
};
function bkSelect201(kind){if(!bkAllowed()||bkMode!=='export')return;bkChoice201=kind;$('bkPassword').value='';$('bkConfirm').value='';$('bkPassword').type='password';$('bkConfirm').type='password';$('bkReveal201').checked=false;$('bkAck201').checked=false;bkStatusKey20='';$('bkStatus').textContent='';bkRender();if(kind==='encrypted')$('bkPassword').focus();}
$('bkProtected201').onclick=()=>bkSelect201('encrypted');$('bkPlain201').onclick=()=>bkSelect201('plain');
$('bkExport').onclick=()=>{if(!bkAllowed())return;bkReset();bkMode='export';$('bkPanel').hidden=false;bkRender();};
$('bkImport').onclick=()=>{if(!bkAllowed())return;bkReset();bkMode='import';$('bkPanel').hidden=false;bkRender();};
$('bkSuggest').onclick=()=>{if(!bkAllowed()||bkMode!=='export'||bkChoice201!=='encrypted')return;const p=Array.from(crypto.getRandomValues(new Uint8Array(12)),x=>x.toString(16).padStart(2,'0')).join('');$('bkPassword').value=p;$('bkConfirm').value=p;$('bkAck201').checked=false;$('bkReveal201').checked=true;$('bkReveal201').onchange();$('bkPassword').focus();$('bkPassword').select();};
$('bkReveal201').onchange=()=>{const type=$('bkReveal201').checked?'text':'password';$('bkPassword').type=type;$('bkConfirm').type=type;};
for(const id of ['bkPassword','bkConfirm'])$(id).addEventListener('input',()=>{$('bkAck201').checked=false;});
$('bkCopy201').onclick=async()=>{if(!bkAllowed()||bkMode!=='export'||bkChoice201!=='encrypted'||!$('bkPassword').value)return;try{await navigator.clipboard.writeText($('bkPassword').value);if(bkMode==='export'&&bkChoice201==='encrypted')bkMsg201('bkCopied201');}catch{if(bkMode==='export'&&bkChoice201==='encrypted')bkMsg201('bkCopyFail201');}};
$('bkFind').onclick=()=>{if(!bkAllowed()||bkMode!=='import')return;$('bkFile').value='';$('bkFile').click();};
$('bkFile').onchange=async()=>{
 if(!bkAllowed()||bkMode!=='import')return;const f=$('bkFile').files[0];if(!f)return;const epoch=++bkPickEpoch201;
 bkSelected=null;bkInput201=null;bkKind201='';$('bkPassword').value='';bkStatusKey20='';$('bkStatus').textContent='';bkRender();
 if(f.size>MPBackup.LIMIT){bkMsg201('bkTooLarge');return;}
 try{const b=JSON.parse((await f.text()).replace(/^\uFEFF/,''));if(epoch!==bkPickEpoch201||!bkAllowed()||bkMode!=='import')return;const kind=backupKind201(b);bkInput201=b;bkSelected=f;bkKind201=kind;bkRender();if(kind==='encrypted')$('bkPassword').focus();}
 catch{if(epoch===bkPickEpoch201&&bkMode==='import')bkMsg201('bkInvalidFile201');}
};
function bkPrepare201(b,kind){bkPrepare20(b);bkPreparedKind201=kind;if(kind==='plain'){const stamp=bkPreparedJSON20.name.replace('respaldo-','respaldo-sin-cifrar-');const data=JSON.stringify(b);bkPreparedJSON20=new File([data],stamp,{type:'application/json'});bkPreparedFile20=new File([data],stamp.replace(/\.json$/,'.txt'),{type:'text/plain'});$('bkName20').textContent=bkPreparedFile20.name+' / .json';let supported=false;try{supported=!!navigator.share&&!!navigator.canShare?.({files:[bkPreparedFile20]});}catch{}$('bkShare20').hidden=!supported;}$('bkReadyLabel201').dataset.i=kind==='plain'?'bkPlainReady201':'bkReady20';bkPreparedRender201();bkLocate201();bkMsg201(kind==='plain'?'bkPlainReady201':'bkReady20');}
$('bkExecute').onclick=async()=>{
 if(!bkAllowed()||!bkMode)return;const mode=bkMode,kind=mode==='export'?bkChoice201:bkKind201,b=bkInput201,p=$('bkPassword').value,q=$('bkConfirm').value;
 if(!['encrypted','plain'].includes(kind)||(mode==='import'&&!b))return;
 if(kind==='encrypted'&&(Array.from(p).length<12||p.length>1024)){bkMsg201('bkInvalid');return;}
 if(mode==='export'&&kind==='encrypted'){if(p!==q){bkMsg201('bkMismatch');return;}if(!$('bkAck201').checked){bkMsg201('bkAckRequired201');return;}}
 if(mode==='export'&&kind==='plain'&&!confirm(t('bkConfirmPlain201')))return;
 $('bkPassword').value='';$('bkConfirm').value='';$('bkAck201').checked=false;$('bkReveal201').checked=false;$('bkReveal201').onchange();pilotBusy=true;$('pilotApp').inert=true;
 try{
  const current={...pilotSession.records,categories:categories16};
  if(mode==='export'){const output=kind==='plain'?backupPlain201(current):await MPBackup.create(current,p);bkReset();bkPrepare201(output,kind);}
  else{const incoming=await backupRead201(b,p);const merged=MPBackup.merge(current,incoming);const counts={p:merged.prayers.length-current.prayers.length,g:merged.gratitudes.length-current.gratitudes.length};const changed=counts.p||counts.g||merged.categories.length!==current.categories.length;
   if(changed){await pilotSession.save({...merged,pin:pilotPin});entries=merged.prayers;gratitudes=merged.gratitudes;categories16=merged.categories;}
   bkReset();if(changed){bkResult201=counts;$('bkStatus').textContent=t('bkCount').replace('{p}',counts.p).replace('{g}',counts.g);}else bkMsg201('bkNoChange');}
 }catch(e){console.error('Backup:',e.name);bkMsg201('bkError');}
 finally{pilotBusy=false;pilotLast=Date.now();$('pilotApp').inert=!pilotSession;}
};
const bkShareBefore201=$('bkShare20').onclick,bkDownloadBefore201=$('bkDownload20').onclick;
$('bkShare20').onclick=()=>{if(!bkAllowed()||!bkPreparedFile20)return;if(bkPreparedKind201==='plain'&&!confirm(t('bkConfirmPlain201')))return;return bkShareBefore201();};
$('bkDownload20').onclick=()=>{if(!bkAllowed()||!bkPreparedJSON20)return;if(bkPreparedKind201==='plain'&&!confirm(t('bkConfirmPlain201')))return;return bkDownloadBefore201();};
$('bkChooseLocation201').onclick=async()=>{if(!bkAllowed()||!bkPreparedJSON20||typeof window.showSaveFilePicker!=='function')return;const f=bkPreparedJSON20;if(bkPreparedKind201==='plain'&&!confirm(t('bkConfirmPlain201')))return;pilotBusy=true;$('pilotApp').inert=true;let writable;try{const handle=await window.showSaveFilePicker({suggestedName:f.name,types:[{description:'JSON',accept:{'application/json':['.json']}}]});writable=await handle.createWritable();await writable.write(f);await writable.close();writable=null;bkMsg201('bkSaved201');}catch(e){if(writable)try{await writable.abort();}catch{}if(e.name!=='AbortError')bkMsg201('bkPickError201');}finally{pilotBusy=false;pilotLast=Date.now();$('pilotApp').inert=!pilotSession;}};
const translate201=translate;translate=function(){translate201();bkLocate201();bkPreparedRender201();if(bkResult201)$('bkStatus').textContent=t('bkCount').replace('{p}',bkResult201.p).replace('{g}',bkResult201.g);};
translate();

// Pastores V1: isolated congregation directory.
const pastorWords={"es": {"pastorBrand": "MIS PLEGARIAS", "pastorRole": "PASTORES", "name": "Mis plegarias — Pastores", "pastorChurches": "Mis congregaciones", "pastorCreate": "Añadir congregación", "pastorNew": "Nueva petición", "pastorPrivacy": "Confidencialidad pastoral: solicitá permiso antes de guardar fotos o audios de terceros. Protegé los datos sensibles.", "pastorEmpty": "Todavía no hay congregaciones. Añadí una para comenzar.", "pastorPhoto": "Foto del templo", "pastorRemovePhoto": "Quitar foto del templo", "pastorNonempty": "Esta congregación contiene peticiones. Trasladalas o eliminalas individualmente antes de borrar la congregación.", "pastorCount": "{n} peticiones", "pastorAnswered": "Peticiones atendidas", "pastorPersonal": "Plegarias personales", "catLabel16": "Congregación", "catAll16": "Todas las congregaciones", "catNone16": "Plegarias personales", "catCreate16": "Crear congregación", "catRename16": "Renombrar", "catDelete16": "Eliminar congregación", "catPrompt16": "Nombre de la congregación (máximo 80 caracteres)", "catDuplicate16": "Ya existe una congregación con ese nombre.", "catConfirm16": "¿Eliminar esta congregación vacía?", "catManageLabel16": "Administrar congregaciones", "catHelp16": "Elegí una congregación o guardá como plegaria personal.", "catInvalid16": "Ingresá un nombre válido.", "my": "Plegarias personales", "answered": "Peticiones personales atendidas", "new": "＋ Nueva plegaria personal", "sec270_0": "Intercesión y acompañamiento pastoral", "aboutSubtitle": "Un espacio de intercesión pastoral"}, "en": {"pastorBrand": "MY PRAYERS", "pastorRole": "PASTORS", "name": "My Prayers — Pastors", "pastorChurches": "My congregations", "pastorCreate": "Add congregation", "pastorNew": "New prayer request", "pastorPrivacy": "Pastoral confidentiality: ask permission before saving other people’s photos or audio. Protect sensitive data.", "pastorEmpty": "No congregations yet. Add one to begin.", "pastorPhoto": "Church photo", "pastorRemovePhoto": "Remove church photo", "pastorNonempty": "This congregation has requests. Move or delete them individually before deleting the congregation.", "pastorCount": "{n} requests", "pastorAnswered": "Answered requests", "pastorPersonal": "Personal prayers", "catLabel16": "Congregation", "catAll16": "All congregations", "catNone16": "Personal prayers", "catCreate16": "Create congregation", "catRename16": "Rename", "catDelete16": "Delete congregation", "catPrompt16": "Congregation name (up to 80 characters)", "catDuplicate16": "A congregation with this name already exists.", "catConfirm16": "Delete this empty congregation?", "catManageLabel16": "Manage congregations", "catHelp16": "Choose a congregation or save as a personal prayer.", "catInvalid16": "Enter a valid name.", "my": "Personal prayers", "answered": "Answered personal prayers", "new": "＋ New personal prayer", "sec270_0": "Pastoral intercession and care", "aboutSubtitle": "A space for pastoral intercession"}, "pt": {"pastorBrand": "MINHAS ORAÇÕES", "pastorRole": "PASTORES", "name": "Minhas Orações — Pastores", "pastorChurches": "Minhas congregações", "pastorCreate": "Adicionar congregação", "pastorNew": "Novo pedido", "pastorPrivacy": "Confidencialidade pastoral: peça permissão antes de guardar fotos ou áudios de outras pessoas. Proteja os dados sensíveis.", "pastorEmpty": "Ainda não há congregações. Adicione uma para começar.", "pastorPhoto": "Foto da igreja", "pastorRemovePhoto": "Remover foto da igreja", "pastorNonempty": "Esta congregação tem pedidos. Transfira ou exclua cada um antes de excluir a congregação.", "pastorCount": "{n} pedidos", "pastorAnswered": "Pedidos atendidos", "pastorPersonal": "Orações pessoais", "catLabel16": "Congregação", "catAll16": "Todas as congregações", "catNone16": "Orações pessoais", "catCreate16": "Criar congregação", "catRename16": "Renomear", "catDelete16": "Excluir congregação", "catPrompt16": "Nome da congregação (até 80 caracteres)", "catDuplicate16": "Já existe uma congregação com esse nome.", "catConfirm16": "Excluir esta congregação vazia?", "catManageLabel16": "Gerenciar congregações", "catHelp16": "Escolha uma congregação ou salve como oração pessoal.", "catInvalid16": "Digite um nome válido.", "my": "Orações pessoais", "answered": "Orações pessoais atendidas", "new": "＋ Nova oração pessoal", "sec270_0": "Intercessão e cuidado pastoral", "aboutSubtitle": "Um espaço de intercessão pastoral"}, "fr": {"pastorBrand": "MES PRIÈRES", "pastorRole": "PASTEURS", "name": "Mes Prières — Pasteurs", "pastorChurches": "Mes assemblées", "pastorCreate": "Ajouter une assemblée", "pastorNew": "Nouvelle demande", "pastorPrivacy": "Confidentialité pastorale : demandez l’accord avant de conserver des photos ou des audios de tiers. Protégez les données sensibles.", "pastorEmpty": "Aucune assemblée pour le moment. Ajoutez-en une.", "pastorPhoto": "Photo de l’église", "pastorRemovePhoto": "Retirer la photo de l’église", "pastorNonempty": "Cette assemblée contient des demandes. Déplacez-les ou supprimez-les individuellement avant de supprimer l’assemblée.", "pastorCount": "{n} demandes", "pastorAnswered": "Demandes exaucées", "pastorPersonal": "Prières personnelles", "catLabel16": "Assemblée", "catAll16": "Toutes les assemblées", "catNone16": "Prières personnelles", "catCreate16": "Créer une assemblée", "catRename16": "Renommer", "catDelete16": "Supprimer l’assemblée", "catPrompt16": "Nom de l’assemblée (80 caractères maximum)", "catDuplicate16": "Une assemblée porte déjà ce nom.", "catConfirm16": "Supprimer cette assemblée vide ?", "catManageLabel16": "Gérer les assemblées", "catHelp16": "Choisissez une assemblée ou enregistrez une prière personnelle.", "catInvalid16": "Saisissez un nom valide.", "my": "Prières personnelles", "answered": "Prières personnelles exaucées", "new": "＋ Nouvelle prière personnelle", "sec270_0": "Intercession et accompagnement pastoral", "aboutSubtitle": "Un espace d’intercession pastorale"}, "it": {"pastorBrand": "LE MIE PREGHIERE", "pastorRole": "PASTORI", "name": "Le Mie Preghiere — Pastori", "pastorChurches": "Le mie comunità", "pastorCreate": "Aggiungi comunità", "pastorNew": "Nuova richiesta", "pastorPrivacy": "Riservatezza pastorale: chiedi il consenso prima di salvare foto o audio di altre persone. Proteggi i dati sensibili.", "pastorEmpty": "Non ci sono ancora comunità. Aggiungine una.", "pastorPhoto": "Foto della chiesa", "pastorRemovePhoto": "Rimuovi foto della chiesa", "pastorNonempty": "Questa comunità contiene richieste. Spostale o eliminale singolarmente prima di eliminare la comunità.", "pastorCount": "{n} richieste", "pastorAnswered": "Richieste esaudite", "pastorPersonal": "Preghiere personali", "catLabel16": "Comunità", "catAll16": "Tutte le comunità", "catNone16": "Preghiere personali", "catCreate16": "Crea comunità", "catRename16": "Rinomina", "catDelete16": "Elimina comunità", "catPrompt16": "Nome della comunità (massimo 80 caratteri)", "catDuplicate16": "Esiste già una comunità con questo nome.", "catConfirm16": "Eliminare questa comunità vuota?", "catManageLabel16": "Gestisci comunità", "catHelp16": "Scegli una comunità o salva come preghiera personale.", "catInvalid16": "Inserisci un nome valido.", "my": "Preghiere personali", "answered": "Preghiere personali esaudite", "new": "＋ Nuova preghiera personale", "sec270_0": "Intercessione e accompagnamento pastorale", "aboutSubtitle": "Uno spazio di intercessione pastorale"}, "de": {"pastorBrand": "MEINE GEBETE", "pastorRole": "PASTOREN", "name": "Meine Gebete — Pastoren", "pastorChurches": "Meine Gemeinden", "pastorCreate": "Gemeinde hinzufügen", "pastorNew": "Neues Gebetsanliegen", "pastorPrivacy": "Seelsorgerische Vertraulichkeit: Bitte um Zustimmung, bevor du Fotos oder Audios anderer Personen speicherst. Schütze sensible Daten.", "pastorEmpty": "Noch keine Gemeinden. Füge eine hinzu.", "pastorPhoto": "Kirchenfoto", "pastorRemovePhoto": "Kirchenfoto entfernen", "pastorNonempty": "Diese Gemeinde enthält Anliegen. Verschiebe oder lösche sie einzeln, bevor du die Gemeinde löschst.", "pastorCount": "{n} Anliegen", "pastorAnswered": "Erhörte Anliegen", "pastorPersonal": "Persönliche Gebete", "catLabel16": "Gemeinde", "catAll16": "Alle Gemeinden", "catNone16": "Persönliche Gebete", "catCreate16": "Gemeinde erstellen", "catRename16": "Umbenennen", "catDelete16": "Gemeinde löschen", "catPrompt16": "Gemeindename (maximal 80 Zeichen)", "catDuplicate16": "Eine Gemeinde mit diesem Namen existiert bereits.", "catConfirm16": "Diese leere Gemeinde löschen?", "catManageLabel16": "Gemeinden verwalten", "catHelp16": "Wähle eine Gemeinde oder speichere ein persönliches Gebet.", "catInvalid16": "Gib einen gültigen Namen ein.", "my": "Persönliche Gebete", "answered": "Erhörte persönliche Gebete", "new": "＋ Neues persönliches Gebet", "sec270_0": "Fürbitte und seelsorgerische Begleitung", "aboutSubtitle": "Ein Raum für seelsorgerische Fürbitte"}};
const personalWords={};for(const [l,w] of Object.entries(pastorWords)){personalWords[l]=Object.fromEntries(Object.keys(w).filter(k=>k.startsWith('cat')||['my','answered','new'].includes(k)).map(k=>[k,dict[l][k]]));Object.assign(dict[l],w);}
var pastorArea=null;
const pastorAreaWords={es:['PERSONALES','ECLESIÁSTICAS','Elegí un espacio de oración','Cambiar de espacio','Máximo de 20 congregaciones.'],en:['PERSONAL','CHURCH','Choose a prayer space','Change space','Maximum of 20 congregations.'],pt:['PESSOAIS','ECLESIÁSTICAS','Escolha um espaço de oração','Mudar de espaço','Máximo de 20 congregações.'],fr:['PERSONNELLES','ECCLÉSIASTIQUES','Choisissez un espace de prière','Changer d’espace','20 assemblées au maximum.'],it:['PERSONALI','ECCLESIASTICHE','Scegli uno spazio di preghiera','Cambia spazio','Massimo 20 congregazioni.'],de:['PERSÖNLICH','GEMEINDEN','Wähle einen Gebetsbereich','Bereich wechseln','Höchstens 20 Gemeinden.']};
for(const [l,w] of Object.entries(pastorAreaWords))['pastorTabPersonal','pastorTabChurch','pastorChoose','pastorSwitch','pastorLimit'].forEach((k,i)=>dict[l][k]=w[i]);
const pastorBaseT=t;t=function(k){return pastorArea!=='church'&&personalWords[lang]?.[k]!==undefined?personalWords[lang][k]:pastorBaseT(k);};

// Personal requests have no congregation ID. All church lists use an explicit filter.
let pastorPhotoTarget=null,pastorPhotoEpoch=0;
function pastorOpen(id,answered=false){if(!pilotSession||pilotBusy||pilotQuick)return;if(id!=='@none'&&!categories16.some(c=>c.id===id))return;categoryFilter16=id;list(answered?'answered':'all');}
function pastorAllowed(){return !!pilotSession&&!pilotQuick&&!pilotBusy;}
function pastorDraw(){
 const root=$('pastorCards');root.replaceChildren();if(!pastorAllowed())return;
 $('pastorCountLimit').textContent=churchCount(categories16)+' / 20';$('pastorCreate').disabled=churchCount(categories16)>=20;if(!churchCount(categories16)){const p=document.createElement('p');p.textContent=t('pastorEmpty');p.className='muted';root.append(p);return;}
 for(const c of categories16.filter(isChurch)){const card=document.createElement('div');card.className='card pastorChurchCard';const open=document.createElement('button');open.type='button';open.className='btn pastorChurchHead';open.onclick=()=>pastorOpen(c.id);
 const pic=c.photo?photoImage17(c.photo):document.createElement('span');if(!c.photo){pic.className='pastorChurchPlaceholder';pic.textContent='⌂';pic.setAttribute('aria-hidden','true');}else pic.alt='';
 const text=document.createElement('span');const title=document.createElement('strong');title.textContent=catName16(c);const count=document.createElement('small');count.textContent=t('pastorCount').replace('{n}',entries.filter(e=>catId16(e)===c.id).length);text.append(title,count);open.append(pic,text);card.append(open);
 const actions=document.createElement('div');actions.className='pastorChurchActions';actions.append(rButton('pastorAnswered',()=>pastorOpen(c.id,true)),rButton('catRename16',()=>catChange16('rename',c.id)),rButton('pastorPhoto',()=>{if(!pastorAllowed())return;pastorPhotoTarget=c.id;$('pastorPhotoInput').value='';$('pastorPhotoInput').click();}));
 if(c.photo)actions.append(rButton('pastorRemovePhoto',()=>pastorSetPhoto(c.id,null)));
 const del=rButton('catDelete16',()=>catChange16('delete',c.id));del.classList.add('danger');actions.append(del);card.append(actions);root.append(card);
 }
}
async function pastorSetPhoto(id,photo){if(!pastorAllowed()||page!=='pastorDashboard')return;const next=structuredClone(categories16),c=next.find(x=>x.id===id);if(!c)return;if(photo)c.photo=photos17([photo])[0];else delete c.photo;try{if(new TextEncoder().encode(JSON.stringify({prayers:entries,gratitudes,categories:next})).length>15*1024*1024)throw Error('Space');await pilotCommit(entries,gratitudes,next);pastorDraw();}catch{alert(t('storageError'));}}
$('pastorPhotoInput').onchange=async()=>{const f=$('pastorPhotoInput').files[0],id=pastorPhotoTarget,epoch=++pastorPhotoEpoch,session=pilotSession;$('pastorPhotoInput').value='';if(!f||!pastorAllowed()||page!=='pastorDashboard')return;$('pastorNotice').textContent=t('photoBusy17');try{const photo=await compressPhoto17(f);if(epoch===pastorPhotoEpoch&&session===pilotSession&&page==='pastorDashboard')await pastorSetPhoto(id,photo);}catch{if(epoch===pastorPhotoEpoch&&page==='pastorDashboard')alert(t('photoError17'));}finally{if(epoch===pastorPhotoEpoch)$('pastorNotice').textContent='';}};
const pastorOldChange=catChange16;catChange16=async function(mode,id){if(mode==='delete'&&isChurch({id})&&entries.some(e=>e.categoryId===id)){alert(t('pastorNonempty'));return;}await pastorOldChange(mode,id);if(page==='pastorDashboard')pastorDraw();};
const pastorOldList=renderList;renderList=function(){
 if(pastorArea==='church'&&!categories16.some(c=>isChurch(c)&&c.id===categoryFilter16)){categoryFilter16=categories16.find(isChurch)?.id||'@no-church';}
 if(pastorArea!=='church'&&isChurch({id:categoryFilter16}))categoryFilter16='';
 pastorOldList();const c=categories16.find(x=>x.id===categoryFilter16);if(pastorArea==='church'&&c)$('listTitle').textContent=catName16(c)+(filter==='answered'?' — '+t('pastorAnswered'):'');
 $('pastorListCategoryControls').hidden=pastorArea==='church';$('pastorReturn').hidden=pastorArea!=='church';
};
const pastorOldEditor=startEditor;startEditor=function(id=null){const e=entries.find(x=>x.id===id);const target=page==='listing'?categoryFilter16:'';if(id!==null&&e&&isChurch({id:catId16(e)})!==(pastorArea==='church'))return;pastorOldEditor(id);if(id===null&&categories16.some(c=>c.id===target&&isChurch(c)===(pastorArea==='church'))){originalCat16=target;catSelect16($('catEditor16'),false,target);}else if(id===null&&pastorArea==='church'){originalCat16=$('catEditor16').value;}};
function pastorChooseArea(area){if(!pastorAllowed())return;pastorArea=area;categoryFilter16='';if(area==='church'){show('pastorDashboard');pastorDraw();}else show('home');translate();}
function pastorChooser(){pastorArea=null;categoryFilter16='';show('pastorChooser');translate();}
$('pastorPersonalTab').onclick=()=>pastorChooseArea('personal');$('pastorChurches').onclick=()=>pastorChooseArea('church');
$('pastorPersonalHome').onclick=pastorChooser;$('pastorHome').onclick=pastorChooser;$('pastorReturn').onclick=()=>{show('pastorDashboard');pastorDraw();};$('pastorCreate').onclick=()=>catChange16('create');$('pastorNew').onclick=()=>startEditor();
$('all').onclick=()=>{categoryFilter16='';list('all');};$('answered').onclick=()=>{categoryFilter16='';list('answered');};$('pastorCommonSettings').onclick=()=>show('preferences');
const pastorOldShow=show;show=function(next){if(page==='pastorDashboard'&&next!=='pastorDashboard'){pastorPhotoEpoch++;pastorPhotoTarget=null;$('pastorCards').replaceChildren();$('pastorNotice').textContent='';$('pastorPhotoInput').value='';}pastorOldShow(next);};
const pastorOldScrub=pilotScrub;pilotScrub=function(){pastorPhotoEpoch++;pastorPhotoTarget=null;$('pastorCards').replaceChildren();$('pastorPhotoInput').value='';$('pastorNotice').textContent='';pastorOldScrub();};
const pastorOldTranslate=translate;translate=function(){pastorOldTranslate();if(page==='pastorDashboard')pastorDraw();};translate();

// Entry always shows area selection after welcome and any configured authentication.
const pastorEnterAreas=pilotEnter;pilotEnter=function(session){pastorEnterAreas(session);pastorChooser();};
const pastorShowAreas=show;show=function(next){if(next==='home'&&pastorArea==='church'&&page!=='home'&&page!=='pastorChooser'){next='pastorDashboard';}else if(next==='home'&&pastorArea===null){next='pastorChooser';}pastorShowAreas(next);if(next==='pastorDashboard'&&pastorAllowed())pastorDraw();};
const pastorScrubAreas=pilotScrub;pilotScrub=function(){pastorArea=null;pastorScrubAreas();};
translate();
