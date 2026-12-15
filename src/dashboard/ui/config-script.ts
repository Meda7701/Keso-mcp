import { reachFunction } from "./reach.js";

/**
 * Formulaires Sécurité, Connecteurs et Configuration (clés plates). Chaque
 * formulaire n'envoie que ses propres clés modifiées au PUT /api/config.
 */
export const configScript = `
'use strict';
(()=>{
const MASKED_SECRET='********';const byId=id=>document.getElementById(id);let currentConfig=null;let connectorSequence=0;const dirtyForms=new Set();
const FORM_LABELS={'config-form':'Sécurité','connectors-form':'Connecteurs','legacy-form':'Configuration'};
const FORM_RESULTS={'config-form':'result','connectors-form':'connectors-result','legacy-form':'legacy-result'};
function markDirty(formId){if(dirtyForms.has(formId))return;dirtyForms.add(formId);byId(formId).classList.add('is-dirty');byId(FORM_RESULTS[formId]).hidden=true}
function clearDirty(formId){dirtyForms.delete(formId);byId(formId).classList.remove('is-dirty')}
${reachFunction}
async function requestJson(path,init){const response=await reach(path,init);let body={};try{body=await response.json()}catch{}if(!response.ok){const error=new Error(body.error||'request_failed');error.status=response.status;throw error}return {status:response.status,body}}
function splitLines(value){return value.split(/\\r?\\n|,/).map(item=>item.trim()).filter(Boolean)}function setValue(id,value){byId(id).value=value===null?'':String(value)}function numberValue(id){return Number(byId(id).value)}function sameValue(left,right){return JSON.stringify(left)===JSON.stringify(right)}function setBusy(button,busy){button.disabled=busy;button.classList.toggle('is-loading',busy);button.setAttribute('aria-busy',String(busy))}function showResult(id,message,ok){const result=byId(id);result.textContent=message;result.className='notice '+(ok?'success':'error');result.hidden=false}
function updateProviderWarning(){const provider=byId('dashboardAuthProvider').value;const changed=currentConfig!==null&&provider!==currentConfig.dashboardAuthProvider;let message='';if(provider==='cloudflare-access')message='cloudflare-access = mode public protégé. Les valeurs KESO_CF_* (domaine, audience et e-mails autorisés) sont obligatoires.';else if(provider==='proxy-trust')message='proxy-trust = mode privé. Le port Keso doit rester filtré et les IPs ainsi que le secret partagé doivent correspondre au reverse proxy.';else message='deny ferme immédiatement tout accès au dashboard, y compris cette page.';byId('provider-warning').textContent=(changed?'Attention, changement de provider : ':'')+message}
function securityChecks(config){const checks=[];const add=(level,text)=>checks.push([level,text]);if(config.dashboardAuthProvider==='deny')add('bad','Provider deny : le dashboard est fermé à tout accès.');if(config.dashboardAuthProvider==='proxy-trust'){if(config.proxyTrustIps.length===0)add('bad','proxy-trust sans IP de confiance : aucun proxy ne peut authentifier.');else add('ok','proxy-trust limité à '+config.proxyTrustIps.length+' source(s) de confiance.');if(config.proxyTrustIps.some(entry=>entry==='0.0.0.0/0'||entry==='::/0'))add('bad','Une entrée de confiance couvre toutes les adresses.');add(config.proxySharedSecret===MASKED_SECRET?'ok':'bad',config.proxySharedSecret===MASKED_SECRET?'Secret partagé du proxy configuré.':'Secret partagé du proxy absent.')}if(config.dashboardAuthProvider==='cloudflare-access'){const complete=config.cloudflareTeamDomain!==null&&config.cloudflareAudience!==null&&config.cloudflareAllowedEmails.length>0;add(complete?'ok':'bad',complete?'Cloudflare Access : '+config.cloudflareAllowedEmails.length+' e-mail(s) autorisé(s).':'Cloudflare Access incomplet : domaine, audience ou e-mails manquants.')}add(config.dashboardAdminEmails.length===0?'bad':'ok',config.dashboardAdminEmails.length===0?'Aucune identité administrateur : aucune session ne reçoit le rôle admin et config:write ne peut plus être émis.':'Identités administrateur : '+config.dashboardAdminEmails.length+' entrée(s) avec le rôle admin.');add(config.corsAllowedOrigin===null?'ok':'warn',config.corsAllowedOrigin===null?'Aucune origine CORS : les requêtes cross-origin sont refusées.':'Origine CORS autorisée : '+config.corsAllowedOrigin);const perMinute=(limit,windowMs)=>limit*60000/windowMs;[['MCP',config.mcpRateLimit,config.mcpRateWindowMs],['API',config.apiRateLimit,config.apiRateWindowMs]].forEach(([label,limit,windowMs])=>{const rate=Math.round(perMinute(limit,windowMs));add(rate>1000?'warn':'ok','Quota '+label+' : environ '+rate+' requête(s)/minute par client.')});config.connectors.filter(connector=>connector.scheme==='http').forEach(connector=>add('warn','Le connecteur '+connector.id+' utilise HTTP en clair.'));return checks}
function checkItem([level,text]){const item=document.createElement('li');const badge=document.createElement('span');badge.className='status-badge '+level;badge.textContent={ok:'OK',warn:'À surveiller',bad:'Risque'}[level];const message=document.createElement('span');message.textContent=text;item.append(badge,message);return item}
function renderSecurityChecks(config){
  const order=['bad','warn','ok'];
  const checks=securityChecks(config).sort((a,b)=>order.indexOf(a[0])-order.indexOf(b[0]));
  byId('security-checks').replaceChildren(...checks.map(checkItem));
  const alerts=checks.filter(([level])=>level!=='ok');
  byId('overview-alerts').replaceChildren(...(alerts.length>0?alerts:[['ok','Aucun point à signaler.']]).map(checkItem));
}
function normalizeConnector(connector){const auth=connector.auth||{type:'bearer',secret:connector.secret??null};return {id:connector.id,scheme:connector.scheme,host:connector.host,port:connector.port,pathPatterns:[...connector.pathPatterns],timeoutMs:connector.timeoutMs,maxBodyBytes:connector.maxBodyBytes,operations:connector.operations||[],auth:auth.type==='basic'?{type:'basic',username:auth.username??'',secret:auth.secret??null}:{type:'bearer',secret:auth.secret??null}}}
function connectorField(card,name){return card.querySelector('[data-field="'+name+'"]')}function assignConnectorIds(card){const suffix=String(++connectorSequence);card.querySelectorAll('[data-field]').forEach(input=>{const name=input.dataset.field;input.id='connector-'+suffix+'-'+name;const label=card.querySelector('[data-label="'+name+'"]');if(label)label.htmlFor=input.id})}
function updateConnectorAuth(card){const type=connectorField(card,'authType').value;const basic=card.querySelector('[data-basic-field]');const username=connectorField(card,'username');basic.hidden=type!=='basic';username.required=type==='basic';const label=card.querySelector('[data-label="secret"]');label.textContent=type==='basic'?'Nouveau mot de passe':'Nouveau Bearer token'}
function updateConnectorTitle(card){
  const id=connectorField(card,'id').value.trim(),host=connectorField(card,'host').value.trim();
  card.querySelector('[data-connector-title]').textContent=id||'Nouveau connecteur';
  card.querySelector('[data-connector-address]').textContent=host?connectorField(card,'scheme').value+'://'+host+':'+connectorField(card,'port').value:'';
}
function setConnectorOpen(card,open){card.querySelector('[data-connector-body]').hidden=!open;card.querySelector('[data-toggle-connector]').setAttribute('aria-expanded',String(open))}
function isConnectorOpen(card){return !card.querySelector('[data-connector-body]').hidden}
function addConnector(connector){const template=byId('connector-template');const card=template.content.firstElementChild.cloneNode(true);assignConnectorIds(card);const value=connector||{id:'',scheme:'https',host:'',port:443,pathPatterns:['/'],timeoutMs:10000,maxBodyBytes:10485760,auth:{type:'bearer',secret:null}};card.dataset.originalId=connector?value.id:'';connectorField(card,'id').value=value.id;connectorField(card,'scheme').value=value.scheme;connectorField(card,'host').value=value.host;connectorField(card,'port').value=String(value.port);connectorField(card,'pathPatterns').value=value.pathPatterns.join('\\n');connectorField(card,'timeoutMs').value=String(value.timeoutMs);connectorField(card,'maxBodyBytes').value=String(value.maxBodyBytes);connectorField(card,'authType').value=value.auth.type;connectorField(card,'username').value=value.auth.type==='basic'?value.auth.username:'';connectorField(card,'secret').value='';const configured=value.auth.secret===MASKED_SECRET;card.querySelector('[data-secret-hint]').textContent=configured?'Secret configuré — laisser vide pour le conserver.':'Aucun secret configuré — saisir une nouvelle valeur avant l’enregistrement.';const isGitea=value.id==='gitea';connectorField(card,'id').readOnly=isGitea;const remove=card.querySelector('[data-remove-connector]');remove.disabled=isGitea;remove.title=isGitea?'Le connecteur Gitea historique est requis.':'';remove.addEventListener('click',()=>{card.remove();markDirty('connectors-form')});
  ['id','scheme','host','port'].forEach(name=>connectorField(card,name).addEventListener('input',()=>updateConnectorTitle(card)));
  connectorField(card,'authType').addEventListener('change',()=>updateConnectorAuth(card));
  card.querySelector('[data-toggle-connector]').addEventListener('click',()=>setConnectorOpen(card,!isConnectorOpen(card)));
  // Un champ invalide dans une fiche repliée bloquerait l'envoi sans rien montrer.
  card.addEventListener('invalid',()=>setConnectorOpen(card,true),true);
  const list=byId('connectors');card.classList.add('cable-'+list.querySelectorAll('.connector-card').length%6);
  updateConnectorTitle(card);updateConnectorAuth(card);list.appendChild(card);setupDiscovery(card,value);
  if(!connector){setConnectorOpen(card,true);connectorField(card,'id').focus();document.dispatchEvent(new CustomEvent('keso:connector-added'))}}
const selections=new WeakMap();
const discoveries=new WeakMap();
function autoDiscoveryIds(){
  return [...byId('connectors').querySelectorAll('.connector-card')]
    .filter(card=>!card.dataset.originalId&&card.querySelector('[data-auto]').checked)
    .map(card=>connectorField(card,'id').value.trim());
}
function operationLabel(op){
  const field=p=>p.name+' ('+p.type+', '+(p.required?'obligatoire':'facultatif')+')';
  const parts=op.parameters.map(p=>p.in+' '+field(p));
  if(op.body)parts.push('body '+(op.body.required?'obligatoire':'facultatif')+' : '+op.body.properties.map(field).join(', '));
  return parts.join(' · ')||'Aucun paramètre';
}
const DISCOVERY_ERRORS={
  discovery_document_not_found:'aucune description OpenAPI en JSON aux emplacements habituels. Indiquez son chemin ou collez la description.',
  discovery_path_not_allowed:'ce chemin ne fait pas partie des chemins autorisés du connecteur. Ajoutez-le, enregistrez, puis relancez la recherche.',
  discovery_timeout:'le service a mis trop de temps à répondre. Réessayez ou collez la description.',
  invalid_discovery_document:'cette description n’est pas un document OpenAPI 3 ou Swagger 2 exploitable.',
  invalid_discovery_request:'chemin invalide. Indiquez un chemin commençant par /, sans paramètres.',
  connector_not_found:'connecteur inconnu. Enregistrez-le d’abord.',
  forbidden:'réservée aux administrateurs.',
};
function discoveryError(error){
  if(error.status===413)return 'description trop volumineuse. Indiquez plutôt son chemin.';
  return Object.hasOwn(DISCOVERY_ERRORS,error.message)?DISCOVERY_ERRORS[error.message]:error.message;
}
const IGNORED_REASONS={
  unsupported_body_media_type:'envoi de fichier ou format autre que JSON',
  unsupported_parameter_location:'en-tête ou cookie obligatoire',
  unsupported_schema:'structure de données non prise en charge',
  unsupported_body_schema:'structure de données non prise en charge',
  unsupported_type:'type de donnée non pris en charge',
  unsupported_body_method:'suppression ou lecture qui exige un corps de requête',
  invalid_operation_path:'forme de chemin non prise en charge',
  invalid_parameter_name:'nom de paramètre non pris en charge',
};
const DISCOVERY_NOTES={
  'operation_ignored: path_not_allowed':'Des opérations sont hors des chemins autorisés du connecteur et ne sont pas proposées.',
  operation_limit:'Cette description est très longue : seules ses 1000 premières opérations ont été lues.',
};
/** Une ligne par raison plutôt qu'une par opération écartée. */
function groupWarnings(messages){
  const reasons=new Map(),others=[];
  messages.forEach(message=>{
    const match=/^operation_\\d+_ignored: (.+)$/.exec(message);
    if(!match){others.push(Object.hasOwn(DISCOVERY_NOTES,message)?DISCOVERY_NOTES[message]:message);return}
    const reason=Object.hasOwn(IGNORED_REASONS,match[1])?IGNORED_REASONS[match[1]]:match[1];
    reasons.set(reason,(reasons.get(reason)||0)+1);
  });
  return [...[...reasons].map(([reason,total])=>total+(total>1?' opérations écartées : ':' opération écartée : ')+reason+'.'),...others];
}
function byName(a,b){return a.name<b.name?-1:a.name>b.name?1:0}
function canonicalOperation(op){
  const field=p=>p.in===undefined?{name:p.name,type:p.type,required:!!p.required}:{name:p.name,in:p.in,type:p.type,required:!!p.required};
  const body=op.body?{required:!!op.body.required,properties:(op.body.properties||[]).map(field).sort(byName)}:null;
  return JSON.stringify({method:op.method,path:op.path,parameters:(op.parameters||[]).map(field).sort(byName),body});
}
function routeKey(op){return op.method+' '+op.path}
function setupDiscovery(card,value){
  const get=key=>card.querySelector('[data-'+key+']');
  get('new').hidden=!!value.id;
  get('saved').hidden=!value.id;
  const selected=new Map((value.operations||[]).map(op=>[op.name,op]));
  selections.set(card,()=>{
    if(selected.size>100)throw new Error('Limite de 100 opérations par connecteur.');
    const routes=new Map();
    selected.forEach(op=>{
      const other=routes.get(routeKey(op));
      if(other)throw new Error('Les opérations '+value.id+'.'+other+' et '+value.id+'.'+op.name+' ciblent toutes deux '+routeKey(op)+'. Gardez-en une seule.');
      routes.set(routeKey(op),op.name);
    });
    return [...selected.values()];
  });
  const list=get('operations'),filter=get('filter'),warnings=get('warnings'),status=get('status');
  function count(){
    get('count').textContent=selected.size+' sélectionnée(s) sur 100 maximum';
    get('connector-tools').textContent=selected.size===0?'':selected.size+(selected.size>1?' opérations publiées':' opération publiée');
  }
  function applyFilter(){
    const term=filter.value.trim().toLowerCase();
    list.querySelectorAll('.operation').forEach(row=>{row.hidden=!row.textContent.toLowerCase().includes(term)});
  }
  filter.addEventListener('input',applyFilter);
  [filter,get('path')].forEach(input=>input.addEventListener('keydown',event=>{if(event.key==='Enter')event.preventDefault()}));
  function warn(message){
    const note=document.createElement('p');note.className='notice warning';note.textContent=message;warnings.appendChild(note);
  }
  function render(operations){
    const choices=new Map(selected);
    const owners=new Map([...selected.values()].map(op=>[routeKey(op),op.name]));
    operations.forEach(op=>{
      const old=selected.get(op.name);
      const owner=owners.get(routeKey(op));
      if(old){if(canonicalOperation(old)!==canonicalOperation(op))warn(op.name+' existe déjà. Définition conservée. Pour la remplacer, décochez-la puis relancez la recherche.')}
      else if(owner!==undefined)warn(routeKey(op)+' est déjà sélectionnée sous le nom '+value.id+'.'+owner+'. Décochez l’ancienne opération, enregistrez, puis relancez la recherche pour adopter '+value.id+'.'+op.name+'.');
      else choices.set(op.name,op);
    });
    list.replaceChildren();filter.value='';get('preview').hidden=choices.size===0;count();
    choices.forEach(op=>{
      const row=document.createElement('label');row.className='operation';
      const box=document.createElement('input');box.type='checkbox';box.checked=selected.has(op.name);
      box.addEventListener('change',()=>{
        if(box.checked){
          const twin=[...selected.values()].find(other=>other.name!==op.name&&routeKey(other)===routeKey(op));
          if(twin){box.checked=false;warn(routeKey(op)+' est déjà cochée sous le nom '+value.id+'.'+twin.name+'. Décochez-la avant de choisir '+value.id+'.'+op.name+'.');return}
          selected.set(op.name,op);
        }else selected.delete(op.name);
        markDirty('connectors-form');count();
      });
      const part=(tag,className,text)=>{const node=document.createElement(tag);node.className=className;node.textContent=text;return node};
      const write=op.method!=='GET';
      const info=part('span','info','');
      info.append(part('strong','',value.id+'.'+op.name),part('span','sr-only',' — '+op.method+' '),part('small','mono',op.path),part('small','',operationLabel(op)));
      const method=part('span','method'+(write?' write':''),op.method);method.setAttribute('aria-hidden','true');
      row.append(box,method,info);
      if(write)row.appendChild(part('span','tag-write','ÉCRITURE'));
      list.appendChild(row);
    });
  }
  render([]);
  const button=get('discover'),destination=get('destination');
  function destinationChanged(){
    if(!value.id)return false;
    const type=connectorField(card,'authType').value;
    const username=type==='basic'?connectorField(card,'username').value.trim():'';
    const saved=value.auth.type==='basic'?value.auth.username:'';
    return connectorField(card,'scheme').value!==value.scheme||connectorField(card,'host').value.trim()!==value.host||Number(connectorField(card,'port').value)!==value.port||type!==value.auth.type||username!==saved;
  }
  let stale=false;
  function checkDestination(){
    const changed=destinationChanged();
    if(changed===stale)return;
    stale=changed;
    button.disabled=changed;
    button.title=changed?'Enregistrez d’abord la destination.':'';
    destination.hidden=!changed;
    destination.textContent=changed?'Destination modifiée : enregistrez d’abord la destination avant toute recherche. Les '+selected.size+' opération(s) sélectionnée(s) seront appliquées à la nouvelle destination : revérifiez-les, et réaccordez les droits des jetons concernés.':'';
    if(changed){warnings.replaceChildren();status.textContent='';render([])}
  }
  ['input','change'].forEach(type=>card.addEventListener(type,checkDestination));
  async function discover(){
    const path=get('path').value.trim(),raw=get('document').value.trim();
    if(destinationChanged()){status.textContent='Enregistrez d’abord la destination.';return}
    setBusy(button,true);status.textContent='Recherche en cours…';
    try{
      if(connectorField(card,'id').value.trim()!==value.id)throw new Error('Enregistrez le nouvel identifiant.');
      const payload={connectorId:value.id};
      if(path&&raw)throw new Error('Choisissez le chemin ou le document JSON.');
      if(path){
        if(!path.startsWith('/')||path.startsWith('//')||path.includes('\\\\'))throw new Error('Indiquez un chemin relatif à l’origine commençant par /.');
        payload.path=path;
      }
      if(raw){
        try{payload.document=JSON.parse(raw)}catch{throw new Error('JSON invalide.')}
        if(!payload.document||typeof payload.document!=='object'||Array.isArray(payload.document))throw new Error('Un objet JSON est attendu.');
      }
      const {body}=await requestJson('/api/connectors/discover',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(payload)});
      status.textContent=body.title+' '+body.version+' · '+body.source+' · '+body.operations.length+' opération(s) trouvée(s). Sélection conservée.';
      warnings.replaceChildren();groupWarnings(body.warnings).forEach(warn);render(body.operations);
    }catch(error){status.textContent='Recherche impossible : '+discoveryError(error)}
    finally{setBusy(button,false)}
  }
  button.addEventListener('click',discover);discoveries.set(card,discover);
}
/** Les fiches ouvertes le restent après un enregistrement, qui les reconstruit toutes. */
function renderConnectors(connectors){
  const list=byId('connectors');
  const open=new Set([...list.querySelectorAll('.connector-card')].filter(isConnectorOpen).map(card=>connectorField(card,'id').value.trim()));
  list.replaceChildren();connectors.forEach(connector=>addConnector(connector));
  list.querySelectorAll('.connector-card').forEach(card=>{if(open.has(card.dataset.originalId))setConnectorOpen(card,true)});
}
function renderFlatConfig(config){const target=byId('flat-config');target.replaceChildren();Object.keys(config).filter(key=>key!=='connectors').sort().forEach(key=>{const row=document.createElement('tr');const name=document.createElement('td');name.className='mono';name.textContent=key;const value=document.createElement('td');value.className='mono';value.textContent=JSON.stringify(config[key]);row.append(name,value);target.appendChild(row)})}
function populate(config,reason){currentConfig={...config,connectors:config.connectors.map(normalizeConnector)};setValue('dashboardAuthProvider',config.dashboardAuthProvider);setValue('proxyTrustIps',config.proxyTrustIps.join('\\n'));setValue('corsAllowedOrigin',config.corsAllowedOrigin);setValue('cloudflareTeamDomain',config.cloudflareTeamDomain);setValue('cloudflareAudience',config.cloudflareAudience);setValue('cloudflareAllowedEmails',config.cloudflareAllowedEmails.join('\\n'));setValue('dashboardAdminEmails',config.dashboardAdminEmails.join('\\n'));renderConnectors(currentConfig.connectors);setValue('mcpRateLimit',config.mcpRateLimit);setValue('mcpRateWindowMs',config.mcpRateWindowMs);setValue('apiRateLimit',config.apiRateLimit);setValue('apiRateWindowMs',config.apiRateWindowMs);setValue('giteaScheme',config.giteaScheme);setValue('giteaHost',config.giteaHost);setValue('giteaPort',config.giteaPort);setValue('giteaPaths',config.giteaPaths.join('\\n'));setValue('giteaTimeoutMs',config.giteaTimeoutMs);setValue('giteaMaxBodyBytes',config.giteaMaxBodyBytes);byId('proxySharedSecret').value='';byId('proxySecretHint').textContent=config.proxySharedSecret===MASKED_SECRET?'Secret configuré — laisser vide pour le conserver.':'Aucun secret configuré.';updateProviderWarning();renderSecurityChecks(config);renderFlatConfig(config);Object.keys(FORM_LABELS).forEach(clearDirty);document.dispatchEvent(new CustomEvent('keso:config-updated',{detail:{config,reason:reason||'load'}}))}
function readConnectors(){return [...byId('connectors').querySelectorAll('.connector-card')].map(card=>{const id=connectorField(card,'id').value.trim();const originalId=card.dataset.originalId;const authType=connectorField(card,'authType').value;const existing=currentConfig.connectors.find(connector=>connector.id===originalId);const enteredSecret=connectorField(card,'secret').value;const mayPreserve=existing&&originalId===id&&existing.auth.type===authType;const secret=enteredSecret!==''?enteredSecret:(mayPreserve?existing.auth.secret:null);if(enteredSecret===''&&!mayPreserve)throw new Error('Le connecteur '+(id||'sans identifiant')+' exige un nouveau secret.');const auth=authType==='basic'?{type:'basic',username:connectorField(card,'username').value.trim(),secret}:{type:'bearer',secret};return {id,scheme:connectorField(card,'scheme').value,host:connectorField(card,'host').value.trim(),port:Number(connectorField(card,'port').value),pathPatterns:splitLines(connectorField(card,'pathPatterns').value),timeoutMs:Number(connectorField(card,'timeoutMs').value),maxBodyBytes:Number(connectorField(card,'maxBodyBytes').value),operations:selections.get(card)(),auth}})}
function readSecurity(){return {dashboardAuthProvider:byId('dashboardAuthProvider').value,proxyTrustIps:splitLines(byId('proxyTrustIps').value),cloudflareTeamDomain:byId('cloudflareTeamDomain').value.trim()||null,cloudflareAudience:byId('cloudflareAudience').value.trim()||null,cloudflareAllowedEmails:splitLines(byId('cloudflareAllowedEmails').value).map(email=>email.toLowerCase()),dashboardAdminEmails:splitLines(byId('dashboardAdminEmails').value).map(email=>email.toLowerCase()),corsAllowedOrigin:byId('corsAllowedOrigin').value.trim()||null,mcpRateLimit:numberValue('mcpRateLimit'),mcpRateWindowMs:numberValue('mcpRateWindowMs'),apiRateLimit:numberValue('apiRateLimit'),apiRateWindowMs:numberValue('apiRateWindowMs')}}
function readConnectorSection(){return {connectors:readConnectors()}}
function readLegacy(){return {giteaScheme:byId('giteaScheme').value,giteaHost:byId('giteaHost').value.trim(),giteaPort:numberValue('giteaPort'),giteaPaths:splitLines(byId('giteaPaths').value),giteaTimeoutMs:numberValue('giteaTimeoutMs'),giteaMaxBodyBytes:numberValue('giteaMaxBodyBytes')}}
function assertInteger(value,min,max,label){if(!Number.isInteger(value)||value<min||value>max)throw new Error(label+' doit être un entier entre '+min+' et '+max+'.')}function isIpv4(value){const parts=value.split('.');return parts.length===4&&parts.every(part=>/^\\d{1,3}$/.test(part)&&Number(part)<=255&&String(Number(part))===part)}function isIpv6(value){if(!value.includes(':'))return false;try{return new URL('http://['+value+']/').hostname.startsWith('[')}catch{return false}}function isIpOrCidr(value){const parts=value.split('/');if(parts.length>2)return false;const address=parts[0];const family=isIpv4(address)?4:(isIpv6(address)?6:0);if(family===0)return false;if(parts.length===1)return true;return /^\\d+$/.test(parts[1])&&Number(parts[1])<=(family===4?32:128)}
function assertHost(host){if(host===''||/[\\/@]/.test(host))throw new Error('Chaque hôte doit être un nom ou une IP, sans schéma, port ni chemin.')}function assertPaths(paths){if(paths.length===0||paths.some(path=>!path.startsWith('/')))throw new Error('Chaque connecteur exige au moins un chemin commençant par /.')}
function validateSecurity(config){if(config.dashboardAuthProvider==='proxy-trust'){if(config.proxyTrustIps.length===0)throw new Error('Le provider proxy-trust exige au moins une IP ou un CIDR de confiance.');if(byId('proxySharedSecret').value===''&&currentConfig.proxySharedSecret!==MASKED_SECRET)throw new Error('Le provider proxy-trust exige un secret partagé.')}if(config.proxyTrustIps.some(entry=>!isIpOrCidr(entry)))throw new Error('Les IPs du proxy doivent être des adresses IP ou CIDR valides.');if(byId('proxySharedSecret').value!==''&&byId('proxySharedSecret').value.length<32)throw new Error('Le secret du proxy doit contenir au moins 32 caractères.');if(config.dashboardAuthProvider==='cloudflare-access'){if(config.cloudflareTeamDomain===null||config.cloudflareAudience===null||config.cloudflareAllowedEmails.length===0)throw new Error('cloudflare-access exige le domaine, l’audience et au moins un e-mail autorisé.');if(!/^[a-z0-9-]+(?:\\.cloudflareaccess\\.com)?$/i.test(config.cloudflareTeamDomain))throw new Error('Le domaine d’équipe Cloudflare Access est invalide.');if(config.cloudflareAllowedEmails.some(email=>!/^\\S+@\\S+$/.test(email)))throw new Error('La liste Cloudflare Access contient un e-mail invalide.')}if(config.dashboardAdminEmails.some(identity=>!/^[^\\s,\\p{Cc}]+$/u.test(identity)||identity.length>254))throw new Error('La liste des identités administrateur contient une identité invalide (e-mail ou nom proxy-trust : non vide, sans espace, virgule ni caractère de contrôle, 254 caractères max).');if(config.corsAllowedOrigin!==null){let parsed;try{parsed=new URL(config.corsAllowedOrigin)}catch{throw new Error('L’origine CORS doit être une origine HTTPS exacte.')}if(parsed.protocol!=='https:'||parsed.origin!==config.corsAllowedOrigin||parsed.pathname!=='/'||parsed.search!==''||parsed.hash!==''||config.corsAllowedOrigin.includes('*'))throw new Error('L’origine CORS doit être une origine HTTPS exacte, sans joker ni chemin.')}assertInteger(config.mcpRateLimit,1,100000,'La limite MCP');assertInteger(config.mcpRateWindowMs,1000,3600000,'La fenêtre MCP');assertInteger(config.apiRateLimit,1,100000,'La limite API');assertInteger(config.apiRateWindowMs,1000,3600000,'La fenêtre API')}
function validateConnectorSection(config){if(config.connectors.length===0)throw new Error('Au moins un connecteur est requis.');const ids=new Set();config.connectors.forEach(connector=>{if(!/^[a-z0-9-]+$/.test(connector.id)||ids.has(connector.id))throw new Error('Les identifiants de connecteur doivent être des slugs uniques en minuscules.');ids.add(connector.id);assertHost(connector.host);assertPaths(connector.pathPatterns);if(connector.auth.type==='basic'&&connector.auth.username==='')throw new Error('Le login est obligatoire en mode Login + mot de passe.');assertInteger(connector.port,1,65535,'Le port du connecteur '+connector.id);assertInteger(connector.timeoutMs,1,600000,'Le timeout du connecteur '+connector.id);assertInteger(connector.maxBodyBytes,1024,1073741824,'La taille maximale du connecteur '+connector.id)});if(!ids.has('gitea'))throw new Error('Le connecteur Gitea historique est requis.')}
function validateLegacy(config){if(config.giteaScheme!=='http'&&config.giteaScheme!=='https')throw new Error('giteaScheme doit valoir http ou https.');assertHost(config.giteaHost);assertPaths(config.giteaPaths);assertInteger(config.giteaPort,1,65535,'giteaPort');assertInteger(config.giteaTimeoutMs,1,600000,'giteaTimeoutMs');assertInteger(config.giteaMaxBodyBytes,1024,1073741824,'giteaMaxBodyBytes')}
function changedPayload(candidate,withProxySecret){const payload={};Object.keys(candidate).forEach(key=>{if(!sameValue(candidate[key],currentConfig[key]))payload[key]=candidate[key]});const proxySecret=byId('proxySharedSecret').value;if(withProxySecret&&proxySecret!=='')payload.proxySharedSecret=proxySecret;return payload}async function loadConfig(){const result=await requestJson('/api/config');populate(result.body.config)}
function bindSection(formId,buttonId,resultId,read,validate,withProxySecret){const form=byId(formId);
  // Les champs de recherche d'outils ne font pas partie de la configuration.
  ['input','change'].forEach(type=>form.addEventListener(type,event=>{if(!event.target.matches('[data-path],[data-document],[data-filter]'))markDirty(formId)}));
  form.addEventListener('submit',async event=>{event.preventDefault();if(currentConfig===null){showResult(resultId,'Configuration non chargée.',false);return}const others=[...dirtyForms].filter(id=>id!==formId).map(id=>FORM_LABELS[id]);if(others.length>0&&!window.confirm('Les modifications non enregistrées de '+others.join(', ')+' seront rechargées. Continuer ?'))return;const button=byId(buttonId);setBusy(button,true);showResult(resultId,'Validation en cours…',true);try{const candidate=read();validate(candidate);const payload=changedPayload(candidate,withProxySecret);if(Object.keys(payload).length===0){clearDirty(formId);showResult(resultId,'Aucune modification à appliquer.',true);return}const auto=formId==='connectors-form'?autoDiscoveryIds():[];const result=await requestJson('/api/config',{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify(payload)});populate(result.body.config,'update');auto.forEach(id=>{const card=[...byId('connectors').querySelectorAll('.connector-card')].find(item=>item.dataset.originalId===id);if(card)discoveries.get(card)()});showResult(resultId,'Configuration appliquée (HTTP '+result.status+'). Diff audité : '+result.body.audit.changedKeys.join(', ')+'.',true)}catch(error){showResult(resultId,'Erreur '+(error.status||'de validation')+' : '+error.message,false)}finally{setBusy(button,false)}})}
byId('dashboardAuthProvider').addEventListener('change',updateProviderWarning);byId('add-connector').addEventListener('click',()=>{addConnector();markDirty('connectors-form')});
bindSection('config-form','apply','result',readSecurity,validateSecurity,true);bindSection('connectors-form','apply-connectors','connectors-result',readConnectorSection,validateConnectorSection,false);bindSection('legacy-form','apply-legacy','legacy-result',readLegacy,validateLegacy,false);
function patchGiteaBootstrap(){if(currentConfig===null)return;const gitea=currentConfig.connectors.find(connector=>connector.id==='gitea');if(gitea)gitea.auth.secret=MASKED_SECRET;currentConfig.giteaToken=MASKED_SECRET;const card=[...byId('connectors').querySelectorAll('.connector-card')].find(node=>connectorField(node,'id').value.trim()==='gitea');if(card)card.querySelector('[data-secret-hint]').textContent='Secret configuré — laisser vide pour le conserver.'}
async function syncGiteaBootstrap(){if(dirtyForms.size===0){try{const result=await requestJson('/api/config');populate(result.body.config,'update')}catch(error){patchGiteaBootstrap();['result','connectors-result','legacy-result'].forEach(id=>showResult(id,'Rechargement après bootstrap : erreur '+(error.status||'')+' : '+error.message,false))}return}patchGiteaBootstrap()}
document.addEventListener('keso:gitea-bootstrapped',()=>{syncGiteaBootstrap()});
loadConfig().catch(error=>{const message='Erreur '+(error.status||'')+' : '+error.message;['result','connectors-result','legacy-result'].forEach(id=>showResult(id,message,false));byId('security-checks').replaceChildren();byId('overview-alerts').replaceChildren(checkItem(['warn',error.status===403?'Configuration réservée aux administrateurs.':message]))});
})();
`;
