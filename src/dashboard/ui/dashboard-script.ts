import { DASHBOARD_SECTIONS } from "./markup.js";
import { reachFunction } from "./reach.js";

/**
 * `/dashboard.js` : routeur, panneau de brassage, identité, jetons, audit.
 * Enveloppé dans une IIFE : il partage la portée globale avec
 * `/config.js`, et les deux communiquent par événements `keso:*`.
 */
export const dashboardScript = `
'use strict';
(()=>{
const SECTIONS=${JSON.stringify(DASHBOARD_SECTIONS.map((section) => section.id))};
const DEFAULT_SECTION=location.pathname==='/config'?'securite':'vue-ensemble';
const CABLES=6;
const BAY_LIMIT=12;
const byId=id=>document.getElementById(id);
const loaded=new Set();
let currentSection=null;
let availableScopes=null;
let sessionPermissions=[];
let connectors=[];
let catalog=[];
let profiles=[];
let tokens=[];
let auditEntries=[];

function make(tag,className,text){const node=document.createElement(tag);if(className)node.className=className;if(text!==undefined)node.textContent=text;return node}
function plural(count,one,many){return count+' '+(count>1?many:one)}
${reachFunction}
async function requestJson(path,init){
  const response=await reach(path,init);
  let body={};
  try{body=await response.json()}catch{}
  if(!response.ok){const error=new Error(body.error||'request_failed');error.status=response.status;throw error}
  return body;
}
function setBusy(button,busy,label){button.disabled=busy;button.classList.toggle('is-loading',busy);button.setAttribute('aria-busy',String(busy));if(label!==undefined&&!busy)button.textContent=label}
function showError(error){const target=byId('page-error');target.textContent='Erreur '+(error.status||'')+' : '+error.message;target.hidden=false}
function clearError(){byId('page-error').hidden=true}
function formatDate(value,timeStyle){
  if(!value)return '—';
  const date=new Date(value);
  return Number.isNaN(date.getTime())?'—':new Intl.DateTimeFormat('fr-FR',timeStyle?{dateStyle:'medium',timeStyle}:{dateStyle:'medium'}).format(date);
}
function emptyRow(columns,message){const row=make('tr');const cell=make('td','empty-state',message);cell.colSpan=columns;row.appendChild(cell);return row}
function chipList(values,emptyLabel){
  const list=make('div','chip-list');
  if(values.length===0)list.appendChild(make('span','muted',emptyLabel));
  values.forEach(value=>list.appendChild(make('span','chip',value)));
  return list;
}
function renderDefinitions(target,items){
  target.replaceChildren();
  items.forEach(([label,value])=>{
    const item=make('div');const description=make('dd');
    if(typeof value==='string')description.textContent=value;else description.appendChild(value);
    item.append(make('dt','',label),description);target.appendChild(item);
  });
}

/* Routeur */
function sectionFromHash(hash){const match=/^#\\/([a-z-]+)$/.exec(hash||'');return match!==null&&SECTIONS.includes(match[1])?match[1]:null}
function setNavOpen(open){byId('sidebar').classList.toggle('is-open',open);byId('sidebar-backdrop').hidden=!open;byId('nav-toggle').setAttribute('aria-expanded',String(open));document.body.classList.toggle('nav-open',open)}
function showSection(section,focus){
  currentSection=section;
  document.querySelectorAll('[data-section]').forEach(panel=>{panel.hidden=panel.dataset.section!==section});
  document.querySelectorAll('[data-nav]').forEach(link=>{if(link.dataset.nav===section)link.setAttribute('aria-current','page');else link.removeAttribute('aria-current')});
  const heading=byId('title-'+section);
  byId('section-title').textContent=heading.textContent;
  document.title=heading.textContent+' — Keso';
  setNavOpen(false);
  if(focus)heading.focus();
  document.dispatchEvent(new CustomEvent('keso:section',{detail:{section}}));
}
function route(focus){
  const hash=location.hash;
  const section=sectionFromHash(hash);
  if(section!==null){showSection(section,focus);return}
  if(hash.startsWith('#/')){history.replaceState(null,'',location.pathname+location.search+'#/'+DEFAULT_SECTION);showSection(DEFAULT_SECTION,focus);return}
  if(currentSection===null)showSection(DEFAULT_SECTION,false);
}

/*
 * Services et outils. Un service est un connecteur ; sa couleur suit l'ordre de
 * la configuration, ou celui du catalogue pour une session sans config:write.
 */
const toolsByScope=new Map();
const toolsById=new Map();
const routes=new Map();
const cables=new Map();
function serviceOf(tool){const name=tool.name||tool.toolId;return name.split('.')[0]}
function cableClass(service){return service==='admin'?'cable-admin':service==='profils'?'cable-profile':cables.has(service)?'cable-'+cables.get(service):''}
function profileOf(scope){return profiles.find(profile=>profile.scope===scope)}
/** Droits effectifs : chaque profil est remplacé par ses outils, comme côté serveur. */
function effectiveScopes(scopes){
  const out=new Set();
  scopes.forEach(scope=>{if(scope.startsWith('profile:')){const profile=profileOf(scope);(profile?profile.scopes:[]).forEach(granted=>out.add(granted))}else out.add(scope)});
  return [...out];
}
function indexServices(){
  toolsByScope.clear();toolsById.clear();routes.clear();cables.clear();
  connectors.forEach(connector=>(connector.operations||[]).forEach(op=>routes.set(connector.id+'.'+op.name,op.method+' '+op.path)));
  [...connectors.map(connector=>connector.id),...catalog.map(serviceOf)].forEach(service=>{if(!cables.has(service))cables.set(service,cables.size%CABLES)});
  catalog.forEach(tool=>{
    toolsById.set(tool.toolId,tool);
    if(!toolsByScope.has(tool.requiredScope))toolsByScope.set(tool.requiredScope,[]);
    toolsByScope.get(tool.requiredScope).push(tool);
  });
}
/** Ce qu'ouvre un scope : service, nom lisible et description de l'outil. */
function describeScope(scope){
  if(scope==='config:write')return {service:'admin',name:scope,detail:'Modifier toute la configuration de Keso'};
  if(scope.startsWith('profile:')){
    const profile=profileOf(scope);
    return {service:'profils',name:profile?profile.name:scope.slice(8),detail:profile?plural(profile.scopes.length,'outil','outils'):'Profil supprimé : n’ouvre plus rien'};
  }
  const tools=toolsByScope.get(scope);
  if(tools===undefined)return {service:null,name:scope,detail:''};
  return {service:serviceOf(tools[0]),name:tools.map(tool=>tool.name||tool.toolId).join(', '),detail:tools.map(tool=>routes.get(tool.name)||tool.description||'').filter(Boolean).join(', ')};
}
function groupByService(scopes){
  const groups=new Map();
  scopes.map(scope=>({scope,...describeScope(scope)})).forEach(item=>{if(!groups.has(item.service))groups.set(item.service,[]);groups.get(item.service).push(item)});
  return groups;
}
function serviceTitle(service){return service===null?'Hors catalogue':service==='admin'?'Administration de Keso':service==='profils'?'Profils':service}

/* Panneau de brassage */
function bayEnd(className,href,title,detail,key){
  const item=make('li','');const link=make('a','bay-end '+className);link.href=href;link.dataset.end=key;
  const label=make('span','bay-label');label.append(make('strong','',title),make('span','',detail));
  link.append(label);item.appendChild(link);
  return {item,link,label};
}
function jack(className){const ring=make('span','jack '+(className||''));ring.setAttribute('aria-hidden','true');return ring}
function renderPatchbay(){
  const bay=byId('patchbay');
  const active=tokens.filter(token=>!token.revokedAt);
  const shown=active.slice(0,BAY_LIMIT);
  const reach=shown.map(token=>{const groups=groupByService(effectiveScopes(token.scopes));groups.delete(null);return groups});
  const services=[...cables.keys()];
  if(reach.some(groups=>groups.has('admin')))services.push('admin');
  bay.replaceChildren();
  if(services.length===0&&shown.length===0){bay.appendChild(make('p','bay-empty','Aucun service ni jeton pour l’instant.'));return}
  const left=make('ul','bay-side');const right=make('ul','bay-side');
  const wires=document.createElementNS('http://www.w3.org/2000/svg','svg');
  wires.setAttribute('class','bay-wires');wires.setAttribute('viewBox','0 0 100 100');wires.setAttribute('preserveAspectRatio','none');wires.setAttribute('aria-hidden','true');
  const links=[];
  const position=(index,count)=>(index+.5)*100/count;
  shown.forEach((token,row)=>{
    const groups=reach[row];
    const names=[...groups.keys()];
    const total=[...groups.values()].reduce((sum,items)=>sum+items.length,0);
    const end=bayEnd('bay-token','#/jetons',token.name,total===0?'aucun outil':plural(total,'outil','outils'),'t'+row);
    end.link.setAttribute('aria-label',token.name+' : '+(names.length===0?'aucun accès':names.map(service=>serviceTitle(service)+' ('+plural(groups.get(service).length,'outil','outils')+')').join(', ')));
    const dots=make('span','bay-reach');names.forEach(service=>dots.appendChild(jack(cableClass(service))));
    end.link.append(dots,jack());left.appendChild(end.item);
    groups.forEach((items,service)=>{
      const from=position(row,shown.length);const to=position(services.indexOf(service),services.length);
      const wire=document.createElementNS('http://www.w3.org/2000/svg','path');
      wire.setAttribute('d','M0 '+from+' C45 '+from+' 55 '+to+' 100 '+to);
      wire.setAttribute('vector-effect','non-scaling-stroke');
      wire.setAttribute('class',cableClass(service)+' wire-'+(items.length<3?1:items.length<8?2:3));
      wires.appendChild(wire);links.push({wire,from:'t'+row,to:'s'+service});
    });
  });
  if(shown.length===0)left.appendChild(make('li','bay-empty','Aucun jeton actif.'));
  services.forEach(service=>{
    const connector=connectors.find(item=>item.id===service);
    const plugged=reach.filter(groups=>groups.has(service)).length;
    const address=connector?connector.host+':'+connector.port:service==='admin'?'Configuration':'';
    const end=bayEnd(cableClass(service),service==='admin'?'#/securite':'#/connecteurs',serviceTitle(service),[address,plugged===0?'aucun jeton':plural(plugged,'jeton','jetons')].filter(Boolean).join(' · '),'s'+service);
    end.link.replaceChildren(jack(),end.label);right.appendChild(end.item);
  });
  bay.append(left,wires,right);
  if(active.length>shown.length)left.appendChild(make('li','bay-empty',plural(active.length-shown.length,'autre jeton','autres jetons')+' dans Jetons'));
  const ends=[...bay.querySelectorAll('.bay-end')];
  function highlight(key){
    const lit=new Set([key]);
    links.forEach(link=>{const on=key===null||link.from===key||link.to===key;link.wire.setAttribute('class',link.wire.getAttribute('class').replace(' is-dim','')+(on?'':' is-dim'));if(on){lit.add(link.from);lit.add(link.to)}});
    ends.forEach(end=>end.classList.toggle('is-dim',key!==null&&!lit.has(end.dataset.end)));
  }
  ends.forEach(end=>{['mouseenter','focus'].forEach(type=>end.addEventListener(type,()=>highlight(end.dataset.end)));['mouseleave','blur'].forEach(type=>end.addEventListener(type,()=>highlight(null)))});
}

/* Identité */
async function loadIdentity(){
  const {identity}=await requestJson('/api/me');
  sessionPermissions=identity.permissions||[];
  byId('sidebar-user').textContent=identity.email||identity.name;
  renderDefinitions(byId('identity'),[['Utilisateur',identity.name],['E-mail',identity.email||'—'],['Provider',identity.provider],['Acteur d’audit',identity.actor],['Rôles',chipList(identity.roles,'Aucun rôle')],['Scopes déclarés',chipList(identity.scopes,'Aucun scope déclaré')],['Permissions effectives',chipList(identity.permissions,'Aucune permission')]]);
}
function toggleDiscovery(){document.querySelectorAll('.discovery').forEach(section=>{section.hidden=!sessionPermissions.includes('config:write')})}

/* Scopes */
function scopeGroups(scopes,name,checked,withToggle){
  return [...groupByService(scopes)].map(([service,items])=>{
    const group=make('div','scope-group '+cableClass(service));
    const head=make('div','scope-group-head');head.append(jack(),make('strong','',serviceTitle(service)));
    const options=make('div','scope-options');
    const inputs=items.map(item=>{
      const label=make('label','scope-option');label.title=item.scope;
      const input=make('input');input.type='checkbox';input.name=name;input.value=item.scope;input.checked=checked.has(item.scope);
      const text=make('span');text.appendChild(make('b','',item.name));
      if(item.detail)text.append(make('span','sr-only',' — '),make('small','',item.detail));
      label.append(input,text);options.appendChild(label);
      return input;
    });
    if(withToggle&&inputs.length>1){
      const all=make('button','button ghost small','Tout cocher');all.type='button';all.setAttribute('aria-label','Tout cocher ou décocher pour '+serviceTitle(service));
      const refresh=()=>{all.textContent=inputs.every(input=>input.checked)?'Tout décocher':'Tout cocher'};
      all.addEventListener('click',()=>{const next=!inputs.every(input=>input.checked);inputs.forEach(input=>{input.checked=next});refresh()});
      options.addEventListener('change',refresh);refresh();head.appendChild(all);
    }
    group.append(head,options);
    return group;
  });
}
function scopeOptions(selected,name){
  const picker=make('fieldset','scope-picker');picker.setAttribute('aria-label','Outils autorisés');
  const canConfigWrite=sessionPermissions.includes('config:write');
  const validSelected=selected.filter(scope=>availableScopes.includes(scope)||(scope==='config:write'&&canConfigWrite));
  const grid=make('div','scope-grid');
  grid.append(...scopeGroups([...new Set([...availableScopes,...(canConfigWrite?['config:write']:[]),...validSelected])],name,new Set(selected),false));
  picker.appendChild(grid);
  const invalid=selected.filter(scope=>!validSelected.includes(scope));
  if(invalid.length>0){
    const others=invalid.filter(scope=>scope!=='config:write');const parts=[];
    if(others.length>0)parts.push('Scopes hors catalogue non modifiables : '+others.join(', ')+'. Ils seront retirés à l’enregistrement.');
    if(invalid.includes('config:write'))parts.push('config:write est réservé aux administrateurs, il sera retiré.');
    picker.appendChild(make('p','notice warning',parts.join(' ')));
  }
  return picker;
}
async function loadScopes(){const body=await requestJson('/api/tools');catalog=body.tools;profiles=body.profiles||[];availableScopes=[];refreshServices();renderProfiles()}
function renderScopes(){
  const target=byId('scopes');
  const checked=new Set([...target.querySelectorAll('input')].filter(input=>input.checked).map(input=>input.value));
  availableScopes=[...profiles.map(profile=>profile.scope),...toolsByScope.keys()];
  const scopes=[...availableScopes,...(sessionPermissions.includes('config:write')?['config:write']:[])];
  target.replaceChildren(...scopeGroups(scopes,'scope',checked,true));
  if(scopes.length===0)target.appendChild(make('span','empty-inline','Aucun scope disponible.'));
  document.querySelectorAll('[data-edit-token-scopes]').forEach(button=>{button.disabled=false;button.title=''});
}
/** Après un changement de catalogue, de configuration ou de jetons. */
function refreshServices(){
  indexServices();
  if(availableScopes!==null)renderScopes();
  accessCells.forEach((scopes,cell)=>renderAccess(cell,scopes));
  if(loaded.has('audit'))renderAudit();
  renderPatchbay();
}

/* Jetons */
const accessCells=new Map();
function renderAccess(cell,scopes){
  accessCells.set(cell,scopes);
  const list=make('div','access-list');
  if(scopes.length===0)list.appendChild(make('span','muted','Aucun accès'));
  groupByService(scopes).forEach((items,service)=>{
    const details=make('details','access '+cableClass(service));
    const summary=make('summary');summary.append(jack(),make('strong','',serviceTitle(service)),make('span','count',plural(items.length,'outil','outils')));
    const chips=make('div','chip-list');
    items.forEach(item=>{const chip=make('span','chip',item.name);chip.title=[item.detail,item.scope].filter(Boolean).join(' · ');chips.appendChild(chip)});
    details.append(summary,chips);list.appendChild(details);
  });
  cell.replaceChildren(list);
}
function actionButton(className,label,ariaLabel,onClick){const button=make('button','button small '+className,label);button.type='button';if(ariaLabel)button.setAttribute('aria-label',ariaLabel);button.addEventListener('click',()=>onClick(button));return button}
async function loadTokens(){
  tokens=(await requestJson('/api/tokens')).tokens;
  const target=byId('tokens');target.replaceChildren();accessCells.clear();
  byId('overview-tokens').textContent=String(tokens.filter(token=>!token.revokedAt).length);
  byId('tokens-status').textContent=tokens.length===0?'Aucun jeton':tokens.length+' jeton(s) affiché(s)';
  renderPatchbay();renderProfiles();
  if(loaded.has('audit'))renderAudit();
  if(tokens.length===0){target.appendChild(emptyRow(5,'Aucun jeton. Créez le premier ci-dessous.'));return}
  tokens.forEach(token=>{
    const row=make('tr','token-row'+(token.revokedAt?' revoked':''));
    const scopes=make('td');renderAccess(scopes,token.scopes);
    const status=make('td');status.appendChild(make('span','status-badge '+(token.revokedAt?'neutral':'ok'),token.revokedAt?'Révoqué':'Actif'));
    const actions=make('td','token-actions');
    if(token.scopes.includes('config:write')&&!sessionPermissions.includes('config:write'))actions.appendChild(make('span','muted','Réservé aux administrateurs'));
    else if(token.revokedAt)actions.appendChild(actionButton('danger','Supprimer','Supprimer le jeton révoqué '+token.name,button=>deleteToken(token,button)));
    else{
      const edit=actionButton('ghost','Éditer les scopes','Éditer les scopes du jeton '+token.name,()=>editTokenScopes(token,scopes,actions));
      edit.setAttribute('data-edit-token-scopes','');edit.disabled=availableScopes===null;edit.title=edit.disabled?'Catalogue des scopes indisponible.':'';
      actions.append(actionButton('danger','Révoquer','Révoquer le jeton '+token.name,button=>revokeToken(token,button)),edit);
    }
    row.append(make('td','',token.name),scopes,make('td','',formatDate(token.createdAt)),status,actions);
    target.appendChild(row);
  });
}
async function revokeToken(token,button){if(!window.confirm('Révoquer le jeton « '+token.name+' » ? Cette action est irréversible.'))return;clearError();setBusy(button,true);try{await requestJson('/api/tokens/'+encodeURIComponent(token.id)+'/revoke',{method:'POST'});await loadTokens()}catch(error){showError(error);setBusy(button,false,'Révoquer')}}
async function deleteToken(token,button){if(!window.confirm('Supprimer définitivement le jeton révoqué « '+token.name+' » ?'))return;clearError();setBusy(button,true);try{await requestJson('/api/tokens/'+encodeURIComponent(token.id),{method:'DELETE'});await loadTokens()}catch(error){showError(error);setBusy(button,false,'Supprimer')}}
function editTokenScopes(token,cell,actions){
  if(availableScopes===null){showError(new Error('Catalogue des scopes indisponible.'));return}
  clearError();accessCells.delete(cell);
  cell.replaceChildren(scopeOptions(token.scopes,'edited-scope'));
  const save=actionButton('primary','Enregistrer','',async button=>{
    const scopes=Array.from(cell.querySelectorAll('input')).filter(input=>input.checked).map(input=>input.value);
    setBusy(button,true);
    try{await requestJson('/api/tokens/'+encodeURIComponent(token.id),{method:'PATCH',headers:{'content-type':'application/json'},body:JSON.stringify({scopes})});await loadTokens()}
    catch(error){showError(error);setBusy(button,false,'Enregistrer')}
  });
  actions.replaceChildren(save,actionButton('ghost','Annuler','',()=>loadTokens().catch(showError)));
}

/* Profils : lus par toute session, modifiés par PUT /api/config (config:write). */
function canEditProfiles(){return sessionPermissions.includes('config:write')}
function profileUsers(profile){return tokens.filter(token=>!token.revokedAt&&token.scopes.includes(profile.scope)).length}
function renderProfiles(){
  const target=byId('profiles');target.replaceChildren();
  byId('new-profile').hidden=!canEditProfiles();
  if(profiles.length===0){target.appendChild(make('li','empty-inline',canEditProfiles()?'Aucun profil. Créez-en un pour donner les mêmes outils à plusieurs jetons.':'Aucun profil.'));return}
  profiles.forEach(profile=>{
    const item=make('li','profile-item cable-profile');
    const users=profileUsers(profile);
    item.append(make('strong','',profile.name),make('code','',profile.scope),make('span','count',plural(profile.scopes.length,'outil','outils')+' · '+plural(users,'jeton','jetons')));
    if(canEditProfiles()){
      const actions=make('span','profile-actions');
      actions.append(actionButton('ghost','Modifier','Modifier le profil '+profile.name,()=>openProfileEditor(profile)),
        actionButton('danger','Supprimer','Supprimer le profil '+profile.name,button=>deleteProfile(profile,button)));
      item.appendChild(actions);
    }
    target.appendChild(item);
  });
}
function profileId(name){
  const slug=name.toLowerCase().normalize('NFD').replace(/[\\u0300-\\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-+|-+$/g,'').slice(0,32);
  return /^[a-z]/.test(slug)?slug:('p-'+slug).slice(0,32);
}
async function saveProfiles(next){
  const body=await requestJson('/api/config',{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify({profiles:next.map(({id,name,scopes})=>({id,name,scopes}))})});
  document.dispatchEvent(new CustomEvent('keso:config-updated',{detail:{config:body.config,reason:'update'}}));
  await loadScopes();await loadTokens();
}
function openProfileEditor(profile){
  const editor=byId('profile-editor');clearError();
  const fields=make('div','fields');
  const nameField=make('div','field');const nameLabel=make('label','','Nom');const name=make('input');
  name.id='profile-name';nameLabel.htmlFor='profile-name';name.required=true;name.maxLength=80;name.value=profile?profile.name:'';name.placeholder='Blender complet';
  nameField.append(nameLabel,name);
  const idField=make('div','field');const idLabel=make('label','','Identifiant');const id=make('input');
  id.id='profile-id';idLabel.htmlFor='profile-id';id.maxLength=32;id.pattern='[a-z][a-z0-9-]{0,31}';id.value=profile?profile.id:'';id.disabled=profile!==null;
  const idHint=make('span','hint',profile?'Ne change pas : les jetons y font référence.':'Lettres minuscules, chiffres et tirets.');
  idField.append(idLabel,id,idHint);
  if(profile===null)name.addEventListener('input',()=>{if(!id.dataset.touched)id.value=profileId(name.value)});
  id.addEventListener('input',()=>{id.dataset.touched='1'});
  fields.append(nameField,idField);
  const picker=make('fieldset','scope-picker');const legend=make('legend','','Outils du profil');
  const grid=make('div','scope-grid');
  const tools=[...toolsByScope.keys()];
  grid.append(...scopeGroups(tools,'profile-scope',new Set(profile?profile.scopes:[]),true));
  if(tools.length===0)grid.appendChild(make('span','empty-inline','Aucun outil : ajoutez d’abord un connecteur.'));
  picker.append(legend,grid);
  const actions=make('div','form-actions');
  const save=actionButton('primary',profile?'Enregistrer le profil':'Créer le profil','',async button=>{
    const value={id:profile?profile.id:id.value.trim(),name:name.value.trim(),scopes:[...grid.querySelectorAll('input:checked')].map(input=>input.value)};
    if(value.name===''||!/^[a-z][a-z0-9-]{0,31}$/.test(value.id)){showError(new Error('Nom et identifiant valides requis.'));return}
    if(profile===null&&profiles.some(item=>item.id===value.id)){showError(new Error('Un profil porte déjà cet identifiant.'));return}
    setBusy(button,true);
    try{await saveProfiles(profile?profiles.map(item=>item.id===profile.id?value:item):[...profiles,value]);editor.hidden=true;editor.replaceChildren()}
    catch(error){showError(error);setBusy(button,false,profile?'Enregistrer le profil':'Créer le profil')}
  });
  actions.append(save,actionButton('ghost','Annuler','',()=>{editor.hidden=true;editor.replaceChildren()}));
  editor.replaceChildren(fields,picker,actions);editor.hidden=false;name.focus();
}
async function deleteProfile(profile,button){
  const users=profileUsers(profile);
  const warning=users>0?' '+plural(users,'jeton perdra','jetons perdront')+' les outils de ce profil.':'';
  if(!window.confirm('Supprimer le profil « '+profile.name+' » ?'+warning))return;
  clearError();setBusy(button,true);
  try{await saveProfiles(profiles.filter(item=>item.id!==profile.id))}catch(error){showError(error);setBusy(button,false,'Supprimer')}
}

/* Audit */
const ACTIONS={'mcp.tool_call':'Appel d’outil','mcp.tool_denied':'Appel refusé : droit manquant','mcp.auth_failed':'Connexion MCP refusée','proxy.call':'Requête vers un service','proxy.stream':'Flux vers un service','config.update':'Configuration modifiée','config.read':'Configuration consultée','connector.discovered':'Outils recherchés','connector.discovery_refused':'Recherche d’outils refusée','dashboard.access':'Page du dashboard ouverte','dashboard.audit_read':'Audit consulté','dashboard.identity_read':'Identité consultée','dashboard.proxy_config_read':'Destination Gitea consultée','dashboard.tokens_read':'Jetons consultés','dashboard.tools_read':'Outils consultés','dashboard.token_created':'Jeton créé','dashboard.token_revoked':'Jeton révoqué','dashboard.token_updated':'Droits d’un jeton modifiés','dashboard.token_deleted':'Jeton supprimé','dashboard.token_creation_refused':'Création de jeton refusée','dashboard.token_update_refused':'Modification de jeton refusée','dashboard.gitea_bootstrapped':'Premier secret initialisé (ancienne version)','dashboard.gitea_bootstrap_refused':'Premier secret refusé (ancienne version)'};
function isRead(action){return action==='dashboard.access'||action==='config.read'||/^dashboard\\.\\w+_read$/.test(action)}
function payloadSummary(payload){return Object.entries(payload||{}).filter(([,value])=>value===null||typeof value!=='object').map(([key,value])=>key+' : '+value).join(' · ')||'Voir'}
function actorName(actor){const token=tokens.find(item=>item.id===actor||'token:'+item.id===actor);return token?{name:token.name,detail:'jeton'}:{name:actor||'—',detail:''}}
function renderAudit(){
  const target=byId('audit');target.replaceChildren();
  if(auditEntries.length===0){target.appendChild(emptyRow(5,'Le journal ne contient aucune entrée.'));byId('audit-empty').hidden=true;return}
  auditEntries.forEach(entry=>{
    const tool=entry.toolId?toolsById.get(entry.toolId):undefined;
    const name=tool?tool.name||tool.toolId:entry.toolId;
    const row=make('tr','audit-row '+(name?cableClass(tool?serviceOf(tool):name.replace(/^connector\\./,'').split('.')[0]):''));
    row.dataset.read=String(isRead(entry.action));
    const link=make('td','link-cell');const hash=make('code','',(entry.hash||'').slice(0,8));hash.title=entry.hash||'';link.appendChild(hash);
    const date=make('td');const time=make('time','',formatDate(entry.ts,'medium'));time.setAttribute('datetime',entry.ts||'');date.appendChild(time);
    const who=actorName(entry.actor);const actor=make('td','',who.name);if(who.detail)actor.appendChild(make('small','',who.detail));
    const action=make('td');
    if(name)action.appendChild(make('span','tool',name));
    const label=ACTIONS[entry.action]||entry.action;
    const refused=/(denied|refused|failed)$/.test(entry.action);
    const text=make(name?'small':'span',refused?'refused':'',label);text.title=entry.action;action.appendChild(text);
    const details=make('td');const json=make('details','json-details');
    json.append(make('summary','',payloadSummary(entry.payload)),make('code','json-block',JSON.stringify(entry.payload,null,2)));details.appendChild(json);
    row.append(link,date,actor,action,details);target.appendChild(row);
  });
  filterAudit();
}
function filterAudit(){
  const showReads=byId('audit-reads').checked;let visible=0;
  byId('audit').querySelectorAll('.audit-row').forEach(row=>{row.hidden=!showReads&&row.dataset.read==='true';if(!row.hidden)visible+=1});
  byId('audit-empty').hidden=visible>0;
}
async function loadAudit(){
  const body=await requestJson('/api/audit?limit=100');
  const verification=body.verification;
  const badge=byId('integrity');
  badge.textContent=verification.valid?'Chaîne intègre · '+verification.entries+' entrées vérifiées':'Chaîne invalide à partir de l’entrée '+verification.firstInvalidId;
  badge.className='status-badge '+(verification.valid?'ok':'bad');
  byId('overview-audit').textContent=verification.valid?'intègre':'invalide';
  auditEntries=body.entries;loaded.add('audit');renderAudit();
}

function refreshOnClick(id,load,label){byId(id).addEventListener('click',async event=>{const button=event.currentTarget;clearError();setBusy(button,true);try{await load()}catch(error){showError(error)}finally{setBusy(button,false,label)}})}

document.addEventListener('keso:section',event=>{
  const section=event.detail.section;
  if(section==='audit'&&!loaded.has('audit'))loadAudit().catch(showError);
});
document.addEventListener('keso:config-updated',event=>{
  const {config,reason}=event.detail;
  connectors=config.connectors;
  toggleDiscovery();refreshServices();
  byId('auth-mode').textContent=config.dashboardAuthProvider;
  byId('overview-provider').textContent=config.dashboardAuthProvider;
  byId('overview-connectors').textContent=String(connectors.length);
  if(reason!=='update')return;
  loadScopes().catch(showError);
  if(loaded.has('audit'))loadAudit().catch(showError);
});
window.addEventListener('hashchange',()=>route(true));
byId('nav-toggle').addEventListener('click',()=>setNavOpen(!byId('sidebar').classList.contains('is-open')));
byId('nav-close').addEventListener('click',()=>setNavOpen(false));
byId('sidebar-backdrop').addEventListener('click',()=>setNavOpen(false));
document.addEventListener('keydown',event=>{if(event.key==='Escape'&&byId('sidebar').classList.contains('is-open')){setNavOpen(false);byId('nav-toggle').focus()}});
document.querySelectorAll('[data-nav]').forEach(link=>link.addEventListener('click',()=>setNavOpen(false)));
byId('audit-reads').addEventListener('change',filterAudit);
byId('token-form').addEventListener('submit',async event=>{
  event.preventDefault();clearError();
  const form=event.currentTarget;const button=byId('create-token');
  setBusy(button,true);
  try{
    const data=new FormData(form);
    const body=await requestJson('/api/tokens',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({name:data.get('name'),scopes:data.getAll('scope')})});
    byId('new-token-value').textContent=body.token.token;byId('new-token').hidden=false;byId('copy-status').textContent='';
    form.reset();renderScopes();await loadTokens();
  }catch(error){showError(error)}finally{setBusy(button,false,'Créer le jeton')}
});
byId('copy-token').addEventListener('click',async()=>{
  try{await navigator.clipboard.writeText(byId('new-token-value').textContent);byId('copy-status').textContent='Jeton copié dans le presse-papiers.'}
  catch{const range=document.createRange();range.selectNodeContents(byId('new-token-value'));const selection=window.getSelection();if(selection){selection.removeAllRanges();selection.addRange(range)}byId('copy-status').textContent='Copie automatique indisponible : le jeton est sélectionné.'}
});
byId('new-profile').addEventListener('click',()=>openProfileEditor(null));
refreshOnClick('refresh-tokens',loadTokens,'Actualiser');
refreshOnClick('refresh-audit',loadAudit,'Actualiser');
refreshOnClick('refresh-identity',loadIdentity,'Actualiser');
document.addEventListener('keso:connector-added',toggleDiscovery);
route(false);
const identity=loadIdentity().catch(showError);
identity.then(toggleDiscovery);
identity.then(()=>loadScopes()).catch(showError);
identity.then(()=>loadTokens()).catch(showError);
})();
`;
