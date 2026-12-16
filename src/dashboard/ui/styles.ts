/**
 * Feuille de style du dashboard.
 *
 * Le parti pris : une console d'exploitation. Fond neutre, densité de lecture,
 * bordures fines plutôt qu'ombres et aplats, chiffres tabulaires. Le jaune de
 * Keso n'est qu'un repère (marque, page active). Chaque service garde une
 * couleur de câble (`.cable-0` à `.cable-5`, posée par les scripts dans l'ordre
 * des connecteurs), toujours accompagnée de son nom.
 */
export const dashboardStyles = `
@font-face{font-family:Archivo;src:url(/assets/archivo.woff2) format("woff2");font-weight:100 900;font-stretch:62% 125%;font-display:swap}

:root{color-scheme:light dark;
--ground:#f6f6f7;--surface:#fff;--sunken:#f4f4f5;--raised:#fafafa;--text:#18181b;--muted:#71717a;--faint:#a1a1aa;
--line:#e4e4e7;--line-strong:#d4d4d8;--field:#fff;
--keso:#f5c518;--keso-ink:#7a5c00;
--side:#fafafa;--side-text:#3f3f46;--side-active:#fff;--side-hover:#f0f0f1;
--rack:#fafafa;--rack-text:var(--text);--rack-muted:var(--muted);--rack-line:var(--line);--jack-core:#fff;
--action:#18181b;--on-action:#fafafa;--action-hover:#3f3f46;
--ok:#15803d;--warn:#b45309;--bad:#dc2626;--ok-soft:#f0fdf4;--warn-soft:#fffbeb;--bad-soft:#fef2f2;
--ok-line:#bbf7d0;--warn-line:#fde68a;--bad-line:#fecaca;
--focus:#2563eb;--cable:var(--muted);
--radius:8px;--radius-sm:6px;
--mono:ui-monospace,"Cascadia Mono","SF Mono",Menlo,Consolas,monospace;
font-family:Archivo,"Segoe UI",system-ui,sans-serif;font-size:14px;font-weight:400;
-webkit-font-smoothing:antialiased}

.cable-0{--cable:#3b82f6}
.cable-1{--cable:#db2777}
.cable-2{--cable:#16a34a}
.cable-3{--cable:#7c3aed}
.cable-4{--cable:#ea580c}
.cable-5{--cable:#0891b2}
.cable-admin{--cable:#ca8a04}
.cable-profile{--cable:#64748b}

*,*::before,*::after{box-sizing:border-box}
[hidden]{display:none!important}
html{min-width:320px;background:var(--ground)}
body{margin:0;min-height:100vh;background:var(--ground);color:var(--text);line-height:1.5}
body.nav-open{overflow:hidden}
a{color:inherit;text-decoration:none}
p a,.hint a,.block-head a{text-decoration:underline;text-decoration-color:var(--line-strong);text-underline-offset:.2em}
p a:hover,.block-head a:hover{text-decoration-color:currentColor}
button,input,select,textarea{font:inherit;color:inherit}
button{cursor:pointer}
button:disabled{cursor:not-allowed;opacity:.5}
p,h1,h2,h3,dl,dd,ul{margin:0}
ul{padding:0;list-style:none}
code,.mono{font-family:var(--mono);font-size:.92em;overflow-wrap:anywhere}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
[tabindex="-1"]:focus{outline:none}
.muted{color:var(--muted)}
.sr-only{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.skip-link{position:fixed;z-index:100;top:.5rem;left:.5rem;padding:.5rem .8rem;border-radius:var(--radius-sm);background:var(--action);color:var(--on-action);font-weight:600;transform:translateY(-200%)}
.skip-link:focus{transform:none}
table,.state,.mono,time{font-variant-numeric:tabular-nums}

/* Coquille */
.app{display:grid;grid-template-columns:232px minmax(0,1fr);min-height:100vh}
.sidebar{position:sticky;z-index:30;top:0;display:flex;height:100vh;flex-direction:column;overflow:hidden auto;border-right:1px solid var(--line);background:var(--side);color:var(--side-text)}
.sidebar-head{display:flex;height:52px;flex:0 0 auto;align-items:center;justify-content:space-between;padding:0 .75rem 0 1rem;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:.55rem;color:var(--text);font-size:1.07rem;font-weight:650;letter-spacing:-.01em}
.brand img{width:28px;height:28px;border-radius:6px;object-fit:cover}
.brand span{margin-left:.1rem;padding:.05rem .4rem;border:1px solid var(--line);border-radius:999px;color:var(--muted);font-size:.72rem;font-weight:500;letter-spacing:0}
.side-nav{padding:.75rem .5rem}
.nav-group+.nav-group{margin-top:1.1rem}
.nav-label{padding:0 .6rem .35rem;color:var(--faint);font-size:.75rem;font-weight:550}
.side-nav ul{display:grid;gap:1px}
.side-nav a{position:relative;display:flex;align-items:center;gap:.6rem;height:32px;padding:0 .6rem;border-radius:var(--radius-sm);color:var(--side-text);font-weight:500}
.side-nav a svg{width:16px;height:16px;flex:0 0 auto;fill:none;stroke:currentColor;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round;opacity:.7}
.side-nav a:hover{background:var(--side-hover);color:var(--text)}
.side-nav a[aria-current=page]{background:var(--side-active);box-shadow:0 0 0 1px var(--line);color:var(--text);font-weight:600}
.side-nav a[aria-current=page] svg{opacity:1}
.side-nav a[aria-current=page]::before{position:absolute;top:8px;bottom:8px;left:-.5rem;width:2px;border-radius:0 2px 2px 0;background:var(--keso);content:""}
.sidebar-foot{display:grid;grid-template-columns:28px minmax(0,1fr);align-items:center;gap:0 .6rem;margin-top:auto;padding:.75rem 1rem;border-top:1px solid var(--line);font-size:.86rem;line-height:1.3}
.sidebar-foot::before{width:28px;height:28px;grid-row:span 2;border-radius:50%;background:linear-gradient(135deg,var(--line-strong),var(--sunken));box-shadow:inset 0 0 0 1px var(--line);content:""}
.sidebar-foot strong{overflow:hidden;color:var(--text);font-weight:600;text-overflow:ellipsis;white-space:nowrap}
.sidebar-foot .status-badge{color:var(--muted);font-size:.79rem;font-weight:400}
.sidebar-foot .status-badge::before{display:none}
.sidebar-backdrop{position:fixed;z-index:25;inset:0;background:rgba(9,9,11,.5)}
.sidebar .nav-close{display:none}

.workspace{min-width:0}
.topbar{position:sticky;z-index:10;top:0;display:flex;height:52px;align-items:center;gap:.5rem;padding:0 clamp(1rem,3vw,2rem);border-bottom:1px solid var(--line);background:color-mix(in srgb,var(--ground) 85%,transparent);backdrop-filter:blur(8px)}
.topbar::before{color:var(--muted);content:"Keso"}
.topbar-title{display:flex;align-items:center;gap:.5rem;overflow:hidden;font-weight:550;text-overflow:ellipsis;white-space:nowrap}
.topbar-title::before{color:var(--faint);content:"/"}
.nav-toggle{display:none!important}

.page-content{max-width:1180px;padding:1.75rem clamp(1rem,3vw,2rem) 4rem}
.panel{display:grid;gap:1rem}
.panel-header{display:grid;gap:.3rem;margin-bottom:.5rem}
.panel-title{font-size:1.43rem;font-weight:650;line-height:1.25;letter-spacing:-.02em}
.panel-intro{max-width:72ch;color:var(--muted)}
h2{font-size:1rem;font-weight:600;line-height:1.35}
h3{font-size:.93rem;font-weight:600}

/* Cartes */
.block{min-width:0;padding:1.15rem 1.25rem;border:1px solid var(--line);border-radius:var(--radius);background:var(--surface)}
.block-head{display:flex;align-items:flex-start;justify-content:space-between;gap:1rem;margin-bottom:1rem}
.block-head p{max-width:60ch;margin-top:.15rem;color:var(--muted);font-size:.93rem}
.block-head>.button{margin:-.3rem -.4rem 0 0}
.config-form{display:grid;gap:1rem}
.block.split{display:grid;grid-template-columns:minmax(160px,250px) minmax(0,1fr);gap:1rem 2.5rem}
.block.split .block-head{margin:0}

/* Indicateurs */
.state{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin-top:.6rem;border:1px solid var(--line);border-radius:var(--radius);background:var(--surface);overflow:hidden}
.state div{display:flex;min-width:0;flex-direction:column;gap:.35rem;padding:.9rem 1.1rem}
.state div+div{border-left:1px solid var(--line)}
.state dt{color:var(--muted);font-size:.86rem}
.state dt::first-letter{text-transform:uppercase}
.state dd{overflow:hidden;font-size:1.6rem;font-weight:600;line-height:1.15;letter-spacing:-.02em;text-overflow:ellipsis;white-space:nowrap}
.state .text dd{font-size:1.07rem;font-weight:550;letter-spacing:0;line-height:1.75}

/* Branchements : jetons à gauche, services à droite. */
.patchbay{padding:1.15rem 1.25rem 1rem;border:1px solid var(--line);border-radius:var(--radius);background:var(--rack);color:var(--rack-text)}
.bay{position:relative;display:grid;grid-template-columns:minmax(0,15rem) minmax(60px,1fr) minmax(0,17rem);margin-top:1rem}
.bay-side{position:relative;z-index:1;display:grid;grid-auto-rows:minmax(52px,1fr)}
.bay-wires{width:calc(100% + 10px);height:0;min-height:100%;margin-left:-5px;overflow:visible;pointer-events:none;animation:plug .6s cubic-bezier(.3,.7,.2,1) both}
.bay-wires path{fill:none;stroke:var(--cable);stroke-linecap:round;opacity:.75;transition:opacity .15s}
.wire-1{stroke-width:1.5}.wire-2{stroke-width:2.5}.wire-3{stroke-width:4}
@keyframes plug{from{clip-path:inset(-10px 100% -10px 0)}to{clip-path:inset(-10px 0 -10px 0)}}
.bay-end{display:flex;height:100%;min-width:0;align-items:center;gap:.7rem;border-radius:var(--radius-sm);transition:opacity .15s}
.bay-token{justify-content:flex-end;text-align:right}
.bay-label{display:grid;min-width:0;line-height:1.3}
.bay-label strong{overflow:hidden;font-weight:600;text-overflow:ellipsis;white-space:nowrap}
.bay-label span{overflow:hidden;color:var(--rack-muted);font-size:.86rem;text-overflow:ellipsis;white-space:nowrap}
.bay-end:hover strong{text-decoration:underline;text-underline-offset:.2em}
.bay .is-dim{opacity:.18}
.bay-reach{display:none}
.bay-empty{padding:1rem 0;color:var(--rack-muted)}
.bay-note{margin-top:.75rem;padding-top:.75rem;border-top:1px solid var(--rack-line);color:var(--rack-muted);font-size:.86rem}
.jack{display:inline-block;width:14px;height:14px;flex:0 0 auto;border:3.5px solid var(--cable);border-radius:50%;background:var(--surface)}
.bay .jack{background:var(--jack-core)}
.bay-token>.jack{--cable:var(--faint)}

/* Contrôles */
.check-list{display:grid}
.check-list li{display:grid;grid-template-columns:7.5rem minmax(0,1fr);align-items:baseline;gap:.75rem;padding:.6rem 0;border-top:1px solid var(--line)}
.check-list li:first-child{padding-top:0;border-top:0}
.check-list li:last-child{padding-bottom:0}
.check-list li.muted{display:block}
.status-badge{display:inline-flex;width:max-content;max-width:100%;align-items:center;gap:.4rem;padding:.08rem .5rem;border:1px solid var(--line);border-radius:999px;background:var(--surface);font-size:.79rem;font-weight:550;line-height:1.5}
.status-badge::before{width:6px;height:6px;flex:0 0 auto;border-radius:50%;background:currentColor;content:""}
.status-badge.neutral{color:var(--muted)}
.status-badge.ok{border-color:var(--ok-line);background:var(--ok-soft);color:var(--ok)}
.status-badge.warn{border-color:var(--warn-line);background:var(--warn-soft);color:var(--warn)}
.status-badge.bad{border-color:var(--bad-line);background:var(--bad-soft);color:var(--bad)}
.sidebar .status-badge{padding:0;border:0;background:none}

/* Boutons */
.button{display:inline-flex;height:32px;align-items:center;justify-content:center;gap:.4rem;padding:0 .8rem;border:1px solid var(--line-strong);border-radius:var(--radius-sm);background:var(--surface);font-size:.93rem;font-weight:550;line-height:1;white-space:nowrap;transition:background-color .12s,border-color .12s}
.button:hover:not(:disabled){border-color:var(--faint);background:var(--sunken)}
.button.primary{border-color:var(--action);background:var(--action);color:var(--on-action)}
.button.primary:hover:not(:disabled){border-color:var(--action-hover);background:var(--action-hover)}
.button.ghost{border-color:transparent;background:none;color:var(--muted)}
.button.ghost:hover:not(:disabled){border-color:transparent;background:var(--sunken);color:var(--text)}
.button.danger{color:var(--bad)}
.button.danger:hover:not(:disabled){border-color:var(--bad-line);background:var(--bad-soft)}
.button.small{height:28px;padding:0 .6rem;font-size:.86rem}
.button.is-loading{position:relative;color:transparent!important}
.button.is-loading::after{position:absolute;width:14px;height:14px;border:2px solid var(--muted);border-right-color:transparent;border-radius:50%;content:"";animation:spin .7s linear infinite}
.button.primary.is-loading::after{border-color:var(--on-action);border-right-color:transparent}
@keyframes spin{to{transform:rotate(360deg)}}
.form-actions{display:flex;justify-content:flex-end}

/* Champs */
.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));align-items:start;gap:1rem 1.25rem}
.field{display:flex;min-width:0;flex-direction:column;gap:.35rem;font-size:.93rem;font-weight:550}
.field-span-2{grid-column:span 2}
.field input,.field select,.field textarea{width:100%;height:34px;padding:0 .65rem;border:1px solid var(--line-strong);border-radius:var(--radius-sm);background:var(--field);color:var(--text);font-size:1rem;font-weight:400;transition:border-color .12s,box-shadow .12s}
.field select{appearance:none;padding-right:2rem;background-image:linear-gradient(45deg,transparent 50%,var(--muted) 50%),linear-gradient(135deg,var(--muted) 50%,transparent 50%);background-position:calc(100% - 15px) 52%,calc(100% - 10px) 52%;background-size:5px 5px;background-repeat:no-repeat}
.field textarea{height:auto;min-height:84px;padding:.5rem .65rem;font-family:var(--mono);font-size:.93rem;resize:vertical}
.field input:hover,.field select:hover,.field textarea:hover{border-color:var(--faint)}
.field input:focus,.field select:focus,.field textarea:focus{border-color:var(--focus);outline:none;box-shadow:0 0 0 3px color-mix(in srgb,var(--focus) 22%,transparent)}
.field input[readonly]{background:var(--sunken);color:var(--muted)}
.field ::placeholder{color:var(--faint)}
.hint{color:var(--muted);font-size:.86rem;font-weight:400;line-height:1.45}
input[type=checkbox]{width:15px;height:15px;flex:0 0 auto;margin:0;accent-color:var(--action)}

.notice{padding:.6rem .8rem;border:1px solid var(--line);border-radius:var(--radius-sm);background:var(--sunken);font-size:.93rem}
.notice.error,.notice.bad{border-color:var(--bad-line);background:var(--bad-soft);color:var(--bad)}
.notice.success,.notice.ok{border-color:var(--ok-line);background:var(--ok-soft);color:var(--ok)}
.notice.warning{border-color:var(--warn-line);background:var(--warn-soft);color:var(--warn)}
.notice:empty{display:none}
.form-grid+.notice{margin-top:1rem}
#page-error{margin-bottom:1rem}

/* Barre d'enregistrement : discrète, puis collée en bas dès qu'un champ change. */
.save-bar{display:flex;align-items:center;justify-content:flex-end;gap:.75rem}
.save-bar .notice{margin-right:auto}
.dirty-note{display:none;align-items:center;gap:.5rem;margin-right:auto;font-weight:550}
.dirty-note::before{width:7px;height:7px;border-radius:50%;background:var(--keso);content:""}
.is-dirty>.save-bar{position:sticky;z-index:5;bottom:1rem;padding:.55rem .55rem .55rem 1rem;border:1px solid var(--line-strong);border-radius:var(--radius);background:var(--surface);box-shadow:0 8px 24px rgba(9,9,11,.12)}
.is-dirty>.save-bar .dirty-note{display:flex}
.is-dirty>.save-bar .notice{margin:0}

/* Connecteurs */
.connector-list{display:grid;border:1px solid var(--line);border-radius:var(--radius);background:var(--surface);overflow:hidden}
.connector-list:empty{display:none}
.connector-card{min-width:0;margin:0;padding:0;border:0;border-top:1px solid var(--line)}
.connector-card:first-child{border-top:0}
.connector-toggle{display:grid;width:100%;grid-template-columns:auto minmax(0,auto) minmax(0,1fr) auto auto;align-items:center;gap:.15rem .85rem;min-height:52px;padding:.6rem 1.1rem;border:0;background:none;text-align:left}
.connector-toggle:hover{background:var(--raised)}
.connector-toggle strong{overflow:hidden;font-weight:600;text-overflow:ellipsis}
.connector-toggle .mono{overflow:hidden;color:var(--muted);text-overflow:ellipsis;white-space:nowrap}
.connector-toggle .tools{padding:.05rem .5rem;border-radius:999px;background:color-mix(in srgb,var(--cable) 12%,transparent);color:var(--cable);font-size:.79rem;font-weight:600}
.connector-toggle .tools:empty{display:none}
.connector-toggle::after{width:7px;height:7px;margin:-3px .25rem 0 .2rem;border:solid var(--muted);border-width:0 1.5px 1.5px 0;content:"";transform:rotate(45deg);grid-column:5;transition:transform .15s}
.connector-toggle[aria-expanded=true]::after{margin-top:3px;transform:rotate(225deg)}
.connector-toggle .jack{width:10px;height:10px;border:0;background:var(--cable)}
.connector-body{padding:.6rem 1.1rem 1.1rem;border-top:1px solid var(--line);background:var(--raised)}
.connector-body .form-grid{padding-top:.5rem}
.connector-end{margin-top:1.25rem;padding-top:1rem;border-top:1px solid var(--line)}
#add-connector{justify-self:start}

.discovery{margin-top:1.25rem;padding-top:1.1rem;border-top:1px solid var(--line);overflow-wrap:anywhere}
.discovery>label{display:flex;align-items:center;gap:.55rem;margin-top:.6rem}
.discovery [data-saved]{display:grid;justify-items:start;gap:.8rem;margin-top:.35rem}
.discovery [data-saved]>.form-grid,.discovery [data-preview],.discovery [data-warnings]{width:100%}
.discovery p{max-width:72ch;color:var(--muted)}
.discovery .notice{max-width:none;margin:0 0 .4rem}
[data-warnings] .notice{padding-block:.4rem;font-size:.86rem}
[data-status]:empty{display:none}
[data-status]{font-size:.93rem}
[data-preview]{display:grid;gap:.7rem}
[data-count]{color:var(--muted);font-size:.86rem;font-weight:500}
[data-operations]{max-height:28rem;overflow:auto;border:1px solid var(--line);border-radius:var(--radius-sm);background:var(--surface)}
.operation{display:grid;grid-template-columns:auto 3.6rem minmax(0,1fr) auto;align-items:baseline;gap:.15rem .75rem;padding:.5rem .8rem;border-top:1px solid var(--line);cursor:pointer}
.operation:first-child{border-top:0}
.operation:hover{background:var(--raised)}
.operation input{align-self:center}
.operation .info strong{font-weight:550}
.operation small{display:block;color:var(--muted);font-size:.86rem}
.method{justify-self:start;padding:.05rem .35rem;border-radius:4px;background:var(--sunken);color:var(--muted);font-family:var(--mono);font-size:.79rem;font-weight:600}
.method.write{background:var(--bad-soft);color:var(--bad)}
.write{color:var(--bad)}
.tag-write{padding:.05rem .45rem;border:1px solid var(--bad-line);border-radius:999px;color:var(--bad);font-size:.72rem;font-weight:600}

/* Jetons */
.token-form{display:grid;gap:1.25rem}
.token-form>.field{max-width:26rem}
.scope-picker{min-width:0;margin:0;padding:0;border:0}
.scope-picker legend{margin-bottom:.5rem;padding:0;font-size:.93rem;font-weight:550}
.scope-grid{display:grid;gap:.6rem}
.scope-group{border:1px solid var(--line);border-radius:var(--radius-sm);overflow:hidden}
.scope-group-head{display:flex;align-items:center;gap:.55rem;padding:.45rem .5rem .45rem .8rem;border-bottom:1px solid var(--line);background:var(--raised)}
.scope-group-head .jack,.access .jack{width:9px;height:9px;border:0;background:var(--cable)}
.scope-group-head .button{margin-left:auto}
.scope-options{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,18rem),1fr));gap:0 1rem;padding:.4rem .5rem}
.scope-option{display:flex;min-width:0;align-items:flex-start;gap:.55rem;padding:.4rem .35rem;border-radius:var(--radius-sm);cursor:pointer;overflow-wrap:anywhere;line-height:1.4}
.scope-option input{margin-top:.15rem}
.scope-option:hover{background:var(--sunken)}
.scope-option b{font-weight:550}
.scope-option small{display:block;color:var(--muted);font-size:.86rem}
.issued-token{display:grid;gap:.75rem;margin-top:1.1rem;padding:1rem;border:1px solid var(--warn-line);border-radius:var(--radius);background:var(--warn-soft)}
.issued-token strong{font-weight:600}
.issued-token p{color:var(--muted)}
.issued-token .hint:empty{display:none}
.token-secret{display:flex;align-items:center;gap:.6rem}
.token-secret code{min-width:0;flex:1;padding:.5rem .7rem;border:1px solid var(--line);border-radius:var(--radius-sm);background:var(--surface)}
.profile-list{display:grid;gap:.4rem;margin:0;padding:0;list-style:none}
.profile-item{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem 1rem;padding:.55rem .8rem;border:1px solid var(--line);border-left:3px solid var(--cable);border-radius:var(--radius-sm)}
.profile-item strong{font-weight:600}
.profile-item code{color:var(--muted);font-size:.82rem}
.profile-item .count{color:var(--muted);font-size:.86rem}
.profile-item .profile-actions{display:flex;gap:.4rem;margin-left:auto}
.profile-editor{display:grid;gap:1rem;margin-bottom:1rem;padding:1rem;border:1px solid var(--line);border-radius:var(--radius);background:var(--raised)}
.profile-editor .fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,16rem),1fr));gap:1rem}
.access-list{display:grid;gap:.3rem}
.access summary{display:flex;width:max-content;max-width:100%;align-items:center;gap:.45rem;cursor:pointer;list-style:none}
.access summary::-webkit-details-marker{display:none}
.access summary:hover .count{color:var(--text)}
.access summary strong{font-weight:550}
.access .count{color:var(--muted);font-size:.86rem}
.chip-list{display:flex;flex-wrap:wrap;gap:.3rem}
.access .chip-list{margin:.35rem 0 .25rem 1.1rem}
.chip{padding:.05rem .45rem;border:1px solid var(--line);border-radius:4px;background:var(--raised);font-family:var(--mono);font-size:.79rem;overflow-wrap:anywhere}
.token-row>td:first-child{font-weight:600}
.token-row>td:nth-child(3){color:var(--muted);white-space:nowrap}
.token-row.revoked{color:var(--muted)}
.token-row.revoked>td:first-child{font-weight:400;text-decoration:line-through}
.token-actions{width:1%;white-space:nowrap}
.token-actions .button+.button{margin-left:.35rem}
.token-actions .button.danger:not(:hover){border-color:transparent;background:none}
.token-actions .button{margin-block:-.3rem}

/* Tableaux */
.table-wrap{width:100%;margin-bottom:-.2rem;overflow-x:auto}
table{width:100%;border-collapse:collapse}
th,td{padding:.6rem 1rem .6rem 0;border-top:1px solid var(--line);text-align:left;vertical-align:top}
th{padding-top:0;border-top:0;color:var(--muted);font-size:.86rem;font-weight:500;white-space:nowrap}
td:last-child,th:last-child{padding-right:0}
tbody tr:hover>td{background:var(--raised)}
.empty-state,.empty-inline{color:var(--muted)}
td.empty-state{padding:2rem 0;text-align:center}

/* Audit : chaque ligne est un maillon, relié au précédent. */
.integrity{display:flex;align-items:center;gap:.75rem;padding:.75rem 1.1rem;border:1px solid var(--line);border-radius:var(--radius);background:var(--surface)}
.integrity .button{margin-left:auto}
.check{display:flex;width:max-content;max-width:100%;align-items:center;gap:.5rem;color:var(--muted);font-size:.93rem;cursor:pointer}
.audit-row td{position:relative}
.link-cell{width:7.2rem;padding-left:1.4rem;white-space:nowrap}
.link-cell::before{position:absolute;top:0;bottom:0;left:4px;width:1px;background:var(--line-strong);content:""}
.link-cell::after{position:absolute;top:.95rem;left:0;width:9px;height:9px;border-radius:50%;background:var(--cable);box-shadow:0 0 0 3px var(--surface);content:""}
.link-cell code{color:var(--muted)}
.audit-row time{white-space:nowrap}
.audit-row .tool{font-family:var(--mono);font-size:.93rem;font-weight:500}
.audit-row .tool::before{display:inline-block;width:7px;height:7px;margin-right:.45rem;border-radius:2px;background:var(--cable);content:"";vertical-align:.08em}
.audit-row .refused{color:var(--bad);font-weight:550}
.audit-row small{display:block;color:var(--muted);font-size:.86rem}
.json-details{max-width:24rem}
.json-details summary{overflow:hidden;color:var(--muted);cursor:pointer;font-family:var(--mono);font-size:.86rem;text-overflow:ellipsis;white-space:nowrap}
.json-details summary:hover{color:var(--text)}
.json-block{display:block;margin-top:.4rem;padding:.6rem .7rem;border:1px solid var(--line);border-radius:var(--radius-sm);background:var(--raised);white-space:pre-wrap}

.definition-grid{display:grid;grid-template-columns:minmax(9rem,auto) minmax(0,1fr)}
.definition-grid>div{display:contents}
.definition-grid dt,.definition-grid dd{padding:.55rem 0;border-top:1px solid var(--line)}
.definition-grid>div:first-child>*{padding-top:0;border-top:0}
.definition-grid dt{padding-right:2rem;color:var(--muted)}
.definition-grid dd{overflow-wrap:anywhere;font-weight:500;white-space:pre-line}

@media (prefers-color-scheme:dark){
:root{--ground:#09090b;--surface:#111113;--sunken:#1c1c1f;--raised:#151518;--text:#fafafa;--muted:#a1a1aa;--faint:#71717a;
--line:#26262a;--line-strong:#3a3a40;--field:#0c0c0e;
--side:#0c0c0e;--side-text:#d4d4d8;--side-active:#1c1c1f;--side-hover:#18181b;
--rack:#0c0c0e;--jack-core:#09090b;
--action:#fafafa;--on-action:#09090b;--action-hover:#d4d4d8;
--ok:#4ade80;--warn:#fbbf24;--bad:#f87171;--ok-soft:#0f2417;--warn-soft:#291f08;--bad-soft:#2a1212;
--ok-line:#14532d;--warn-line:#713f12;--bad-line:#7f1d1d;--focus:#60a5fa}
.cable-0{--cable:#60a5fa}.cable-1{--cable:#f472b6}.cable-2{--cable:#4ade80}.cable-3{--cable:#a78bfa}.cable-4{--cable:#fb923c}.cable-5{--cable:#22d3ee}.cable-admin{--cable:#facc15}.cable-profile{--cable:#94a3b8}
.is-dirty>.save-bar{box-shadow:0 8px 24px rgba(0,0,0,.5)}
}

@media (max-width:1080px){
.block.split{grid-template-columns:minmax(0,1fr)}
.state{grid-template-columns:repeat(2,minmax(0,1fr))}
.state div:nth-child(3){border-left:0}
.state div:nth-child(n+3){border-top:1px solid var(--line)}
.connector-toggle{grid-template-columns:auto minmax(0,1fr) auto auto}
.connector-toggle .mono{grid-column:2/-1;grid-row:2}
.connector-toggle .tools{grid-column:3;grid-row:1}
.connector-toggle::after{grid-column:4;grid-row:1}
}
@media (max-width:900px){
.app{grid-template-columns:minmax(0,1fr)}
.sidebar{position:fixed;inset:0 auto 0 0;width:min(264px,86vw);transform:translateX(-105%);transition:transform .2s ease;visibility:hidden}
.sidebar.is-open{transform:none;visibility:visible}
.sidebar .nav-close{display:inline-flex}
.nav-toggle{display:inline-flex!important;margin-left:-.5rem}
.topbar::before{display:none}
.topbar-title::before{display:none}
.page-content{padding-top:1.25rem}
}
@media (max-width:760px){
.block,.patchbay{padding:1rem}
.block-head{flex-wrap:wrap}
.form-grid{grid-template-columns:minmax(0,1fr)}
.field-span-2{grid-column:auto}
.state dd{font-size:1.3rem}
.bay{grid-template-columns:minmax(0,1fr);gap:.4rem}
.bay-wires{display:none}
.bay-token{justify-content:space-between;text-align:left}
.bay-token>.jack{display:none}
.bay-reach{display:flex;gap:.3rem}
.bay-side+.bay-wires+.bay-side{margin-top:.5rem;padding-top:.7rem;border-top:1px solid var(--rack-line)}
.check-list li{grid-template-columns:minmax(0,1fr);gap:.25rem}
.save-bar,.token-secret{flex-wrap:wrap}
.token-secret code{flex-basis:100%}
.connector-toggle{padding-inline:.9rem}
.connector-body{padding-inline:.9rem}
.operation{grid-template-columns:auto minmax(0,1fr) auto}
.operation .info{grid-column:2/-1}
.responsive thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)}
.responsive,.responsive tbody{display:block}
.responsive tr{display:grid;gap:.3rem;padding:.8rem 0;border-top:1px solid var(--line)}
.responsive tr:first-child{padding-top:0;border-top:0}
.responsive td{padding:0;border:0}
tbody tr:hover>td{background:none}
.responsive .token-actions{width:auto}
.responsive .link-cell{width:auto;padding-left:1.3rem}
.responsive .link-cell::before{display:none}
.responsive .link-cell::after{top:.4rem}
.definition-grid{grid-template-columns:minmax(0,1fr)}
.definition-grid dt{padding-bottom:0}
.definition-grid dd{padding-top:.1rem;border-top:0}
}
@media (prefers-reduced-motion:reduce){
*,*::before,*::after{scroll-behavior:auto!important;transition:none!important;animation-duration:.01ms!important;animation-iteration-count:1!important}
}
`;
