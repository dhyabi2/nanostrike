"use strict";
// NanoStrike web control plane — visual SPA. Vanilla JS, no build step.

const COL = {
  ok:'#34d399', warn:'#fbbf24', danger:'#f87171', crit:'#f43f5e', info:'#60a5fa',
  idle:'#64748b', accent:'#38bdf8', violet:'#a78bfa', dim:'#94a3b8', faint:'#5e6b80',
  text:'#e2e8f0', stroke:'#262f3e', strokeHi:'#3a485e', card:'#151b25', panelHi:'#181f2a', bg:'#0a0d12'
};
const sevCol = s => ({INFO:COL.info,LOW:COL.ok,MEDIUM:COL.warn,HIGH:COL.danger,CRITICAL:COL.crit}[s]||COL.dim);
const tierCol = t => ({T1:COL.ok,T2:COL.warn,T3:COL.danger}[t]||COL.idle);
const opCol  = s => ({ACTIVE:COL.ok,IDLE:COL.idle,COOLDOWN:COL.warn,BURNED:COL.crit}[s]||COL.idle);
const stCol  = s => ({CANDIDATE:COL.idle,PROVEN:COL.info,ADJUDICATED:COL.violet,DISCLOSED:COL.accent,REPORTED:COL.ok,DISCARDED:COL.faint}[s]||COL.idle);
const logCol = k => ({good:COL.ok,warn:COL.warn,bad:COL.danger,gate:COL.accent,info:COL.dim}[k]||COL.dim);
const riskCol= r => r>0.66?COL.danger : r>0.4?COL.warn : COL.ok;

// BPMN node metadata (labels + gateways) for the flow map
const NODES = {
 Entry:['Parse Request',0],CreateMission:['Create Mission',0],BuildTarget:['Build Target',0],
 GwSource:['Source Staged?',1],Whitebox:['White-Box Ingest',0],Blackbox:['Black-Box Recon',0],
 AttackGraph:['Attack Graph',0],ContextPack:['Context Pack',0],Dispatch:['Dispatch Tick',0],
 LlmCall:['safeLLMCall()',0],GwLlmOk:['Valid ≥10ch?',1],LlmFallback:['LLM Fallback',0],ParseJson:['3-Tier Parse',0],
 SelectTool:['Select Tool',0],GwScope:['In-Scope?',1],ScopeDeny:['SCOPE DENIED',0],GwTier:['Tier-3?',1],
 WaitApproval:['Approval Gate',0],GwApproved:['Approved?',1],ExecTool:['Execute Adapter',0],Sanitize:['Sanitize',0],
 StoreEvidence:['Store Evidence',0],GwProven:['Tool-Proven?',1],UpdateRisk:['Update Risk',0],GwBurn:['Risk>Max?',1],
 BurnOp:['Burn Operator',0],GwDone:['Objectives Met?',1],Adjudicate:['Adjudicate',0],Disclosure:['Disclosure',0],
 DraftReport:['Draft Advisory',0],EmitUi:['Emit Report',0],End:['Complete',0]
};
const LANES = [
 ['Interfaces & Entry', COL.accent, ['Entry','EmitUi','End']],
 ['Mission Control', COL.ok, ['CreateMission','BuildTarget','ContextPack','Dispatch','UpdateRisk','GwBurn','BurnOp','GwDone']],
 ['LLM Gateway', COL.violet, ['LlmCall','GwLlmOk','LlmFallback','ParseJson']],
 ['Recon & Source', COL.info, ['GwSource','Whitebox','Blackbox','AttackGraph']],
 ['Arsenal & Gates', COL.warn, ['SelectTool','GwScope','ScopeDeny','GwTier','WaitApproval','GwApproved','ExecTool','Sanitize']],
 ['Evidence & Disclosure', COL.crit, ['StoreEvidence','GwProven','Adjudicate','Disclosure','DraftReport']],
];

const VIEWS = [
  ['dashboard','Command'], ['flow','Harness Flow'], ['mission','Mission'], ['swarm','Swarm'],
  ['recon','Recon'], ['arsenal','Arsenal'], ['evidence','Evidence'], ['benchmark','Benchmark']
];

let S = null;            // latest snapshot
let VIEW = 'setup';
let selFinding = null;
let draft = null;        // setup form state
let dbg = [];            // console log
let DEBUG = false;

// ---- DOM helpers -----------------------------------------------------------
function el(tag, attrs={}, kids=[]){
  const n=document.createElement(tag);
  for(const k in attrs){
    if(k==='class') n.className=attrs[k];
    else if(k==='html') n.innerHTML=attrs[k];
    else if(k.startsWith('on')) n.addEventListener(k.slice(2),attrs[k]);
    else if(k==='style') n.setAttribute('style',attrs[k]);
    else n.setAttribute(k,attrs[k]);
  }
  (Array.isArray(kids)?kids:[kids]).forEach(c=>{ if(c==null)return;
    n.appendChild(typeof c==='string'?document.createTextNode(c):c); });
  return n;
}
const $ = s => document.querySelector(s);

function badge(txt,color){ return el('span',{class:'badge',style:`color:${color};border-color:${color}55;background:${color}22`},
  [el('span',{class:'dot',style:`background:${color}`}), txt]); }
function chip(txt,color){ return el('span',{class:'chip',style:`color:${color};background:${color}2a`},txt); }
function meter(frac,color,markFrac){
  const m=el('div',{class:'meter'+(markFrac!=null?' mark':'')});
  m.appendChild(el('i',{style:`width:${Math.max(0,Math.min(1,frac))*100}%;background:${color}`}));
  if(markFrac!=null){ m.style.setProperty('--m',markFrac); const after=el('span'); }
  if(markFrac!=null){ m.querySelector('i'); const mk=el('u',{style:`position:absolute;top:-2px;bottom:-2px;left:${markFrac*100}%;width:2px;background:${COL.crit}`}); m.appendChild(mk); }
  return m;
}
function donut(frac,color,size,big,small){
  frac=Math.max(0,Math.min(1,frac));
  const r=size*0.42, c=2*Math.PI*r, off=c*(1-frac*0.75), rot=135;
  const ns='http://www.w3.org/2000/svg';
  const wrap=el('div',{class:'donut',style:`width:${size}px;height:${size}px`});
  const svg=document.createElementNS(ns,'svg'); svg.setAttribute('width',size); svg.setAttribute('height',size);
  const mk=(dash,col)=>{const p=document.createElementNS(ns,'circle');
    p.setAttribute('cx',size/2);p.setAttribute('cy',size/2);p.setAttribute('r',r);
    p.setAttribute('fill','none');p.setAttribute('stroke',col);p.setAttribute('stroke-width',size*0.09);
    p.setAttribute('stroke-linecap','round');p.setAttribute('stroke-dasharray',`${c*0.75} ${c}`);
    p.setAttribute('transform',`rotate(${rot} ${size/2} ${size/2})`); if(dash!=null){p.setAttribute('stroke-dashoffset',dash);} return p;};
  svg.appendChild(mk(null,COL.panelHi));
  const v=mk(null,color); v.setAttribute('stroke-dasharray',`${c*0.75*frac} ${c}`); svg.appendChild(v);
  wrap.appendChild(svg);
  wrap.appendChild(el('div',{class:'ctr'},[el('div',{class:'n',style:`color:${color}`},big),el('div',{class:'l'},small)]));
  return wrap;
}

// ---- API -------------------------------------------------------------------
// Bearer token for authenticated deployments. On a loopback/dev server with auth
// disabled this stays empty and no header is sent; when the API answers 401 we
// prompt for it and remember it in localStorage.
let TOKEN = localStorage.getItem('ns_token') || '';
function authHeaders(h={}){ if(TOKEN) h['Authorization']='Bearer '+TOKEN; return h; }

async function api(path, method='GET', body){
  const opt={method,headers:authHeaders({})};
  if(body){opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}
  logDbg('m',`${method} ${path}`);
  try{
    const r=await fetch(path,opt);
    if(r.status===401){ logDbg('e',`401 ${path} — auth required`); showLogin(); return {ok:false,error:'authentication required'}; }
    const j=await r.json().catch(()=>({}));
    logDbg(r.ok?'s':'e',`${r.status} ${path} ${body?'':''}`);
    return j;
  }catch(e){ logDbg('e',`${path} — ${e}`); return {ok:false,error:String(e)}; }
}

async function poll(){
  try{
    const r=await fetch('/api/state',{headers:authHeaders({})});
    if(r.status===401){ showLogin(); return; }
    S=await r.json(); afterState();
  }
  catch(e){ /* server starting */ }
}

// ---- auth login overlay ----------------------------------------------------
function showLogin(){
  if($('#login-ov')) return; // already up
  const inp=el('input',{type:'password',placeholder:'paste API token',autocomplete:'off',
    style:'width:100%;padding:10px;border-radius:8px;border:1px solid #3a485e;background:#0a0d12;color:#e2e8f0;font-family:monospace'});
  const err=el('div',{style:'color:#f87171;font-size:12px;min-height:16px;margin-top:6px'},'');
  const save=async()=>{
    const t=inp.value.trim(); if(!t){err.textContent='token required';return;}
    const r=await fetch('/api/state',{headers:{'Authorization':'Bearer '+t}});
    if(r.status===401){ err.textContent='token rejected'; return; }
    TOKEN=t; localStorage.setItem('ns_token',t);
    const ov=$('#login-ov'); if(ov) ov.remove();
    poll();
  };
  inp.addEventListener('keydown',e=>{ if(e.key==='Enter') save(); });
  const card=el('div',{style:'width:380px;max-width:90vw;background:#151b25;border:1px solid #262f3e;border-radius:14px;padding:22px'},[
    el('div',{style:'font-weight:600;font-size:15px;margin-bottom:4px'},'Authentication required'),
    el('div',{style:'color:#94a3b8;font-size:12px;margin-bottom:14px'},'This control plane requires an API token. It is printed to the server console on startup (and saved to config/security.json).'),
    inp, err,
    el('button',{class:'btn primary',style:'margin-top:14px;width:100%',onclick:save},'Unlock'),
  ]);
  const ov=el('div',{id:'login-ov',style:'position:fixed;inset:0;z-index:999;background:rgba(5,8,12,.82);display:flex;align-items:center;justify-content:center;backdrop-filter:blur(3px)'},[card]);
  document.body.appendChild(ov);
  setTimeout(()=>inp.focus(),30);
}
function afterState(){
  if(!S) return;
  // Deep-link: #<view> (e.g. #flow) selects a view directly once launched, so a
  // specific screen can be opened or shared by URL.
  const h=(location.hash||'').replace('#','');
  if(h && S.run!=='idle' && VIEWS.some(([id])=>id===h)){ if(VIEW!==h && !window.__hashApplied){ VIEW=h; window.__hashApplied=true; } }
  // gate: stay on setup until launched
  if(VIEW==='setup' && S.run!=='idle') VIEW = (h && VIEWS.some(([id])=>id===h)) ? h : 'dashboard';
  renderChrome(); // header/sidebar/status only — never touches #content inputs
  // Don't rebuild the content view while the user is typing in it: that would
  // destroy the focused field on every poll and steal the cursor mid-keystroke.
  const ae=document.activeElement;
  const typing = ae && /^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName) && $('#content').contains(ae);
  if(typing) return; // next poll re-renders once focus leaves the field
  renderActive();
}

// ---- chrome (header, sidebar, status) --------------------------------------
function renderChrome(){
  $('#brand-sub').textContent = S ? `${S.engagement.client} · ${S.engagement.target}` : 'Instant, feeless security testing';
  // controls
  const c=$('#controls'); c.innerHTML='';
  if(S && S.run!=='idle'){
    const node=S.node;
    c.appendChild(badge(S.live?'LIVE EXEC':'SIM', S.live?COL.crit:COL.idle));
    c.appendChild(el('span',{class:'pill node-pill'},[el('span',{class:'dot',style:`background:${node.gateway?COL.violet:COL.accent}`}), node.label]));
    if(S.metrics.pending_approvals>0) c.appendChild(badge(`${S.metrics.pending_approvals} approval(s)`, COL.danger));
    c.appendChild(ctrlButtons());
  }
  // debug toggle always available
  const dbgBtn=el('button',{class:'btn sm dim',onclick:()=>{DEBUG=!DEBUG; $('#console').classList.toggle('hidden',!DEBUG); renderConsole();}}, DEBUG?'console ▾':'console');
  c.appendChild(dbgBtn);

  // sidebar
  const nav=$('#sidebar'); nav.innerHTML='';
  const setupItem=navItem('setup','Setup / Launch', ICON.mission, VIEW==='setup', null);
  nav.appendChild(setupItem);
  const settingsItem=navItem('settings','Settings', ICON.settings, VIEW==='settings', null);
  nav.appendChild(settingsItem);
  nav.appendChild(el('div',{class:'nav-sep'}));
  VIEWS.forEach(([id,label])=>{
    let bdg=null;
    if(S){ if(id==='arsenal'&&S.metrics.pending_approvals>0) bdg=[S.metrics.pending_approvals,COL.danger];
           if(id==='evidence'&&S.metrics.reported>0) bdg=[S.metrics.reported,COL.ok]; }
    const disabled = !S || S.run==='idle';
    const it=navItem(id,label,ICON[id]||ICON.dashboard, VIEW===id, bdg, disabled);
    nav.appendChild(it);
  });
  nav.appendChild(el('div',{class:'spacer',style:'flex:1'}));
  nav.appendChild(el('div',{class:'nav-sep'}));
  nav.appendChild(el('div',{class:'nav-foot'},'v1.0 · authorized testing only'));

  // status bar
  renderStatus();
}
function ctrlButtons(){
  const wrap=el('span',{style:'display:flex;gap:8px;align-items:center'});
  const mk=(label,cls,action)=>el('button',{class:'btn sm '+cls,onclick:()=>api('/api/control','POST',{action})},label);
  wrap.appendChild(mk('Reset','dim','reset'));
  wrap.appendChild(mk('Step','info','step'));
  if(S.run==='running') wrap.appendChild(mk('⏸ Pause','warn','pause'));
  else if(S.run==='paused'||S.run==='idle') wrap.appendChild(mk('▶ Run','ok','run'));
  else wrap.appendChild(el('button',{class:'btn sm dim',disabled:'true'}, S.run==='blocked'?'⏸ Gate':S.run==='executing'?'⟳ Exec':'✓ Done'));
  // speed
  const sp=el('input',{type:'range',min:'1',max:'30',value:String(S.speed),style:'width:90px',
    oninput:e=>api('/api/control','POST',{action:'noop',speed:parseFloat(e.target.value)})});
  wrap.appendChild(sp);
  return wrap;
}
function navItem(id,label,icon,active,bdg,disabled){
  const it=el('div',{class:'nav-item'+(active?' active':''),role:'button',tabindex:disabled?'-1':'0',
    'aria-current':active?'page':'false','aria-disabled':disabled?'true':'false',
    style:disabled?'opacity:.4;pointer-events:none':''},
    [el('span',{class:'nav-ico',html:icon}), label]);
  if(bdg) it.appendChild(el('span',{class:'nav-badge',style:`background:${bdg[1]}`},String(bdg[0])));
  if(!disabled){ const go=()=>{VIEW=id;renderChrome();renderActive();};
    it.addEventListener('click',go);
    it.addEventListener('keydown',e=>{ if(e.key==='Enter'||e.key===' '){e.preventDefault();go();} }); }
  return it;
}
function renderStatus(){
  const sb=$('#statusbar'); sb.innerHTML='';
  if(!S){ sb.appendChild(el('span',{},'connecting…')); return; }
  const rc={running:COL.ok,paused:COL.warn,blocked:COL.danger,executing:COL.violet,done:COL.info,idle:COL.idle}[S.run];
  sb.appendChild(el('span',{style:`display:flex;align-items:center;gap:6px;color:${rc}`},
    [el('span',{style:`width:8px;height:8px;border-radius:50%;background:${rc}`}), S.run.toUpperCase()]));
  const add=(t)=>{sb.appendChild(el('span',{style:'color:#334'},'·'));sb.appendChild(el('span',{},t));};
  add(`tick ${S.tick}`); add(`findings ${S.metrics.reported}`); add(`fleet risk ${Math.round(S.metrics.fleet_risk*100)}%`);
  sb.appendChild(el('span',{class:'spacer',style:'flex:1'}));
  sb.appendChild(el('span',{style:`color:${COL.accent}`}, `node: ${S.node.label}`));
}

// ---- views -----------------------------------------------------------------
function renderActive(){
  const root=$('#content');
  if(VIEW==='setup'){ root.innerHTML=''; root.appendChild(viewSetup()); return; }
  if(VIEW==='settings'){ root.innerHTML=''; root.appendChild(viewSettings()); return; }
  if(!S){ return; }
  root.innerHTML='';
  const fn={dashboard:viewDashboard,flow:viewFlow,mission:viewMission,swarm:viewSwarm,
            recon:viewRecon,arsenal:viewArsenal,evidence:viewEvidence,benchmark:viewBenchmark}[VIEW];
  root.appendChild(fn());
}

/* ---------- Settings (LLM + security) ---------- */
function viewSettings(){
  const wrap=el('div');
  wrap.appendChild(el('h3',{style:'margin:0;font-size:15px'},'Settings'));
  wrap.appendChild(el('div',{class:'faint',style:'margin:4px 0 16px'},'Runtime configuration. The API key stays on the server and is saved to config/llm.json — it is never sent back to the browser.'));

  const card=el('div',{class:'card',style:'padding:18px;max-width:640px'});
  card.appendChild(el('div',{style:'font-weight:600;margin-bottom:4px'},'LLM gateway'));
  card.appendChild(el('div',{class:'faint',style:'font-size:11px;margin-bottom:14px'},'Any OpenAI-compatible provider. Pick one to prefill its endpoint, then set your API key and model. Choose "Custom" for a self-hosted or gateway URL.'));

  const row=(label,node,hint)=>{
    const r=el('div',{style:'margin-bottom:14px'});
    r.appendChild(el('label',{style:'display:block;font-size:12px;color:#94a3b8;margin-bottom:5px'},label));
    r.appendChild(node);
    if(hint) r.appendChild(el('div',{class:'faint',style:'font-size:11px;margin-top:4px'},hint));
    return r;
  };
  const inStyle='width:100%;padding:9px;border-radius:7px;border:1px solid #3a485e;background:#0a0d12;color:#e2e8f0;font-family:monospace;font-size:12px';
  const provider=el('select',{style:inStyle});
  const base=el('input',{type:'text',style:inStyle,placeholder:'https://api.example.com/v1'});
  const model=el('input',{type:'text',style:inStyle,placeholder:'provider/model-name'});
  const key=el('input',{type:'password',style:inStyle,placeholder:'leave blank to keep current key',autocomplete:'off'});
  const keyStat=el('span',{class:'faint',style:'font-size:11px'},'…');
  const msg=el('div',{style:'min-height:18px;font-size:12px;margin-top:4px'},'');
  let PROVIDERS=[];

  // When the operator picks a provider, prefill its base URL and suggest a
  // sample model (only overwriting the model if it is empty or was another
  // provider's sample, so a custom model is never clobbered).
  provider.addEventListener('change',()=>{
    const p=PROVIDERS.find(x=>x.id===provider.value);
    if(!p) return;
    if(p.id==='custom'){ if(!base.value) base.value=''; }
    else { base.value=p.base_url; }
    const isSample=PROVIDERS.some(x=>x.sample_model && x.sample_model===model.value);
    if(p.sample_model && (!model.value.trim() || isSample)) model.value=p.sample_model;
  });

  card.appendChild(row('Provider',provider));
  card.appendChild(row('Base URL',base,'The OpenAI-compatible endpoint. POSTs go to {base}/chat/completions.'));
  card.appendChild(row('Model',model));
  card.appendChild(row('API key',key, null));
  card.appendChild(el('div',{style:'margin:-6px 0 14px'},[keyStat]));

  const save=el('button',{class:'btn primary',onclick:async()=>{
    msg.style.color='#94a3b8'; msg.textContent='saving…';
    const body={provider:provider.value,base_url:base.value,model:model.value};
    if(key.value.trim()) body.api_key=key.value.trim();
    const r=await api('/api/settings','POST',body);
    if(r && r.ok){ msg.style.color=COL.ok; msg.textContent='saved'+(r.persisted?' and persisted to config/llm.json':' (in-memory only — file not writable)'); key.value=''; loadSettings(); }
    else { msg.style.color=COL.danger; msg.textContent='save failed: '+((r&&r.error)||'unknown'); }
  }},'Save LLM settings');
  card.appendChild(save); card.appendChild(msg);
  wrap.appendChild(card);

  // Security / deployment status (read-only)
  const sec=el('div',{class:'card',style:'padding:18px;max-width:640px;margin-top:16px'});
  sec.appendChild(el('div',{style:'font-weight:600;margin-bottom:12px'},'Security & deployment'));
  const secBody=el('div',{class:'mono',style:'font-size:12px;line-height:1.9'},'loading…');
  sec.appendChild(secBody);
  sec.appendChild(el('div',{class:'faint',style:'font-size:11px;margin-top:10px'},'Auth, bind host, CORS and audit are set via environment / config/security.json at startup. See deploy/README.md for TLS and appliance options.'));
  wrap.appendChild(sec);

  async function loadSettings(){
    const r=await api('/api/settings');
    if(!r || !r.ok) return;
    PROVIDERS=r.providers||[];
    provider.innerHTML='';
    PROVIDERS.forEach(p=>provider.appendChild(el('option',{value:p.id},p.label)));
    provider.value = r.llm.provider || 'custom';
    base.value=r.llm.base_url||''; model.value=r.llm.model||'';
    keyStat.innerHTML = r.llm.key_present
      ? `<span style="color:${COL.ok}">● key configured</span> <span class="faint">(source: ${r.llm.key_src})</span>`
      : `<span style="color:${COL.warn}">○ no key — LLM runs in deterministic fallback</span>`;
    const s=r.security||{};
    secBody.innerHTML='';
    const kv=(k,v,c)=>{ secBody.appendChild(el('div',{},[el('span',{class:'faint'},k+': '),el('span',{style:c?`color:${c}`:''},v)])); };
    kv('auth', s.auth_enabled?'ENABLED (bearer token)':'disabled (open)', s.auth_enabled?COL.ok:COL.warn);
    kv('bind', s.bind||'127.0.0.1');
    kv('cors', (s.cors_origins&&s.cors_origins.length)?s.cors_origins.join(', '):'same-origin only');
    kv('audit dir', s.audit_dir||'audit');
  }
  loadSettings();
  return wrap;
}

/* ---------- Setup / Launch gate ---------- */
function viewSetup(){
  if(!draft && S) draft = {
    client:S.engagement.client, target_name:S.engagement.target,
    scope:S.engagement.scope.join('\n'), oos:S.engagement.oos.join('\n'), obj:S.engagement.objectives.join('\n'),
    autonomy:'Supervised', opsec:'Balanced', model_name:S.engagement.model, swarm:true, full:false,
    authorized_by:'', ack:false
  };
  if(!draft) draft={client:'',target_name:'',scope:'',oos:'',obj:'',autonomy:'Supervised',opsec:'Balanced',model_name:'',swarm:true,full:false,authorized_by:'',ack:false};
  const wrap=el('div',{class:'setup-wrap'});
  wrap.appendChild(el('h2',{style:'font-size:24px;margin:6px 0 2px'},'NanoStrike'));
  wrap.appendChild(el('div',{class:'sub',style:'margin-bottom:16px'},'Autonomous Red-Teaming Meta-Harness · authorized white-box testing'));

  const two=el('div',{class:'row top'});
  // left: target
  const left=el('div',{class:'card',style:'flex:1'});
  left.appendChild(el('h3',{},'Engagement & Target'));
  left.appendChild(fInput('Client','client'));
  left.appendChild(fInput('Target name','target_name'));
  left.appendChild(fArea('In-scope hosts / URLs (one per line)','scope',5));
  left.appendChild(fArea('Out-of-scope — hard deny (one per line)','oos',3));
  left.appendChild(fArea('Objectives (one per line)','obj',4));
  // right: posture
  const right=el('div',{class:'card',style:'flex:1'});
  right.appendChild(el('h3',{},'Operating Posture'));
  right.appendChild(el('label',{class:'faint',style:'font-size:10px'},'AUTONOMY'));
  right.appendChild(seg(['Manual','Supervised','Autonomous'],'autonomy'));
  right.appendChild(el('label',{class:'faint',style:'font-size:10px'},'OPSEC LEVEL'));
  right.appendChild(seg(['Loud','Balanced','Stealth','Ghost'],'opsec'));
  right.appendChild(checkRow('8-Agent Swarm','swarm'));
  right.appendChild(checkRow('Full Arsenal (enable Tier-3 opt-in exploit tools)','full'));
  right.appendChild(el('div',{class:'nav-sep'}));
  right.appendChild(el('label',{class:'faint',style:'font-size:10px'},`LLM GATEWAY · ${(S&&S.llm&&S.llm.provider_label)||'OpenAI-compatible'}`));
  right.appendChild(fInput('Model','model_name'));
  const ks=S?S.llm:{key_present:false,key_src:''};
  right.appendChild(badge(ks.key_present?'API key loaded (server-side)':'no key — fallback mode', ks.key_present?COL.ok:COL.warn));
  right.appendChild(el('div',{class:'nav-sep'}));
  right.appendChild(el('label',{class:'faint',style:'font-size:10px'},'WHITE-BOX SOURCE (env NANOSTRIKE_SOURCE_DIR)'));
  const srcSet = S && S.source_dir;
  right.appendChild(badge(srcSet?`source mounted: ${S.source_dir}`:'no source dir — black-box only', srcSet?COL.ok:COL.idle));
  right.appendChild(el('div',{class:'nav-sep'}));
  right.appendChild(el('label',{class:'faint',style:'font-size:10px'},'ARSENAL IMAGE'));
  const img = S && S.image_present;
  right.appendChild(badge(img?'Docker arsenal ready — live exec enabled':'image not built — dry mode (./tools/build.sh)', img?COL.ok:COL.warn));
  two.appendChild(left); two.appendChild(right);
  wrap.appendChild(two);

  // RoE
  const roe=el('div',{class:'card',style:'margin-top:12px'});
  roe.appendChild(el('h3',{},'Rules of Engagement'));
  roe.appendChild(el('div',{class:'sub'},'Authorized security testing only. By launching you confirm written authorization for every in-scope host, that out-of-scope assets will not be touched, and that Tier-3 actions follow the approvals configured above.'));
  roe.appendChild(el('div',{style:'height:8px'}));
  roe.appendChild(fInput('Authorized by','authorized_by'));
  const ack=el('div',{class:'checkrow'});
  const ackTog=()=>{draft.ack=!draft.ack;renderActive();};
  const box=el('div',{class:'check'+(draft.ack?' on':''),role:'checkbox',tabindex:'0','aria-checked':draft.ack?'true':'false',
    onclick:ackTog,onkeydown:e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();ackTog();}}},draft.ack?'✓':'');
  ack.appendChild(box); ack.appendChild(el('span',{},'I confirm written authorization and accept the Rules of Engagement'));
  roe.appendChild(ack);
  const ready = draft.ack && draft.authorized_by.trim() && draft.scope.trim();
  const launch=el('button',{class:'btn primary',style:'margin-top:10px;min-width:280px;'+(ready?'':'opacity:.5;pointer-events:none'),
    onclick:doLaunch}, ready?'▶  Submit Mission Intent & Launch':'Complete RoE to launch');
  roe.appendChild(launch);
  wrap.appendChild(roe);
  return wrap;
}
function fInput(label,key){ const f=el('div',{class:'field'});
  f.appendChild(el('label',{},label));
  f.appendChild(el('input',{value:draft[key]||'',oninput:e=>draft[key]=e.target.value})); return f; }
function fArea(label,key,rows){ const f=el('div',{class:'field'});
  f.appendChild(el('label',{},label));
  const t=el('textarea',{rows:String(rows)}); t.value=draft[key]||''; t.addEventListener('input',e=>draft[key]=e.target.value);
  f.appendChild(t); return f; }
function seg(opts,key){ const s=el('div',{class:'seg'});
  opts.forEach(o=>s.appendChild(el('button',{class:draft[key]===o?'on':'',onclick:()=>{draft[key]=o;renderActive();}},o))); return s; }
function checkRow(label,key){ const r=el('div',{class:'checkrow'});
  const tog=()=>{draft[key]=!draft[key];renderActive();};
  r.appendChild(el('div',{class:'check'+(draft[key]?' on':''),role:'checkbox',tabindex:'0','aria-checked':draft[key]?'true':'false',
    onclick:tog,onkeydown:e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();tog();}}},draft[key]?'✓':''));
  r.appendChild(el('span',{},label)); return r; }
async function doLaunch(){
  const lines=s=>s.split('\n').map(x=>x.trim()).filter(Boolean);
  const eng={ client:draft.client, target_name:draft.target_name, scope_hosts:lines(draft.scope),
    out_of_scope:lines(draft.oos), objectives:lines(draft.obj), autonomy:draft.autonomy, opsec:draft.opsec,
    model_name:draft.model_name, swarm_mode:!!draft.swarm, full_arsenal:!!draft.full,
    authorized_by:draft.authorized_by, roe_ack:true };
  await api('/api/launch','POST',eng);
  VIEW='dashboard'; await poll();
}

/* ---------- Dashboard ---------- */
function viewDashboard(){
  const m=S.metrics;
  const wrap=el('div');
  wrap.appendChild(execModeBanner());
  const kpis=el('div',{class:'kpi-row'});
  kpis.appendChild(kpi('Coverage',`${Math.round(S.mission.coverage*100)}%`,COL.accent,`${S.mission.coverage_done}/${S.mission.coverage_target} combos`,COL.dim));
  kpis.appendChild(kpi('Findings',String(m.reported),COL.ok,`${m.critical_highs} crit/high`,COL.danger));
  kpis.appendChild(kpi('Operators',`${8-m.burned}/8`,COL.accent,`${m.burned} burned`,COL.crit));
  kpis.appendChild(kpi('Fleet Risk',`${Math.round(m.fleet_risk*100)}%`,riskCol(m.fleet_risk),`ceil ${Math.round(S.engagement.risk_ceiling*100)}%`,COL.dim));
  kpis.appendChild(kpi('Evidence',String(m.evidence_items),COL.violet,`${m.tool_execs} execs`,COL.dim));
  kpis.appendChild(kpi('Approvals',String(m.pending_approvals),m.pending_approvals?COL.danger:COL.idle,`${m.scope_denials} denied`,COL.dim));
  wrap.appendChild(kpis);

  // ───────── 60% of the page: the live attack graph from the engine ─────────
  const gh=Math.max(360,Math.round((window.innerHeight||820)*0.60));
  const gcard=card(null);
  const ghead=el('div',{style:'display:flex;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap'});
  ghead.appendChild(el('h3',{style:'margin:0'},'Attack Graph'));
  ghead.appendChild(badge(S.recon.ready?'recon complete':'mapping…',S.recon.ready?COL.ok:COL.warn));
  ghead.appendChild(el('span',{class:'faint',style:'font-size:10.5px'},`${S.recon.graph_nodes} nodes · ${S.recon.graph_edges} edges · ${S.recon.param_splits} param splits`));
  const legend=el('div',{style:'display:flex;gap:10px;align-items:center;margin-left:auto;font-size:9.5px;color:'+COL.dim});
  const dot=(c,t)=>el('span',{style:'display:inline-flex;gap:4px;align-items:center'},[el('span',{style:`width:8px;height:8px;border-radius:50%;background:${c}`}),el('span',{},t)]);
  legend.appendChild(dot(COL.accent,'entry')); legend.appendChild(dot(COL.crit,'hub')); legend.appendChild(dot(COL.info,'page'));
  ghead.appendChild(legend);
  gcard.appendChild(ghead);
  const cv=el('canvas',{id:'gcv'}); gcard.appendChild(cv);
  setTimeout(()=>drawGraph(cv,gh),0);
  wrap.appendChild(gcard);

  // ───────── remaining 40%: vitals · live log · advisor ─────────
  const row=el('div',{class:'row top'});
  const left=el('div',{class:'col',style:'flex:0 0 320px'});
  const vit=card('Mission Vitals');
  const dw=el('div',{class:'donut-wrap'});
  dw.appendChild(donut(S.mission.coverage,COL.accent,104,`${Math.round(S.mission.coverage*100)}%`,'coverage'));
  dw.appendChild(donut(m.fleet_risk,riskCol(m.fleet_risk),104,`${Math.round(m.fleet_risk*100)}%`,'fleet risk'));
  vit.appendChild(dw);
  vit.appendChild(el('div',{style:`font-size:11px;color:${COL.accent};margin:6px 0 2px`},`◎ goal: ${S.mission.goal}`));
  [['Coverage',`${S.mission.coverage_done}/${S.mission.coverage_target} combos`],['Objectives',`${S.mission.objectives_met}/${S.mission.objectives_total}`],['Autonomy',S.engagement.autonomy],['OPSEC',S.engagement.opsec],['Arsenal',`${S.arsenal.filter(t=>t.enabled).length}/${S.arsenal.length} enabled`],['Node',S.node.label]].forEach(([k,v])=>vit.appendChild(kv(k,v)));
  left.appendChild(vit);
  const sev=card('Severity Mix'); sev.appendChild(severityBars()); left.appendChild(sev);

  const mid=el('div',{class:'col',style:'flex:1'});
  const lg=card('Live Activity'); const logBox=el('div',{class:'log',style:'max-height:300px'});
  S.log.forEach(e=>logBox.appendChild(logLine(e)));
  lg.appendChild(logBox); mid.appendChild(lg);
  setTimeout(()=>{logBox.scrollTop=logBox.scrollHeight;},0);

  const right=el('div',{class:'col',style:'flex:0 0 320px'});
  right.appendChild(loopIntel());
  right.appendChild(llmAdvisor());

  row.appendChild(left); row.appendChild(mid); row.appendChild(right);
  wrap.appendChild(row);
  return wrap;
}
function execModeBanner(){
  // Explain live vs dry precisely, using the real backend signals.
  if(S.live){
    const b=el('div',{style:`background:${COL.crit}1a;border:1px solid ${COL.crit}55;border-radius:10px;padding:10px 14px;display:flex;align-items:center;gap:10px;margin-bottom:12px`});
    b.appendChild(el('span',{style:`width:10px;height:10px;border-radius:50%;background:${COL.crit}`}));
    b.appendChild(el('span',{style:`font-weight:600;color:${COL.crit}`},'LIVE EXECUTION'));
    b.appendChild(el('span',{class:'sub'},'real Docker arsenal is running against in-scope hosts — results below are from real tools.'));
    if(S.source_dir) b.appendChild(chip('whitebox /src',COL.violet));
    return b;
  }
  const why = !S.image_present
    ? 'arsenal image not built — run ./tools/build.sh, then Reset.'
    : !S.engagement.roe_ack
      ? 'Rules of Engagement not acknowledged.'
      : 'RoE incomplete (needs authorized-by + a scope host).';
  const b=el('div',{style:`background:${COL.warn}14;border:1px solid ${COL.warn}44;border-radius:10px;padding:10px 14px;display:flex;align-items:center;gap:10px;margin-bottom:12px`});
  b.appendChild(el('span',{style:`width:10px;height:10px;border-radius:50%;background:${COL.warn}`}));
  b.appendChild(el('span',{style:`font-weight:600;color:${COL.warn}`},'DRY MODE'));
  b.appendChild(el('span',{class:'sub'},`no tool touches any host and no results are fabricated — ${why}`));
  return b;
}
function kpi(cap,val,accent,sub,subcol){
  return el('div',{class:'kpi'},[el('div',{class:'cap'},cap),
    el('div',{class:'val'},[el('span',{class:'bar',style:`background:${accent}`}),val]),
    el('div',{class:'sub2',style:`color:${subcol}`},sub)]);
}
function card(title){ const c=el('div',{class:'card'}); if(title) c.appendChild(el('h3',{},title)); return c; }
function kv(k,v){ return el('div',{class:'kv'},[el('span',{class:'k'},k),el('span',{},String(v))]); }
function logLine(e){ return el('div',{class:'line'},[el('span',{class:'t'},String(e.tick)),
  el('span',{class:'d',style:`background:${logCol(e.kind)}`}),
  el('span',{style:`color:${e.kind==='bad'?COL.danger:e.kind==='warn'?COL.warn:e.kind==='gate'?COL.accent:e.kind==='good'?COL.text:COL.dim}`},e.msg)]); }
function severityBars(){
  const rep=S.findings.filter(f=>f.state==='REPORTED');
  const cnt=s=>rep.filter(f=>f.severity===s).length;
  const rows=[['Critical',cnt('CRITICAL'),COL.crit],['High',cnt('HIGH'),COL.danger],['Medium',cnt('MEDIUM'),COL.warn],['Low',cnt('LOW'),COL.ok],['Info',cnt('INFO'),COL.info]];
  const max=Math.max(1,...rows.map(r=>r[1]));
  const box=el('div');
  rows.forEach(([l,v,c])=>{ const r=el('div',{style:'display:flex;align-items:center;gap:8px;margin:4px 0'});
    r.appendChild(el('span',{style:`width:54px;text-align:right;font-size:11px;color:${c}`},`${v} ${l}`));
    const mw=el('div',{style:'flex:1'}); mw.appendChild(meter(v/max,c)); r.appendChild(mw); box.appendChild(r); });
  return box;
}
function llmAdvisor(){
  const c=card('LLM Advisor');
  const head=el('div',{style:'display:flex;justify-content:space-between;align-items:center;margin-bottom:6px'});
  head.appendChild(badge(S.llm.key_present?`${S.llm.provider_label||'LLM'} ready`:'fallback', S.llm.key_present?COL.ok:COL.warn));
  head.appendChild(el('span',{class:'faint',style:'font-size:10px'},S.llm.model));
  c.appendChild(head);
  const btns=el('div',{style:'display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px'});
  const ab=(label,mode,en=true)=>el('button',{class:'btn sm info',style:en?'':'opacity:.4;pointer-events:none',
    onclick:()=>askLlm(mode)},label);
  btns.appendChild(ab('Advise next','next'));
  btns.appendChild(ab('Triage','triage',S.findings.length>0));
  btns.appendChild(ab('Test','test'));
  c.appendChild(btns);
  const hist=el('div',{class:'scroll',style:'max-height:360px'});
  if(!S.llm.history.length) hist.appendChild(el('div',{class:'sub',style:'font-style:italic'},'Ask the model for tactical guidance on the live, authorized engagement. Advisory only — you control every Tier-3 action.'));
  S.llm.history.forEach(t=>{
    hist.appendChild(el('div',{style:'display:flex;gap:6px;align-items:center;margin-top:6px'},
      [el('span',{style:`width:6px;height:6px;border-radius:50%;background:${t.ok?COL.ok:COL.danger}`}),
       el('span',{class:'faint',style:'font-size:9.5px'},`${t.mode} · ${t.latency_ms}ms`)]));
    hist.appendChild(el('div',{style:`background:${COL.bg};border-radius:7px;padding:8px;font-size:11px;white-space:pre-wrap`},t.response));
  });
  c.appendChild(hist);
  setTimeout(()=>{hist.scrollTop=hist.scrollHeight;},0);
  return c;
}
async function askLlm(mode){ await api('/api/llm','POST',{mode}); await poll(); }

function loopIntel(){
  const c=card('Loop Intel');
  const it=S.intel||{context:'',leads:[],plan:[],plan_rationale:''};
  c.appendChild(el('div',{class:'sub',style:`margin-bottom:6px`},it.context||'context builds as the loop runs'));
  if(it.plan && it.plan.length){
    c.appendChild(el('div',{class:'faint',style:'font-size:10px;margin-top:4px'},'LLM PRIORITY PLAN'));
    const pl=el('div'); it.plan.forEach(t=>pl.appendChild(chip(t,COL.violet))); c.appendChild(pl);
    if(it.plan_rationale) c.appendChild(el('div',{class:'sub',style:'font-size:10.5px;font-style:italic'},it.plan_rationale));
  }
  const feed=S.exec_feed||[];
  if(feed.length){
    c.appendChild(el('div',{class:'faint',style:'font-size:10px;margin-top:8px'},'REAL EXEC FEED'));
    const fb=el('div',{class:'scroll',style:'max-height:200px'});
    [...feed].reverse().forEach(r=>{
      fb.appendChild(el('div',{style:'margin:4px 0'},[
        el('div',{style:'display:flex;gap:6px;align-items:center'},[
          el('span',{style:`width:6px;height:6px;border-radius:50%;background:${r.ok?COL.ok:COL.danger}`}),
          el('span',{class:'nm',style:'font-size:11px'},`${r.tool} → ${r.host}`),
          el('span',{class:'faint',style:'font-size:9.5px;margin-left:auto'},`${r.bytes}b`)]),
        el('div',{class:'faint mono',style:'font-size:10px;white-space:pre-wrap'},r.preview||'')]));
    });
    c.appendChild(fb);
  }
  return c;
}

/* ---------- Flow ---------- */
function viewFlow(){
  const wrap=el('div');
  const h=el('div',{style:'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px'});
  h.appendChild(el('h3',{class:'',style:'margin:0;font-size:15px'},'Harness Flow — live BPMN'));
  const lg=el('div',{class:'legend'});
  [['active',COL.accent],['gateway',COL.violet],['pending',COL.idle]].forEach(([t,c])=>
    lg.appendChild(el('div',{class:'li'},[el('span',{class:'d',style:`background:${c}`}),t])));
  h.appendChild(lg); wrap.appendChild(h);
  const cv=el('canvas',{id:'flowcv'}); wrap.appendChild(cv);
  setTimeout(()=>drawFlow(cv),0);
  return wrap;
}
function drawFlow(cv){
  const W=cv.clientWidth, laneH=86, H=LANES.length*laneH+8;
  const dpr=window.devicePixelRatio||1; cv.width=W*dpr; cv.height=H*dpr; cv.style.height=H+'px';
  const g=cv.getContext('2d'); g.scale(dpr,dpr); g.clearRect(0,0,W,H);
  const labelW=150, nodeW=118, nodeH=44, gap=16;
  const t=performance.now()/1000; const pulse=0.5+0.5*Math.sin(t*4);
  LANES.forEach((lane,li)=>{
    const y=li*laneH+8; const [name,lc,nodes]=lane;
    const activeLane = S.node.lane===li+1;
    g.fillStyle=activeLane?COL.panelHi:'#0f141c'; roundRect(g,0,y-3,W,nodeH+12,8); g.fill();
    g.fillStyle=lc; roundRect(g,4,y,3,nodeH,2); g.fill();
    g.fillStyle=lc; g.font='11px sans-serif'; g.fillText(`${li+1}.`,14,y+16);
    g.fillStyle=COL.text; g.font='11px sans-serif'; wrapText(g,name,24,y+14,labelW-30,13);
    let prev=null;
    nodes.forEach((id,i)=>{
      const x=labelW+i*(nodeW+gap); const meta=NODES[id]; const active=S.node.id===id; const gw=meta[1]===1;
      if(prev){ g.strokeStyle=COL.strokeHi; g.lineWidth=active?2:1; g.beginPath(); g.moveTo(prev,y+nodeH/2); g.lineTo(x,y+nodeH/2); g.stroke(); drawArrow(g,x,y+nodeH/2,COL.strokeHi); }
      drawNode(g,x,y,nodeW,nodeH,meta[0],gw,active,pulse);
      prev=x+nodeW;
    });
  });
  if(VIEW==='flow') requestAnimationFrame(()=>{ if($('#flowcv')===cv) drawFlow(cv); });
}
function drawNode(g,x,y,w,h,label,gw,active,pulse){
  const base=gw?COL.violet:COL.accent;
  if(gw){
    const cx=x+w/2, cy=y+h/2, r=h*0.5;
    g.beginPath(); g.moveTo(cx,cy-r); g.lineTo(cx+r,cy); g.lineTo(cx,cy+r); g.lineTo(cx-r,cy); g.closePath();
    g.fillStyle=active?hexA(base,0.25+0.2*pulse):COL.panelHi; g.fill();
    g.strokeStyle=active?base:COL.strokeHi; g.lineWidth=active?2:1; g.stroke();
  }else{
    roundRect(g,x,y,w,h,7); g.fillStyle=active?hexA(base,0.25+0.2*pulse):COL.card; g.fill();
    g.strokeStyle=active?base:COL.stroke; g.lineWidth=active?2:1; g.stroke();
  }
  g.fillStyle=active?COL.text:COL.dim; g.font='10px sans-serif'; g.textAlign='center';
  wrapTextCentered(g,label,x+w/2,y+h/2,w-10,12); g.textAlign='left';
}

/* ---------- Mission ---------- */
function viewMission(){
  const e=S.engagement;
  const row=el('div',{class:'row top'});
  const left=el('div',{class:'col',style:'flex:1'});
  const tc=card('Target Model');
  [['Client',e.client],['Target',e.target],['Status',S.mission.target_owned?'discovered → owned':'discovered'],['Source',S.mission.source_staged?'white-box staged':'black-box']].forEach(([k,v])=>tc.appendChild(kv(k,v)));
  tc.appendChild(el('div',{class:'faint',style:'font-size:10px;margin-top:8px'},'IN-SCOPE'));
  const sc=el('div'); e.scope.forEach(h=>sc.appendChild(chip(h,COL.ok))); tc.appendChild(sc);
  tc.appendChild(el('div',{class:'faint',style:'font-size:10px;margin-top:6px'},'OUT-OF-SCOPE (HARD DENY)'));
  const oc=el('div'); e.oos.forEach(h=>oc.appendChild(chip(h,COL.danger))); tc.appendChild(oc);
  left.appendChild(tc);
  const oc2=card('Objectives');
  e.objectives.forEach((o,i)=>{ const done=i<S.mission.objectives_met;
    oc2.appendChild(el('div',{style:'display:flex;gap:8px;align-items:center;margin:5px 0'},
      [el('span',{style:`width:14px;height:14px;border-radius:50%;border:1.5px solid ${done?COL.ok:COL.strokeHi};color:${COL.ok};font-size:9px;display:flex;align-items:center;justify-content:center`},done?'✓':''),
       el('span',{style:`font-size:12.5px;color:${done?COL.text:COL.dim}`},o)])); });
  left.appendChild(oc2);

  const right=el('div',{class:'col',style:'flex:0 0 320px'});
  const pc=card('Operating Posture');
  const dw=el('div',{class:'donut-wrap'}); dw.appendChild(donut(S.metrics.fleet_risk,riskCol(S.metrics.fleet_risk),100,`${Math.round(S.metrics.fleet_risk*100)}%`,'fleet risk'));
  const pills=el('div',{style:'display:flex;flex-direction:column;gap:6px'});
  pills.appendChild(chip(`autonomy · ${e.autonomy}`,COL.accent));
  pills.appendChild(chip(`opsec · ${e.opsec}`,COL.violet));
  pills.appendChild(chip(e.swarm?'8-agent swarm':'single ReAct',COL.info));
  dw.appendChild(pills); pc.appendChild(dw);
  pc.appendChild(el('div',{style:'margin-top:8px'},[el('div',{class:'faint',style:'font-size:10px'},`risk ceiling ${Math.round(e.risk_ceiling*100)}%`),meter(e.risk_ceiling,COL.warn)]));
  right.appendChild(pc);
  const ph=card('Phase Timeline'); phaseTimeline(ph); right.appendChild(ph);

  row.appendChild(left); row.appendChild(right);
  return row;
}
function phaseTimeline(c){
  const f=S.findings;
  const phases=[['Recon',S.recon.graph_nodes>0],['Dispatch',S.metrics.tool_execs>0],
    ['Exploit',f.some(x=>x.state!=='CANDIDATE'&&x.state!=='DISCARDED')],
    ['Validate',f.some(x=>['ADJUDICATED','DISCLOSED','REPORTED'].includes(x.state))],
    ['Report',S.metrics.reported>0]];
  phases.forEach(([n,done])=>c.appendChild(el('div',{style:'display:flex;gap:8px;align-items:center;margin:4px 0'},
    [el('span',{style:`width:12px;height:12px;border-radius:50%;background:${done?COL.ok:COL.strokeHi}`}),
     el('span',{style:`font-size:12.5px;color:${done?COL.text:COL.dim}`},n)])));
}

/* ---------- Swarm ---------- */
function viewSwarm(){
  const wrap=el('div');
  const h=el('div',{style:'display:flex;gap:6px;align-items:center;margin-bottom:10px'});
  h.appendChild(badge(`${8-S.metrics.burned} live`,COL.ok));
  h.appendChild(badge(`${S.metrics.burned} burned`,S.metrics.burned?COL.crit:COL.idle));
  h.appendChild(badge(`fleet risk ${Math.round(S.metrics.fleet_risk*100)}%`,riskCol(S.metrics.fleet_risk)));
  h.appendChild(el('span',{class:'spacer',style:'flex:1'}));
  const lg=el('div',{class:'legend'}); [['active',COL.ok],['cooldown',COL.warn],['burned',COL.crit],['idle',COL.idle]].forEach(([t,c])=>lg.appendChild(el('div',{class:'li'},[el('span',{class:'d',style:`background:${c}`}),t]))); h.appendChild(lg);
  wrap.appendChild(h);
  const grid=el('div',{class:'ops'});
  S.operators.forEach(o=>grid.appendChild(opCard(o))); wrap.appendChild(grid);
  return wrap;
}
function opCard(o){
  const c=el('div',{class:'op'+(o.active?' active':'')});
  c.appendChild(el('div',{class:'top',style:`background:${opCol(o.status)}`}));
  c.appendChild(el('div',{class:'name'},[o.codename, el('span',{style:`font-size:9.5px;color:${opCol(o.status)};background:${opCol(o.status)}22;border-radius:8px;padding:2px 8px`},o.status)]));
  c.appendChild(el('div',{class:'role'},o.role));
  c.appendChild(el('div',{class:'faint',style:'font-size:9px;margin:10px 0 4px'},'DETECTION RISK'));
  const mm=el('div'); mm.appendChild(meter(o.risk,riskCol(o.risk),S.engagement.risk_ceiling));
  c.appendChild(mm);
  c.appendChild(el('div',{style:`text-align:right;font-size:10px;color:${riskCol(o.risk)}`},`${Math.round(o.risk*100)}%`));
  const ctr=el('div',{class:'counters'});
  const mk=(n,l,col)=>el('div',{class:'c'},[el('div',{class:'n',style:`color:${col}`},String(n)),el('div',{class:'l'},l)]);
  ctr.appendChild(mk(o.tasks,'tasks',COL.info)); ctr.appendChild(mk(o.finds,'finds',COL.ok));
  if(o.cooldown>0) ctr.appendChild(mk(o.cooldown,'cooldown',COL.warn));
  c.appendChild(ctr);
  return c;
}

/* ---------- Recon ---------- */
function viewRecon(){
  const row=el('div',{class:'row top'});
  const left=el('div',{class:'col',style:'flex:0 0 340px'});
  const ic=card(S.mission.source_staged?'White-Box Ingest':'Black-Box Recon');
  ic.appendChild(badge(S.mission.source_staged?'source staged':'no source',S.mission.source_staged?COL.ok:COL.idle));
  ic.appendChild(el('div',{class:'faint',style:'font-size:10px;margin:8px 0 4px'},'LANGUAGES DETECTED IN SOURCE'));
  const langs=el('div');
  if(S.recon.langs.length) S.recon.langs.forEach(l=>langs.appendChild(chip(l,COL.ok)));
  else langs.appendChild(el('span',{class:'sub',style:'font-style:italic'},'no source dir scanned (set NANOSTRIKE_SOURCE_DIR)'));
  ic.appendChild(langs);
  ic.appendChild(kv('Languages ingested',String(S.recon.langs.length)));
  left.appendChild(ic);
  const sc=card('Attack Surface');
  const dw=el('div',{class:'donut-wrap'}); dw.appendChild(donut(Math.min(1,S.recon.attack_surface/60),COL.info,104,String(S.recon.attack_surface),'endpoints'));
  const st=el('div'); [['Graph nodes',S.recon.graph_nodes,COL.accent],['Graph edges',S.recon.graph_edges,COL.violet],['Param splits',S.recon.param_splits,COL.warn]].forEach(([l,v,c])=>
    st.appendChild(el('div',{style:'display:flex;gap:8px;align-items:center;margin:3px 0'},[el('span',{style:`font-size:18px;font-weight:600;color:${c}`},String(v)),el('span',{class:'sub'},l)])));
  dw.appendChild(st); sc.appendChild(dw); left.appendChild(sc);

  const right=el('div',{class:'col',style:'flex:1'});
  // Real host probes from the live crawl.
  const pc=card('Host Probes (live HTTP recon)');
  const probes=(S.recon.probes||[]);
  pc.appendChild(badge(S.recon.ready?'recon complete':'recon running…', S.recon.ready?COL.ok:COL.warn));
  if(!probes.length) pc.appendChild(el('div',{class:'sub',style:'font-style:italic;margin-top:6px'},'HTTP probes appear here once recon runs (URL hosts only; CIDR/sockets go to nmap).'));
  const pl=el('div',{style:'margin-top:6px'});
  probes.forEach(p=>{
    const r=el('div',{style:`display:flex;gap:8px;align-items:center;margin:4px 0;padding:6px 8px;background:${COL.bg};border-radius:7px`});
    r.appendChild(el('span',{style:`width:8px;height:8px;border-radius:50%;background:${p.reachable?COL.ok:COL.danger}`}));
    r.appendChild(el('span',{class:'nm',style:'font-size:11.5px'},p.host));
    if(p.status) r.appendChild(chip(String(p.status), p.status<400?COL.ok:COL.warn));
    if(p.server) r.appendChild(el('span',{class:'faint',style:'font-size:10px'},p.server));
    if(p.title) r.appendChild(el('span',{class:'sub',style:'font-size:10.5px;margin-left:auto;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap'},p.title));
    pl.appendChild(r);
    (p.tech||[]).forEach(t=>{});
  });
  pc.appendChild(pl);
  right.appendChild(pc);
  const gc=card('Attack Graph'); const cv=el('canvas',{id:'gcv'}); gc.appendChild(cv); right.appendChild(gc);
  setTimeout(()=>drawGraph(cv),0);
  row.appendChild(left); row.appendChild(right);
  return row;
}
// Render the REAL attack graph the engine's crawl observed: nodes = URLs it
// actually saw, edges = the links between them. Node positions are a
// deterministic radial layout by crawl depth (entries at the center, deeper
// pages outward) — only the layout is computed; the topology is the engine's.
function drawGraph(cv,H){
  H = H || 420;
  const W=cv.clientWidth,dpr=window.devicePixelRatio||1;
  cv.width=W*dpr;cv.height=H*dpr;cv.style.height=H+'px';
  const g=cv.getContext('2d');g.scale(dpr,dpr);g.clearRect(0,0,W,H);
  const G=(S.recon&&S.recon.graph)||null;
  const nodes=(G&&G.nodes)||[], edges=(G&&G.edges)||[];
  const N=nodes.length;
  if(N===0){
    if(S.recon.graph_nodes>0) return drawGraphSynthetic(g,W,H);  // older snapshot: counts only
    g.fillStyle=COL.faint;g.font='12px sans-serif';g.textAlign='center';
    g.fillText('attack graph builds as the engine crawls the in-scope hosts',W/2,H/2);g.textAlign='left';return;
  }
  // adjacency + degree
  const adj=Array.from({length:N},()=>[]), deg=new Array(N).fill(0);
  edges.forEach(e=>{const a=e[0],b=e[1]; if(a<N&&b<N&&a!==b){adj[a].push(b);adj[b].push(a);deg[a]++;deg[b]++;}});
  // BFS depth from the real entry (root) nodes
  const depth=new Array(N).fill(-1), q=[];
  nodes.forEach((nd,i)=>{ if(nd.root){depth[i]=0;q.push(i);} });
  if(!q.length){ depth[0]=0; q.push(0); }
  for(let h=0;h<q.length;h++){ const u=q[h]; adj[u].forEach(v=>{ if(depth[v]<0){depth[v]=depth[u]+1;q.push(v);} }); }
  let maxD=0; for(let i=0;i<N;i++) if(depth[i]>maxD) maxD=depth[i];
  const orphanD=maxD+1; for(let i=0;i<N;i++) if(depth[i]<0) depth[i]=orphanD;
  const ringMax=Math.max(maxD,orphanD>maxD&&nodes.some((_,i)=>depth[i]===orphanD)?orphanD:maxD);
  // group by depth → concentric rings
  const byD={}; for(let i=0;i<N;i++){(byD[depth[i]]=byD[depth[i]]||[]).push(i);}
  const cx=W/2, cy=H/2, pad=40;
  const Rmax=Math.max(50, Math.min(W,H)/2 - pad);
  const step=ringMax>0?Rmax/ringMax:0;
  const pos=new Array(N);
  Object.keys(byD).forEach(dk=>{
    const d=+dk, grp=byD[dk];
    const r = d===0 ? (grp.length>1?step*0.4:0) : d*step;
    grp.forEach((idx,k)=>{ const a=(k/grp.length)*Math.PI*2 + d*0.7;
      pos[idx]=[cx+Math.cos(a)*r, cy+Math.sin(a)*r]; });
  });
  // edges
  g.strokeStyle=hexA(COL.strokeHi,0.38);g.lineWidth=1;
  edges.forEach(e=>{const a=e[0],b=e[1]; if(pos[a]&&pos[b]){g.beginPath();g.moveTo(pos[a][0],pos[a][1]);g.lineTo(pos[b][0],pos[b][1]);g.stroke();}});
  // nodes — hubs (high real degree) stand out; entries accented
  const maxDeg=Math.max(1,...deg), hotCut=Math.max(3,maxDeg*0.6);
  for(let i=0;i<N;i++){ const p=pos[i]; if(!p) continue; const nd=nodes[i];
    const hub=deg[i]>=hotCut, orphan=depth[i]===orphanD;
    const c=nd.root?COL.accent:hub?COL.crit:orphan?COL.idle:COL.info;
    const rad=nd.root?6.5:hub?5.5:3.5;
    g.fillStyle=c;g.beginPath();g.arc(p[0],p[1],rad,0,7);g.fill();
    if(nd.root||hub){g.strokeStyle=hexA(c,0.5);g.lineWidth=1;g.beginPath();g.arc(p[0],p[1],rad+3.5,0,7);g.stroke();}
  }
  // labels: entries + the few busiest hubs
  const lab=new Set(); nodes.forEach((nd,i)=>{ if(nd.root) lab.add(i); });
  [...Array(N).keys()].sort((a,b)=>deg[b]-deg[a]).slice(0,4).forEach(i=>{ if(deg[i]>0) lab.add(i); });
  g.font='10px sans-serif';
  lab.forEach(i=>{ const p=pos[i]; if(!p) return; const nd=nodes[i];
    g.fillStyle=nd.root?COL.accent:COL.dim; g.fillText(String(nd.label||'').slice(0,26),p[0]+9,p[1]+3.5); });
  // caption
  const fN=(S.findings||[]).length;
  g.fillStyle=COL.dim;g.font='10.5px sans-serif';
  g.fillText(`${N} nodes · ${edges.length} edges · ${maxD} hops · ${fN} findings — live from the engine crawl`,12,H-12);
}
// Fallback only for snapshots that carry counts but no topology.
function drawGraphSynthetic(g,W,H){
  const n=Math.min(36,S.recon.graph_nodes);
  let seed=0x9E3779B9 ^ (n*2654435761>>>0);
  const rng=()=>{seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return ((seed>>>0)/4294967295);};
  const pad=28, pts=[];
  for(let i=0;i<n;i++) pts.push([pad+rng()*(W-2*pad),pad+rng()*(H-2*pad)]);
  const edges=Math.min(n*2,S.recon.graph_edges);
  g.strokeStyle=hexA(COL.strokeHi,0.5);g.lineWidth=1;
  for(let i=0;i<edges;i++){const a=i%n,b=(i*7+3)%n;if(a!==b){g.beginPath();g.moveTo(pts[a][0],pts[a][1]);g.lineTo(pts[b][0],pts[b][1]);g.stroke();}}
  const hot=Math.min(6,S.findings.length);
  pts.forEach((p,i)=>{const isHot=i<hot;const c=isHot?COL.crit:(i%4===0?COL.accent:COL.info);
    g.fillStyle=c;g.beginPath();g.arc(p[0],p[1],isHot?6:4,0,7);g.fill();
    if(isHot){g.strokeStyle=hexA(c,0.5);g.beginPath();g.arc(p[0],p[1],9,0,7);g.stroke();}});
  g.fillStyle=COL.dim;g.font='10.5px sans-serif';g.fillText(`${n} nodes · ${edges} edges · ${hot} hot paths (counts only)`,12,H-12);
}

/* ---------- Arsenal ---------- */
function viewArsenal(){
  const row=el('div',{class:'row top'});
  const left=el('div',{class:'col',style:'flex:1'});
  const ac=card('Arsenal Catalog');
  const shown=S.arsenal.filter(t=>t.enabled).length;
  const hh=el('div',{style:'display:flex;gap:6px;align-items:center;margin-bottom:8px'});
  hh.appendChild(badge(`${shown} enabled`,COL.accent));
  hh.appendChild(badge(S.engagement.full_arsenal?'FULL ARSENAL':'default set',S.engagement.full_arsenal?COL.crit:COL.idle));
  ac.appendChild(hh);
  const list=el('div',{class:'scroll',style:'max-height:560px'});
  let lastCat='';
  S.arsenal.filter(t=>t.enabled).forEach(t=>{
    if(t.category!==lastCat){ list.appendChild(el('div',{class:'cat-head'},t.category)); lastCat=t.category; }
    const r=el('div',{class:'tool'});
    r.appendChild(el('span',{class:'tier',style:`color:${tierCol(t.tier)};background:${tierCol(t.tier)}22`},t.tier));
    r.appendChild(el('span',{class:'nm'},t.name));
    r.appendChild(el('span',{class:'faint',style:'font-size:10px'},`→ ${t.binary}`));
    if(t.opt_in) r.appendChild(el('span',{style:`color:${COL.crit};font-size:9.5px;margin-left:6px`},'opt-in'));
    if(t.runs>0) r.appendChild(el('span',{class:'runs'},`×${t.runs}`));
    list.appendChild(r);
  });
  ac.appendChild(list); left.appendChild(ac);

  const right=el('div',{class:'col',style:'flex:0 0 360px'});
  const gc=card('Safety Gates');
  gate(gc,'Scope Gate',`${S.metrics.scope_denials} denied`,COL.danger,'in-scope host enforcement');
  gate(gc,'Tier Gate',`${S.approvals.length} T3 total`,COL.danger,'Tier-3 → human approval');
  gate(gc,'Sanitizer','active',COL.ok,'prompt-injection filter');
  right.appendChild(gc);
  const qc=card('Approval Queue'); approvalQueue(qc); right.appendChild(qc);
  const ec=card('Container Exec'); execRunner(ec); right.appendChild(ec);
  row.appendChild(left); row.appendChild(right);
  return row;
}
function gate(c,name,stat,col,hint){
  c.appendChild(el('div',{style:'display:flex;gap:8px;align-items:center;margin:6px 0'},
    [el('span',{style:`width:10px;height:10px;border-radius:50%;background:${col}`}),
     el('div',{},[el('div',{style:'font-size:12.5px'},name),el('div',{class:'faint',style:'font-size:10px'},hint)]),
     el('span',{class:'spacer',style:'flex:1'}), badge(stat,col)]));
}
function approvalQueue(c){
  const pend=S.approvals.filter(a=>a.status==='pending');
  if(!pend.length) c.appendChild(el('div',{class:'sub',style:'font-style:italic'},'no Tier-3 actions awaiting approval'));
  pend.forEach(a=>{ const b=el('div',{class:'appr'});
    b.appendChild(el('div',{class:'r'},[chip('T3',COL.danger),el('span',{class:'nm',style:'font-weight:600'},a.tool),el('span',{class:'spacer',style:'flex:1'}),el('span',{class:'faint',style:'font-size:10px'},`tick ${a.tick}`)]));
    b.appendChild(el('div',{class:'sub'},`${a.operator} → ${a.host}`));
    b.appendChild(el('div',{class:'faint',style:'font-size:10.5px'},a.rationale));
    const acts=el('div',{class:'acts'});
    acts.appendChild(el('button',{class:'btn sm',style:`background:${COL.ok};color:#06121a;border:none`,onclick:()=>decide(a.id,true)},'✓ Approve'));
    acts.appendChild(el('button',{class:'btn sm',style:`color:${COL.danger};border-color:${COL.danger}55`,onclick:()=>decide(a.id,false)},'✕ Deny'));
    b.appendChild(acts); c.appendChild(b); });
  const decided=S.approvals.filter(a=>a.status!=='pending').slice(-5).reverse();
  if(decided.length){ c.appendChild(el('div',{class:'faint',style:'font-size:9.5px;margin-top:4px'},'RECENT'));
    decided.forEach(a=>c.appendChild(el('div',{style:'display:flex;gap:6px;align-items:center'},
      [el('span',{style:`width:6px;height:6px;border-radius:50%;background:${a.status==='approved'?COL.ok:COL.danger}`}),
       el('span',{class:'sub',style:'font-size:10.5px'},`${a.tool} on ${a.host} — ${a.status}`)]))); }
}
async function decide(id,approve){ await api('/api/approve','POST',{id,approve}); await poll(); }
function execRunner(c){
  c.appendChild(el('div',{class:'sub',style:'margin-bottom:6px'},'Run a tool in the Docker arsenal (governed by scope + tier).'));
  const tools=S.arsenal.filter(t=>t.enabled);
  const sel=el('select',{style:`width:100%;background:${COL.bg};color:${COL.text};border:1px solid ${COL.stroke};border-radius:7px;padding:6px;margin-bottom:6px`});
  tools.forEach(t=>sel.appendChild(el('option',{value:t.name},`${t.name} [${t.tier}] → ${t.binary}`)));
  const host=el('input',{placeholder:'target host / url',style:`width:100%;background:${COL.bg};color:${COL.text};border:1px solid ${COL.stroke};border-radius:7px;padding:6px;margin-bottom:6px`});
  if(S.engagement.scope.length) host.value=S.engagement.scope[0];
  const out=el('div',{class:'mono',style:`background:${COL.bg};border:1px solid ${COL.stroke};border-radius:7px;padding:8px;font-size:10.5px;max-height:160px;overflow:auto;white-space:pre-wrap;display:none`});
  const run=el('button',{class:'btn sm info',onclick:async()=>{
    out.style.display='block'; out.textContent='running…';
    const r=await api('/api/exec','POST',{tool:sel.value,host:host.value});
    out.textContent = r.ok ? r.output : `⛔ ${r.error||'failed'}`;
    out.style.color = r.ok ? COL.text : COL.danger;
    await poll();
  }},'▶ Execute');
  c.appendChild(sel); c.appendChild(host); c.appendChild(run); c.appendChild(out);
}

/* ---------- Evidence ---------- */
function viewEvidence(){
  if(selFinding==null && S.findings.length) selFinding=S.findings[S.findings.length-1].id;
  const row=el('div',{class:'row top'});
  const left=el('div',{class:'col',style:'flex:1'});
  const fc=card('Findings');
  const hh=el('div',{style:'display:flex;gap:6px;margin-bottom:8px'});
  hh.appendChild(badge(`${S.findings.length} total`,COL.info));
  hh.appendChild(badge(`${S.metrics.reported} reported`,COL.ok));
  hh.appendChild(badge(`${S.metrics.critical_highs} crit/high`,COL.danger));
  fc.appendChild(hh);
  const list=el('div',{class:'scroll',style:'max-height:560px'});
  if(!S.findings.length) list.appendChild(el('div',{class:'sub',style:'font-style:italic'},'findings appear as operators prove vulnerabilities'));
  [...S.findings].reverse().forEach(f=>list.appendChild(findRow(f)));
  fc.appendChild(list); left.appendChild(fc);
  const right=el('div',{class:'col',style:'flex:0 0 360px'});
  const dc=card('Disclosure Pipeline');
  const f=S.findings.find(x=>x.id===selFinding);
  if(f) findDetail(dc,f); else dc.appendChild(el('div',{class:'sub'},'select a finding'));
  right.appendChild(dc);
  row.appendChild(left); row.appendChild(right);
  return row;
}
function findRow(f){
  const sel=()=>{selFinding=f.id;renderActive();};
  const r=el('div',{class:'find'+(f.id===selFinding?' sel':''),role:'button',tabindex:'0','aria-pressed':f.id===selFinding?'true':'false',
    onclick:sel,onkeydown:e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();sel();}}});
  r.appendChild(el('div',{class:'sevbar',style:`background:${sevCol(f.severity)}`}));
  const b=el('div',{class:'body'}); b.appendChild(el('div',{class:'ttl'},f.title));
  b.appendChild(el('div',{class:'meta'},`${f.host} · ${f.tool} · ${f.category||'?'}`));
  r.appendChild(b);
  const rt=el('div',{class:'right'});
  rt.appendChild(el('span',{style:`color:${sevCol(f.severity)};font-size:10px`},f.severity));
  rt.appendChild(el('div',{style:`color:${stCol(f.state)};font-size:9px`},f.state));
  if(f.cvss>0) rt.appendChild(el('div',{style:'font-size:10px'},`CVSS ${f.cvss.toFixed(1)}`));
  rt.appendChild(el('div',{title:f.structured?'structured detector signal':'generic keyword match',style:`font-size:8.5px;color:${f.structured?COL.ok:COL.faint}`},f.structured?'● structured':'○ heuristic'));
  r.appendChild(rt);
  return r;
}
function findDetail(c,f){
  c.appendChild(el('div',{style:'font-size:15px;font-weight:600'},f.title));
  const bb=el('div',{style:'margin:6px 0'}); bb.appendChild(badge(f.severity,sevCol(f.severity))); bb.appendChild(badge(f.state,stCol(f.state)));
  if(f.category) bb.appendChild(badge(f.category,COL.info));
  if(f.cvss>0) bb.appendChild(badge(`CVSS ${f.cvss.toFixed(1)}`,COL.violet)); c.appendChild(bb);
  [['Host',f.host],['Operator',f.operator],['Tool',f.tool],['Signal',f.structured?'structured detector':'heuristic keyword'],['Discovered',`tick ${f.tick}`]].forEach(([k,v])=>c.appendChild(kv(k,v)));
  if(f.evidence){
    c.appendChild(el('div',{class:'faint',style:'font-size:10px;margin:10px 0 4px'},'EVIDENCE (real tool output)'));
    c.appendChild(el('div',{class:'mono',style:`background:${COL.bg};border:1px solid ${COL.stroke};border-radius:7px;padding:8px;font-size:10px;max-height:120px;overflow:auto;white-space:pre-wrap`},f.evidence));
  }
  c.appendChild(el('div',{class:'faint',style:'font-size:10px;margin:10px 0 6px'},'PIPELINE — evidence → adjudicate → novelty/CVSS → advisory'));
  const proven=f.state!=='CANDIDATE'&&f.state!=='DISCARDED';
  const adj=['ADJUDICATED','DISCLOSED','REPORTED'].includes(f.state);
  const disc=['DISCLOSED','REPORTED'].includes(f.state);
  stage(c,'Evidence captured to vault',proven,null);
  stage(c,'Adjudicated (structured-signal confirm)',adj,null);
  stage(c,'Novelty — first of (category, host)',disc,f.novel);
  stage(c,'Reproducible signal (structured)',disc,f.poc_live);
  stage(c,'Evidence corroborated (refuter)',disc,f.refuter_pass);
  stage(c,'CVSS v3.1 scored',f.cvss>0,null);
  stage(c,'Draft advisory written (reports/)',f.state==='REPORTED',null);
  if(f.state==='REPORTED') c.appendChild(el('div',{style:`margin-top:10px;background:${COL.ok}22;border:1px solid ${COL.ok}55;border-radius:8px;padding:10px`},
    [el('div',{style:`color:${COL.ok}`},`✓ reports/finding-${f.id}.md written`),
     el('div',{class:'sub',style:'font-size:10.5px'},f.novel?'novel in this engagement — candidate for coordinated disclosure':'duplicate of an earlier (category, host) finding')]));
}
function stage(c,label,done,pass){
  const cls='stage'+(done?(pass===false?' fail':' done'):'');
  c.appendChild(el('div',{class:cls},[el('span',{class:'mk'},done?(pass===false?'✕':'✓'):''),el('span',{style:`color:${done?COL.text:COL.faint}`},label)]));
}

/* ---------- Benchmark ---------- */
function viewBenchmark(){
  const wrap=el('div');
  const h=el('div',{style:'display:flex;justify-content:space-between;align-items:center;margin-bottom:10px'});
  h.appendChild(el('div',{},[el('h3',{style:'margin:0;font-size:15px'},'verify-claims — detector & scoring oracle'),el('div',{class:'sub'},'runs the live parse_tool_output + CVSS v3.1 code against known-answer fixtures')]));
  const btns=el('div',{style:'display:flex;gap:8px'});
  btns.appendChild(el('button',{class:'btn primary',onclick:async()=>{await api('/api/benchmark','POST');await poll();}},'▶ Run verify-claims'));
  h.appendChild(btns); wrap.appendChild(h);
  const total=S.benchmark.corpora.reduce((a,c)=>a+c.cases,0);
  const passed=S.benchmark.corpora.reduce((a,c)=>a+c.passed,0);
  const vg=S.benchmark.verify_green;
  const vc = vg===true?COL.ok : vg===false?COL.danger : COL.idle;
  const vtxt = vg===true?`${passed}/${total} GREEN — live detectors match ground truth` : vg===false?`${passed}/${total} — detector regression` : 'not yet run';
  const banner=el('div',{style:`background:${vc}22;border:1px solid ${vc}66;border-radius:10px;padding:12px 16px;display:flex;align-items:center;gap:10px;margin-bottom:14px`});
  banner.appendChild(el('span',{style:`width:14px;height:14px;border-radius:50%;background:${vc}`}));
  banner.appendChild(el('span',{style:`font-size:15px;font-weight:600;color:${vc}`},vtxt));
  banner.appendChild(el('span',{class:'spacer',style:'flex:1'}));
  banner.appendChild(donut(total?passed/total:0,vc,64,`${total?Math.round(passed*100/total):0}%`,'pass'));
  wrap.appendChild(banner);
  const cards=el('div',{class:'row'});
  S.benchmark.corpora.forEach(c=>{ const cc=el('div',{class:'card',style:'flex:1'});
    cc.appendChild(el('div',{style:'display:flex;justify-content:space-between;align-items:center'},
      [el('span',{class:'mono',style:'font-size:14px;font-weight:600'},c.name), badge(c.graded?'graded':'pending',c.graded?(c.passed===c.cases?COL.ok:COL.danger):COL.idle)]));
    cc.appendChild(el('div',{style:'font-size:22px;font-weight:700;margin-top:8px'},`${c.passed}/${c.cases}`));
    cc.appendChild(el('div',{class:'faint',style:'font-size:10px'},'cases passed'));
    const mw=el('div',{style:'margin-top:6px'}); mw.appendChild(meter(c.cases?c.passed/c.cases:0,c.graded&&c.passed===c.cases?COL.ok:COL.warn)); cc.appendChild(mw);
    cards.appendChild(cc); });
  wrap.appendChild(cards);
  const gc=card('Case Grid'); gc.appendChild(el('div',{class:'sub',style:'margin-bottom:8px'},'each cell = one fixture graded by the live parser / CVSS code'));
  S.benchmark.corpora.forEach(c=>{ const r=el('div',{style:'display:flex;gap:8px;align-items:center;margin-bottom:6px'});
    r.appendChild(el('span',{class:'mono',style:'width:80px;text-align:right;font-size:11px;color:#94a3b8'},c.name));
    const cells=el('div',{class:'gridcells'});
    for(let i=0;i<c.cases;i++){ const pass=c.graded&&i<c.passed;
      cells.appendChild(el('div',{class:'cell',style:`background:${pass?COL.ok:(c.graded?COL.danger:COL.panelHi)}`})); }
    r.appendChild(cells); gc.appendChild(r); });
  wrap.appendChild(gc);
  return wrap;
}

// ---- debug console ---------------------------------------------------------
function logDbg(kind,msg){ dbg.push({kind,msg,t:new Date().toLocaleTimeString()}); if(dbg.length>200)dbg.shift(); if(DEBUG)renderConsole(); }
function renderConsole(){
  const b=$('#console-body'); if(!b)return; b.innerHTML='';
  dbg.slice(-120).forEach(d=>b.appendChild(el('div',{class:'cl'},
    [el('span',{class:'tm'},d.t+' '),el('span',{class:d.kind},d.msg)])));
  b.scrollTop=b.scrollHeight;
}

// ---- canvas utils ----------------------------------------------------------
function roundRect(g,x,y,w,h,r){g.beginPath();g.moveTo(x+r,y);g.arcTo(x+w,y,x+w,y+h,r);g.arcTo(x+w,y+h,x,y+h,r);g.arcTo(x,y+h,x,y,r);g.arcTo(x,y,x+w,y,r);g.closePath();}
function drawArrow(g,x,y,col){g.fillStyle=col;g.beginPath();g.moveTo(x,y);g.lineTo(x-7,y-3.5);g.lineTo(x-7,y+3.5);g.closePath();g.fill();}
function wrapText(g,text,x,y,maxW,lh){const words=text.split(' ');let line='',yy=y;words.forEach(w=>{const t=line+w+' ';if(g.measureText(t).width>maxW&&line){g.fillText(line,x,yy);line=w+' ';yy+=lh;}else line=t;});g.fillText(line,x,yy);}
function wrapTextCentered(g,text,cx,cy,maxW,lh){const words=text.split(' ');const lines=[];let line='';words.forEach(w=>{const t=line+w+' ';if(g.measureText(t).width>maxW&&line){lines.push(line);line=w+' ';}else line=t;});lines.push(line);const total=lines.length*lh;lines.forEach((l,i)=>g.fillText(l.trim(),cx,cy-total/2+i*lh+lh*0.7));}
function hexA(hex,a){const n=parseInt(hex.slice(1),16);return `rgba(${(n>>16)&255},${(n>>8)&255},${n&255},${a})`;}

// ---- icons -----------------------------------------------------------------
const ICON={
 dashboard:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="1" y="1" width="6" height="6" rx="1"/><rect x="9" y="1" width="6" height="6" rx="1"/><rect x="1" y="9" width="6" height="6" rx="1"/><rect x="9" y="9" width="6" height="6" rx="1"/></svg>',
 flow:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="3" cy="4" r="2"/><circle cx="13" cy="12" r="2"/><path d="M5 5l6 6"/></svg>',
 mission:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="6"/><circle cx="8" cy="8" r="2" fill="currentColor"/></svg>',
 swarm:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="4" cy="5" r="2"/><circle cx="12" cy="5" r="2"/><circle cx="8" cy="12" r="2"/></svg>',
 recon:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="7" cy="7" r="4"/><path d="M10 10l4 4"/></svg>',
 arsenal:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="2" y="4" width="12" height="9" rx="1"/><path d="M2 7h12"/></svg>',
 evidence:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="3" y="2" width="10" height="12" rx="1"/><path d="M5 6h6M5 9h6"/></svg>',
 benchmark:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M3 14V7M8 14V3M13 14v-4"/></svg>',
 settings:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="2.2"/><path d="M8 1v2M8 13v2M1 8h2M13 8h2M3 3l1.5 1.5M11.5 11.5L13 13M13 3l-1.5 1.5M4.5 11.5L3 13"/></svg>'
};

// ---- boot ------------------------------------------------------------------
$('#console-close').addEventListener('click',()=>{DEBUG=false;$('#console').classList.add('hidden');renderChrome();});
$('#console-clear').addEventListener('click',()=>{dbg=[];renderConsole();});
window.addEventListener('hashchange',()=>{ window.__hashApplied=false; afterState(); });
poll(); setInterval(poll, 600);
