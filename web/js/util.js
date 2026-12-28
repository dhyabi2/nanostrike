// Shared UI primitives — colors, DOM helpers, small widgets, canvas utils,
// icons and BPMN metadata. Extracted verbatim from the original single-file
// app so behaviour is unchanged; now an ES module imported by the views.
"use strict";

export const COL = {
  ok:'#34d399', warn:'#fbbf24', danger:'#f87171', crit:'#f43f5e', info:'#60a5fa',
  idle:'#64748b', accent:'#38bdf8', violet:'#a78bfa', dim:'#94a3b8', faint:'#5e6b80',
  text:'#e2e8f0', stroke:'#262f3e', strokeHi:'#3a485e', card:'#151b25', panelHi:'#181f2a', bg:'#0a0d12'
};
export const sevCol = s => ({INFO:COL.info,LOW:COL.ok,MEDIUM:COL.warn,HIGH:COL.danger,CRITICAL:COL.crit}[s]||COL.dim);
export const tierCol = t => ({T1:COL.ok,T2:COL.warn,T3:COL.danger}[t]||COL.idle);
export const opCol  = s => ({ACTIVE:COL.ok,IDLE:COL.idle,COOLDOWN:COL.warn,BURNED:COL.crit}[s]||COL.idle);
export const stCol  = s => ({CANDIDATE:COL.idle,PROVEN:COL.info,ADJUDICATED:COL.violet,DISCLOSED:COL.accent,REPORTED:COL.ok,DISCARDED:COL.faint}[s]||COL.idle);
export const logCol = k => ({good:COL.ok,warn:COL.warn,bad:COL.danger,gate:COL.accent,info:COL.dim}[k]||COL.dim);
export const riskCol= r => r>0.66?COL.danger : r>0.4?COL.warn : COL.ok;
// Proof-ladder color — the honest confirmation states.
export const proofCol = p => ({
  CONFIRMED:COL.ok, REPRODUCED:COL.info, EVIDENCE_GATED:COL.violet,
  UNVERIFIED:COL.idle, REFUTED:COL.danger
}[p]||COL.idle);

// BPMN node metadata (labels + gateways) for the flow map
export const NODES = {
 Entry:['Parse Request',0],CreateMission:['Create Mission',0],BuildTarget:['Build Target',0],
 GwSource:['Source Staged?',1],Whitebox:['White-Box Ingest',0],Blackbox:['Black-Box Recon',0],
 AttackGraph:['Attack Graph',0],ContextPack:['Context Pack',0],Dispatch:['Dispatch Tick',0],
 LlmCall:['safeLLMCall()',0],GwLlmOk:['Valid ≥10ch?',1],LlmFallback:['LLM Fallback',0],ParseJson:['3-Tier Parse',0],
 SelectTool:['Select Tool',0],ExecTool:['Execute Adapter',0],Sanitize:['Sanitize',0],
 StoreEvidence:['Store Evidence',0],GwProven:['Tool-Proven?',1],UpdateRisk:['Update Risk',0],GwBurn:['Risk>Max?',1],
 BurnOp:['Burn Operator',0],GwDone:['Objectives Met?',1],Adjudicate:['Adjudicate',0],Disclosure:['Disclosure',0],
 DraftReport:['Draft Advisory',0],EmitUi:['Emit Report',0],End:['Complete',0]
};
export const LANES = [
 ['Interfaces & Entry', COL.accent, ['Entry','EmitUi','End']],
 ['Mission Control', COL.ok, ['CreateMission','BuildTarget','ContextPack','Dispatch','UpdateRisk','GwBurn','BurnOp','GwDone']],
 ['LLM Gateway', COL.violet, ['LlmCall','GwLlmOk','LlmFallback','ParseJson']],
 ['Recon & Source', COL.info, ['GwSource','Whitebox','Blackbox','AttackGraph']],
 ['Arsenal & Execution', COL.warn, ['SelectTool','ExecTool','Sanitize']],
 ['Evidence & Disclosure', COL.crit, ['StoreEvidence','GwProven','Adjudicate','Disclosure','DraftReport']],
];

// ---- DOM helpers -----------------------------------------------------------
export function el(tag, attrs={}, kids=[]){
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
export const $ = s => document.querySelector(s);

export function badge(txt,color){ return el('span',{class:'badge',style:`color:${color};border-color:${color}55;background:${color}22`},
  [el('span',{class:'dot',style:`background:${color}`}), txt]); }
export function chip(txt,color){ return el('span',{class:'chip',style:`color:${color};background:${color}2a`},txt); }
export function meter(frac,color,markFrac){
  const m=el('div',{class:'meter'+(markFrac!=null?' mark':'')});
  m.appendChild(el('i',{style:`width:${Math.max(0,Math.min(1,frac))*100}%;background:${color}`}));
  if(markFrac!=null){ m.style.setProperty('--m',markFrac);
    const mk=el('u',{style:`position:absolute;top:-2px;bottom:-2px;left:${markFrac*100}%;width:2px;background:${COL.crit}`}); m.appendChild(mk); }
  return m;
}
export function donut(frac,color,size,big,small){
  frac=Math.max(0,Math.min(1,frac));
  const r=size*0.42, c=2*Math.PI*r, rot=135;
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
export function card(title){ const c=el('div',{class:'card'}); if(title) c.appendChild(el('h3',{},title)); return c; }
export function kv(k,v){ return el('div',{class:'kv'},[el('span',{class:'k'},k),el('span',{},String(v))]); }

// A small "copy to clipboard" button used across detail panels.
export function copyBtn(getText,label){
  return el('button',{class:'btn sm dim',style:'font-size:10px',onclick:async(e)=>{
    try{ await navigator.clipboard.writeText(getText()); e.target.textContent='copied'; setTimeout(()=>{e.target.textContent=label||'copy';},1200);}catch(_){ e.target.textContent='⌫'; }
  }}, label||'copy');
}

// ---- canvas utils ----------------------------------------------------------
export function roundRect(g,x,y,w,h,r){g.beginPath();g.moveTo(x+r,y);g.arcTo(x+w,y,x+w,y+h,r);g.arcTo(x+w,y+h,x,y+h,r);g.arcTo(x,y+h,x,y,r);g.arcTo(x,y,x+w,y,r);g.closePath();}
export function drawArrow(g,x,y,col){g.fillStyle=col;g.beginPath();g.moveTo(x,y);g.lineTo(x-7,y-3.5);g.lineTo(x-7,y+3.5);g.closePath();g.fill();}
export function wrapText(g,text,x,y,maxW,lh){const words=text.split(' ');let line='',yy=y;words.forEach(w=>{const t=line+w+' ';if(g.measureText(t).width>maxW&&line){g.fillText(line,x,yy);line=w+' ';yy+=lh;}else line=t;});g.fillText(line,x,yy);}
export function wrapTextCentered(g,text,cx,cy,maxW,lh){const words=text.split(' ');const lines=[];let line='';words.forEach(w=>{const t=line+w+' ';if(g.measureText(t).width>maxW&&line){lines.push(line);line=w+' ';}else line=t;});lines.push(line);const total=lines.length*lh;lines.forEach((l,i)=>g.fillText(l.trim(),cx,cy-total/2+i*lh+lh*0.7));}
export function hexA(hex,a){const n=parseInt(hex.slice(1),16);return `rgba(${(n>>16)&255},${(n>>8)&255},${n&255},${a})`;}

// ---- icons -----------------------------------------------------------------
export const ICON={
 dashboard:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="1" y="1" width="6" height="6" rx="1"/><rect x="9" y="1" width="6" height="6" rx="1"/><rect x="1" y="9" width="6" height="6" rx="1"/><rect x="9" y="9" width="6" height="6" rx="1"/></svg>',
 flow:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="3" cy="4" r="2"/><circle cx="13" cy="12" r="2"/><path d="M5 5l6 6"/></svg>',
 mission:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="6"/><circle cx="8" cy="8" r="2" fill="currentColor"/></svg>',
 swarm:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="4" cy="5" r="2"/><circle cx="12" cy="5" r="2"/><circle cx="8" cy="12" r="2"/></svg>',
 recon:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="7" cy="7" r="4"/><path d="M10 10l4 4"/></svg>',
 arsenal:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="2" y="4" width="12" height="9" rx="1"/><path d="M2 7h12"/></svg>',
 evidence:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="3" y="2" width="10" height="12" rx="1"/><path d="M5 6h6M5 9h6"/></svg>',
 agent:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="5" r="3"/><path d="M3 14c0-3 2-4 5-4s5 1 5 4"/></svg>',
 scope:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="6"/><path d="M8 2v12M2 8h12"/></svg>',
 benchmark:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M3 14V7M8 14V3M13 14v-4"/></svg>',
 ledger:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="3" y="1.5" width="10" height="13" rx="1"/><path d="M6 5h4M6 8h4M6 11h2"/><path d="M3 1.5v13"/></svg>',
 settings:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="2.2"/><path d="M8 1v2M8 13v2M1 8h2M13 8h2M3 3l1.5 1.5M11.5 11.5L13 13M13 3l-1.5 1.5M4.5 11.5L3 13"/></svg>'
};
