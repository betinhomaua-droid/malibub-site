(function(){
"use strict";
const root=document.getElementById("exam-notifier");if(!root)return;
const badge=root.querySelector("[data-count]"),message=root.querySelector("[data-message]"),toggle=root.querySelector("[data-sound]");
if(!badge||!message||!toggle)return;
const key="exam-alert-sound-"+(root.dataset.user||"user");
let enabled=true,previous=null,ctx=null,pending=false,pendingUrgent=false,busy=false;
try{enabled=localStorage.getItem(key)!=="off"}catch(e){}
const sessionKey=key+"-seen";
try{const saved=JSON.parse(sessionStorage.getItem(sessionKey)||"null");if(saved&&Array.isArray(saved.ids)&&Array.isArray(saved.urgent))previous=saved}catch(e){}
badge.style.display="none";
const desktop=document.createElement("button");desktop.type="button";desktop.className=toggle.className;root.appendChild(desktop);
function desktopPaint(){desktop.hidden=!("Notification" in window);if(!desktop.hidden){desktop.textContent=Notification.permission==="granted"?"Avisos do Windows ativos":Notification.permission==="denied"?"Avisos bloqueados":"Ativar avisos do Windows";desktop.disabled=Notification.permission!=="default"}}
desktop.addEventListener("click",async()=>{try{await Notification.requestPermission()}catch(e){}desktopPaint();unlock()});
function desktopNotify(urgent){if(!("Notification" in window)||Notification.permission!=="granted")return;try{const n=new Notification(urgent?"MALIBUB — Exame urgente":"MALIBUB — Novo exame",{body:"Acesse a plataforma para visualizar.",silent:!enabled,tag:"malibub-exam-arrival"});n.onclick=()=>{window.focus();n.close()}}catch(e){}}
function paint(){toggle.textContent=enabled?"Som ligado":"Som desligado";toggle.setAttribute("aria-pressed",String(enabled));}
function flush(){if(!enabled||!pending||!ctx||ctx.state!=="running")return;const urgent=pendingUrgent;pending=false;pendingUrgent=false;try{const now=ctx.currentTime;for(let i=0;i<(urgent?3:2);i++){const o=ctx.createOscillator(),g=ctx.createGain(),t=now+i*.19;o.type="sine";o.frequency.value=urgent?880:660;g.gain.setValueAtTime(.0001,t);g.gain.exponentialRampToValueAtTime(.09,t+.025);g.gain.exponentialRampToValueAtTime(.0001,t+.15);o.connect(g).connect(ctx.destination);o.start(t);o.stop(t+.16)}}catch(e){}}
function notify(urgent){if(!enabled)return;pending=true;pendingUrgent=pendingUrgent||urgent;flush()}
function unlock(){if(!enabled)return;try{const AC=window.AudioContext||window.webkitAudioContext;if(!AC)return;ctx=ctx||new AC();ctx.resume().then(flush).catch(()=>{})}catch(e){}}
document.addEventListener("pointerdown",unlock);document.addEventListener("keydown",unlock);
toggle.addEventListener("click",()=>{enabled=!enabled;try{localStorage.setItem(key,enabled?"on":"off")}catch(e){}paint();if(enabled){if(previous&&previous.ids.length)notify(previous.urgent.length>0);unlock()}else{pending=false;pendingUrgent=false}});
async function poll(){if(busy)return;busy=true;try{const response=await fetch("/api/exam-alerts",{credentials:"same-origin",cache:"no-store"});if(!response.ok)return;const data=await response.json();if(!Array.isArray(data.ids))return;const ids=data.ids.map(String),urgent=(Array.isArray(data.urgent)?data.urgent:[]).map(String);badge.textContent=String(ids.length);badge.hidden=!ids.length;message.textContent=ids.length?(ids.length+" exame(s) pendente(s)"+(urgent.length?" • "+urgent.length+" urgente(s)":"")):"Sem pendências";const hadPrevious=previous!==null;const old=new Set(previous?previous.ids:[]);const arrived=ids.filter(id=>!old.has(id));previous={ids,urgent};try{sessionStorage.setItem(sessionKey,JSON.stringify(previous))}catch(e){}if(!ids.length){pending=false;pendingUrgent=false}if(arrived.length){const isUrgent=arrived.some(id=>urgent.includes(id));notify(isUrgent);if(old.size||hadPrevious)desktopNotify(isUrgent)}}catch(e){}finally{busy=false}}
desktopPaint();paint();poll();setInterval(poll,30000);document.addEventListener("visibilitychange",()=>{if(!document.hidden)poll()});
})();