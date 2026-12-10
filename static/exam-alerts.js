(function(){
"use strict";
const root=document.getElementById("exam-notifier");if(!root)return;
const badge=root.querySelector("[data-count]"),message=root.querySelector("[data-message]"),toggle=root.querySelector("[data-sound]");
const key="exam-alert-sound-"+(root.dataset.user||"user");
let enabled=localStorage.getItem(key)!=="off",previous=null,ready=false,ctx=null;
function paint(){toggle.textContent=enabled?"Som ligado":"Som desligado";toggle.setAttribute("aria-pressed",String(enabled));}
function tone(urgent){if(!enabled)return;try{const AC=window.AudioContext||window.webkitAudioContext;if(!AC)return;ctx=ctx||new AC();if(ctx.state!=="running")return;const now=ctx.currentTime;for(let i=0;i<(urgent?3:2);i++){const o=ctx.createOscillator(),g=ctx.createGain(),t=now+i*.19;o.type="sine";o.frequency.value=urgent?880:660;g.gain.setValueAtTime(.0001,t);g.gain.exponentialRampToValueAtTime(.09,t+.025);g.gain.exponentialRampToValueAtTime(.0001,t+.15);o.connect(g).connect(ctx.destination);o.start(t);o.stop(t+.16)}}catch(e){}}
function unlock(){try{const AC=window.AudioContext||window.webkitAudioContext;if(AC){ctx=ctx||new AC();ctx.resume().then(()=>{if(!ready&&previous&&previous.ids.length){ready=true;tone(previous.urgent.length>0)}}).catch(()=>{})}}catch(e){}}
document.addEventListener("pointerdown",unlock,{once:true});document.addEventListener("keydown",unlock,{once:true});
toggle.addEventListener("click",()=>{enabled=!enabled;localStorage.setItem(key,enabled?"on":"off");paint();if(enabled){unlock();if(previous&&previous.ids.length)tone(previous.urgent.length>0)}});
async function poll(){if(document.hidden)return;try{const response=await fetch("/api/exam-alerts",{credentials:"same-origin",cache:"no-store"});if(!response.ok)return;const data=await response.json();if(!Array.isArray(data.ids))return;const ids=data.ids.map(String),urgent=(data.urgent||[]).map(String);badge.textContent=String(ids.length);badge.hidden=!ids.length;message.textContent=ids.length?(ids.length+" exame(s) pendente(s)"+(urgent.length?" • "+urgent.length+" urgente(s)":"")):"Sem pendências";if(previous){const old=new Set(previous.ids);const arrived=ids.filter(id=>!old.has(id));if(arrived.length)tone(arrived.some(id=>urgent.includes(id)))}previous={ids,urgent};}catch(e){}}
paint();poll();setInterval(poll,30000);document.addEventListener("visibilitychange",()=>{if(!document.hidden)poll()});
})();