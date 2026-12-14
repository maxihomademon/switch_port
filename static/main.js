'use strict';
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const paths={
 layers:'M4 3h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1ZM6 6.5h1m3 0h1M4 14h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1Zm2 3.5h1m3 0h1',
 history:'M3 11a9 9 0 1 1 2.7 7M3 4v7h7m2-4v5l3 2',
 flask:'M9 3h6m-5 0v7l-6 9q-.6 2 2 2h12q2.6 0 2-2l-6-9V3M8 14h8',
 help:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM9.1 9a3 3 0 1 1 5 2.5q-2.1 1.3-2.1 2.5m0 3h.01',
 exit:'M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5',
 refresh:'M20 10a8 8 0 0 0-14-4L3 9m0-5v5h5m-4 5a8 8 0 0 0 14 4l3-3m0 5v-5h-5',
 search:'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0ZM16 16l5 5',
 edit:'M13.5 5.5 18.5 10.5M4 20l5.5-1.3L21 7.2a2 2 0 0 0 0-2.8l-1.4-1.4a2 2 0 0 0-2.8 0L5.3 14.5Z',
 copy:'M9 9h12v12H9zM5 15H3V3h12v2',
 arrow:'M4 12h16m-6-6 6 6-6 6',
 close:'m6 6 12 12M6 18 18 6',
 left:'m15 6-6 6 6 6', right:'m9 6 6 6-6 6',
 switch:'M4 6h16q2 0 2 2v8q0 2-2 2H4q-2 0-2-2V8q0-2 2-2ZM6 11v2m4-2v2m4-2v2m4-2v2',
};
const ico=(name,size=17)=>`<svg aria-hidden="true" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]}"/></svg>`;
$$('[data-icon]').forEach(el=>el.innerHTML=ico(el.dataset.icon,el.dataset.icon==='help'?20:17));
const brand=v=>v==='cisco'?`<svg width="54" height="43" viewBox="0 0 60 46" role="img" aria-label="Cisco"><g stroke="#087eaf" stroke-width="3" stroke-linecap="round">${[4,9,16,9,4,9,16,9,4].map((h,i)=>`<path d="M${3+i*6.75} ${14-h/2}v${h}"/>`).join('')}</g><text x="30" y="40" fill="#087eaf" text-anchor="middle" font-family="Arial,sans-serif" font-weight="900" font-size="15" letter-spacing="1">CISCO</text></svg>`:
 `<svg width="52" height="45" viewBox="0 0 58 48" role="img" aria-label="Huawei"><g fill="#e52b36">${['','translate(58 0) scale(-1 1)'].map(t=>`<g transform="${t}"><path d="M28 27Q17 15 20 6Q21 3 26 2Q30 11 28 27M26.8 27Q17 18 15 7Q4 14 26.8 27M25.4 28Q14 23 8 15Q4 28 25.4 28M25.4 29.5H10Q13 37 25.4 29.5"/></g>`).join('')}</g><text x="29" y="45" text-anchor="middle" font-family="Arial,sans-serif" font-weight="900" font-size="11" fill="#25324a">HUAWEI</text></svg>`;
const drawer=$('#drawer'), statusText={up:'Подключён',down:'Нет связи',disabled:'Отключён',unknown:'Нет данных'};
const badge=p=>`<span class="badge ${p.status}">${statusText[p.status]}</span>`;
const mono=m=>`<span class="mac">${esc(m)}</span><button class="icon copy" title="Скопировать MAC" aria-label="Скопировать MAC" data-copy="${esc(m)}">${ico('copy',14)}</button>`;
const vtag=(v,full=true)=>v?`<span class="vtag v${v}">${v}</span>${full?`<span class="vname">${esc(model.labels[v]||(v===1?'default':''))}</span>`:''}`:'—';
const clean=s=>s.toLowerCase().replace(/[:.\-\s]/g,'');
const isMAC=s=>/^[a-f\d]{3,12}$/.test(clean(s)) && /[a-f:.\-]/.test(s.toLowerCase()) || /^[0-9]{5,12}$/.test(clean(s));
const when=t=>t?new Date(t*1000).toLocaleString('ru-RU'):'—';
let model,events=[],tab='ports',page=1,timer,toastTimer,working=false,entries=[];
function toast(message){
 clearTimeout(toastTimer);$('#toast').textContent=message;$('#toast').hidden=false;
 toastTimer=setTimeout(()=>$('#toast').hidden=true,3400);
}
function showLogin(){
 clearTimeout(timer);
 drawer.close();
 $('#loading').hidden=true; $('#ports').hidden=$('#history').hidden=$('nav').hidden=$('.tools').hidden=true;
 $('#login').hidden=false;$('#login input[type=password]').focus();
}
async function request(path,data){
 const r=await fetch('/api/'+path,data===undefined?{cache:'no-store'}:{method:'POST',headers:{'X-Panel':'1','Content-Type':'application/json'},body:JSON.stringify(data)});
 const body=await r.json().catch(()=>({}));
 if(r.status===401)showLogin();
 if(!r.ok)throw Error(typeof body.detail==='string'?body.detail:'Не удалось выполнить запрос. Проверьте соединение.');
 return body;
}
function choices(el,list){
 const value=el.value;
 el.length=1;
 list.forEach(([val,label])=>el.add(new Option(label,val)));
 el.value=[...el.options].some(o=>o.value===value)?value:'';
}
async function load(){
 clearTimeout(timer);
 try{
  model=await request('state');
  $('#login').hidden=$('#loading').hidden=true;$('nav').hidden=$('.tools').hidden=false;
  $('#ports').hidden=tab!=='ports';$('#history').hidden=tab!=='history';
  $('#demo').hidden=!model.demo;$('#logout').hidden=model.demo;
  const ds=model.devices;
  $('#total').textContent=ds.length;
  choices($('#sw'),ds.map(d=>[d.id,d.name]));
  entries=ds.flatMap(d=>d.ports.map(p=>({p,d,key:d.id+'|'+p.id})));
  const vids=new Set(entries.flatMap(({p})=>[p.vlan,...p.macs.map(m=>m.vlan)]).filter(Boolean));
  choices($('#vlan'),[...vids].sort((a,b)=>a-b).map(v=>[v,`${v} ${model.labels[v]||''}`]));
  const busy=ds.some(d=>d.busy),times=ds.map(d=>d.timestamp).filter(Boolean);
  $('#stamp').textContent=busy?'Идёт опрос…':times.length?'Обновлено в '+new Date(Math.max(...times)*1000).toLocaleTimeString('ru-RU'):'Нет данных';
  $('#refresh').classList.toggle('busy',busy);$('#refresh').disabled=busy;
  $('#alerts').innerHTML=ds.map(d=>{
    const lines=[...(d.error?[d.error]:[]),...d.warnings];
    if(d.stale&&d.timestamp)lines.push('Последние данные от '+when(d.timestamp)+'.');
    return lines.length?`<div><b>${esc(d.name)}</b> · ${esc(lines.join(' '))}</div>`:'';
  }).join('');
  if(tab==='ports')render();
  timer=setTimeout(load,busy?2200:18000);
 }catch(e){
  if($('#login').hidden){
   $('#loading').textContent='Нет связи с панелью. Повтор через 10 секунд.';
   $('#loading').hidden=false;
   timer=setTimeout(load,10000);
  }
 }
}
function cards(hits,focused){
 const prev=$('#devices').scrollLeft;
 $('#unknown').hidden=!entries.some(({p})=>p.status==='unknown');
 $('#devices').innerHTML=model.devices.map(d=>{
  const selected=d.id===$('#sw').value, count=d.ports.filter(p=>p.status==='up').length;
  const tiles=d.ports.map((p,i)=>{
   const key=d.id+'|'+p.id, hint=[p.id,statusText[p.status],p.mode==='trunk'?'Trunk':'',p.vlan?'VLAN '+p.vlan:'',p.macs.length?p.macs[0].mac+(p.macs.length>1?' +'+(p.macs.length-1):''):'Нет MAC',p.note].filter(Boolean).join(' · ');
   const color=p.status==='up'&&p.mode==='trunk'?'trunk':p.status;
   return `<button data-key="${esc(key)}" class="jack ${color} ${focused?(hits.has(key)?'hit':'dim'):''}" aria-label="${esc(hint)}" title="${esc(hint)}"></button>`;
  });
  const state=d.error?'down':d.stale?'unknown':'up';
  return `<article class="card ${selected?'chosen':''}" data-switch="${esc(d.id)}">
   <div class="cardhead"><div class="vendor">${brand(d.vendor)}</div><div><h2>${esc(d.name)}</h2><div class="ip">${esc(d.host)}${d.protocol==='snmpv2c'?' · SNMP':''}</div></div>
   <span class="online ${state}">${d.error?'Нет связи':d.stale?(d.busy?'Опрос…':'Нет данных'):'В сети'}</span></div>
   <div class="map">${tiles.slice(0,48).join('')}</div>
   <div class="cardfoot"><span><strong>${count} из ${tiles.length}</strong> активны${tiles.length>48?` · ещё ${tiles.length-48} в таблице`:''}</span><button class="link">${selected?'Сбросить':'Порты'} ${ico(selected?'close':'arrow',15)}</button></div>
  </article>`;
 }).join('');
 $('#devices').scrollLeft=prev;
}
function matches({p,d},q,vid,s,status){
 if(s&&s!==d.id||status&&![p.mode,p.status].includes(status))return false;
 const mac=isMAC(q),v=q.match(/^(?:vlan\s*)?(\d{1,4})$/);
 const tags=p.macs.filter(m=>(!vid||m.vlan===vid||(!m.vlan&&p.vlan===vid))&&(!v||m.vlan===+v[1])&&(!mac||clean(m.mac).includes(clean(q))));
 if(vid&&p.vlan!==vid&&!tags.length)return false;
 const text=[p.note,p.description,p.id,p.neighbor,d.name,d.host,model.labels[p.vlan]||''].join(' ').toLowerCase();
 if(v)return p.vlan===+v[1]||tags.length>0||(!q.startsWith('vlan')&&p.note.includes(q));
 if(mac&&clean(q).length===12)return tags.length>0;
 return !q||text.includes(q)||mac&&tags.length;
}
function render(){
 const q=$('#query').value.toLowerCase().trim(),vid=+$('#vlan').value,s=$('#sw').value,status=$('#status').value;
 const focused=!!(q||vid||status);
 const rows=entries.filter(row=>matches(row,q,vid,s,status));
 const byMac=isMAC(q)&&rows.some(({p})=>p.macs.some(m=>clean(m.mac).includes(clean(q))));
 if(byMac||vid)rows.sort((a,b)=>Number(a.d.stale)-Number(b.d.stale)||Number(b.p.mode==='access')-Number(a.p.mode==='access')||Number(b.p.status==='up')-Number(a.p.status==='up'));
 cards(new Set(rows.map(r=>r.key)),focused);
 $('#summary').hidden=!focused&&!s;
 const direct=rows.filter(({p,d})=>!d.stale&&p.mode==='access'&&p.status==='up'&&p.macs.some(m=>clean(m.mac)===clean(q)));
 let label='';
 if(byMac&&clean(q).length===12){
  if(direct.length===1)label='Вероятное подключение · '+direct[0].d.name+' / '+direct[0].p.id;
  else if(direct.length)label='Несколько портов Access, проверьте подключение';
  else if(rows.length===1&&!rows[0].d.stale&&rows[0].d.protocol==='snmpv2c')
   label='MAC виден на '+rows[0].d.name+' / '+rows[0].p.id+' · Прямое подключение не подтверждено';
  else label='Точное место подключения не определено';
 }
 $('#summary').innerHTML=`<span>Найдено портов: <b>${rows.length}</b> ${label?" · "+esc(label):""}</span><button class="link" id="reset">Сбросить фильтры ${ico('close',15)}</button>`;
 $('#reset').onclick=()=>{$$('#ports .filters input,#ports .filters select').forEach(el=>el.value='');page=1;render()};
 $('#rows').innerHTML=paging(rows,'ports').map(({p,d,key})=>{
  const compare=vid||+(q.match(/^(?:vlan\s*)?(\d{1,4})$/)?.[1]||0);
  const mac=p.macs.find(m=>(!byMac||clean(m.mac).includes(clean(q)))&&(!compare||m.vlan===compare||(!m.vlan&&p.vlan===compare)))||p.macs[0];
  const transit=p.mode!=='access';
  const fromMac=mac?.vlan&&(!p.vlan||(transit&&(byMac||compare)));
  const display=fromMac?mac.vlan:p.vlan;
  return `<tr data-key="${esc(key)}" tabindex="0">
  <td><span class="inline">${ico('switch',18)}${esc(d.name)}${d.stale?' ⚠':''}</span></td>
  <td><span class="port">${esc(p.id)}</span> ${['trunk','hybrid'].includes(p.mode)?`<span class="type">${p.mode==='trunk'?'Trunk':'Hybrid'}</span>`:''}</td>
  <td>${badge(p)}</td><td>${vtag(display)}${(transit||fromMac)&&display?` <small class="muted">${fromMac?'MAC':'PVID'}</small>`:''}</td>
  <td>${mac?mono(mac.mac)+(p.macs.length>1?` <span class="muted">+${p.macs.length-1}</span>`:''):'<span class="muted">—</span>'}</td>
  <td><span class="note ${!p.note?'muted':''}" title="${esc(p.note||p.description)}">${esc(p.note||p.description)}</span></td>
  <td class="edit"><button class="icon" title="Открыть порт" aria-label="Открыть ${esc(d.name+' '+p.id)}">${ico('edit',17)}</button></td></tr>`;
 }).join('')||empty('Порты не найдены',focused||s?'Проверьте фильтры. MAC появляется после передачи трафика устройством.':'Ожидание данных коммутаторов.');
}
function empty(title,hint){return `<tr><td class="empty" colspan="7"><h3>${title}</h3>${hint}</td></tr>`}
function paging(rows,where){
 const total=Math.max(1,Math.ceil(rows.length/15));
 page=Math.min(page,total); const start=(page-1)*15;
 const btn=(n,html)=>`<button data-page="${n}" ${n<1||n>total?'disabled':''} class="${page===n?'active':''}">${html}</button>`;
 let pages='';
 for(let i=1;i<=total;i++){
  if(i===1||i===total||Math.abs(i-page)<2) pages+=btn(i,i);
  else if(i===2||i===total-1)pages+=' … ';
 }
 $('#'+where+' .pager').innerHTML=`<span>${rows.length?start+1:0}–${Math.min(rows.length,start+15)} из ${rows.length}${where==='history'?' · последние 300 записей':''}</span><div>${btn(page-1,ico('left'))}${pages}${btn(page+1,ico('right'))}</div>`;
 return rows.slice(start,start+15);
}

function openDialog(title,html){
 drawer.innerHTML=`<div class="heading"><h2 id="heading">${esc(title)}</h2><button class="icon" id="close" aria-label="Закрыть">${ico('close',22)}</button></div>${html}<div class="error" role="alert"></div>`;
 $('#close').onclick=()=>drawer.close();
 if(!drawer.open)drawer.showModal();
 drawer.scrollTop=0;
}
function busy(value){
 working=value;
 $$('#drawer button').forEach(button=>button.disabled=value);
}
function report(e){
 busy(false);
 if(drawer.open){
  $('#drawer .error').textContent=e.message;
  $('#drawer .error').scrollIntoView({block:'nearest'});
 }else toast(e.message);
}
const item=(t,v)=>`<div class="details"><span>${t}</span><span>${v}</span></div>`;
function openPort(row){
 if(!row)return;
 const {d,p,key}=row, address={device:d.id,port:p.id},title=d.name+'  /  '+p.id;
 const q=$('#query').value.toLowerCase(), matches=m=>isMAC(q)&&clean(m.mac).includes(clean(q));
 const list=[...p.macs].sort((a,b)=>+matches(b)-+matches(a));
 const comment=()=>$('#comment').value.trim();
 const snmp=d.protocol==='snmpv2c';
 openDialog(title,`<div class="meta">${badge(p)} ${esc(d.host)} · ${snmp?'SNMP · только чтение':esc(p.mode.toUpperCase())}</div>
 ${d.stale?'<div class="warning">Данные устарели. Обновите коммутатор.</div>':''}
 ${item(snmp?'PVID порта':p.mode==='trunk'?'PVID / Native VLAN':'Текущий VLAN',vtag(p.vlan))}
 ${p.speed?item('Скорость',esc(p.speed)+(/^\d+$/.test(p.speed)?' Мбит/с':'')):''}
 ${p.neighbor?item('Сосед LLDP',esc(p.neighbor)):''}
 ${p.description?item('Описание на коммутаторе',esc(p.description)):''}
 <section><h3>MAC-адреса · ${list.length}</h3>
 <div class="maclist">${list.map(m=>`<div class="details"><div>${mono(m.mac)}</div><span>VLAN ${vtag(m.vlan,false)}</span></div>`).join('')||'<span class="muted">Нет записей в таблице MAC</span>'}</div>
 ${snmp?'<p class="small">PVID относится к входящим кадрам без тега. Прочерк у MAC означает, что VLAN этой записи неизвестен.</p>':p.mode==='trunk'?'<p class="small">Транзитный порт. Устройства могут быть подключены к другому коммутатору.</p>':''}</section>
 <section><h3><label for="comment">Комментарий к розетке</label></h3>
 <textarea maxlength="500" id="comment" placeholder="Например, кабинет 305, розетка 12, принтер">${esc(p.note)}</textarea>
 <p class="small" id="noteHint">Хранится в панели. Описание на коммутаторе не меняется.</p>
 <div class="actions"><button id="saveNote">Сохранить комментарий</button></div></section>
 <section><h3>Смена VLAN</h3>${p.blocked?`<p>${esc(p.blocked)}</p>`:`
 <select id="target" aria-label="Новый VLAN"><option value="">Выберите новый VLAN</option>${d.targets.filter(v=>v!==p.vlan).map(v=>`<option value="${v}">VLAN ${v} · ${esc(model.labels[v])}</option>`).join('')}</select>
 <div class="actions"><button class="primary" id="preview">Проверить команды ${ico('arrow')}</button></div>`}</section>`);
 const validate=()=>{
  $('#saveNote').disabled=working||comment()===p.note;
  if($('#preview'))$('#preview').disabled=working||!$('#target').value||comment()!==p.note;
 };
 validate();$('#comment').oninput=validate;
 $('#saveNote').onclick=async()=>{
  busy(true);$('#comment').disabled=true;
  try{
   const res=await request('note',{...address,previous:p.note,note:comment()});
   p.note=res.note;$('#comment').value=res.note;
   $('#drawer .error').textContent='';
   $('#noteHint').textContent='Комментарий сохранён в панели';
   busy(false);validate();$('#comment').disabled=false;await load();
  }catch(e){report(e);validate()}finally{if($('#comment'))$('#comment').disabled=false}
 };
 if(p.blocked)return;
 $('#target').onchange=validate;
 $('#preview').onclick=async()=>{
  const target=+$('#target').value;
  busy(true);
  try{
   const res=await request('preview',{...address,target,mac:p.macs[0].mac,previous:p.vlan});
   busy(false);
   openDialog('Подтверждение смены VLAN',`<h3>${esc(title)}</h3>
   ${item('MAC-адрес',esc(p.macs[0].mac))}${item('Текущий VLAN',vtag(p.vlan))}${item('Новый VLAN',vtag(target))}
   ${p.note?item('Комментарий',esc(p.note)):''}
   <pre>${esc(res.commands.join('\n'))}</pre>
   <div class="warning">${model.demo?'Деморежим. Изменится только учебная таблица.':
    'Устройство может потерять связь до обновления IP-адреса. '+(d.save?'Будет сохранена вся текущая конфигурация коммутатора.':'При перезагрузке коммутатора изменение может быть потеряно.')}</div>
   <p class="small">Подтверждение действует 90 секунд. Перед сменой панель снова проверит порт, MAC и VLAN.</p>
   <div class="actions"><button id="back">Назад</button><button id="apply" class="primary">Изменить VLAN</button></div>`);
   $('#back').onclick=()=>openPort(entries.find(e=>e.key===key));
   $('#apply').onclick=async()=>{
    busy(true);$('#apply').textContent='Проверка…';
    try{
     const result=await request('apply',{ticket:res.ticket});
     busy(false);drawer.close();toast(`VLAN ${p.vlan} → ${target} · ${result.result}`);
    }catch(e){report(e);if($('#apply'))$('#apply').disabled=true}
    await load();
   };
  }catch(e){report(e);validate()}
 };
}

function renderHistory(){
 const q=$('#hq').value.trim().toLowerCase(),kind=$('#kind').value;
 const found=events.filter(r=>(!kind||r.kind===kind)&&([r.name,r.host,r.port,r.mac,r.note,r.old_note,r.previous,r.target,r.result,when(r.ts)].join(' ').toLowerCase().includes(q)||(isMAC(q)&&clean(r.mac).includes(clean(q)))));
 $('#events').innerHTML=paging(found,'history').map(r=>`<tr><td>${when(r.ts)}<div class="small">${model.demo?'Демо':esc(r.actor)}</div></td><td>${esc(r.name)}<div class="small">${esc(r.host)}</div></td><td>${esc(r.port)}</td><td class="mac">${esc(r.mac)||'—'}</td>
 <td class="change">${r.kind==='note'?`<strong>Комментарий</strong><br>${esc(r.old_note)||'—'} → ${esc(r.note)||'—'}`:`VLAN ${vtag(r.previous,false)} → ${vtag(r.target,false)}<div class="small">${esc(r.note)}</div>`}</td><td>${esc(r.result)}</td></tr>`).join('')||empty('Записей нет','Здесь появятся изменения VLAN и комментариев, сделанные в панели.');
}
async function loadHistory(){
 try{events=await request('history');renderHistory()}catch(e){toast(e.message)}
}
function switchTab(name){
 tab=name;page=1;
 $$('nav button').forEach(b=>b.classList.toggle('selected',b.dataset.tab===tab));
 $('#history').hidden=tab!=='history';$('#ports').hidden=tab!=='ports';
 if(tab==='history')loadHistory();else render();
}
$$('nav button').forEach(b=>b.onclick=()=>switchTab(b.dataset.tab));
$$('#ports .filters input,#ports .filters select').forEach(el=>el.oninput=()=>{page=1;render()});
$$('#history .filters input,#history .filters select').forEach(el=>el.oninput=()=>{page=1;renderHistory()});
$('#reload').onclick=loadHistory;
$('#refresh').onclick=async()=>{
 try{$('#refresh').disabled=true;await request('refresh',{});await load();if(model.demo)toast('Данные обновлены')}catch(e){toast(e.message);$('#refresh').disabled=false}
};
document.addEventListener('keydown',e=>{
 if(e.key==='/'&&!drawer.open&&$('#login').hidden&&!['INPUT','TEXTAREA'].includes(e.target.tagName)){
  e.preventDefault();$(tab==='ports'?'#query':'#hq').focus();
 }
 if(e.key==='Enter'&&e.target.matches('tr[data-key]'))e.target.click();
});
document.addEventListener('click',async e=>{
 const button=e.target.closest('button');
 if(button?.dataset.copy){
  try{
   await navigator.clipboard.writeText(button.dataset.copy);button.textContent='✓';
   setTimeout(()=>button.innerHTML=ico('copy',14),1300);
  }catch{
   const range=document.createRange();range.selectNodeContents(button.previousElementSibling);
   const sel=getSelection();sel.removeAllRanges();sel.addRange(range);
   if(document.execCommand('copy'))button.textContent='✓';
  }
  return;
 }
 if(button?.dataset.page){
  page=Number(button.dataset.page);
  if(tab==='ports')render();else renderHistory();
  $('#'+tab+' .filters').scrollIntoView({block:'start'});return;
 }
 const target=e.target.closest('[data-key]'), card=e.target.closest('[data-switch]');
 if(target){openPort(entries.find(e=>e.key===target.dataset.key));return}
 if(card){
  const sw=$('#sw');
  sw.value=sw.value===card.dataset.switch?'':card.dataset.switch;
  page=1;render();
 }
});
drawer.oncancel=e=>{if(working)e.preventDefault()};
$('#help').onclick=()=>openDialog('Как пользоваться панелью',`
 ${model.demo?'<div class="warning">Деморежим. Все подключения в примере условные. Подключений по SSH нет.</div>':''}
 <section><h3>Поиск подключений</h3><p>Введите MAC через двоеточия, точки, дефисы или без разделителей. Выберите VLAN в списке либо введите «VLAN 99». Для поиска по комментарию достаточно части текста.</p><p>Совпадение на активном Access-порту указывает на вероятное место подключения. Транк может вести к другому коммутатору. Если устройство молчит, запись MAC может исчезнуть.</p></section>
 <section><h3>Карта и таблица</h3><p>Карта показывает первые 48 интерфейсов по порядку. Все интерфейсы есть в таблице. Нажмите на порт или строку, чтобы увидеть все пары MAC и VLAN, записать комментарий или сменить VLAN.</p><p>У транка PVID означает VLAN нетегированного трафика. При поиске пометка MAC указывает VLAN найденной записи.</p></section>
 <section><h3>Опрос и журнал</h3><p>Панель опрашивает коммутаторы каждые ${model.cycle} секунд. В журнале отображаются последние 300 операций из панели. Настройки, изменённые вне панели, не записываются в журнал.</p></section>`);
$('#login').onsubmit=async e=>{
 e.preventDefault();
 try{
  await request('login',Object.fromEntries(new FormData(e.target)));
  e.target.reset();$('#login .error').textContent='';tab='ports';await load();switchTab('ports');
 }catch(e){$('#login .error').textContent=e.message}
};
$('#logout').onclick=async()=>{try{await request('logout',{});location.reload()}catch(e){toast(e.message)}};
load();
