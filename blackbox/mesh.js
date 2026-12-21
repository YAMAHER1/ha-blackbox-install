// Ingress only. Viewing and filtering saved maps never requests a network scan.
(()=>{
'use strict';
let view=null, nodes, mode='graph', busy=false, sourceFixed=false, lastMap, health, arm, stamp=0;
const src=()=>$('netSource').value;
const colors={main:'var(--accent)',past:'var(--past)',possible:'var(--possible)',edge:'var(--edge)'};
const node=(tag,text,cls)=>{
 const n=document.createElement(tag);if(text!=null)n.textContent=text;if(cls)n.className=cls;return n;
};
const role={coordinator:'Координатор',router:'Ретранслятор',end:'Конечное устройство',unknown:'Узел'};
const notes={complete:'Цепочка по активным записям',no_entry:'Нет следующей записи',missing:'Неизвестный узел',loop:'Петля в таблицах',conflict:'Противоречивые записи',limit:'Путь слишком длинный',end_device:'Конечный узел не ретранслирует'};
function energy(){
 const e=$('netEnergy');e.replaceChildren();
 const r=health?.radio;
 const sample=src()==='zha'&&r?.ready?r.sample:null;
 const index=sample?.energy?.[sample.channel];
 if(index==null){
  e.textContent=src()==='z2m'?'В карте Zigbee2MQTT нет измерения энергии. Помехи на каждом переходе неизвестны.':'Нет замера энергии рабочего канала. Качество связи LQI показано отдельно.';
 }else{
  const meter=node('meter');meter.min=0;meter.max=100;meter.value=index;
  e.append(node('b','Энергия у координатора · '+index+' из 100'),meter,
   node('small','Канал '+sample.channel+' · '+fmt(sample.at)+(sample.delta?.cca!=null?' · отказов CCA с '+fmt(sample.since)+' — '+sample.delta.cca:'')),
   node('small','Включает полезные сигналы. Это отдельный замер, источник помех по нему неизвестен.'));
 }
 show('netEnergy',true);
}

function steps(seg,kind){
 const box=$('netSteps');box.replaceChildren();
 seg.ids.forEach((id,i)=>{
  const d=nodes.get(id),item=node('div',null,'netNode'),desc=node('div');
  desc.append(node('b',seg.names[i]),node('small',kind==='past'?'Запись из истории':(role[d?.role]||'Узел')+(d?.offline?' · был недоступен':'')));
  item.append(node('i',i===0?'◎':String(i)),desc);box.append(item);
  if(i<seg.values.length){
   const [q,back]=seg.values[i],line=node('div','↓ LQI '+(q??'—')+'   ·   ↑ '+(back??'—'), 'netHop');
   line.style.color=line.style.borderColor=colors[kind];box.append(line);
  }
 });
 if(!seg.ids.length)box.append(node('small','Для цепочки недостаточно данных.'));
 if(kind==='main'&&view.reason!=='complete'){
  const dest=view.reverse?view.coordinator:view.target;
  box.append(node('small',(notes[view.reason]||'Нет данных')+'. Дальше путь до «'+(nodes.get(dest)?.name||'координатора')+'» неизвестен.'));
 }
}
function graph(all){
 const root=$('netView');root.replaceChildren();
 const main=view.path.ids.slice(),previous=view.prior[0]?.ids||[];
 const add=k=>{if(k&&nodes.has(k)&&!main.includes(k))main.push(k)};
 add(view.reverse?view.coordinator:view.target);
 const width=Math.max(300,root.clientWidth-2), cols=width>=580?5:3, cell=width/cols,mid=(cols-1)/2;
 const rail=main.length>1?main:[...new Set([view.coordinator,view.target].filter(Boolean))];
 const pos=new Map(),rest=[];
 const place=(id,col,row)=>pos.set(id,[(col+.5)*cell,36+row*83]);
 rail.forEach((k,i)=>place(k,mid,i));
 const around=new Set();
 for(const [a,b] of view.links){if(pos.has(a))around.add(b);if(pos.has(b))around.add(a)}
 for(const k of [...previous,...around,...nodes.keys()]){
  if(nodes.has(k)&&!pos.has(k)&&!rest.includes(k))rest.push(k);
 }
 const rows=Math.max(3,rail.length), slots=[];
 for(let i=0;i<rows;i++){
  for(let j=1;j<=mid;j++){slots.push([mid-j,i],[mid+j,i])}
  if(all&&i>=rail.length)slots.push([mid,i]);
 }
 if(all)for(let i=rows;slots.length<rest.length;i++)for(let j=0;j<cols;j++)slots.push([j,i]);
 rest.slice(0,slots.length).forEach((id,i)=>place(id,...slots[i]));
 const height=Math.max(220,...[...pos.values()].map(v=>v[1]+35));
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
 function draw(tag,attrs={},parent=svg,content){
  const n=document.createElementNS(svg.namespaceURI,tag);
  for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));
  if(content!=null)n.textContent=content;
  parent.append(n);return n;
 }
 svg.setAttribute('viewBox','0 0 '+width+' '+height);svg.setAttribute('aria-label','Карта Zigbee');
 const defs=draw('defs');
 for(const k of ['main','past']){
  const marker=draw('marker',{id:'head-'+k,markerWidth:6,markerHeight:6,refX:5,refY:3,orient:'auto'},defs);
  draw('path',{d:'M0 0L6 3L0 6Z',fill:colors[k]},marker);
 }
 const widthNode=cell-10, half=widthNode/2;
 function connect(a,b,kind,q){
  if(!pos.has(a)||!pos.has(b)||a===b)return;
  const [x,y]=pos.get(a),[u,v]=pos.get(b),dx=u-x,dy=v-y,
   k=Math.min(half/Math.abs(dx),22/Math.abs(dy));
  const attr={x1:x+dx*k,y1:y+dy*k,x2:u-dx*k,y2:v-dy*k,stroke:colors[kind],
    'stroke-width':kind==='edge'?1.25:2.4,'stroke-dasharray':kind==='past'?'6 4':kind==='edge'?'2 4':'none'};
  if(kind==='edge')attr.opacity=.52;
  else attr['marker-end']='url(#head-'+kind+')';
  draw('line',attr);
  if(kind==='main'){
   draw('text',{x:(x+u)/2+9,y:(y+v)/2+4,fill:colors.main,stroke:'var(--mapbg)',
    'stroke-width':4,'paint-order':'stroke','font-size':12,'font-weight':700},svg,q??'—')
  }
 }
 const seen=new Set(),key=(a,b)=>JSON.stringify([a,b].sort());
 for(const [a,b] of view.links){
  if(!all&&!rail.includes(a)&&!rail.includes(b))continue;
  const k=key(a,b);if(!seen.has(k)&&seen.size<1600){seen.add(k);connect(a,b,'edge')}
 }
 for(let i=1;i<previous.length;i++)connect(previous[i-1],previous[i],'past');
 view.path.values.forEach(([q],i)=>connect(view.path.ids[i],view.path.ids[i+1],'main',q));
 for(const [id,[x,y]] of pos){
  const d=nodes.get(id),current=id===view.target,coord=id===view.coordinator;
  const group=draw('g',{transform:'translate('+x+' '+y+')',role:coord?'img':'button',tabindex:coord?-1:0,'aria-label':d.name});
  draw('title',{},group,d.name+' · '+role[d.role]);
  draw('rect',{x:-half,y:-21,width:widthNode,height:42,rx:11,
    fill:rail.includes(id)?'var(--soft)':'var(--card)',stroke:current?colors.main:previous.includes(id)?colors.past:'var(--line)','stroke-width':current?2:1},group);
  const title=coord?'Координатор':d.name;
  const label=draw('text',{y:-2,'text-anchor':'middle',fill:'currentColor','font-size':12,'font-weight':630},group,title);
  const small=draw('text',{y:13,'text-anchor':'middle','font-size':10,fill:'var(--dim)'},group,d.offline?'Недоступен':d.nwk.toString(16).padStart(4,'0'));
  if(!coord){
   const pick=()=>{if(id===view.target)select('chain');else load(id,'chain')};
   group.onclick=pick;group.onkeydown=ev=>{if(['Enter',' '].includes(ev.key)){ev.preventDefault();pick()}};
  }
 }
 root.append(svg);
 for(const label of svg.querySelectorAll('g text:first-of-type')){
  let s=label.textContent;
  while(s.length>3&&label.getComputedTextLength()>widthNode-7){s=s.slice(0,-1);label.textContent=s+'…'}
 }
 txt('netExplanation','Узлов на схеме '+pos.size+' из '+nodes.size+'. Нажмите на устройство, чтобы увидеть цепочку. Числа у стрелок — LQI у приёмника.'+
  (seen.size>=1600?' Показана часть связей.':'')+(previous.some(k=>!pos.has(k))?' Прежняя цепочка целиком доступна в истории ниже.':''));
}
function select(which,segment,caption,kind='main'){
 mode=which;
 for(const [id,value] of [['netGraph','graph'],['netAll','all'],['netChain','chain']])$(id).setAttribute('aria-pressed',String(mode===value));
 show('netSteps',mode==='chain');show('netView',mode!=='chain');show('netLegend',mode!=='chain');
 txt('netCaption',caption||((notes[view.reason]||'Нет данных')+' · переходов '+view.path.values.length));
 if(mode==='chain'){
  steps(segment||view.path,kind);
  txt('netExplanation','↓ LQI у приёмника · ↑ LQI в обратном направлении. Прочерк — нет данных. Даже полная цепочка по таблицам не подтверждает путь отдельного пакета.');
 }else graph(mode==='all');
}
function alternatives(){
 const past=$('netPast'),possible=$('netSuggest');
 past.replaceChildren();possible.replaceChildren();
 for(const seg of view.prior){
  const title='Ранее · '+fmt(seg.at);
  const button=node('button',title);button.append(node('small',seg.names.join(' → ')));
  button.onclick=()=>{select('chain',seg,title,'past');$('netCaption').scrollIntoView({block:'start'})};past.append(button)
 }
 if(!view.prior.length)past.append(node('small','В просмотренных снимках других полных маршрутов не найдено.'));
 view.possible.forEach(seg=>{
  const button=node('button',seg.names.join(' → '));
  button.onclick=()=>{select('chain',seg,'Возможная цепочка по соседству','possible');$('netCaption').scrollIntoView({block:'start'})};
  possible.append(button);
 });
 show('netAlternatives',view.possible.length>0);
 $('netAlternatives').open=view.possible.length>0&&!view.prior.length;
 txt('netAltTitle','Возможные пути по соседям ('+view.possible.length+')');
 txt('netLimits','Просмотрено снимков — '+view.checked+(view.truncated?' · просмотр ограничен':'')+
  (view.ambiguous?' · есть неоднозначные адреса':'')+'. Сведения из таблиц могут быть устаревшими. Маршрут отдельного пакета неизвестен.');
}
async function load(id='',which='graph'){
 if(busy)return;
 busy=true;const source=src(),params=new URLSearchParams({source,hours:$('netHours').value,reverse:$('netDir').value,target:id});
 const controls=['netDevice','netDir','netSource','netHours','netRefresh'];
 for(const k of controls)$(k).disabled=true;
 txt('netNotice','Читаем сохранённые данные…');txt('netTime','');energy();
 try{
  const res=await fetch('./radio/map?'+params,{cache:'no-store'});
  if(!res.ok)throw Error((await res.text()).slice(0,150));
  view=await res.json();
  if(!view.nodes.length){
   show('netBody',false);
   txt('netNotice',source==='z2m'?'В этом интервале пока нет готовой карты raw. Можно дождаться ответа моста или отдельно запросить карту.':'В хранилище нет совместимого снимка ZHA.');
   return;
  }
  nodes=new Map(view.nodes.map(n=>[n.id,n]));
  const selectDevice=$('netDevice');
  selectDevice.replaceChildren();
  for(const n of [...nodes.values()].sort((a,b)=>a.name.localeCompare(b.name,'ru'))){
   if(n.id!==view.coordinator)selectDevice.add(new Option(n.name+' · '+n.nwk.toString(16).padStart(4,'0'),n.id))
  }
  selectDevice.value=view.target||'';
  txt('netTime',fmt(view.observed));
  txt('netNotice',!view.coordinator?'Координатор однозначно не определён.':view.reason==='complete'?'Показан маршрут по таблицам. Точный путь пакета неизвестен.':'Цепочка неполная. Соседство само по себе не подтверждает маршрут.');
  show('netBody',true);$('netView').scrollTop=0;alternatives();select(which);
  if(which==='chain')$('netBody').scrollIntoView({block:'start'});
 }catch(e){show('netBody',false);txt('netNotice',e.message||'Ошибка загрузки снимка')}
 finally{busy=false;for(const k of controls)$(k).disabled=false}
}
function update(h){
 health=h;const b=h.z2m;
 if(!b)return;
 if(!sourceFixed&&!$('net').open)$('netSource').value=b.base&&!h.radio?.ready?'z2m':'zha';
 show('netActive',src()==='z2m');
 const outcomes={waiting:'Идёт запрос. Закрытие страницы не остановит опрос.',received:'Карта получена.',uncertain:'Отправка не подтверждена. Не повторяйте запрос.',timeout:'Нет подтверждённого ответа. Автоповтора нет.',error:'Мост вернул ошибку карты.',rejected:'HA отклонил отправку.'};
 const hint=!b.base?'Сначала подключите Zigbee2MQTT выше.':b.state!=='listening'?'Нет подписки на мост.':b.latest?.state?.state!=='online'?'Нет статуса online.':!b.can_request&&!b.wait?'Проверьте запись и дождитесь завершения активных операций.':'Активный опрос может задержать команды до двух минут.';
 txt('netScanStatus',(outcomes[b.outcome]||hint)+(b.wait?' Повтор через '+b.wait+' с.':'')+(b.map_error?' Последний ответ без подходящей карты raw.':''));
 $('netRequest').disabled=pending||!b.can_request||busy;
 if(!$('net').open)return;
 energy();
 if(src()==='z2m'&&lastMap!==b.map_at&&!busy){lastMap=b.map_at;load()}
}
window.meshPanel=update;
$('net').ontoggle=()=>{
 if(!$('net').open)return;
 health=state.health||{};lastMap=health.z2m?.map_at;update(health);load();
};
$('netSource').onchange=()=>{sourceFixed=true;lastMap=health.z2m?.map_at;update(health);load()};
$('netRefresh').onclick=()=>load();
$('netDevice').onchange=()=>load($('netDevice').value,'chain');
$('netDir').onchange=$('netHours').onchange=()=>load($('netDevice').value,mode);
$('netGraph').onclick=()=>select('graph');
$('netAll').onclick=()=>select('all');
$('netChain').onclick=()=>select('chain');
$('netRequest').onclick=async()=>{
 if(busy||src()!=='z2m')return;
 const result=await request('z2m_prepare');
 if(!result?.nonce)return;
 arm=result.nonce;txt('scanBase',result.base);
 $('scanAck').checked=false;$('scanGo').disabled=true;
 $('scanConsent').showModal();$('scanCancel').focus();
};
$('scanCancel').onclick=()=>$('scanConsent').close();
$('scanConsent').onclose=()=>{arm=null;$('scanAck').checked=false;$('scanGo').disabled=true};
$('scanAck').onchange=()=>{$('scanGo').disabled=!$('scanAck').checked};
$('scanGo').onclick=async()=>{
 if(!arm||!$('scanAck').checked||pending)return;
 const nonce=arm;arm=null;$('scanConsent').close();$('netRequest').disabled=true;
 await request('z2m_request',{nonce,confirm:'accept_network_delay'});
};
window.addEventListener('resize',()=>{clearTimeout(stamp);stamp=setTimeout(()=>{
 if($('net').open&&!$('netBody').hidden&&mode!=='chain'&&view)graph(mode==='all');
},150)});
if(state.health)update(state.health);
})();
