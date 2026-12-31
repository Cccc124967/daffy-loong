(()=>{
'use strict';
const $ = id=>document.getElementById(id);
const scene=$('scene'), c=scene.getContext('2d',{alpha:false});
const capture=new URLSearchParams(location.search).has('capture');
const pi=Math.PI, tau=pi*2, {cos,sin,exp,sqrt}=Math;
const clamp=x=>Math.max(0,Math.min(1,x)), smooth=x=>x*x*(3-2*x);
const rise=(a,b,x)=>smooth(clamp((x-a)/(b-a)));
const bump=(center,width,x)=>exp(-(((x-center)/width)**2));
const mod=(a,b)=>((a%b)+b)%b;
const cycle=16, awake=2.6, openTime=3.8, dusk=10.35, closeTime=3.25;
function progress(t){return Math.min(clamp((t-awake)/openTime),clamp(1-(t-dusk)/closeTime));}
let w=0,h=0,stage,images={},seed=3421,paused=false,manual=false,target=false,scrubbing=false;
let time=0,offset=0,phase=0,velocity=0,previous=0,fadeTimer,hiddenByUser=false;
const rand=()=>((seed=Math.imul(seed,1664525)+1013904223)>>>0)/4294967296;
const stars=Array.from({length:560},()=>({
  x:rand(),y:rand(),r:.2+3.1*rand()**4,f:3+Math.floor(rand()*9),phase:rand()*tau,depth:rand()
}));
const dust=Array.from({length:97},()=>({
  x:rand(),y:rand(),r:.3+rand()**2*3.9,f:1+Math.floor(rand()*4),phase:rand()*tau,depth:rand()
}));
function resize(){
  const scale=capture?1:Math.min(devicePixelRatio||1,2,2440/innerWidth);
  w=scene.width=Math.round(innerWidth*scale);
  h=scene.height=Math.round(innerHeight*scale);
  c.imageSmoothingQuality='high';
}
function glow(x,y,r,tint,alpha,stretch=1){
  if(alpha<.002)return;
  c.save();c.translate(x,y);c.scale(stretch,1);
  const g=c.createRadialGradient(0,0,0,0,0,r);
  g.addColorStop(0,tint+'ff');g.addColorStop(.215,tint+'a2');g.addColorStop(.6,tint+'35');g.addColorStop(1,tint+'00');
  c.globalAlpha=clamp(alpha);c.fillStyle=g;c.fillRect(-r,-r,r*2,r*2);c.restore();
}
function star(x,y,r,a,theta=0,col='#e5faff'){
  if(a<=.012 || r<.1)return;
  c.save();c.translate(x,y);c.rotate(theta);
  c.globalAlpha=clamp(a);c.fillStyle=col;c.beginPath();
  if(r<1.85){c.arc(0,0,r,0,tau);}
  else{
    c.moveTo(0,-r);
    c.quadraticCurveTo(.065*r,-.07*r,.78*r,0);
    c.quadraticCurveTo(.07*r,.08*r,0,r);
    c.quadraticCurveTo(-.07*r,.08*r,-.78*r,0);
    c.quadraticCurveTo(-.065*r,-.07*r,0,-r);
  }
  c.fill();c.restore();
}
function meteor(t,start,duration,x,y,span,index,night) {
  const u=mod(t-start,cycle)/duration;
  if(u>=1)return;
  const a=sin(pi*u)**.56*rise(.84,1,night);
  const cx=x*w-span*w*u,cy=y*h+span*w*u*.46;
  c.save();c.translate(cx,cy);c.rotate(-.431);
  const len=w*span*.43, g=c.createLinearGradient(0,0,len,0);
  g.addColorStop(0,'#fdffff');g.addColorStop(.2,'#ace3ffbf');g.addColorStop(1,'#75b1ff00');
  c.globalAlpha=a;c.fillStyle=g;c.beginPath();c.moveTo(0,-.95*index);c.lineTo(len,0);c.lineTo(0,.95*index);c.fill();c.restore();
  glow(cx,cy,12*index,'#71c7ff',a);
  star(cx,cy,5*index,a);
}
function heavens(f) {
  const {t,beat:b,night:n,p,gust:g}=f;
  c.save();c.globalCompositeOperation='lighter';
  if(n>.01){
    for(const q of stars){
      const a=.5+.5*sin(b*q.f+q.phase);
      const z=.965+.035*n;
      const x=(q.x-.32)*w*z+.32*w+8*q.depth*sin(b+q.phase);
      const y=(q.y-.32)*h*z+.32*h+6*q.depth*cos(b+q.phase);
      const radius=q.r*(.56+.55*a)*h/880;
      if(q.r>2.75){
        glow(x,y,10*radius,'#4da2ff',.26*n*a);
        star(x,y,radius*4.4,.85*a*n,.17*sin(b+q.phase));
      } else star(x,y,radius,n*(.17+.62*a),0,q.phase>pi?'#a9c4ff':'#fbf5ff');
    }
    if(n>.84){
      meteor(t,5.12,1.34,.65,.016,.595,1.15*h/1000,n);
      meteor(t,5.53,1.2,.48,.05,.345,.66*h/1000,n);
      meteor(t,8.35,1.65,.59,-.056,.62,1.25*h/1000,n);
      meteor(t,10.63,1.14,.34,.21,.43,.87*h/1000,n);
    }
    glow(.3*w,.62*h,.4*h,'#664bfa',.105*n*(.8+.2*sin(2*b)),1.87);
  }
  const day=1-rise(.03,.52,p);
  glow(.035*w,.084*h,.382*h,'#fff3cc',(.19+.03*sin(b*3))*day);
  glow(.13*w,.204*h,.049*h,'#ffdc95',.205*day);
  glow(.186*w,.311*h,.018*h,'#fff4cd',.4*day);
  c.restore();
  // Close cloud banks carry their own motion past the edges of the window.
  const pull=rise(.07,.72,p), mist=images.mist;
  function cloud(cx,cy,size,a,rotation=0,flip=1){
    if(a<.002)return;
    c.save();c.translate(cx*w,cy*h);c.rotate(rotation);c.scale(flip,1);
    c.globalAlpha=clamp(a);c.drawImage(mist,-size*.5,-size/6,size,size/3);c.restore();
  }
  cloud(.196+.046*cos(b)-.635*pull,.506+.012*sin(2*b)+.075*pull,w*.659,.82*(1-pull),-.045);
  cloud(.67+.042*sin(b)+.56*pull,.407+.014*cos(2*b)-.16*pull,w*.62,.65*(1-pull),-.07,-1);
  cloud(.465+.038*sin(b)+.103*pull,.765+.037*sin(b*2.0)+.40*pull,w*1.04,.86*(1-pull),.022,-1);
  cloud(.04+.064*sin(b)-.32*pull,.89+.032*cos(b*2)+pull*.39,w*.92,.92*(1-pull),-.081);
  cloud(.40+.075*cos(b)-.62*pull,.35+.017*sin(b)-pull*.3,w*.43,.36*(1-pull),-.08);
  c.save();c.globalCompositeOperation='screen';
  glow(w*(.44-.4*pull),h*(.54+.12*pull),h*.19,'#d3ebff',.32*(1-n)+g*.31,2.6);
  glow(.65*w,h*.37,.46*h,'#8069f9',.35*g,1.5);
  c.restore();
}
function magic(f){
  const {night:n,beat:b,p,gust:g,astra}=f;
  const alpha=rise(.235,.49,p)*(.21+.59*bump(.483,.17,p)+.04*sin(2*b));
  if(alpha<.002)return;
  const [bx,by,d]=astra.box;
  c.save();c.translate(bx+d*.49,by+d*.5);
  c.globalCompositeOperation='lighter';
  const r=.552*d;
  // The astrolabe turns slowly behind the horns, with independently drifting rings.
  for(let ring=0;ring<3;ring++){
    c.save();
    c.rotate((ring===0?1:-1)*b+.65*ring+.32*p);
    c.lineWidth=ring===1?1.6:1;
    c.globalAlpha=alpha*(ring===1?.41:.83);c.strokeStyle=ring===1?'#8671d8':'#86d9ff';
    c.beginPath();c.arc(0,0,r*(1+ring*.049),0,tau);c.stroke();
    if (ring!==1)for(let i=0;i<48;i++) {
      const a=i*tau/48;
      if(i%6!==0&&ring===2) continue;
      const sz=i%6===0?.02:i%2===0?.008:.003;
      const rr=r*(ring===2?1.098:1);
      c.beginPath();c.moveTo(rr*cos(a),rr*sin(a));c.lineTo((rr-sz*d)*cos(a),(rr-sz*d)*sin(a));c.stroke();
      if(i%6===0)star(rr*cos(a),rr*sin(a),d*.013,alpha*.87,a);
    }
    c.restore();
  }
  c.restore();
}
// Only the pose is reversible. Motes, pendant swing and wind keep their own time.
function frame(t,p){
  const b=t*tau/cycle;
  const gust=rise(.085,.326,p)*(1-rise(.473,.692,p));
  const night=rise(.158,.617,p);
  const lift=rise(.635,.945,p);
  // A rare asymmetric blink. The queen first holds the gaze after awakening.
  const blink=(1-rise(.078,.18,Math.abs(mod(t-8.13+8,16)-8)))*rise(.965,1,p);
  const openEye=lift*(1-.99*blink);
  const ratio=w/h,portrait=ratio<1.03;
  function actor(q) {
    const headW=q?1.242:1.026;
    const scale=headW+(q?.024:.009)*sin(3*b-.8)+(q?.118:.066)*gust;
    let size=h*scale;
    let cx=w-size*(q?.335:.407);
    if(ratio<1.31)cx=w-size*(q?.31:.36);
    if(portrait){size=Math.min(1.26*w,scale*h);cx=.661*w;}
    if(ratio>2.12){size*=1+.2*clamp((ratio-2.12)*2);cx=w-size*.416;}
    const sway=q?.27*sin(3*b+.6)+.51*(1-lift):.37*sin(4*b)+.47*sin(2*b);
    const tilt=q?-.024+.014*sin(2*b+.37)+.056*(1-lift):.021*sin(3*b)+.035*sin(2*b+.5)+.055*gust;
    const yaw=q?-.06+.043*sin(2*b):.055*sin(b*2+.6);
    const nod=q?.132*(1-lift)-.033*lift:.059*sin(4*b);
    const x=cx-size*.5+size*(q?.012:.009)*sin(2*b+.41);
    let y=q?h*.536-size*.5+size*(.034*(1-lift)+.007*cos(3*b+.7))
           :h*.692-size*.668+size*(.009*sin(3*b)+.008*cos(4*b)-.01*gust);
    y=Math.max(y,h-size*.964);
    return {box:[x,y,size,size],sway,tilt,yaw,nod};
  }
  const astra=actor(1),loong=actor(0);
  const [x,y,d]=astra.box;
  const mane=[x-d*.668,y+d*(.538+.022*sin(3*b)),d*1.175,d*.48];
  return {t,p,w,h,beat:b,gust,night,loong,astra,openEye,mane};
}
function sparks(f) {
  const {p,beat:b,gust:g,night:n,openEye}=f;
  c.save();
  c.globalCompositeOperation='lighter';
  for(const q of dust){
    // Perspective dust is projected from a rotating, receding cylinder.
    const a=q.phase+b*q.f;
    const z=1+q.depth*1.8+.24*sin(a);
    const u=mod(q.y-b/tau*(q.depth>.46?1:2),1);
    const drift=(.055*cos(b*q.f+q.phase)-.172*g)/z;
    const x=(q.x+drift)*w,y=h*(u*1.36-.17);
    const bright=(.55+.45*sin(2*a))*rise(-.15,0,y/h)*(1-rise(.9,1.12,y/h));
    const rad=(1.9+.38*sin(a))*q.r*h/880/z;
    const tint=n>.6?(q.depth>.65?'#8974fb':'#89dafa'):'#ffe8c0';
    const face=rise(.35,.58,x/w)*(1-rise(.9,1,x/w))*rise(.18,.41,y/h);
    if(rad>1.4)glow(x,y,rad*4.4,tint,(.24+.30*g)*bright*(1-.78*face));
    star(x,y,rad*(q.depth>.72?2.2:.62),bright*(1-.75*face)*.83,.42*sin(a),tint);
  }
  // Converging threads, then an expanding burst. Their direction reverses
  // with the user's gesture while their tiny eddies still follow the wind.
  if(g>.001) {
    const u=rise(.195,.63,p);
    const cx=f.astra.box[0]+f.astra.box[2]*.695,cy=.533*h;
    const rd=(.014+.94*Math.abs(u-.42)*1.68)*h;
    for(let i=0;i<132;i++) {
      const q=stars[i],a=q.phase+u*1.4+.08*sin(2*b+q.f);
      const l=rd*(q.depth*1.3+.2);
      const x=cx+cos(a)*l*1.55,y=cy+sin(a)*l;
      if(x<0||x>w||y<0||y>h)continue;
      const alpha=g*(.22+.45*q.y);
      c.globalAlpha=.48*alpha;c.strokeStyle='#a1dbff';c.lineWidth=q.r*.56;
      c.beginPath();c.moveTo(x,y);c.lineTo(x+cos(a)*l*.13,y+sin(a)*l*.078);c.stroke();
      star(x,y,q.r*3.5,alpha,a);
    }
    const r=h*(.198+.48*u);
    c.globalAlpha=g*.4;c.strokeStyle='#e3f7ff';
    for(let i=0;i<5;i++){
      c.lineWidth=i===0?2:.94;
      c.beginPath();c.ellipse(cx,cy,r*1.18+i*7,r*(.35+.07*i),-.52+.12*i,b+u*6+i,b+u*6+i+pi*1.31);c.stroke();
    }
    glow(cx,cy,h*.25,'#9cadff',.38*g);
    glow(cx,cy,h*.04,'#94daff',.34*g,10);
  }
  c.restore();
}
function foreground(f) {
  const {night:n,p,gust:g,beat:b,t}=f;
  const [x,y,d]=f.loong.box;
  if(p<.279) {
    // Release a bead on the left side and let gravity take over. On the
    // return to the clouds a new drop hangs back for half a beat.
    const physical=mod(t-1.29,4);
    if(physical<.56){
      const {tilt,yaw,nod,sway}=f.loong;
      const xx=x+d*(.466+.123*yaw-.122*tilt+.008*physical);
      const yy=y+d*(.803+.123*nod-.044*tilt+.025*sway+.005*sin(b*4)+.86*physical*physical);
      const rr=d*.0092*(1-rise(.04,.24,p))*rise(0,.068,physical);
      if(rr>.1){
      c.save();c.translate(xx,yy);c.scale(.94,1+physical*1.6);
      c.beginPath();c.arc(0,0,rr,0,tau);
      c.fillStyle='#66e1fc';c.strokeStyle='#3396d6';c.lineWidth=1.3;c.fill();c.stroke();
      c.fillStyle='#ffffff';c.beginPath();c.arc(-rr*.21,rr*.15,rr*.48,0,tau);c.fill();c.restore();
      }
    }
  }
  const [ax,ay,ad]=f.astra.box;
  const shine=bump(.901,.05,p)*openBoost(f.openEye);
  c.save();c.globalCompositeOperation='screen';
  if(p>.57){
    const px=ax+ad*.64,py=ay+ad*(.475+.003*sin(4*b)+.025*f.astra.sway);
    glow(px,py,ad*.058,'#6ad4ff',.32*shine);
    glow(px,py,ad*.007,'#bbcfff',.5*shine,18);
    star(px,py,ad*.015,shine*.74,.13);
  }
  const k=rise(.385,.505,p);
  const sx=k*(ax+ad*.813)+(1-k)*(x+d*.808);
  const sy=k*(ay+ad*(.375+f.astra.tilt*.31))+(1-k)*(y+d*(.491+.31*f.loong.tilt));
  const light=.15+.17*cos(b*6)+.94*bump(.262,.093,p)+.57*bump(.568,.088,p);
  glow(sx,sy,d*.078,'#aabaff',light);
  star(sx,sy,d*(.009+light*.034),light,sin(b)*.25);
  glow(.785*w,h*1.08,.42*h,'#ffca99',.23*(1-n),1.64);
  glow(.785*w,h*1.08,.42*h,'#5435aa',.23*n,1.64);
  c.restore();
  if(p<.57) {
    c.save();
    c.globalAlpha=.40*(1-rise(.08,.47,p));
    const sw=w*.86;
    const bankY=Math.max(h*(.775+.045*cos(2*b)),h-.16*w);
    c.drawImage(images.mist,w*(-.22+.095*sin(b)-.35*n),bankY,sw,sw/3);
    c.globalAlpha=.45*(1-rise(.06,.36,p));
    c.drawImage(images.mist,x+d*(.48+.096*cos(b)-.86*n),y+d*(.856+.027*sin(3*b)+.31*n),1.01*d,d*.337);
    c.restore();
  }
}
function openBoost(o){return rise(.24,.91,o);}
function paint(t,p) {
  const f=frame(t,p);
  stage.sky(c,f); heavens(f); magic(f); stage.cast(c,f); sparks(f); foreground(f);
  if(!capture){
    document.body.style.setProperty('--night',f.night);
    const change=rise(.32,.565,p);
    $('day').style.opacity=1-rise(.26,.44,p);
    $('night').style.opacity=rise(.456,.682,p);
    $('day').style.transform='translateY('+(-16*change)+'px)';
    $('night').style.transform='translateY('+(16*(1-change))+'px)';
    $('proxy').setAttribute('aria-checked',String(target));
    $('fill').style.width=(time/cycle*100)+'%';
    $('time').value=String(time);
  }
}
// Start each idle loop at the exact pose where the incoming film ends.
function renderAt(t,clip){
  if(clip==='off')return paint(mod(dusk+closeTime+t,cycle),0);
  if(clip==='on')return paint(mod(awake+openTime+t,cycle),1);
  if(clip==='activate')return paint(awake+t,clamp(t/openTime));
  if(clip==='deactivate')return paint(dusk+t,clamp(1-t/closeTime));
  const a=mod(t,cycle);paint(a,progress(a));
}
function showUI(){
  if(hiddenByUser)return;
  document.body.classList.remove('clean'); clearTimeout(fadeTimer);
  if(document.fullscreenElement && !paused)fadeTimer=setTimeout(()=>document.body.classList.add('clean'),2450);
}
function toggleUI(){
  hiddenByUser=!document.body.classList.contains('clean');
  document.body.classList.toggle('clean',hiddenByUser);
  if(!hiddenByUser)showUI();
}
function setPause(value){
  paused=value;
  $('pause').setAttribute('aria-pressed',String(value));
  $('pause').setAttribute('aria-label',value?'播放':'暂停');
  $('pause').dataset.help=(value?'播放':'暂停')+' · P';
  previous=0;showUI();
}
function setManual(v){
  manual=v;document.body.classList.toggle('manual',manual);
  $('auto').setAttribute('aria-pressed',String(!manual));
  $('time').disabled=v;
}
function toggle(){
  target=!target;
  setManual(true);setPause(false);
}
function auto(){
  if(manual){
    const ambient=offset+time;
    time=target?awake+phase*openTime:dusk+(1-phase)*closeTime;
    if(phase>=1)time=openTime+awake;
    if(phase<=0)time=0;
    offset=mod(ambient-time,cycle);
    setManual(false);
  }else setManual(true);
  setPause(false);
}
function full(){
  if(document.fullscreenElement)document.exitFullscreen();else document.documentElement.requestFullscreen().catch(()=>{});
}
function tick(now){
  const dt=previous?Math.min(.06,(now-previous)/1000):0;
  previous=now;
  if(!paused && !scrubbing && !document.hidden){
    time=mod(time+dt,cycle);
    if(manual) {
      const speed=target?1/openTime:-1/closeTime;
      velocity+=(speed-velocity)*(1-exp(-dt*18));
      phase=clamp(phase+dt*velocity);
      if(phase===0||phase===1)velocity=0;
    } else {
      phase=progress(time);target=time>=awake && time<dusk;
      velocity=phase===0||phase===1?0:target?1/openTime:-1/closeTime;
    }
    paint(mod(time+offset,cycle),phase);
  }
  requestAnimationFrame(tick);
}
function controls(){
  $('proxy').onclick=toggle;$('auto').onclick=auto;$('full').onclick=full;
  $('pause').onclick=()=>setPause(!paused);
  $('time').oninput=e=>{
    time=Number(e.target.value);target=time>=awake&&time<dusk;
    phase=progress(time);paint(mod(time+offset,cycle),phase);
  };
  $('time').onpointerdown=()=>{scrubbing=true;};
  addEventListener('pointerdown',()=>document.body.classList.remove('keynav'));
  addEventListener('pointerup',()=>{scrubbing=false;});
  addEventListener('pointercancel',()=>{scrubbing=false;});
  addEventListener('pointermove',showUI);
  addEventListener('resize',()=>{resize();paint(mod(time+offset,cycle),phase);});
  document.addEventListener('visibilitychange',()=>previous=0);
  document.addEventListener('fullscreenchange',()=>{
    hiddenByUser=false;showUI();
    const label=document.fullscreenElement?'退出全屏':'全屏';
    $('full').dataset.help=label+' · F';$('full').setAttribute('aria-label',label);
  });
  scene.ondblclick=full;
  scene.onclick=toggleUI;
  addEventListener('keydown',e=>{
    if(e.code==='Tab')document.body.classList.add('keynav');
    if(e.repeat||e.ctrlKey||e.altKey||e.metaKey)return;
    if(e.code==='Space'){e.preventDefault();toggle();}
    if(e.code==='KeyP')setPause(!paused);
    if(e.code==='KeyF')full();
    if(e.code==='KeyH')toggleUI();
    if(e.code==='KeyA')auto();
  });
}
async function begin(){
  if(capture)document.body.classList.add('capture');
  await Promise.all(Object.entries(art).map(async ([k,url])=>{
    const img=new Image();img.src=url;await img.decode();images[k]=img;
  }));
  resize();stage=createStage(images); paint(0,0);
  $('status').hidden=true;
  if(!capture){controls();requestAnimationFrame(tick);}
}
window.astra={ready:begin().catch(e=>{$('status').textContent=e.message;throw e;}),renderAt};
})();
