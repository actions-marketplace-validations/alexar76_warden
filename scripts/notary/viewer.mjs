import locales from './locales.json';
import * as THREE from 'three';
import {OrbitControls} from 'three/addons/controls/OrbitControls.js';
import {GLTFLoader} from 'three/addons/loaders/GLTFLoader.js';
import {RoomEnvironment} from 'three/addons/environments/RoomEnvironment.js';

const $ = id => document.getElementById(id);
const match = $('match'), changed = $('changed'), reset = $('reset'), canvas = $('canvas');
const label = $('verdict');
let saved;
try { saved=localStorage.getItem('warden-lang'); } catch {}
const languages=[new URLSearchParams(location.search).get('lang'), saved, navigator.language, 'en'];
const lang=languages.filter(Boolean).map(tag=>tag.toLowerCase().split('-')[0]).find(code=>Object.hasOwn(locales,code));
const copy=locales[lang];
document.documentElement.lang=lang;
document.title=copy.name+' · WARDEN';
document.querySelector('meta[name=description]').content=copy.description;
document.querySelectorAll('[data-copy]').forEach(el=>{el.textContent=copy[el.dataset.copy];});
$('photo').alt=copy.photo;
canvas.setAttribute('aria-label',copy.rotate);
$('lang').setAttribute('aria-label',copy.language);
$('lang').value=lang;
label.textContent=copy.loading;
// Locale → constant path only. Never concatenate DOM/query text into href (CodeQL js/xss-through-dom).
function notaryHome(code){
  switch(code){
    case 'ru': return '/?lang=ru';
    case 'es': return '/?lang=es';
    case 'fr': return '/?lang=fr';
    case 'zh': return '/?lang=zh';
    default: return '/?lang=en';
  }
}
document.querySelectorAll('a[href="/"]').forEach(el=>{el.href=notaryHome(lang);});
$('lang').onchange=e=>{
  const selected=e.target.value;
  if(!Object.hasOwn(locales,selected)) return;
  try { localStorage.setItem('warden-lang',selected); } catch {}
  const url=new URL(location.href);
  url.searchParams.set('lang',selected);
  location.assign(url.pathname+url.search+url.hash);
};
const reduce = matchMedia('(prefers-reduced-motion: reduce)');
let audio;
function armSound() {
  try {
    audio ??= new AudioContext();
    if (audio.state === 'suspended') audio.resume().catch(()=>{});
  } catch { /* The visual impression also works without audio. */ }
}
function strike() {
  if (!audio || audio.state !== 'running') return;
  for (const [freq,end,level] of [[162,54,.18],[641,245,.045]]) {
    const tone=audio.createOscillator(), envelope=audio.createGain(), now=audio.currentTime;
    tone.frequency.setValueAtTime(freq,now);
    tone.frequency.exponentialRampToValueAtTime(end,now+.085);
    envelope.gain.setValueAtTime(level,now);
    envelope.gain.exponentialRampToValueAtTime(.0001,now+.11);
    tone.connect(envelope).connect(audio.destination);
    tone.start(now);tone.stop(now+.12);
  }
}
function fallback() {
  $('photo').hidden=false;
  for (const button of [match,changed,reset]) button.disabled=true;
  label.textContent=copy.fallback;
}
async function start() {
  const renderer = new THREE.WebGLRenderer({canvas,antialias:true,alpha:false,powerPreference:'low-power'});
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1,1.7));
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure=.88;
  renderer.shadowMap.enabled=true;
  renderer.shadowMap.type=THREE.PCFSoftShadowMap;
  const scene=new THREE.Scene();
  scene.background=new THREE.Color(0xb7a6b0);
  scene.fog=new THREE.Fog(0xb7a6b0,34,72);
  const camera=new THREE.PerspectiveCamera(17,1,.05,95);
  const controls=new OrbitControls(camera,canvas);
  controls.enablePan=false;
  controls.enableDamping=!reduce.matches;
  controls.dampingFactor=.12;
  controls.minPolarAngle=.14; controls.maxPolarAngle=Math.PI*.84;
  controls.minDistance=8;controls.maxDistance=40;
  const env = new RoomEnvironment(), pm = new THREE.PMREMGenerator(renderer);
  scene.environment=pm.fromScene(env,.02,.1,100,{size:64}).texture; scene.environmentIntensity=.48;
  env.dispose();pm.dispose();
  const floor=new THREE.Mesh(new THREE.CircleGeometry(48,96),new THREE.MeshStandardMaterial({color:0x8c748c,roughness:.88}));
  floor.rotation.x=-Math.PI/2;floor.position.y=.024;floor.receiveShadow=true;scene.add(floor);
  const contactMap=await new THREE.TextureLoader().loadAsync('./contact.png?v=collar3');
  contactMap.colorSpace=THREE.SRGBColorSpace;
  const contact=new THREE.Mesh(new THREE.PlaneGeometry(8,8),new THREE.MeshBasicMaterial({
    map:contactMap,transparent:true,depthWrite:false,polygonOffset:true,polygonOffsetFactor:-1
  }));
  contact.rotation.x=-Math.PI/2;contact.position.y=.027;scene.add(contact);
  const fill=new THREE.HemisphereLight(0xffece9,0x76505c,.72);scene.add(fill);
  function light(color,power,pos) {const l=new THREE.DirectionalLight(color,power);l.position.set(...pos);scene.add(l);return l;}
  const key=light(0xffe6c9,1.9,[-3,7,5]);
  key.castShadow=true;key.shadow.mapSize.set(1024,1024);key.shadow.normalBias=.008;
  Object.assign(key.shadow.camera,{left:-4,right:4,top:5,bottom:-4});
  light(0xff96c2,1.9,[3,5,-4]);light(0xbde9ef,.65,[4,3,4]);
  const rig=await new GLTFLoader().loadAsync('./notary.glb?v=collar3');
  scene.add(rig.scene);
  rig.scene.traverse(ob=>{if(ob.isMesh){ob.castShadow=true;ob.receiveShadow=true;}});
  const mixer=new THREE.AnimationMixer(rig.scene);
  const actions=new Map(rig.animations.map(clip=>[clip.name,mixer.clipAction(clip)]));
  if(!actions.has('Match')||!actions.has('Changed')) throw Error('Missing Notary takes');
  let action, take, marked=false, dirty=true, previous=performance.now();
  controls.addEventListener('change',()=>{ dirty=true; });
  function showResult() {
    label.textContent=take==='Match'?copy.approved:copy.held;
    marked=true;
  }
  function play(name) {
    armSound();
    if(action) action.stop();
    take=name; marked=false; dirty=true; previous=performance.now();
    action=actions.get(name);
    action.reset().setLoop(THREE.LoopOnce,1);
    action.clampWhenFinished=true;action.play();
    match.setAttribute('aria-pressed',String(name==='Match'));
    changed.setAttribute('aria-pressed',String(name==='Changed'));
    label.textContent=copy.checking;
    if(reduce.matches){mixer.update(action.getClip().duration);showResult();}
  }
  function home() {
    const dist=Math.max(5.35,4.4/camera.aspect)/(2*Math.tan(THREE.MathUtils.degToRad(camera.fov/2)));
    controls.target.set(0,1.50,-.49);
    camera.position.copy(controls.target).add(new THREE.Vector3(0,.309,.951).normalize().multiplyScalar(dist));
    controls.update();
  }
  function resize() {
    dirty=true;
    const width=canvas.clientWidth,height=canvas.clientHeight;
    renderer.setSize(width,height,false);
    camera.aspect=width/height;
    camera.updateProjectionMatrix();
  }
  const ro=new ResizeObserver(resize);ro.observe($('viewport'));
  resize();home();
  if(new URLSearchParams(location.search).get('view')==='collar'){
    controls.target.set(.03,1.67,-.62);
    const distance=Math.max(3.55,3.55/camera.aspect)/(2*Math.tan(THREE.MathUtils.degToRad(camera.fov/2)));
    camera.position.copy(controls.target).add(new THREE.Vector3(.67,.34,-.80).normalize().multiplyScalar(distance));
    controls.update();
  }
  reset.onclick=home;
  canvas.addEventListener('keydown',e=>{
    if(!['ArrowLeft','ArrowRight','ArrowUp','ArrowDown','+','=','-','Home'].includes(e.key))return;
    e.preventDefault();
    if(e.key==='Home') {home();return;}
    const v=camera.position.clone().sub(controls.target), spherical=new THREE.Spherical().setFromVector3(v);
    if(e.key==='ArrowLeft')spherical.theta-=.13;
    if(e.key==='ArrowRight')spherical.theta+=.13;
    if(e.key==='ArrowUp')spherical.phi=Math.max(controls.minPolarAngle,spherical.phi-.12);
    if(e.key==='ArrowDown')spherical.phi=Math.min(controls.maxPolarAngle,spherical.phi+.12);
    if(['+','=','-'].includes(e.key))spherical.radius=THREE.MathUtils.clamp(spherical.radius*(e.key==='-'?1.12:.9),controls.minDistance,controls.maxDistance);
    camera.position.copy(controls.target).add(v.setFromSpherical(spherical));controls.update();
  });
  controls.addEventListener('end',()=>{
    canvas.dataset.azimuth=controls.getAzimuthalAngle().toFixed(4);
    canvas.dataset.distance=controls.getDistance().toFixed(3);
  });
  match.onclick=()=>play('Match');changed.onclick=()=>play('Changed');
  match.disabled=changed.disabled=reset.disabled=false;
  label.textContent='';
  const idle=actions.get('Match');
  idle.play();idle.time=47/24;idle.paused=true; mixer.update(0);action=idle;
  document.addEventListener('visibilitychange',()=>{previous=performance.now();dirty=true;});
  function draw(now){
    const dt=Math.max(0,(now-previous)/1000);previous=now;
    if(!document.hidden) {
      const animating=action?.isRunning();
      mixer.update(dt);
      if(take && !marked && action.time>=(take==='Match'?33:46)/24){
        if(take==='Match') strike();
        showResult();
      }
      controls.update();
      if(dirty || animating){
        renderer.shadowMap.needsUpdate=!!animating;
        renderer.render(scene,camera);dirty=false;
      }
    }
  }
  renderer.render(scene,camera);renderer.shadowMap.autoUpdate=false;$('photo').hidden=true;
  renderer.setAnimationLoop(draw);
  canvas.addEventListener('webglcontextlost',()=>{renderer.setAnimationLoop(null);fallback();});
}
start().catch(fallback);
