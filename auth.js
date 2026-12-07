// Prototype only: all visitors can see the token and modify the Gist.
let store={users:[],records:[]};
let gistId=GIST_CONFIG.gistId.trim() || localStorage.getItem('routewalk-gist-id') || '';
const authBox=document.getElementById('authBox'),authStatus=document.getElementById('authStatus');
function errorText(e){ return e && e.message ? e.message : String(e); }
async function api(path,options={}){
 if(!GIST_CONFIG.token || GIST_CONFIG.token==='PUT_GITHUB_TOKEN_HERE') throw Error('กรุณาตั้งค่า GitHub token ในไฟล์ config.js ก่อน');
 let response=await fetch('https://api.github.com'+path,{...options,headers:{Accept:'application/vnd.github+json',Authorization:'Bearer '+GIST_CONFIG.token,'Content-Type':'application/json',...(options.headers||{})},cache:'no-store'});
 if(!response.ok) {let body=await response.json().catch(()=>({}));throw Error('GitHub API '+response.status+': '+(body.message||response.statusText));}
 return response.json();
}
async function loadStore(){
 if(!gistId) throw Error('ยังไม่มี Gist: กรุณาสมัครสมาชิกคนแรก');
 let g=await api('/gists/'+encodeURIComponent(gistId)); let file=g.files?.['routewalk-data.json'];
 if(!file || file.truncated || !file.content) throw Error('ไม่พบข้อมูลหรือไฟล์ Gist มีขนาดใหญ่เกินกว่าจะอ่านผ่าน API');
 let data=JSON.parse(file.content); if(!Array.isArray(data.users)||!Array.isArray(data.records)) throw Error('รูปแบบข้อมูล Gist ไม่ถูกต้อง'); return data;
}
async function writeStore(data){
 const files={'routewalk-data.json':{content:JSON.stringify(data)}};
 if(!gistId){let g=await api('/gists',{method:'POST',body:JSON.stringify({description:'RouteWalk shared data',public:false,files})});gistId=g.id;localStorage.setItem('routewalk-gist-id',gistId);alert('สร้าง Gist แล้ว ID: '+gistId+'\nกรุณานำ ID นี้ไปใส่ใน config.js และเผยแพร่เว็บอีกครั้ง เพื่อให้เครื่องอื่นใช้ข้อมูลเดียวกัน');}
 else await api('/gists/'+encodeURIComponent(gistId),{method:'PATCH',body:JSON.stringify({files})});
 store=data;
}
async function passwordHash(password,salt){let enc=new TextEncoder(),key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);let bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:150000,hash:'SHA-256'},key,256);return Array.from(new Uint8Array(bits),b=>b.toString(16).padStart(2,'0')).join('');}
function saltNew(){return Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');}
let authBusy=false;
async function authenticate(register){
 if(authBusy)return; let name=document.getElementById('authName').value.trim(),password=document.getElementById('authPassword').value;
 if(!name||!password){authStatus.textContent='กรุณากรอกชื่อและรหัสผ่าน';return;}
 if(register&&password.length<8){authStatus.textContent='รหัสผ่านต้องมีอย่างน้อย 8 ตัวอักษร';return;}
 authBusy=true;authStatus.textContent='กำลังติดต่อ GitHub...';
 try{
  let data=gistId?await loadStore():{users:[],records:[]}; let user=data.users.find(x=>x.name.toLowerCase()===name.toLowerCase());
  if(register){if(user)throw Error('ชื่อนี้ถูกใช้แล้ว');let salt=saltNew();user={name,salt,hash:await passwordHash(password,salt)};data.users.push(user);await writeStore(data);}
  else {if(!user||await passwordHash(password,user.salt)!==user.hash)throw Error('ชื่อหรือรหัสผ่านไม่ถูกต้อง');store=data;}
  records=store.records;authBox.style.display='none';document.getElementById('loggedName').textContent=user.name;document.getElementById('authPassword').value='';render();
 }catch(e){authStatus.textContent=errorText(e);}finally{authBusy=false;}
}
document.getElementById('loginBtn').onclick=()=>authenticate(false);
document.getElementById('registerBtn').onclick=()=>authenticate(true);
document.getElementById('logoutBtn').onclick=()=>{records=[];store={users:[],records:[]};authBox.style.display='flex';authStatus.textContent='ออกจากระบบแล้ว';document.getElementById('loggedName').textContent='';render();};
async function addRecord(record){let latest=await loadStore();latest.records.unshift(record);await writeStore(latest);records=latest.records;}
async function deleteRecord(id){let latest=await loadStore();latest.records=latest.records.filter(r=>String(r.id)!==id);await writeStore(latest);records=latest.records;}
