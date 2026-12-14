
const SEED=[['AAPL','Apple',228.35,1.24],['MSFT','Microsoft',512.18,.82],['NVDA','NVIDIA',184.62,2.41],['TSLA','Tesla',338.7,-.65],['GOOGL','Alphabet',192.44,.38],['AMZN','Amazon',221.16,1.05],['META','Meta',711.25,1.18],['BTC','Bitcoin',104820.5,2.12],['ETH','Ethereum',3890.2,1.76],['SOL','Solana',182.45,-1.12],['TON','Toncoin',3.42,.64],['XRP','XRP',2.31,.91],['AMD','AMD',164.28,-.32],['NFLX','Netflix',1184.6,.77],['COIN','Coinbase',302.15,1.53]];

const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...headers}});
const fail=(msg,status=400)=>json({error:msg},status);

async function sha256(s){
let b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s));
return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('')
}

async function hash(s,salt){
let key=await crypto.subtle.importKey('raw',new TextEncoder().encode(s),'PBKDF2',false,['deriveBits']);
let bits=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:new TextEncoder().encode(salt),iterations:150000},key,256);
return [...new Uint8Array(bits)].map(x=>x.toString(16).padStart(2,'0')).join('')
}

async function passwordHash(password){
let salt=Array.from(crypto.getRandomValues(new Uint8Array(16))).map(x=>x.toString(16).padStart(2,'0')).join('');
return `pbkdf2$${salt}$${await hash(password,salt)}`
}

async function verifyPassword(password,stored){
if(String(stored).startsWith('pbkdf2$')){
let [,salt,digest]=stored.split('$');
return await hash(password,salt)===digest
}
let legacy=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(password));
let hex=[...new Uint8Array(legacy)].map(x=>x.toString(16).padStart(2,'0')).join('');
return hex===stored
}

function cookie(req){
return (req.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('yb_session='))?.slice(11)||''
}

async function user(req,env){
let token=cookie(req);
if(!token)return null;
let th=await sha256(token);
return await env.DB.prepare('SELECT u.id,u.email,u.name,u.role,u.balance FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?').bind(th,Date.now()).first()
}

async function body(req){
try{return await req.json()}catch{return {}}
}

async function ensure(env){
let count=await env.DB.prepare('SELECT COUNT(*) n FROM assets').first();
if(!count?.n){
for(let a of SEED)await env.DB.prepare('INSERT OR IGNORE INTO assets(symbol,name,price,change_pct) VALUES(?,?,?,?)').bind(...a).run()
}
if(env.ADMIN_EMAIL&&env.ADMIN_PASSWORD){
let exists=await env.DB.prepare('SELECT id FROM users WHERE email=?').bind(env.ADMIN_EMAIL.toLowerCase()).first();
if(!exists){
let ph=await passwordHash(env.ADMIN_PASSWORD);
await env.DB.prepare('INSERT INTO users(email,password_hash,name,role,balance,created_at) VALUES(?,?,?,\'ADMIN\',0,?)').bind(env.ADMIN_EMAIL.toLowerCase(),ph,'Admin',Date.now()).run()
}
}
}

async function state(req,env){
let u=await user(req,env),assets=(await env.DB.prepare('SELECT symbol,name,price,change_pct AS change FROM assets ORDER BY id').all()).results||[];
if(!u)return {assets,user:null,holdings:[],transactions:[],requests:[]};
let [h,t,r]=await Promise.all([
env.DB.prepare('SELECT symbol,quantity FROM holdings WHERE user_id=? AND quantity>0').bind(u.id).all(),
env.DB.prepare('SELECT type,symbol,quantity,price,amount,created_at FROM transactions WHERE user_id=? ORDER BY created_at DESC LIMIT 100').bind(u.id).all(),
env.DB.prepare('SELECT id,type,amount,status FROM requests WHERE user_id=? ORDER BY created_at DESC LIMIT 50').bind(u.id).all()
]);
return {assets,user:u,holdings:h.results||[],transactions:t.results||[],requests:r.results||[]}
}

export async function onRequest({request,env}){
try{
if(!env.DB)return fail('Не подключена база D1 (binding DB).',503);
let path=new URL(request.url).pathname.split('/').filter(Boolean).slice(1).join('/');
if(path==='bootstrap'){await ensure(env);return json({ok:true})}
await ensure(env);

if(path==='state')return json(await state(request,env));

if(path==='register'&&request.method==='POST'){
let b=await body(request),email=String(b.email||'').trim().toLowerCase(),password=String(b.password||'');
if(!email.includes('@')||password.length<8)return fail('Укажите корректный email и пароль минимум из 8 символов.');
let old=await env.DB.prepare('SELECT id FROM users WHERE email=?').bind(email).first();
if(old)return fail('Этот email уже зарегистрирован.');
let ph=await passwordHash(password),res=await env.DB.prepare('INSERT INTO users(email,password_hash,name,role,balance,created_at) VALUES(?,?,?,\'USER\',0,?)').bind(email,ph,String(b.name||'Пользователь').slice(0,80),Date.now()).run();
return await loginResponse(env,res.meta.last_row_id)
}

if(path==='login'&&request.method==='POST'){
let b=await body(request),email=String(b.email||'').trim().toLowerCase(),u=await env.DB.prepare('SELECT id,password_hash FROM users WHERE email=?').bind(email).first();
if(!u||!await verifyPassword(String(b.password||''),u.password_hash))return fail('Неверный email или пароль.',401);
if(!String(u.password_hash).startsWith('pbkdf2$'))await env.DB.prepare('UPDATE users SET password_hash=? WHERE id=?').bind(await passwordHash(String(b.password||'')),u.id).run();
return await loginResponse(env,u.id)
}

if(path==='logout'&&request.method==='POST'){
let token=cookie(request);
if(token)await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha256(token)).run();
return json({ok:true},200,{'Set-Cookie':'yb_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0'})
}

let u=await user(request,env);
if(!u)return fail('Сначала войдите в аккаунт.',401);

if(path==='trade'&&request.method==='POST'){
let b=await body(request),symbol=String(b.symbol||''),side=String(b.side||''),q=Number(b.quantity);
if(!['BUY','SELL'].includes(side)||!Number.isFinite(q)||q<=0||q>1e9)return fail('Некорректные параметры сделки.');
let a=await env.DB.prepare('SELECT price FROM assets WHERE symbol=?').bind(symbol).first();
if(!a)return fail('Актив не найден.');
let amount=a.price*q,id=crypto.randomUUID(),now=Date.now(),stmts=[];
if(side==='BUY'){
stmts.push(env.DB.prepare(`INSERT INTO transactions(id,user_id,type,symbol,quantity,price,amount,created_at) SELECT ?,?,'BUY',?,?,?,?,? WHERE EXISTS(SELECT 1 FROM users WHERE id=? AND balance>=?)`).bind(id,u.id,symbol,q,a.price,amount,now,u.id,amount));
stmts.push(env.DB.prepare('UPDATE users SET balance=balance-? WHERE id=? AND EXISTS(SELECT 1 FROM transactions WHERE id=?)').bind(amount,u.id,id));
stmts.push(env.DB.prepare(`INSERT INTO holdings(user_id,symbol,quantity) SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM transactions WHERE id=?) ON CONFLICT(user_id,symbol) DO UPDATE SET quantity=quantity+excluded.quantity`).bind(u.id,symbol,q,id))
}else{
stmts.push(env.DB.prepare(`INSERT INTO transactions(id,user_id,type,symbol,quantity,price,amount,created_at) SELECT ?,?,'SELL',?,?,?,?,? WHERE EXISTS(SELECT 1 FROM holdings WHERE user_id=? AND symbol=? AND quantity>=?)`).bind(id,u.id,symbol,q,a.price,amount,now,u.id,symbol,q));
stmts.push(env.DB.prepare('UPDATE holdings SET quantity=quantity-? WHERE user_id=? AND symbol=? AND EXISTS(SELECT 1 FROM transactions WHERE id=?)').bind(q,u.id,symbol,id));
stmts.push(env.DB.prepare('UPDATE users SET balance=balance+? WHERE id=? AND EXISTS(SELECT 1 FROM transactions WHERE id=?)').bind(amount,u.id,id))
}
let results=await env.DB.batch(stmts);
if(!results[0]?.meta?.changes)return fail(side==='BUY'?'Недостаточно средств.':'Недостаточно актива для продажи.');
return json({ok:true,price:a.price,amount})
}

if(path==='request'&&request.method==='POST'){
let b=await body(request),type=String(b.type||''),amount=Number(b.amount);
if(!['DEPOSIT','WITHDRAW'].includes(type)||!Number.isFinite(amount)||amount<=0)return fail('Некорректная сумма.');
if(type==='DEPOSIT'&&amount<300)return fail('Минимальное пополнение — 300 $.');
if(type==='WITHDRAW'&&amount<2000)return fail('Минимальная сумма вывода — 2000 $.');
await env.DB.prepare('INSERT INTO requests(user_id,type,amount,status,created_at) VALUES(?,?,?,\'PENDING\',?)').bind(u.id,type,amount,Date.now()).run();
return json({ok:true})
}

if(u.role!=='ADMIN')return fail('Недостаточно прав.',403);

if(path==='price'&&request.method==='POST'){
let b=await body(request),a=await env.DB.prepare('SELECT price FROM assets WHERE symbol=?').bind(String(b.symbol||'')).first(),v=Number(b.value);
if(!a||!Number.isFinite(v))return fail('Некорректная цена.');
let p=b.kind==='percent'?a.price*(1+v/100):v;
if(p<=0||!Number.isFinite(p))return fail('Цена должна быть больше нуля.');
await env.DB.prepare('UPDATE assets SET price=?,change_pct=? WHERE symbol=?').bind(p,((p-a.price)/a.price)*100,String(b.symbol)).run();
return json({ok:true,price:p})
}

if(path==='admin'){
let [users,requests]=await Promise.all([
env.DB.prepare('SELECT id,email,name,role,balance FROM users ORDER BY id').all(),
env.DB.prepare('SELECT r.id,r.type,r.amount,r.status,u.email FROM requests r JOIN users u ON u.id=r.user_id ORDER BY r.created_at DESC LIMIT 100').all()
]);
return json({users:users.results||[],allRequests:requests.results||[]})
}

if(path==='decide'&&request.method==='POST'){
let b=await body(request);
if(!['APPROVED','REJECTED'].includes(b.status))return fail('Некорректный статус.');
let r=await env.DB.prepare('SELECT id,user_id,type,amount,status FROM requests WHERE id=?').bind(Number(b.id)).first();
if(!r||r.status!=='PENDING')return fail('Заявка не найдена или уже обработана.');
if(b.status==='REJECTED'){
await env.DB.prepare("UPDATE requests SET status='REJECTED' WHERE id=? AND status='PENDING'").bind(r.id).run();
return json({ok:true})
}
if(r.type==='DEPOSIT'){
let results=await env.DB.batch([
env.DB.prepare("UPDATE requests SET status='APPROVED' WHERE id=? AND status='PENDING'").bind(r.id),
env.DB.prepare("UPDATE users SET balance=balance+? WHERE id=? AND EXISTS(SELECT 1 FROM requests WHERE id=? AND status='APPROVED')").bind(r.amount,r.user_id,r.id),
env.DB.prepare("INSERT INTO transactions(id,user_id,type,symbol,quantity,price,amount,created_at) SELECT ?,?,'DEPOSIT','USD',?,1,?,? WHERE EXISTS(SELECT 1 FROM requests WHERE id=? AND status='APPROVED')").bind(crypto.randomUUID(),r.user_id,r.amount,r.amount,Date.now(),r.id)
]);
if(!results[0]?.meta?.changes)return fail('Заявка уже обработана.')
}else if(r.type==='WITHDRAW'){
let results=await env.DB.batch([
env.DB.prepare("UPDATE requests SET status='APPROVED' WHERE id=? AND status='PENDING' AND EXISTS(SELECT 1 FROM users WHERE id=? AND balance>=?)").bind(r.id,r.user_id,r.amount),
env.DB.prepare("UPDATE users SET balance=balance-? WHERE id=? AND EXISTS(SELECT 1 FROM requests WHERE id=? AND status='APPROVED')").bind(r.amount,r.user_id,r.id),
env.DB.prepare("INSERT INTO transactions(id,user_id,type,symbol,quantity,price,amount,created_at) SELECT ?,?,'WITHDRAW','USD',?,1,?,? WHERE EXISTS(SELECT 1 FROM requests WHERE id=? AND status='APPROVED')").bind(crypto.randomUUID(),r.user_id,r.amount,r.amount,Date.now(),r.id)
]);
if(!results[0]?.meta?.changes)return fail('Недостаточно средств или заявка уже обработана.')
}
return json({ok:true})
}

if(path==='balance'&&request.method==='POST'){
let b=await body(request),v=Number(b.balance);
if(!Number.isFinite(v)||v<0)return fail('Некорректный баланс.');
await env.DB.prepare('UPDATE users SET balance=? WHERE id=?').bind(v,Number(b.id)).run();
return json({ok:true})
}
return fail('Маршрут не найден.',404)
}catch(e){return fail('Ошибка сервера: '+(e?.message||'unknown'),500)}
}

async function loginResponse(env,id){
let token=Array.from(crypto.getRandomValues(new Uint8Array(32))).map(x=>x.toString(16).padStart(2,'0')).join(''),th=await sha256(token);
await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').bind(th,id,Date.now()+30*24*60*60*1000).run();
return json({ok:true},200,{'Set-Cookie':`yb_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`})
}
