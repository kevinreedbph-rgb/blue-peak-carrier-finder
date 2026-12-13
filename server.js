require('dotenv').config();
const express=require('express'), session=require('express-session'), PgSession=require('connect-pg-simple')(session);
const {Pool}=require('pg'), bcrypt=require('bcryptjs'), crypto=require('crypto'), cron=require('node-cron'), {parse}=require('csv-parse/sync'), helmet=require('helmet');
const app=express(), pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.NODE_ENV==='production'?{rejectUnauthorized:false}:false});
app.set('trust proxy',1); app.use(helmet({contentSecurityPolicy:false})); app.use(express.json({limit:'16mb'})); app.use(session({store:new PgSession({pool,createTableIfMissing:true}),secret:process.env.SESSION_SECRET||'change-this-secret',resave:false,saveUninitialized:false,cookie:{httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'lax',maxAge:43200000}})); app.use(express.static(__dirname));app.get('/',(req,res)=>res.sendFile(__dirname+'/index.html')); 
async function init(){await pool.query(`CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY,email TEXT UNIQUE NOT NULL,password_hash TEXT,role TEXT NOT NULL CHECK(role IN('admin','member')),active BOOLEAN NOT NULL DEFAULT TRUE,access_expires_at TIMESTAMPTZ,created_at TIMESTAMPTZ DEFAULT NOW(),last_login_at TIMESTAMPTZ,expiry_count INT DEFAULT 0); CREATE TABLE IF NOT EXISTS access_keys(id SERIAL PRIMARY KEY,user_id INT REFERENCES users(id) ON DELETE CASCADE,key_hash TEXT NOT NULL,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW()); CREATE TABLE IF NOT EXISTS carriers(id BIGSERIAL PRIMARY KEY,mc_number TEXT UNIQUE,dot_number TEXT,legal_name TEXT,operating_status TEXT,state TEXT,city TEXT,phone TEXT,email TEXT,equipment TEXT,authority_start_date DATE,source_updated_at TIMESTAMPTZ,company_officer_1 TEXT,company_officer_2 TEXT,total_drivers INTEGER,truck_units INTEGER,general_freight BOOLEAN NOT NULL DEFAULT FALSE); CREATE TABLE IF NOT EXISTS activity_logs(id BIGSERIAL PRIMARY KEY,user_id INT REFERENCES users(id) ON DELETE SET NULL,email TEXT,action TEXT,details JSONB DEFAULT '{}'::jsonb,created_at TIMESTAMPTZ DEFAULT NOW()); CREATE TABLE IF NOT EXISTS fmcsa_sync_jobs(id INT PRIMARY KEY CHECK(id=1),status TEXT NOT NULL,stage TEXT,started_at TIMESTAMPTZ,finished_at TIMESTAMPTZ,result JSONB,error TEXT); CREATE TABLE IF NOT EXISTS carrier_lead_status(id BIGSERIAL PRIMARY KEY,carrier_id BIGINT NOT NULL REFERENCES carriers(id) ON DELETE CASCADE,user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,status TEXT NOT NULL DEFAULT 'called' CHECK(status IN('called','not_interested')),called_at TIMESTAMPTZ DEFAULT NOW(),updated_at TIMESTAMPTZ DEFAULT NOW(),UNIQUE(carrier_id,user_id)); CREATE INDEX IF NOT EXISTS carrier_lead_status_user_idx ON carrier_lead_status(user_id,status);`);
await pool.query(`ALTER TABLE carriers ADD COLUMN IF NOT EXISTS company_officer_1 TEXT, ADD COLUMN IF NOT EXISTS company_officer_2 TEXT, ADD COLUMN IF NOT EXISTS total_drivers INTEGER, ADD COLUMN IF NOT EXISTS truck_units INTEGER, ADD COLUMN IF NOT EXISTS general_freight BOOLEAN NOT NULL DEFAULT FALSE, ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ`); await pool.query(`UPDATE carriers SET created_at='-infinity'::timestamptz WHERE created_at IS NULL`); await pool.query(`ALTER TABLE carriers ALTER COLUMN created_at SET DEFAULT NOW(), ALTER COLUMN created_at SET NOT NULL`); const email=(process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com').toLowerCase(), pw=process.env.ADMIN_PASSWORD; const r=await pool.query('SELECT id FROM users WHERE email=$1',[email]); if(!r.rowCount&&pw) await pool.query("INSERT INTO users(email,password_hash,role) VALUES($1,$2,'admin')",[email,await bcrypt.hash(pw,12)]); else if(!r.rowCount) console.warn('Set ADMIN_PASSWORD to bootstrap the admin account.'); const recoveryClient=await pool.connect(); try{const guard=await recoveryClient.query("SELECT pg_try_advisory_lock(74025126) AS locked"); if(guard.rows[0].locked){await recoveryClient.query("UPDATE fmcsa_sync_jobs SET status='stopped',stage='Previous FMCSA scan was interrupted by a server restart.',finished_at=NOW() WHERE id=1 AND status IN ('running','stopping')"); await recoveryClient.query("SELECT pg_advisory_unlock(74025126)");}}finally{recoveryClient.release();}}
const auth=(q,s,n)=>q.session.user?n():s.status(401).json({error:'Please log in.'}); const admin=(q,s,n)=>q.session.user?.role==='admin'?n():s.status(403).json({error:'Admin access required.'});
async function log(q,action,details={}){await pool.query('INSERT INTO activity_logs(user_id,email,action,details) VALUES($1,$2,$3,$4)',[q.session.user?.id||null,q.session.user?.email||null,action,JSON.stringify(details)]);} const safe=u=>({id:u.id,email:u.email,role:u.role,active:u.active,access_expires_at:u.access_expires_at,last_login_at:u.last_login_at,expiry_count:u.expiry_count});
app.get('/api/health',(q,s)=>s.json({ok:true}));
app.post('/api/login',async(q,s)=>{const email=String(q.body.email||'').trim().toLowerCase(), credential=String(q.body.password||''); const r=await pool.query('SELECT * FROM users WHERE email=$1',[email]),u=r.rows[0]; if(!u||!u.active)return s.status(401).json({error:'Account not found or disabled.'}); if(u.role==='admin'){if(!u.password_hash||!await bcrypt.compare(credential,u.password_hash))return s.status(401).json({error:'Invalid login details.'});}else{if(!u.access_expires_at||new Date(u.access_expires_at)<=new Date()){await pool.query('UPDATE users SET expiry_count=expiry_count+1 WHERE id=$1',[u.id]);return s.status(403).json({error:'30-day access expired. Contact admin. Saved work remains محفوظ.'});}const k=await pool.query('SELECT * FROM access_keys WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1',[u.id]);if(!k.rowCount||!await bcrypt.compare(credential,k.rows[0].key_hash))return s.status(401).json({error:'Invalid login details.'});}
await pool.query('UPDATE users SET last_login_at=NOW() WHERE id=$1',[u.id]);q.session.user=safe(u);await log(q,'login');s.json({user:safe(u)});});
app.post('/api/logout',(q,s)=>auth(q,s,async()=>{await log(q,'logout');q.session.destroy(()=>s.json({ok:true}));})); app.get('/api/me',(q,s)=>auth(q,s,()=>s.json({user:q.session.user})));
app.post('/api/admin/members',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const email=String(q.body.email||'').trim().toLowerCase();if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return s.status(400).json({error:'Enter a valid email.'});const key=crypto.randomBytes(18).toString('base64url'),hash=await bcrypt.hash(key,12),expiry=new Date(Date.now()+30*86400000);let r=await pool.query('SELECT * FROM users WHERE email=$1',[email]),u;if(r.rowCount){u=r.rows[0];if(u.role==='admin')return s.status(400).json({error:'Cannot replace admin account.'});u=(await pool.query('UPDATE users SET active=TRUE,access_expires_at=$2 WHERE id=$1 RETURNING *',[u.id,expiry])).rows[0];await pool.query('UPDATE access_keys SET expires_at=NOW() WHERE user_id=$1',[u.id]);}else u=(await pool.query("INSERT INTO users(email,role,access_expires_at) VALUES($1,'member',$2) RETURNING *",[email,expiry])).rows[0];await pool.query('INSERT INTO access_keys(user_id,key_hash,expires_at) VALUES($1,$2,$3)',[u.id,hash,expiry]);await log(q,'member_access_issued',{email,expires_at:expiry});s.json({member:safe(u),accessKey:key});})));
app.get('/api/admin/members',(q,s)=>auth(q,s,()=>admin(q,s,async()=>s.json({members:(await pool.query('SELECT id,email,role,active,access_expires_at,last_login_at,expiry_count,created_at FROM users ORDER BY role,email')).rows}))));
app.patch('/api/admin/members/:id',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{await pool.query("UPDATE users SET active=$1 WHERE id=$2 AND role='member'",[!!q.body.active,+q.params.id]);await log(q,'member_status_changed',{id:+q.params.id,active:!!q.body.active});s.json({ok:true});})));
app.delete('/api/admin/members/:id',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{await pool.query("DELETE FROM users WHERE id=$1 AND role='member'",[+q.params.id]);await log(q,'member_removed',{id:+q.params.id});s.json({ok:true});})));
app.get('/api/admin/activity',(q,s)=>auth(q,s,()=>admin(q,s,async()=>s.json({activity:(await pool.query('SELECT email,action,details,created_at FROM activity_logs ORDER BY created_at DESC LIMIT 500')).rows}))));
app.get('/api/admin/search-records',(q,s)=>auth(q,s,()=>admin(q,s,async()=>s.json({records:(await pool.query("SELECT email,details,created_at FROM activity_logs WHERE action='carrier_search' ORDER BY created_at DESC LIMIT 1000")).rows}))));
app.get('/api/carriers',(q,s)=>auth(q,s,async()=>{
 let w=["UPPER(COALESCE(c.operating_status,''))='ACTIVE'","c.general_freight=TRUE","c.truck_units BETWEEN 1 AND 2"];
 let a=[q.session.user.id];
 const userParam='$1';
 const leadMode=q.query.lead_status||'new';
 if(leadMode==='new')w.push('ls.id IS NULL');else if(leadMode==='called')w.push("ls.status='called'");
 if(q.query.new_today==='1')w.push('c.created_at >= CURRENT_DATE');
 const add=(v,sql)=>{const n=a.length+1;a.push(v);w.push(sql.replace('?', '$'+n));};
 if(q.query.q){a.push('%'+q.query.q+'%');const n=a.length;w.push('(c.legal_name ILIKE $'+n+' OR c.mc_number ILIKE $'+n+' OR c.dot_number ILIKE $'+n+' OR c.phone ILIKE $'+n+')');}
 if(q.query.state)add(q.query.state.toUpperCase(),'UPPER(c.state)=?');
 if(q.query.equipment){const types=String(q.query.equipment).split(',').map(x=>x.trim()).filter(Boolean);if(types.length){a.push(types.map(x=>'%'+x+'%'));w.push('EXISTS (SELECT 1 FROM unnest($'+a.length+'::text[]) AS t(pattern) WHERE c.equipment ILIKE t.pattern)');}}
 if(q.query.date_from)add(q.query.date_from,'c.authority_start_date >= ?::date');
 if(q.query.date_to)add(q.query.date_to,'c.authority_start_date <= ?::date');
 if(q.query.age_days==='last-5-months')w.push("c.authority_start_date >= (CURRENT_DATE - INTERVAL '5 months')::date AND c.authority_start_date <= CURRENT_DATE");
 else if(q.query.age_days&&/^\\d+-\\d+$/.test(q.query.age_days)){const [min,max]=q.query.age_days.split('-').map(Number);a.push(max);w.push('c.authority_start_date >= CURRENT_DATE - ($'+a.length+' * INTERVAL \'1 day\')');a.push(min);w.push('c.authority_start_date <= CURRENT_DATE - ($'+a.length+' * INTERVAL \'1 day\')');}
 const sql="SELECT c.id,c.mc_number,c.dot_number,c.legal_name,c.operating_status,c.state,c.city,c.phone,c.email,c.equipment,c.authority_start_date,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,CASE WHEN ls.id IS NULL THEN 'new' ELSE ls.status END AS lead_status FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND ')+" ORDER BY c.authority_start_date DESC NULLS LAST LIMIT 500";
 const r=await pool.query(sql,a);await log(q,'carrier_search',{query:q.query,result_count:r.rowCount});s.json({carriers:r.rows,total:r.rowCount});
}));
app.post('/api/carriers/:id/mark-called',(q,s)=>auth(q,s,async()=>{const id=Number(q.params.id);if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid carrier.'});const exists=await pool.query('SELECT id FROM carriers WHERE id=$1',[id]);if(!exists.rowCount)return s.status(404).json({error:'Carrier not found.'});await pool.query("INSERT INTO carrier_lead_status(carrier_id,user_id,status,called_at,updated_at) VALUES($1,$2,'called',NOW(),NOW()) ON CONFLICT(carrier_id,user_id) DO UPDATE SET status='called',called_at=NOW(),updated_at=NOW()",[id,q.session.user.id]);await log(q,'carrier_marked_called',{carrier_id:id});s.json({ok:true,status:'called'});}));
app.post('/api/admin/import-csv',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const csv=String(q.body.csv||'');if(!csv||csv.length>15*1024*1024)return s.status(400).json({error:'CSV required, maximum 15 MB.'});const rows=parse(csv,{columns:true,skip_empty_lines:true,relax_column_count:true}),c={mc:process.env.FMCSA_MC_COLUMN||'mc_number',dot:process.env.FMCSA_DOT_COLUMN||'dot_number',name:process.env.FMCSA_NAME_COLUMN||'legal_name',status:process.env.FMCSA_STATUS_COLUMN||'operating_status',state:process.env.FMCSA_STATE_COLUMN||'phy_state',city:process.env.FMCSA_CITY_COLUMN||'phy_city',phone:process.env.FMCSA_PHONE_COLUMN||'telephone',email:process.env.FMCSA_EMAIL_COLUMN||'email_address',equipment:process.env.FMCSA_EQUIPMENT_COLUMN||'equipment',authorityDate:process.env.FMCSA_AUTHORITY_DATE_COLUMN||'authority_start_date',officer1:process.env.FMCSA_OFFICER1_COLUMN||'company_officer_1',officer2:process.env.FMCSA_OFFICER2_COLUMN||'company_officer_2',drivers:process.env.FMCSA_DRIVERS_COLUMN||'total_drivers',trucks:process.env.FMCSA_TRUCKS_COLUMN||'truck_units',freight:process.env.FMCSA_FREIGHT_COLUMN||'crgo_genfreight'};let count=0;for(const x of rows){const mc=String(x[c.mc]||'').trim();if(!mc)continue;const freight=String(x[c.freight]||'').trim().toUpperCase();await pool.query(`INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,source_updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10,'')::date,$11,$12,NULLIF($13,'')::int,NULLIF($14,'')::int,$15,NOW()) ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=EXCLUDED.phone,email=EXCLUDED.email,equipment=EXCLUDED.equipment,authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()`,[mc,x[c.dot]||null,x[c.name]||null,x[c.status]||null,x[c.state]||null,x[c.city]||null,x[c.phone]||null,x[c.email]||null,x[c.equipment]||null,String(x[c.authorityDate]||'').replace(/^(\\d{4})(\\d{2})(\\d{2})$/,'$1-$2-$3'),x[c.officer1]||null,x[c.officer2]||null,x[c.drivers]||null,x[c.trucks]||null,['X','Y','YES','TRUE','1'].includes(freight)]);count++;}await log(q,'csv_import',{count});s.json({imported:count,note:'Authority grant date must come from FMCSA authority history; ADD_DATE is not the MC authority date.'});})));
const FMCSA={census:'az4n-8mr2',authority:'inys-ebih',history:'yu5v-wbh6'};
let activeFmcsaAbortController=null;
function fmcsaStoppedError(){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';return e;}
const fmcsaResponseControls=new WeakMap();
async function fmcsaFetch(url){
 const requestController=new AbortController(),timeout=setTimeout(()=>requestController.abort(),60000),active=activeFmcsaAbortController;
 const stopListener=()=>requestController.abort();
 if(active){if(active.signal.aborted){clearTimeout(timeout);throw fmcsaStoppedError();}active.signal.addEventListener('abort',stopListener,{once:true});}
 try{const response=await fetch(url,{headers:{'Accept':'application/json','User-Agent':'BluePeakCarrierFinder/1.0'},signal:requestController.signal});fmcsaResponseControls.set(response,{requestController,timeout,active,stopListener});return response;}
 catch(e){clearTimeout(timeout);if(active)active.signal.removeEventListener('abort',stopListener);if(active?.signal.aborted)throw fmcsaStoppedError();if(requestController.signal.aborted)throw Error('FMCSA request timed out after 60 seconds.');throw e;}
}
async function fmcsaReadBody(response,asJson){
 const control=fmcsaResponseControls.get(response);
 try{return asJson?await response.json():await response.text();}
 catch(e){if(control?.active?.signal.aborted)throw fmcsaStoppedError();if(control?.requestController.signal.aborted)throw Error('FMCSA response timed out after 60 seconds.');throw e;}
 finally{if(control){clearTimeout(control.timeout);if(control.active)control.active.signal.removeEventListener('abort',control.stopListener);fmcsaResponseControls.delete(response);}}
}
async function assertFmcsaNotStopping(){
 if(activeFmcsaAbortController?.signal.aborted)throw fmcsaStoppedError();
 const r=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(r.rows[0]?.status==='stopping'){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';throw e;}
}
function normalizeDotNumber(value){const digits=String(value??'').replace(/\D/g,'');return digits||null;}
function normalizeMcDocket(value){const m=String(value??'').trim().toUpperCase().match(/MC[\s-]*0*(\d+)/);return m?'MC'+m[1]:null;}
function normalizeAuthorityDate(value){const v=String(value??'').trim();if(/^\d{8}$/.test(v))return v.slice(0,4)+'-'+v.slice(4,6)+'-'+v.slice(6,8);if(/^\d{4}-\d{2}-\d{2}/.test(v))return v.slice(0,10);const d=new Date(v);return Number.isNaN(d.getTime())?null:d.toISOString().slice(0,10);}
async function diagnoseAuthorityCensusJoin(authByDot){
 const sampleDots=Array.from(authByDot.keys()).slice(0,100);
 if(!sampleDots.length)return {sampled:0,matches:0};
 const u=new URL('https://data.transportation.gov/resource/'+FMCSA.census+'.json');
 u.searchParams.set('$select','dot_number');
 u.searchParams.set('$where','dot_number IN ('+sampleDots.join(',')+')');
 u.searchParams.set('$limit','100');
 const r=await fmcsaFetch(u);
 if(!r.ok)throw Error('FMCSA DOT join preflight returned HTTP '+r.status);
 const rows=await fmcsaReadBody(r,true);
 if(!Array.isArray(rows))throw Error('FMCSA DOT join preflight returned an unexpected response.');
 const found=new Set(rows.map(x=>normalizeDotNumber(x.dot_number)).filter(Boolean));
 return {sampled:sampleDots.length,matches:sampleDots.filter(dot=>found.has(dot)).length};
}
async function socrataEach(dataset,where,select,order,group,onRows,onProgress){
 let offset=0,limit=1000;
 for(;;){
  await assertFmcsaNotStopping();
  const u=new URL('https://data.transportation.gov/resource/'+dataset+'.json');
  u.searchParams.set('$limit',String(limit));u.searchParams.set('$offset',String(offset));
  if(where)u.searchParams.set('$where',where);
  if(select)u.searchParams.set('$select',select);
  if(order)u.searchParams.set('$order',order);
  if(group)u.searchParams.set('$group',group);
  let r,lastError;
  for(let attempt=0;attempt<4;attempt++){
   try{
    r=await fmcsaFetch(u);
    if(r.ok)break;
    const detail=await fmcsaReadBody(r,false).catch(()=> '');
    lastError=Error('FMCSA dataset '+dataset+' returned HTTP '+r.status+(detail?' — '+detail.slice(0,350):''));
    if(![429,500,502,503,504].includes(r.status))throw lastError;
   }catch(e){if(e.code==='FMCSA_SCAN_STOPPED')throw e;lastError=e;if(attempt===3)throw lastError;}
   if(attempt<3)await new Promise(resolve=>setTimeout(resolve,1000*Math.pow(2,attempt)));
  }
  if(!r||!r.ok)throw lastError||Error('FMCSA request failed for '+dataset);
  const rows=await fmcsaReadBody(r,true);
  if(!Array.isArray(rows))throw Error('Unexpected FMCSA response for '+dataset);
  await assertFmcsaNotStopping();
  if(rows.length)await onRows(rows);
  offset+=rows.length;
  if(onProgress)await onProgress(offset,rows.length);
  if(rows.length<limit)break;
 }
}
async function runFmcsaSync(stateCode=null){
 const selectedState=stateCode&&/^[A-Z]{2}$/.test(stateCode)?stateCode:null;
 const lockClient=await pool.connect();
 const lock=await lockClient.query("SELECT pg_try_advisory_lock(74025126) AS locked");
 if(!lock.rows[0].locked){lockClient.release();return {skipped:true,reason:'A sync is already running.'};}
 const started=new Date();const scanController=new AbortController();activeFmcsaAbortController=scanController;let imported=0,censusRows=0,authorityRows=0,historyRows=0,matchedCensusRows=0,invalidMcDockets=0,historyDateRows=0,dotSampleCount=0,dotSampleMatches=0;
 try{
  // Build only the compact join indexes first, one 1,000-row JSON page at a time.
  const authByDot=new Map();
  await updateFmcsaSyncJob('running','Step 1/3: Downloading active MC property authority...',null,null);
  console.log('FMCSA progress: starting active MC property authority dataset.');
  await socrataEach(FMCSA.authority,"upper(op_auth_type) like '%MOTOR CARRIER OF PROPERTY%' AND upper(op_auth_status) = 'ACTIVE'",
   "docket_number,usdot_number,op_auth_type,op_auth_status","docket_number",null,async rows=>{
    authorityRows+=rows.length;
    for(const a of rows){
     const dot=normalizeDotNumber(a.usdot_number),docket=String(a.docket_number||'').trim().toUpperCase(),mc=normalizeMcDocket(docket);
     if(!dot)continue;
     if(!mc){invalidMcDockets++;continue;}
     const arr=authByDot.get(dot)||[];arr.push({docket,mc,status:a.op_auth_status||'UNKNOWN'});authByDot.set(dot,arr);
    }
   },async(total,page)=>{const stage='Step 1/3: MC authority rows received: '+total+'; matched DOTs: '+authByDot.size;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  if(!authorityRows||!authByDot.size)throw Error('FMCSA motor-carrier authority baseline empty. Existing records were left untouched.');
  const joinCheck=await diagnoseAuthorityCensusJoin(authByDot);
  dotSampleCount=joinCheck.sampled;dotSampleMatches=joinCheck.matches;
  const joinStage='Step 1/3: Authority rows '+authorityRows+'; DOT keys '+authByDot.size+'; Census sample matches '+dotSampleMatches+'/'+dotSampleCount;
  console.log('FMCSA join preflight:',joinStage);
  await updateFmcsaSyncJob('running',joinStage,null,null);
  if(!dotSampleMatches)throw Error('FMCSA DOT join preflight found 0 Census matches for '+dotSampleCount+' sampled active-authority DOT numbers. No carrier records were changed. Check FMCSA source field values before running the full Census scan.');
  const startByDocket=new Map();
  await updateFmcsaSyncJob('running','Step 2/3: Downloading authority history...',null,null);
  console.log('FMCSA progress: starting authority history dataset.');
  await socrataEach(FMCSA.history,"upper(reason) = 'GRANTED' AND upper(op_auth_type) like '%MOTOR CARRIER OF PROPERTY%'",
   "docket_number,min(status_change_date) as authority_start_date","docket_number","docket_number",async rows=>{
    historyRows+=rows.length;
    for(const h of rows){
     const d=normalizeMcDocket(h.docket_number),iso=normalizeAuthorityDate(h.authority_start_date);
     if(!d||!iso)continue;historyDateRows++;
     if(!startByDocket.has(d)||iso<startByDocket.get(d))startByDocket.set(d,iso);
    }
   },async(total,page)=>{const stage='Step 2/3: Authority history rows received: '+total+'; dates matched: '+startByDocket.size;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  const seenMcNumbers=new Set(),batch=[];
  const flush=async()=>{
   if(!batch.length)return;
   const vals=[],groups=[];let p=1;
   for(const x of batch){
    groups.push('('+Array.from({length:15},()=>String.fromCharCode(36)+p++).join(',')+',NOW())');
    vals.push(...x);
   }
   await pool.query("INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,source_updated_at) VALUES "+groups.join(',')+" ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=EXCLUDED.phone,email=EXCLUDED.email,equipment=EXCLUDED.equipment,authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()",vals);
   imported+=batch.length;batch.length=0;
  };
  // Census is streamed page-by-page and immediately joined/upserted; no full census array is retained.
  await updateFmcsaSyncJob('running','Step 3/3: Downloading active general-freight carriers with 1–2 trucks...',null,null);
  console.log('FMCSA progress: starting active general-freight census dataset.');
  const censusWhere="status_code = 'A' AND crgo_genfreight = 'X' AND truck_units IN ('1','2')"+(selectedState?" AND upper(phy_state) = '"+selectedState+"'":'');
  await socrataEach(FMCSA.census,censusWhere,
   "dot_number,legal_name,phy_city,phy_state,phone,email_address,company_officer_1,company_officer_2,total_drivers,truck_units,crgo_genfreight","dot_number",null,async rows=>{
    censusRows+=rows.length;
    for(const x of rows){
     const dot=normalizeDotNumber(x.dot_number);if(!dot)continue;
     const matches=authByDot.get(dot)||[];if(matches.length)matchedCensusRows++;
     for(const a of matches){
      const mc=a.mc;
      if(!mc||seenMcNumbers.has(mc))continue;
      const trucks=Number(String(x.truck_units||'').trim());if(![1,2].includes(trucks))continue;
      seenMcNumbers.add(mc);
      batch.push([mc,dot,x.legal_name||null,a.status||null,x.phy_state||null,x.phy_city||null,x.phone||null,x.email_address||null,null,startByDocket.get(a.docket)||null,x.company_officer_1||null,x.company_officer_2||null,x.total_drivers?Number(x.total_drivers):null,trucks,true]);
      if(batch.length>=500)await flush();
     }
    }
    await flush();
   },async(total,page)=>{const stage='Step 3/3: Census rows checked: '+total+'; DOT matches: '+matchedCensusRows+'; carriers imported: '+imported;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  if(!censusRows)throw Error('FMCSA census baseline empty. Existing records were left untouched.');
  if(imported===0)throw Error('No eligible carriers were joined. Existing records were left untouched. Census rows='+censusRows+', authority rows='+authorityRows+', authority DOT keys='+authByDot.size+', census DOT matches='+matchedCensusRows+', invalid MC docket rows='+invalidMcDockets+', history rows='+historyRows+', history dates parsed='+historyDateRows+', DOT preflight matches='+dotSampleMatches+'/'+dotSampleCount+'.');
  await assertFmcsaNotStopping();
  await updateFmcsaSyncJob('running','Finalizing carrier records and safely updating inactive entries...',null,null);
  await assertFmcsaNotStopping();
  console.log('FMCSA progress: finalizing imported records:',imported);
  if(selectedState)await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1 AND UPPER(state)=$2",[started,selectedState]);else await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1",[started]);
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_sync',$2)",[process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com',JSON.stringify({imported,census_rows:censusRows,authority_rows:authorityRows,history_rows:historyRows,started_at:started.toISOString()})]);
  return {ok:true,state:selectedState||'ALL',imported,censusRows,authorityRows,historyRows,matchedCensusRows,invalidMcDockets,historyDateRows,dotSampleCount,dotSampleMatches};
 }finally{if(activeFmcsaAbortController===scanController)activeFmcsaAbortController=null;try{await lockClient.query("SELECT pg_advisory_unlock(74025126)");}finally{lockClient.release();}}
}
async function scheduledScan(){
 try{
  if(process.env.FMCSA_SYNC_ENABLED==='false'){console.log('FMCSA sync disabled by explicit configuration.');return;}
  const result=await runFmcsaSync();console.log('FMCSA sync result:',result);
 }catch(e){console.error('FMCSA sync error:',e.message);}
}
async function updateFmcsaSyncJob(status,stage,result,error){
 await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,$1,$2,CASE WHEN $1='running' THEN NOW() ELSE NULL END,CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE NULL END,$3,$4) ON CONFLICT(id) DO UPDATE SET status=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN 'stopping' ELSE EXCLUDED.status END,stage=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN fmcsa_sync_jobs.stage ELSE EXCLUDED.stage END,finished_at=EXCLUDED.finished_at,result=EXCLUDED.result,error=EXCLUDED.error",
 [status,stage||null,result?JSON.stringify(result):null,error||null]);
}
app.post('/api/admin/fmcsa-sync/stop',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const r=await pool.query("UPDATE fmcsa_sync_jobs SET status='stopping',stage='Stop requested. Cancelling the current FMCSA request...',error=NULL WHERE id=1 AND status='running' RETURNING id");
 if(r.rowCount&&activeFmcsaAbortController&&!activeFmcsaAbortController.signal.aborted)activeFmcsaAbortController.abort();
 if(!r.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'idle',stage:'No running scan.'});}
 s.json({status:'stopping',stage:'Stop requested. The scan will stop after the current request.'});
})));
app.get('/api/admin/fmcsa-sync/status',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const r=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json(r.rows[0]||{status:'idle',stage:'No scan has been started.'});
})));
app.post('/api/admin/fmcsa-sync',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const requestedState=String(q.body?.state||'').trim().toUpperCase();if(requestedState&&!/^[A-Z]{2}$/.test(requestedState))return s.status(400).json({error:'Choose a valid two-letter state code.'});
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting FMCSA scan...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting FMCSA scan...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') OR fmcsa_sync_jobs.started_at < NOW()-INTERVAL '30 minutes' RETURNING id");
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'running',stage:'Scan already running.'});}
 s.status(202).json({status:'running',stage:'FMCSA scan started in the background for '+(requestedState||'all states')+'.'});
 setImmediate(async()=>{
  try{
   // runFmcsaSync writes its own detailed stage updates; do not overwrite them here.
   const result=await runFmcsaSync(requestedState||null);
   if(result.skipped){await updateFmcsaSyncJob('failed','Scan could not acquire the database lock.',null,result.reason);return;}
   await updateFmcsaSyncJob('completed','FMCSA scan completed.',result,null);
  }catch(e){
   if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','FMCSA scan stopped by administrator. Existing carrier records were not deactivated.',null,null).catch(dbError=>console.error('Could not save stopped FMCSA job:',dbError));return;}
   console.error('Background FMCSA sync failed:',e);
   await updateFmcsaSyncJob('failed','FMCSA scan failed.',null,e.message).catch(dbError=>console.error('Could not save FMCSA job failure:',dbError));
  }
 });
})));
cron.schedule(process.env.FMCSA_CRON||'0 5 * * *',scheduledScan,{timezone:process.env.FMCSA_TIMEZONE||'America/New_York'});
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log('Blue Peak Carrier Finder listening on '+port))).catch(e=>{console.error(e);process.exit(1)});
+a.length;const leadMode=q.query.lead_status||'new';if(leadMode==='new')w.push('ls.id IS NULL');else if(leadMode==='called')w.push('ls.status=\'called\'');if(q.query.new_today==='1')w.push('created_at >= CURRENT_DATE');const add=(v,sql)=>{a.push(v);w.push(sql.replace('?',`$${a.length}`));};if(q.query.q){a.push('%'+q.query.q+'%');const n=a.length;w.push(`(legal_name ILIKE $${n} OR mc_number ILIKE $${n} OR dot_number ILIKE $${n} OR phone ILIKE $${n})`);}if(q.query.state)add(q.query.state.toUpperCase(),'UPPER(state)=?');if(q.query.equipment){const types=String(q.query.equipment).split(',').map(x=>x.trim()).filter(Boolean);if(types.length){a.push(types.map(x=>'%'+x+'%'));w.push(`EXISTS (SELECT 1 FROM unnest($${a.length}::text[]) AS t(pattern) WHERE equipment ILIKE t.pattern)`);}}if(q.query.date_from)add(q.query.date_from,'authority_start_date >= ?::date');if(q.query.date_to)add(q.query.date_to,'authority_start_date <= ?::date');if(q.query.age_days==='last-5-months')w.push("authority_start_date >= (CURRENT_DATE - INTERVAL '5 months')::date AND authority_start_date <= CURRENT_DATE");else if(q.query.age_days&&/^\d+-\d+$/.test(q.query.age_days)){const [min,max]=q.query.age_days.split('-').map(Number);a.push(max);w.push(`authority_start_date >= CURRENT_DATE - (${a.length} * INTERVAL '1 day')`);a.push(min);w.push(`authority_start_date <= CURRENT_DATE - (${a.length} * INTERVAL '1 day')`);}const r=await pool.query(`SELECT mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,(CURRENT_DATE-authority_start_date) AS mc_age_days FROM carriers WHERE ${w.join(' AND ')} ORDER BY authority_start_date DESC LIMIT 500`,a);await log(q,'carrier_search',{query:q.query,result_count:r.rowCount});s.json({carriers:r.rows,total:r.rowCount});}));
app.post('/api/admin/import-csv',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const csv=String(q.body.csv||'');if(!csv||csv.length>15*1024*1024)return s.status(400).json({error:'CSV required, maximum 15 MB.'});const rows=parse(csv,{columns:true,skip_empty_lines:true,relax_column_count:true}),c={mc:process.env.FMCSA_MC_COLUMN||'mc_number',dot:process.env.FMCSA_DOT_COLUMN||'dot_number',name:process.env.FMCSA_NAME_COLUMN||'legal_name',status:process.env.FMCSA_STATUS_COLUMN||'operating_status',state:process.env.FMCSA_STATE_COLUMN||'phy_state',city:process.env.FMCSA_CITY_COLUMN||'phy_city',phone:process.env.FMCSA_PHONE_COLUMN||'telephone',email:process.env.FMCSA_EMAIL_COLUMN||'email_address',equipment:process.env.FMCSA_EQUIPMENT_COLUMN||'equipment',authorityDate:process.env.FMCSA_AUTHORITY_DATE_COLUMN||'authority_start_date',officer1:process.env.FMCSA_OFFICER1_COLUMN||'company_officer_1',officer2:process.env.FMCSA_OFFICER2_COLUMN||'company_officer_2',drivers:process.env.FMCSA_DRIVERS_COLUMN||'total_drivers',trucks:process.env.FMCSA_TRUCKS_COLUMN||'truck_units',freight:process.env.FMCSA_FREIGHT_COLUMN||'crgo_genfreight'};let count=0;for(const x of rows){const mc=String(x[c.mc]||'').trim();if(!mc)continue;const freight=String(x[c.freight]||'').trim().toUpperCase();await pool.query(`INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,source_updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10,'')::date,$11,$12,NULLIF($13,'')::int,NULLIF($14,'')::int,$15,NOW()) ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=EXCLUDED.phone,email=EXCLUDED.email,equipment=EXCLUDED.equipment,authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()`,[mc,x[c.dot]||null,x[c.name]||null,x[c.status]||null,x[c.state]||null,x[c.city]||null,x[c.phone]||null,x[c.email]||null,x[c.equipment]||null,String(x[c.authorityDate]||'').replace(/^(\\d{4})(\\d{2})(\\d{2})$/,'$1-$2-$3'),x[c.officer1]||null,x[c.officer2]||null,x[c.drivers]||null,x[c.trucks]||null,['X','Y','YES','TRUE','1'].includes(freight)]);count++;}await log(q,'csv_import',{count});s.json({imported:count,note:'Authority grant date must come from FMCSA authority history; ADD_DATE is not the MC authority date.'});})));
const FMCSA={census:'az4n-8mr2',authority:'inys-ebih',history:'yu5v-wbh6'};
let activeFmcsaAbortController=null;
function fmcsaStoppedError(){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';return e;}
const fmcsaResponseControls=new WeakMap();
async function fmcsaFetch(url){
 const requestController=new AbortController(),timeout=setTimeout(()=>requestController.abort(),60000),active=activeFmcsaAbortController;
 const stopListener=()=>requestController.abort();
 if(active){if(active.signal.aborted){clearTimeout(timeout);throw fmcsaStoppedError();}active.signal.addEventListener('abort',stopListener,{once:true});}
 try{const response=await fetch(url,{headers:{'Accept':'application/json','User-Agent':'BluePeakCarrierFinder/1.0'},signal:requestController.signal});fmcsaResponseControls.set(response,{requestController,timeout,active,stopListener});return response;}
 catch(e){clearTimeout(timeout);if(active)active.signal.removeEventListener('abort',stopListener);if(active?.signal.aborted)throw fmcsaStoppedError();if(requestController.signal.aborted)throw Error('FMCSA request timed out after 60 seconds.');throw e;}
}
async function fmcsaReadBody(response,asJson){
 const control=fmcsaResponseControls.get(response);
 try{return asJson?await response.json():await response.text();}
 catch(e){if(control?.active?.signal.aborted)throw fmcsaStoppedError();if(control?.requestController.signal.aborted)throw Error('FMCSA response timed out after 60 seconds.');throw e;}
 finally{if(control){clearTimeout(control.timeout);if(control.active)control.active.signal.removeEventListener('abort',control.stopListener);fmcsaResponseControls.delete(response);}}
}
async function assertFmcsaNotStopping(){
 if(activeFmcsaAbortController?.signal.aborted)throw fmcsaStoppedError();
 const r=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(r.rows[0]?.status==='stopping'){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';throw e;}
}
function normalizeDotNumber(value){const digits=String(value??'').replace(/\D/g,'');return digits||null;}
function normalizeMcDocket(value){const m=String(value??'').trim().toUpperCase().match(/MC[\s-]*0*(\d+)/);return m?'MC'+m[1]:null;}
function normalizeAuthorityDate(value){const v=String(value??'').trim();if(/^\d{8}$/.test(v))return v.slice(0,4)+'-'+v.slice(4,6)+'-'+v.slice(6,8);if(/^\d{4}-\d{2}-\d{2}/.test(v))return v.slice(0,10);const d=new Date(v);return Number.isNaN(d.getTime())?null:d.toISOString().slice(0,10);}
async function diagnoseAuthorityCensusJoin(authByDot){
 const sampleDots=Array.from(authByDot.keys()).slice(0,100);
 if(!sampleDots.length)return {sampled:0,matches:0};
 const u=new URL('https://data.transportation.gov/resource/'+FMCSA.census+'.json');
 u.searchParams.set('$select','dot_number');
 u.searchParams.set('$where','dot_number IN ('+sampleDots.join(',')+')');
 u.searchParams.set('$limit','100');
 const r=await fmcsaFetch(u);
 if(!r.ok)throw Error('FMCSA DOT join preflight returned HTTP '+r.status);
 const rows=await fmcsaReadBody(r,true);
 if(!Array.isArray(rows))throw Error('FMCSA DOT join preflight returned an unexpected response.');
 const found=new Set(rows.map(x=>normalizeDotNumber(x.dot_number)).filter(Boolean));
 return {sampled:sampleDots.length,matches:sampleDots.filter(dot=>found.has(dot)).length};
}
async function socrataEach(dataset,where,select,order,group,onRows,onProgress){
 let offset=0,limit=1000;
 for(;;){
  await assertFmcsaNotStopping();
  const u=new URL('https://data.transportation.gov/resource/'+dataset+'.json');
  u.searchParams.set('$limit',String(limit));u.searchParams.set('$offset',String(offset));
  if(where)u.searchParams.set('$where',where);
  if(select)u.searchParams.set('$select',select);
  if(order)u.searchParams.set('$order',order);
  if(group)u.searchParams.set('$group',group);
  let r,lastError;
  for(let attempt=0;attempt<4;attempt++){
   try{
    r=await fmcsaFetch(u);
    if(r.ok)break;
    const detail=await fmcsaReadBody(r,false).catch(()=> '');
    lastError=Error('FMCSA dataset '+dataset+' returned HTTP '+r.status+(detail?' — '+detail.slice(0,350):''));
    if(![429,500,502,503,504].includes(r.status))throw lastError;
   }catch(e){if(e.code==='FMCSA_SCAN_STOPPED')throw e;lastError=e;if(attempt===3)throw lastError;}
   if(attempt<3)await new Promise(resolve=>setTimeout(resolve,1000*Math.pow(2,attempt)));
  }
  if(!r||!r.ok)throw lastError||Error('FMCSA request failed for '+dataset);
  const rows=await fmcsaReadBody(r,true);
  if(!Array.isArray(rows))throw Error('Unexpected FMCSA response for '+dataset);
  await assertFmcsaNotStopping();
  if(rows.length)await onRows(rows);
  offset+=rows.length;
  if(onProgress)await onProgress(offset,rows.length);
  if(rows.length<limit)break;
 }
}
async function runFmcsaSync(){
 const lockClient=await pool.connect();
 const lock=await lockClient.query("SELECT pg_try_advisory_lock(74025126) AS locked");
 if(!lock.rows[0].locked){lockClient.release();return {skipped:true,reason:'A sync is already running.'};}
 const started=new Date();const scanController=new AbortController();activeFmcsaAbortController=scanController;let imported=0,censusRows=0,authorityRows=0,historyRows=0,matchedCensusRows=0,invalidMcDockets=0,historyDateRows=0,dotSampleCount=0,dotSampleMatches=0;
 try{
  // Build only the compact join indexes first, one 1,000-row JSON page at a time.
  const authByDot=new Map();
  await updateFmcsaSyncJob('running','Step 1/3: Downloading active MC property authority...',null,null);
  console.log('FMCSA progress: starting active MC property authority dataset.');
  await socrataEach(FMCSA.authority,"upper(op_auth_type) like '%MOTOR CARRIER OF PROPERTY%' AND upper(op_auth_status) = 'ACTIVE'",
   "docket_number,usdot_number,op_auth_type,op_auth_status","docket_number",null,async rows=>{
    authorityRows+=rows.length;
    for(const a of rows){
     const dot=normalizeDotNumber(a.usdot_number),docket=String(a.docket_number||'').trim().toUpperCase(),mc=normalizeMcDocket(docket);
     if(!dot)continue;
     if(!mc){invalidMcDockets++;continue;}
     const arr=authByDot.get(dot)||[];arr.push({docket,mc,status:a.op_auth_status||'UNKNOWN'});authByDot.set(dot,arr);
    }
   },async(total,page)=>{const stage='Step 1/3: MC authority rows received: '+total+'; matched DOTs: '+authByDot.size;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  if(!authorityRows||!authByDot.size)throw Error('FMCSA motor-carrier authority baseline empty. Existing records were left untouched.');
  const joinCheck=await diagnoseAuthorityCensusJoin(authByDot);
  dotSampleCount=joinCheck.sampled;dotSampleMatches=joinCheck.matches;
  const joinStage='Step 1/3: Authority rows '+authorityRows+'; DOT keys '+authByDot.size+'; Census sample matches '+dotSampleMatches+'/'+dotSampleCount;
  console.log('FMCSA join preflight:',joinStage);
  await updateFmcsaSyncJob('running',joinStage,null,null);
  if(!dotSampleMatches)throw Error('FMCSA DOT join preflight found 0 Census matches for '+dotSampleCount+' sampled active-authority DOT numbers. No carrier records were changed. Check FMCSA source field values before running the full Census scan.');
  const startByDocket=new Map();
  await updateFmcsaSyncJob('running','Step 2/3: Downloading authority history...',null,null);
  console.log('FMCSA progress: starting authority history dataset.');
  await socrataEach(FMCSA.history,"upper(reason) = 'GRANTED' AND upper(op_auth_type) like '%MOTOR CARRIER OF PROPERTY%'",
   "docket_number,min(status_change_date) as authority_start_date","docket_number","docket_number",async rows=>{
    historyRows+=rows.length;
    for(const h of rows){
     const d=normalizeMcDocket(h.docket_number),iso=normalizeAuthorityDate(h.authority_start_date);
     if(!d||!iso)continue;historyDateRows++;
     if(!startByDocket.has(d)||iso<startByDocket.get(d))startByDocket.set(d,iso);
    }
   },async(total,page)=>{const stage='Step 2/3: Authority history rows received: '+total+'; dates matched: '+startByDocket.size;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  const seenMcNumbers=new Set(),batch=[];
  const flush=async()=>{
   if(!batch.length)return;
   const vals=[],groups=[];let p=1;
   for(const x of batch){
    groups.push('('+Array.from({length:15},()=>String.fromCharCode(36)+p++).join(',')+',NOW())');
    vals.push(...x);
   }
   await pool.query("INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,source_updated_at) VALUES "+groups.join(',')+" ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=EXCLUDED.phone,email=EXCLUDED.email,equipment=EXCLUDED.equipment,authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()",vals);
   imported+=batch.length;batch.length=0;
  };
  // Census is streamed page-by-page and immediately joined/upserted; no full census array is retained.
  await updateFmcsaSyncJob('running','Step 3/3: Downloading active general-freight carriers with 1–2 trucks...',null,null);
  console.log('FMCSA progress: starting active general-freight census dataset.');
  await socrataEach(FMCSA.census,"status_code = 'A' AND crgo_genfreight = 'X' AND truck_units IN ('1','2')",
   "dot_number,legal_name,phy_city,phy_state,phone,email_address,company_officer_1,company_officer_2,total_drivers,truck_units,crgo_genfreight","dot_number",null,async rows=>{
    censusRows+=rows.length;
    for(const x of rows){
     const dot=normalizeDotNumber(x.dot_number);if(!dot)continue;
     const matches=authByDot.get(dot)||[];if(matches.length)matchedCensusRows++;
     for(const a of matches){
      const mc=a.mc;
      if(!mc||seenMcNumbers.has(mc))continue;
      const trucks=Number(String(x.truck_units||'').trim());if(![1,2].includes(trucks))continue;
      seenMcNumbers.add(mc);
      batch.push([mc,dot,x.legal_name||null,a.status||null,x.phy_state||null,x.phy_city||null,x.phone||null,x.email_address||null,null,startByDocket.get(a.docket)||null,x.company_officer_1||null,x.company_officer_2||null,x.total_drivers?Number(x.total_drivers):null,trucks,true]);
      if(batch.length>=500)await flush();
     }
    }
    await flush();
   },async(total,page)=>{const stage='Step 3/3: Census rows checked: '+total+'; DOT matches: '+matchedCensusRows+'; carriers imported: '+imported;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  if(!censusRows)throw Error('FMCSA census baseline empty. Existing records were left untouched.');
  if(imported===0)throw Error('No eligible carriers were joined. Existing records were left untouched. Census rows='+censusRows+', authority rows='+authorityRows+', authority DOT keys='+authByDot.size+', census DOT matches='+matchedCensusRows+', invalid MC docket rows='+invalidMcDockets+', history rows='+historyRows+', history dates parsed='+historyDateRows+', DOT preflight matches='+dotSampleMatches+'/'+dotSampleCount+'.');
  await assertFmcsaNotStopping();
  await updateFmcsaSyncJob('running','Finalizing carrier records and safely updating inactive entries...',null,null);
  await assertFmcsaNotStopping();
  console.log('FMCSA progress: finalizing imported records:',imported);
  await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1",[started]);
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_sync',$2)",[process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com',JSON.stringify({imported,census_rows:censusRows,authority_rows:authorityRows,history_rows:historyRows,started_at:started.toISOString()})]);
  return {ok:true,imported,censusRows,authorityRows,historyRows,matchedCensusRows,invalidMcDockets,historyDateRows,dotSampleCount,dotSampleMatches};
 }finally{if(activeFmcsaAbortController===scanController)activeFmcsaAbortController=null;try{await lockClient.query("SELECT pg_advisory_unlock(74025126)");}finally{lockClient.release();}}
}
async function scheduledScan(){
 try{
  if(process.env.FMCSA_SYNC_ENABLED==='false'){console.log('FMCSA sync disabled by explicit configuration.');return;}
  const result=await runFmcsaSync();console.log('FMCSA sync result:',result);
 }catch(e){console.error('FMCSA sync error:',e.message);}
}
async function updateFmcsaSyncJob(status,stage,result,error){
 await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,$1,$2,CASE WHEN $1='running' THEN NOW() ELSE NULL END,CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE NULL END,$3,$4) ON CONFLICT(id) DO UPDATE SET status=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN 'stopping' ELSE EXCLUDED.status END,stage=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN fmcsa_sync_jobs.stage ELSE EXCLUDED.stage END,finished_at=EXCLUDED.finished_at,result=EXCLUDED.result,error=EXCLUDED.error",
 [status,stage||null,result?JSON.stringify(result):null,error||null]);
}
app.post('/api/admin/fmcsa-sync/stop',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const r=await pool.query("UPDATE fmcsa_sync_jobs SET status='stopping',stage='Stop requested. Cancelling the current FMCSA request...',error=NULL WHERE id=1 AND status='running' RETURNING id");
 if(r.rowCount&&activeFmcsaAbortController&&!activeFmcsaAbortController.signal.aborted)activeFmcsaAbortController.abort();
 if(!r.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'idle',stage:'No running scan.'});}
 s.json({status:'stopping',stage:'Stop requested. The scan will stop after the current request.'});
})));
app.get('/api/admin/fmcsa-sync/status',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const r=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json(r.rows[0]||{status:'idle',stage:'No scan has been started.'});
})));
app.post('/api/admin/fmcsa-sync',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting FMCSA scan...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting FMCSA scan...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') OR fmcsa_sync_jobs.started_at < NOW()-INTERVAL '30 minutes' RETURNING id");
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'running',stage:'Scan already running.'});}
 s.status(202).json({status:'running',stage:'FMCSA scan started in the background.'});
 setImmediate(async()=>{
  try{
   // runFmcsaSync writes its own detailed stage updates; do not overwrite them here.
   const result=await runFmcsaSync(requestedState||null);
   if(result.skipped){await updateFmcsaSyncJob('failed','Scan could not acquire the database lock.',null,result.reason);return;}
   await updateFmcsaSyncJob('completed','FMCSA scan completed.',result,null);
  }catch(e){
   if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','FMCSA scan stopped by administrator. Existing carrier records were not deactivated.',null,null).catch(dbError=>console.error('Could not save stopped FMCSA job:',dbError));return;}
   console.error('Background FMCSA sync failed:',e);
   await updateFmcsaSyncJob('failed','FMCSA scan failed.',null,e.message).catch(dbError=>console.error('Could not save FMCSA job failure:',dbError));
  }
 });
})));
cron.schedule(process.env.FMCSA_CRON||'0 5 * * *',scheduledScan,{timezone:process.env.FMCSA_TIMEZONE||'America/New_York'});
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log('Blue Peak Carrier Finder listening on '+port))).catch(e=>{console.error(e);process.exit(1)});
+a.length;const leadMode=q.query.lead_status||'new';if(leadMode==='new')w.push('ls.id IS NULL');else if(leadMode==='called')w.push("ls.status='called'");if(q.query.new_today==='1')w.push('c.created_at >= CURRENT_DATE');const add=(v,sql)=>{a.push(v);w.push(sql.replace('?',`$${a.length}`));};if(q.query.q){a.push('%'+q.query.q+'%');const n=a.length;w.push(`(legal_name ILIKE $${n} OR mc_number ILIKE $${n} OR dot_number ILIKE $${n} OR phone ILIKE $${n})`);}if(q.query.state)add(q.query.state.toUpperCase(),'UPPER(state)=?');if(q.query.equipment){const types=String(q.query.equipment).split(',').map(x=>x.trim()).filter(Boolean);if(types.length){a.push(types.map(x=>'%'+x+'%'));w.push(`EXISTS (SELECT 1 FROM unnest($${a.length}::text[]) AS t(pattern) WHERE equipment ILIKE t.pattern)`);}}if(q.query.date_from)add(q.query.date_from,'authority_start_date >= ?::date');if(q.query.date_to)add(q.query.date_to,'authority_start_date <= ?::date');if(q.query.age_days==='last-5-months')w.push("authority_start_date >= (CURRENT_DATE - INTERVAL '5 months')::date AND authority_start_date <= CURRENT_DATE");else if(q.query.age_days&&/^\d+-\d+$/.test(q.query.age_days)){const [min,max]=q.query.age_days.split('-').map(Number);a.push(max);w.push(`authority_start_date >= CURRENT_DATE - (${a.length} * INTERVAL '1 day')`);a.push(min);w.push(`authority_start_date <= CURRENT_DATE - (${a.length} * INTERVAL '1 day')`);}const r=await pool.query(`SELECT c.id,c.mc_number,c.dot_number,c.legal_name,c.operating_status,c.state,c.city,c.phone,c.email,c.equipment,c.authority_start_date,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,CASE WHEN ls.id IS NULL THEN 'new' ELSE ls.status END AS lead_status FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id=${userParam} WHERE ${w.join(' AND ')} ORDER BY c.authority_start_date DESC NULLS LAST LIMIT 500`,a);await log(q,'carrier_search',{query:q.query,result_count:r.rowCount});s.json({carriers:r.rows,total:r.rowCount});}));
app.post('/api/carriers/:id/mark-called',(q,s)=>auth(q,s,async()=>{const id=Number(q.params.id);if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid carrier.'});const exists=await pool.query('SELECT id FROM carriers WHERE id=$1',[id]);if(!exists.rowCount)return s.status(404).json({error:'Carrier not found.'});await pool.query("INSERT INTO carrier_lead_status(carrier_id,user_id,status,called_at,updated_at) VALUES($1,$2,'called',NOW(),NOW()) ON CONFLICT(carrier_id,user_id) DO UPDATE SET status='called',called_at=NOW(),updated_at=NOW()",[id,q.session.user.id]);await log(q,'carrier_marked_called',{carrier_id:id});s.json({ok:true,status:'called'});}));
app.post('/api/admin/import-csv',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const csv=String(q.body.csv||'');if(!csv||csv.length>15*1024*1024)return s.status(400).json({error:'CSV required, maximum 15 MB.'});const rows=parse(csv,{columns:true,skip_empty_lines:true,relax_column_count:true}),c={mc:process.env.FMCSA_MC_COLUMN||'mc_number',dot:process.env.FMCSA_DOT_COLUMN||'dot_number',name:process.env.FMCSA_NAME_COLUMN||'legal_name',status:process.env.FMCSA_STATUS_COLUMN||'operating_status',state:process.env.FMCSA_STATE_COLUMN||'phy_state',city:process.env.FMCSA_CITY_COLUMN||'phy_city',phone:process.env.FMCSA_PHONE_COLUMN||'telephone',email:process.env.FMCSA_EMAIL_COLUMN||'email_address',equipment:process.env.FMCSA_EQUIPMENT_COLUMN||'equipment',authorityDate:process.env.FMCSA_AUTHORITY_DATE_COLUMN||'authority_start_date',officer1:process.env.FMCSA_OFFICER1_COLUMN||'company_officer_1',officer2:process.env.FMCSA_OFFICER2_COLUMN||'company_officer_2',drivers:process.env.FMCSA_DRIVERS_COLUMN||'total_drivers',trucks:process.env.FMCSA_TRUCKS_COLUMN||'truck_units',freight:process.env.FMCSA_FREIGHT_COLUMN||'crgo_genfreight'};let count=0;for(const x of rows){const mc=String(x[c.mc]||'').trim();if(!mc)continue;const freight=String(x[c.freight]||'').trim().toUpperCase();await pool.query(`INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,source_updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10,'')::date,$11,$12,NULLIF($13,'')::int,NULLIF($14,'')::int,$15,NOW()) ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=EXCLUDED.phone,email=EXCLUDED.email,equipment=EXCLUDED.equipment,authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()`,[mc,x[c.dot]||null,x[c.name]||null,x[c.status]||null,x[c.state]||null,x[c.city]||null,x[c.phone]||null,x[c.email]||null,x[c.equipment]||null,String(x[c.authorityDate]||'').replace(/^(\\d{4})(\\d{2})(\\d{2})$/,'$1-$2-$3'),x[c.officer1]||null,x[c.officer2]||null,x[c.drivers]||null,x[c.trucks]||null,['X','Y','YES','TRUE','1'].includes(freight)]);count++;}await log(q,'csv_import',{count});s.json({imported:count,note:'Authority grant date must come from FMCSA authority history; ADD_DATE is not the MC authority date.'});})));
const FMCSA={census:'az4n-8mr2',authority:'inys-ebih',history:'yu5v-wbh6'};
let activeFmcsaAbortController=null;
function fmcsaStoppedError(){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';return e;}
const fmcsaResponseControls=new WeakMap();
async function fmcsaFetch(url){
 const requestController=new AbortController(),timeout=setTimeout(()=>requestController.abort(),60000),active=activeFmcsaAbortController;
 const stopListener=()=>requestController.abort();
 if(active){if(active.signal.aborted){clearTimeout(timeout);throw fmcsaStoppedError();}active.signal.addEventListener('abort',stopListener,{once:true});}
 try{const response=await fetch(url,{headers:{'Accept':'application/json','User-Agent':'BluePeakCarrierFinder/1.0'},signal:requestController.signal});fmcsaResponseControls.set(response,{requestController,timeout,active,stopListener});return response;}
 catch(e){clearTimeout(timeout);if(active)active.signal.removeEventListener('abort',stopListener);if(active?.signal.aborted)throw fmcsaStoppedError();if(requestController.signal.aborted)throw Error('FMCSA request timed out after 60 seconds.');throw e;}
}
async function fmcsaReadBody(response,asJson){
 const control=fmcsaResponseControls.get(response);
 try{return asJson?await response.json():await response.text();}
 catch(e){if(control?.active?.signal.aborted)throw fmcsaStoppedError();if(control?.requestController.signal.aborted)throw Error('FMCSA response timed out after 60 seconds.');throw e;}
 finally{if(control){clearTimeout(control.timeout);if(control.active)control.active.signal.removeEventListener('abort',control.stopListener);fmcsaResponseControls.delete(response);}}
}
async function assertFmcsaNotStopping(){
 if(activeFmcsaAbortController?.signal.aborted)throw fmcsaStoppedError();
 const r=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(r.rows[0]?.status==='stopping'){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';throw e;}
}
function normalizeDotNumber(value){const digits=String(value??'').replace(/\D/g,'');return digits||null;}
function normalizeMcDocket(value){const m=String(value??'').trim().toUpperCase().match(/MC[\s-]*0*(\d+)/);return m?'MC'+m[1]:null;}
function normalizeAuthorityDate(value){const v=String(value??'').trim();if(/^\d{8}$/.test(v))return v.slice(0,4)+'-'+v.slice(4,6)+'-'+v.slice(6,8);if(/^\d{4}-\d{2}-\d{2}/.test(v))return v.slice(0,10);const d=new Date(v);return Number.isNaN(d.getTime())?null:d.toISOString().slice(0,10);}
async function diagnoseAuthorityCensusJoin(authByDot){
 const sampleDots=Array.from(authByDot.keys()).slice(0,100);
 if(!sampleDots.length)return {sampled:0,matches:0};
 const u=new URL('https://data.transportation.gov/resource/'+FMCSA.census+'.json');
 u.searchParams.set('$select','dot_number');
 u.searchParams.set('$where','dot_number IN ('+sampleDots.join(',')+')');
 u.searchParams.set('$limit','100');
 const r=await fmcsaFetch(u);
 if(!r.ok)throw Error('FMCSA DOT join preflight returned HTTP '+r.status);
 const rows=await fmcsaReadBody(r,true);
 if(!Array.isArray(rows))throw Error('FMCSA DOT join preflight returned an unexpected response.');
 const found=new Set(rows.map(x=>normalizeDotNumber(x.dot_number)).filter(Boolean));
 return {sampled:sampleDots.length,matches:sampleDots.filter(dot=>found.has(dot)).length};
}
async function socrataEach(dataset,where,select,order,group,onRows,onProgress){
 let offset=0,limit=1000;
 for(;;){
  await assertFmcsaNotStopping();
  const u=new URL('https://data.transportation.gov/resource/'+dataset+'.json');
  u.searchParams.set('$limit',String(limit));u.searchParams.set('$offset',String(offset));
  if(where)u.searchParams.set('$where',where);
  if(select)u.searchParams.set('$select',select);
  if(order)u.searchParams.set('$order',order);
  if(group)u.searchParams.set('$group',group);
  let r,lastError;
  for(let attempt=0;attempt<4;attempt++){
   try{
    r=await fmcsaFetch(u);
    if(r.ok)break;
    const detail=await fmcsaReadBody(r,false).catch(()=> '');
    lastError=Error('FMCSA dataset '+dataset+' returned HTTP '+r.status+(detail?' — '+detail.slice(0,350):''));
    if(![429,500,502,503,504].includes(r.status))throw lastError;
   }catch(e){if(e.code==='FMCSA_SCAN_STOPPED')throw e;lastError=e;if(attempt===3)throw lastError;}
   if(attempt<3)await new Promise(resolve=>setTimeout(resolve,1000*Math.pow(2,attempt)));
  }
  if(!r||!r.ok)throw lastError||Error('FMCSA request failed for '+dataset);
  const rows=await fmcsaReadBody(r,true);
  if(!Array.isArray(rows))throw Error('Unexpected FMCSA response for '+dataset);
  await assertFmcsaNotStopping();
  if(rows.length)await onRows(rows);
  offset+=rows.length;
  if(onProgress)await onProgress(offset,rows.length);
  if(rows.length<limit)break;
 }
}
async function runFmcsaSync(stateCode=null){
 const selectedState=stateCode&&/^[A-Z]{2}$/.test(stateCode)?stateCode:null;
 const lockClient=await pool.connect();
 const lock=await lockClient.query("SELECT pg_try_advisory_lock(74025126) AS locked");
 if(!lock.rows[0].locked){lockClient.release();return {skipped:true,reason:'A sync is already running.'};}
 const started=new Date();const scanController=new AbortController();activeFmcsaAbortController=scanController;let imported=0,censusRows=0,authorityRows=0,historyRows=0,matchedCensusRows=0,invalidMcDockets=0,historyDateRows=0,dotSampleCount=0,dotSampleMatches=0;
 try{
  // Build only the compact join indexes first, one 1,000-row JSON page at a time.
  const authByDot=new Map();
  await updateFmcsaSyncJob('running','Step 1/3: Downloading active MC property authority...',null,null);
  console.log('FMCSA progress: starting active MC property authority dataset.');
  await socrataEach(FMCSA.authority,"upper(op_auth_type) like '%MOTOR CARRIER OF PROPERTY%' AND upper(op_auth_status) = 'ACTIVE'",
   "docket_number,usdot_number,op_auth_type,op_auth_status","docket_number",null,async rows=>{
    authorityRows+=rows.length;
    for(const a of rows){
     const dot=normalizeDotNumber(a.usdot_number),docket=String(a.docket_number||'').trim().toUpperCase(),mc=normalizeMcDocket(docket);
     if(!dot)continue;
     if(!mc){invalidMcDockets++;continue;}
     const arr=authByDot.get(dot)||[];arr.push({docket,mc,status:a.op_auth_status||'UNKNOWN'});authByDot.set(dot,arr);
    }
   },async(total,page)=>{const stage='Step 1/3: MC authority rows received: '+total+'; matched DOTs: '+authByDot.size;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  if(!authorityRows||!authByDot.size)throw Error('FMCSA motor-carrier authority baseline empty. Existing records were left untouched.');
  const joinCheck=await diagnoseAuthorityCensusJoin(authByDot);
  dotSampleCount=joinCheck.sampled;dotSampleMatches=joinCheck.matches;
  const joinStage='Step 1/3: Authority rows '+authorityRows+'; DOT keys '+authByDot.size+'; Census sample matches '+dotSampleMatches+'/'+dotSampleCount;
  console.log('FMCSA join preflight:',joinStage);
  await updateFmcsaSyncJob('running',joinStage,null,null);
  if(!dotSampleMatches)throw Error('FMCSA DOT join preflight found 0 Census matches for '+dotSampleCount+' sampled active-authority DOT numbers. No carrier records were changed. Check FMCSA source field values before running the full Census scan.');
  const startByDocket=new Map();
  await updateFmcsaSyncJob('running','Step 2/3: Downloading authority history...',null,null);
  console.log('FMCSA progress: starting authority history dataset.');
  await socrataEach(FMCSA.history,"upper(reason) = 'GRANTED' AND upper(op_auth_type) like '%MOTOR CARRIER OF PROPERTY%'",
   "docket_number,min(status_change_date) as authority_start_date","docket_number","docket_number",async rows=>{
    historyRows+=rows.length;
    for(const h of rows){
     const d=normalizeMcDocket(h.docket_number),iso=normalizeAuthorityDate(h.authority_start_date);
     if(!d||!iso)continue;historyDateRows++;
     if(!startByDocket.has(d)||iso<startByDocket.get(d))startByDocket.set(d,iso);
    }
   },async(total,page)=>{const stage='Step 2/3: Authority history rows received: '+total+'; dates matched: '+startByDocket.size;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  const seenMcNumbers=new Set(),batch=[];
  const flush=async()=>{
   if(!batch.length)return;
   const vals=[],groups=[];let p=1;
   for(const x of batch){
    groups.push('('+Array.from({length:15},()=>String.fromCharCode(36)+p++).join(',')+',NOW())');
    vals.push(...x);
   }
   await pool.query("INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,source_updated_at) VALUES "+groups.join(',')+" ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=EXCLUDED.phone,email=EXCLUDED.email,equipment=EXCLUDED.equipment,authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()",vals);
   imported+=batch.length;batch.length=0;
  };
  // Census is streamed page-by-page and immediately joined/upserted; no full census array is retained.
  await updateFmcsaSyncJob('running','Step 3/3: Downloading active general-freight carriers with 1–2 trucks...',null,null);
  console.log('FMCSA progress: starting active general-freight census dataset.');
  const censusWhere="status_code = 'A' AND crgo_genfreight = 'X' AND truck_units IN ('1','2')"+(selectedState?" AND upper(phy_state) = '"+selectedState+"'":'');
  await socrataEach(FMCSA.census,censusWhere,
   "dot_number,legal_name,phy_city,phy_state,phone,email_address,company_officer_1,company_officer_2,total_drivers,truck_units,crgo_genfreight","dot_number",null,async rows=>{
    censusRows+=rows.length;
    for(const x of rows){
     const dot=normalizeDotNumber(x.dot_number);if(!dot)continue;
     const matches=authByDot.get(dot)||[];if(matches.length)matchedCensusRows++;
     for(const a of matches){
      const mc=a.mc;
      if(!mc||seenMcNumbers.has(mc))continue;
      const trucks=Number(String(x.truck_units||'').trim());if(![1,2].includes(trucks))continue;
      seenMcNumbers.add(mc);
      batch.push([mc,dot,x.legal_name||null,a.status||null,x.phy_state||null,x.phy_city||null,x.phone||null,x.email_address||null,null,startByDocket.get(a.docket)||null,x.company_officer_1||null,x.company_officer_2||null,x.total_drivers?Number(x.total_drivers):null,trucks,true]);
      if(batch.length>=500)await flush();
     }
    }
    await flush();
   },async(total,page)=>{const stage='Step 3/3: Census rows checked: '+total+'; DOT matches: '+matchedCensusRows+'; carriers imported: '+imported;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  if(!censusRows)throw Error('FMCSA census baseline empty. Existing records were left untouched.');
  if(imported===0)throw Error('No eligible carriers were joined. Existing records were left untouched. Census rows='+censusRows+', authority rows='+authorityRows+', authority DOT keys='+authByDot.size+', census DOT matches='+matchedCensusRows+', invalid MC docket rows='+invalidMcDockets+', history rows='+historyRows+', history dates parsed='+historyDateRows+', DOT preflight matches='+dotSampleMatches+'/'+dotSampleCount+'.');
  await assertFmcsaNotStopping();
  await updateFmcsaSyncJob('running','Finalizing carrier records and safely updating inactive entries...',null,null);
  await assertFmcsaNotStopping();
  console.log('FMCSA progress: finalizing imported records:',imported);
  if(selectedState)await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1 AND UPPER(state)=$2",[started,selectedState]);else await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1",[started]);
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_sync',$2)",[process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com',JSON.stringify({imported,census_rows:censusRows,authority_rows:authorityRows,history_rows:historyRows,started_at:started.toISOString()})]);
  return {ok:true,state:selectedState||'ALL',imported,censusRows,authorityRows,historyRows,matchedCensusRows,invalidMcDockets,historyDateRows,dotSampleCount,dotSampleMatches};
 }finally{if(activeFmcsaAbortController===scanController)activeFmcsaAbortController=null;try{await lockClient.query("SELECT pg_advisory_unlock(74025126)");}finally{lockClient.release();}}
}
async function scheduledScan(){
 try{
  if(process.env.FMCSA_SYNC_ENABLED==='false'){console.log('FMCSA sync disabled by explicit configuration.');return;}
  const result=await runFmcsaSync();console.log('FMCSA sync result:',result);
 }catch(e){console.error('FMCSA sync error:',e.message);}
}
async function updateFmcsaSyncJob(status,stage,result,error){
 await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,$1,$2,CASE WHEN $1='running' THEN NOW() ELSE NULL END,CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE NULL END,$3,$4) ON CONFLICT(id) DO UPDATE SET status=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN 'stopping' ELSE EXCLUDED.status END,stage=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN fmcsa_sync_jobs.stage ELSE EXCLUDED.stage END,finished_at=EXCLUDED.finished_at,result=EXCLUDED.result,error=EXCLUDED.error",
 [status,stage||null,result?JSON.stringify(result):null,error||null]);
}
app.post('/api/admin/fmcsa-sync/stop',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const r=await pool.query("UPDATE fmcsa_sync_jobs SET status='stopping',stage='Stop requested. Cancelling the current FMCSA request...',error=NULL WHERE id=1 AND status='running' RETURNING id");
 if(r.rowCount&&activeFmcsaAbortController&&!activeFmcsaAbortController.signal.aborted)activeFmcsaAbortController.abort();
 if(!r.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'idle',stage:'No running scan.'});}
 s.json({status:'stopping',stage:'Stop requested. The scan will stop after the current request.'});
})));
app.get('/api/admin/fmcsa-sync/status',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const r=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json(r.rows[0]||{status:'idle',stage:'No scan has been started.'});
})));
app.post('/api/admin/fmcsa-sync',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const requestedState=String(q.body?.state||'').trim().toUpperCase();if(requestedState&&!/^[A-Z]{2}$/.test(requestedState))return s.status(400).json({error:'Choose a valid two-letter state code.'});
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting FMCSA scan...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting FMCSA scan...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') OR fmcsa_sync_jobs.started_at < NOW()-INTERVAL '30 minutes' RETURNING id");
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'running',stage:'Scan already running.'});}
 s.status(202).json({status:'running',stage:'FMCSA scan started in the background for '+(requestedState||'all states')+'.'});
 setImmediate(async()=>{
  try{
   // runFmcsaSync writes its own detailed stage updates; do not overwrite them here.
   const result=await runFmcsaSync(requestedState||null);
   if(result.skipped){await updateFmcsaSyncJob('failed','Scan could not acquire the database lock.',null,result.reason);return;}
   await updateFmcsaSyncJob('completed','FMCSA scan completed.',result,null);
  }catch(e){
   if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','FMCSA scan stopped by administrator. Existing carrier records were not deactivated.',null,null).catch(dbError=>console.error('Could not save stopped FMCSA job:',dbError));return;}
   console.error('Background FMCSA sync failed:',e);
   await updateFmcsaSyncJob('failed','FMCSA scan failed.',null,e.message).catch(dbError=>console.error('Could not save FMCSA job failure:',dbError));
  }
 });
})));
cron.schedule(process.env.FMCSA_CRON||'0 5 * * *',scheduledScan,{timezone:process.env.FMCSA_TIMEZONE||'America/New_York'});
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log('Blue Peak Carrier Finder listening on '+port))).catch(e=>{console.error(e);process.exit(1)});
+a.length;const leadMode=q.query.lead_status||'new';if(leadMode==='new')w.push('ls.id IS NULL');else if(leadMode==='called')w.push('ls.status=\'called\'');if(q.query.new_today==='1')w.push('created_at >= CURRENT_DATE');const add=(v,sql)=>{a.push(v);w.push(sql.replace('?',`$${a.length}`));};if(q.query.q){a.push('%'+q.query.q+'%');const n=a.length;w.push(`(legal_name ILIKE $${n} OR mc_number ILIKE $${n} OR dot_number ILIKE $${n} OR phone ILIKE $${n})`);}if(q.query.state)add(q.query.state.toUpperCase(),'UPPER(state)=?');if(q.query.equipment){const types=String(q.query.equipment).split(',').map(x=>x.trim()).filter(Boolean);if(types.length){a.push(types.map(x=>'%'+x+'%'));w.push(`EXISTS (SELECT 1 FROM unnest($${a.length}::text[]) AS t(pattern) WHERE equipment ILIKE t.pattern)`);}}if(q.query.date_from)add(q.query.date_from,'authority_start_date >= ?::date');if(q.query.date_to)add(q.query.date_to,'authority_start_date <= ?::date');if(q.query.age_days==='last-5-months')w.push("authority_start_date >= (CURRENT_DATE - INTERVAL '5 months')::date AND authority_start_date <= CURRENT_DATE");else if(q.query.age_days&&/^\d+-\d+$/.test(q.query.age_days)){const [min,max]=q.query.age_days.split('-').map(Number);a.push(max);w.push(`authority_start_date >= CURRENT_DATE - (${a.length} * INTERVAL '1 day')`);a.push(min);w.push(`authority_start_date <= CURRENT_DATE - (${a.length} * INTERVAL '1 day')`);}const r=await pool.query(`SELECT mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,(CURRENT_DATE-authority_start_date) AS mc_age_days FROM carriers WHERE ${w.join(' AND ')} ORDER BY authority_start_date DESC LIMIT 500`,a);await log(q,'carrier_search',{query:q.query,result_count:r.rowCount});s.json({carriers:r.rows,total:r.rowCount});}));
app.post('/api/admin/import-csv',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const csv=String(q.body.csv||'');if(!csv||csv.length>15*1024*1024)return s.status(400).json({error:'CSV required, maximum 15 MB.'});const rows=parse(csv,{columns:true,skip_empty_lines:true,relax_column_count:true}),c={mc:process.env.FMCSA_MC_COLUMN||'mc_number',dot:process.env.FMCSA_DOT_COLUMN||'dot_number',name:process.env.FMCSA_NAME_COLUMN||'legal_name',status:process.env.FMCSA_STATUS_COLUMN||'operating_status',state:process.env.FMCSA_STATE_COLUMN||'phy_state',city:process.env.FMCSA_CITY_COLUMN||'phy_city',phone:process.env.FMCSA_PHONE_COLUMN||'telephone',email:process.env.FMCSA_EMAIL_COLUMN||'email_address',equipment:process.env.FMCSA_EQUIPMENT_COLUMN||'equipment',authorityDate:process.env.FMCSA_AUTHORITY_DATE_COLUMN||'authority_start_date',officer1:process.env.FMCSA_OFFICER1_COLUMN||'company_officer_1',officer2:process.env.FMCSA_OFFICER2_COLUMN||'company_officer_2',drivers:process.env.FMCSA_DRIVERS_COLUMN||'total_drivers',trucks:process.env.FMCSA_TRUCKS_COLUMN||'truck_units',freight:process.env.FMCSA_FREIGHT_COLUMN||'crgo_genfreight'};let count=0;for(const x of rows){const mc=String(x[c.mc]||'').trim();if(!mc)continue;const freight=String(x[c.freight]||'').trim().toUpperCase();await pool.query(`INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,source_updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10,'')::date,$11,$12,NULLIF($13,'')::int,NULLIF($14,'')::int,$15,NOW()) ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=EXCLUDED.phone,email=EXCLUDED.email,equipment=EXCLUDED.equipment,authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()`,[mc,x[c.dot]||null,x[c.name]||null,x[c.status]||null,x[c.state]||null,x[c.city]||null,x[c.phone]||null,x[c.email]||null,x[c.equipment]||null,String(x[c.authorityDate]||'').replace(/^(\\d{4})(\\d{2})(\\d{2})$/,'$1-$2-$3'),x[c.officer1]||null,x[c.officer2]||null,x[c.drivers]||null,x[c.trucks]||null,['X','Y','YES','TRUE','1'].includes(freight)]);count++;}await log(q,'csv_import',{count});s.json({imported:count,note:'Authority grant date must come from FMCSA authority history; ADD_DATE is not the MC authority date.'});})));
const FMCSA={census:'az4n-8mr2',authority:'inys-ebih',history:'yu5v-wbh6'};
let activeFmcsaAbortController=null;
function fmcsaStoppedError(){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';return e;}
const fmcsaResponseControls=new WeakMap();
async function fmcsaFetch(url){
 const requestController=new AbortController(),timeout=setTimeout(()=>requestController.abort(),60000),active=activeFmcsaAbortController;
 const stopListener=()=>requestController.abort();
 if(active){if(active.signal.aborted){clearTimeout(timeout);throw fmcsaStoppedError();}active.signal.addEventListener('abort',stopListener,{once:true});}
 try{const response=await fetch(url,{headers:{'Accept':'application/json','User-Agent':'BluePeakCarrierFinder/1.0'},signal:requestController.signal});fmcsaResponseControls.set(response,{requestController,timeout,active,stopListener});return response;}
 catch(e){clearTimeout(timeout);if(active)active.signal.removeEventListener('abort',stopListener);if(active?.signal.aborted)throw fmcsaStoppedError();if(requestController.signal.aborted)throw Error('FMCSA request timed out after 60 seconds.');throw e;}
}
async function fmcsaReadBody(response,asJson){
 const control=fmcsaResponseControls.get(response);
 try{return asJson?await response.json():await response.text();}
 catch(e){if(control?.active?.signal.aborted)throw fmcsaStoppedError();if(control?.requestController.signal.aborted)throw Error('FMCSA response timed out after 60 seconds.');throw e;}
 finally{if(control){clearTimeout(control.timeout);if(control.active)control.active.signal.removeEventListener('abort',control.stopListener);fmcsaResponseControls.delete(response);}}
}
async function assertFmcsaNotStopping(){
 if(activeFmcsaAbortController?.signal.aborted)throw fmcsaStoppedError();
 const r=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(r.rows[0]?.status==='stopping'){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';throw e;}
}
function normalizeDotNumber(value){const digits=String(value??'').replace(/\D/g,'');return digits||null;}
function normalizeMcDocket(value){const m=String(value??'').trim().toUpperCase().match(/MC[\s-]*0*(\d+)/);return m?'MC'+m[1]:null;}
function normalizeAuthorityDate(value){const v=String(value??'').trim();if(/^\d{8}$/.test(v))return v.slice(0,4)+'-'+v.slice(4,6)+'-'+v.slice(6,8);if(/^\d{4}-\d{2}-\d{2}/.test(v))return v.slice(0,10);const d=new Date(v);return Number.isNaN(d.getTime())?null:d.toISOString().slice(0,10);}
async function diagnoseAuthorityCensusJoin(authByDot){
 const sampleDots=Array.from(authByDot.keys()).slice(0,100);
 if(!sampleDots.length)return {sampled:0,matches:0};
 const u=new URL('https://data.transportation.gov/resource/'+FMCSA.census+'.json');
 u.searchParams.set('$select','dot_number');
 u.searchParams.set('$where','dot_number IN ('+sampleDots.join(',')+')');
 u.searchParams.set('$limit','100');
 const r=await fmcsaFetch(u);
 if(!r.ok)throw Error('FMCSA DOT join preflight returned HTTP '+r.status);
 const rows=await fmcsaReadBody(r,true);
 if(!Array.isArray(rows))throw Error('FMCSA DOT join preflight returned an unexpected response.');
 const found=new Set(rows.map(x=>normalizeDotNumber(x.dot_number)).filter(Boolean));
 return {sampled:sampleDots.length,matches:sampleDots.filter(dot=>found.has(dot)).length};
}
async function socrataEach(dataset,where,select,order,group,onRows,onProgress){
 let offset=0,limit=1000;
 for(;;){
  await assertFmcsaNotStopping();
  const u=new URL('https://data.transportation.gov/resource/'+dataset+'.json');
  u.searchParams.set('$limit',String(limit));u.searchParams.set('$offset',String(offset));
  if(where)u.searchParams.set('$where',where);
  if(select)u.searchParams.set('$select',select);
  if(order)u.searchParams.set('$order',order);
  if(group)u.searchParams.set('$group',group);
  let r,lastError;
  for(let attempt=0;attempt<4;attempt++){
   try{
    r=await fmcsaFetch(u);
    if(r.ok)break;
    const detail=await fmcsaReadBody(r,false).catch(()=> '');
    lastError=Error('FMCSA dataset '+dataset+' returned HTTP '+r.status+(detail?' — '+detail.slice(0,350):''));
    if(![429,500,502,503,504].includes(r.status))throw lastError;
   }catch(e){if(e.code==='FMCSA_SCAN_STOPPED')throw e;lastError=e;if(attempt===3)throw lastError;}
   if(attempt<3)await new Promise(resolve=>setTimeout(resolve,1000*Math.pow(2,attempt)));
  }
  if(!r||!r.ok)throw lastError||Error('FMCSA request failed for '+dataset);
  const rows=await fmcsaReadBody(r,true);
  if(!Array.isArray(rows))throw Error('Unexpected FMCSA response for '+dataset);
  await assertFmcsaNotStopping();
  if(rows.length)await onRows(rows);
  offset+=rows.length;
  if(onProgress)await onProgress(offset,rows.length);
  if(rows.length<limit)break;
 }
}
async function runFmcsaSync(){
 const lockClient=await pool.connect();
 const lock=await lockClient.query("SELECT pg_try_advisory_lock(74025126) AS locked");
 if(!lock.rows[0].locked){lockClient.release();return {skipped:true,reason:'A sync is already running.'};}
 const started=new Date();const scanController=new AbortController();activeFmcsaAbortController=scanController;let imported=0,censusRows=0,authorityRows=0,historyRows=0,matchedCensusRows=0,invalidMcDockets=0,historyDateRows=0,dotSampleCount=0,dotSampleMatches=0;
 try{
  // Build only the compact join indexes first, one 1,000-row JSON page at a time.
  const authByDot=new Map();
  await updateFmcsaSyncJob('running','Step 1/3: Downloading active MC property authority...',null,null);
  console.log('FMCSA progress: starting active MC property authority dataset.');
  await socrataEach(FMCSA.authority,"upper(op_auth_type) like '%MOTOR CARRIER OF PROPERTY%' AND upper(op_auth_status) = 'ACTIVE'",
   "docket_number,usdot_number,op_auth_type,op_auth_status","docket_number",null,async rows=>{
    authorityRows+=rows.length;
    for(const a of rows){
     const dot=normalizeDotNumber(a.usdot_number),docket=String(a.docket_number||'').trim().toUpperCase(),mc=normalizeMcDocket(docket);
     if(!dot)continue;
     if(!mc){invalidMcDockets++;continue;}
     const arr=authByDot.get(dot)||[];arr.push({docket,mc,status:a.op_auth_status||'UNKNOWN'});authByDot.set(dot,arr);
    }
   },async(total,page)=>{const stage='Step 1/3: MC authority rows received: '+total+'; matched DOTs: '+authByDot.size;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  if(!authorityRows||!authByDot.size)throw Error('FMCSA motor-carrier authority baseline empty. Existing records were left untouched.');
  const joinCheck=await diagnoseAuthorityCensusJoin(authByDot);
  dotSampleCount=joinCheck.sampled;dotSampleMatches=joinCheck.matches;
  const joinStage='Step 1/3: Authority rows '+authorityRows+'; DOT keys '+authByDot.size+'; Census sample matches '+dotSampleMatches+'/'+dotSampleCount;
  console.log('FMCSA join preflight:',joinStage);
  await updateFmcsaSyncJob('running',joinStage,null,null);
  if(!dotSampleMatches)throw Error('FMCSA DOT join preflight found 0 Census matches for '+dotSampleCount+' sampled active-authority DOT numbers. No carrier records were changed. Check FMCSA source field values before running the full Census scan.');
  const startByDocket=new Map();
  await updateFmcsaSyncJob('running','Step 2/3: Downloading authority history...',null,null);
  console.log('FMCSA progress: starting authority history dataset.');
  await socrataEach(FMCSA.history,"upper(reason) = 'GRANTED' AND upper(op_auth_type) like '%MOTOR CARRIER OF PROPERTY%'",
   "docket_number,min(status_change_date) as authority_start_date","docket_number","docket_number",async rows=>{
    historyRows+=rows.length;
    for(const h of rows){
     const d=normalizeMcDocket(h.docket_number),iso=normalizeAuthorityDate(h.authority_start_date);
     if(!d||!iso)continue;historyDateRows++;
     if(!startByDocket.has(d)||iso<startByDocket.get(d))startByDocket.set(d,iso);
    }
   },async(total,page)=>{const stage='Step 2/3: Authority history rows received: '+total+'; dates matched: '+startByDocket.size;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  const seenMcNumbers=new Set(),batch=[];
  const flush=async()=>{
   if(!batch.length)return;
   const vals=[],groups=[];let p=1;
   for(const x of batch){
    groups.push('('+Array.from({length:15},()=>String.fromCharCode(36)+p++).join(',')+',NOW())');
    vals.push(...x);
   }
   await pool.query("INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,source_updated_at) VALUES "+groups.join(',')+" ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=EXCLUDED.phone,email=EXCLUDED.email,equipment=EXCLUDED.equipment,authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()",vals);
   imported+=batch.length;batch.length=0;
  };
  // Census is streamed page-by-page and immediately joined/upserted; no full census array is retained.
  await updateFmcsaSyncJob('running','Step 3/3: Downloading active general-freight carriers with 1–2 trucks...',null,null);
  console.log('FMCSA progress: starting active general-freight census dataset.');
  await socrataEach(FMCSA.census,"status_code = 'A' AND crgo_genfreight = 'X' AND truck_units IN ('1','2')",
   "dot_number,legal_name,phy_city,phy_state,phone,email_address,company_officer_1,company_officer_2,total_drivers,truck_units,crgo_genfreight","dot_number",null,async rows=>{
    censusRows+=rows.length;
    for(const x of rows){
     const dot=normalizeDotNumber(x.dot_number);if(!dot)continue;
     const matches=authByDot.get(dot)||[];if(matches.length)matchedCensusRows++;
     for(const a of matches){
      const mc=a.mc;
      if(!mc||seenMcNumbers.has(mc))continue;
      const trucks=Number(String(x.truck_units||'').trim());if(![1,2].includes(trucks))continue;
      seenMcNumbers.add(mc);
      batch.push([mc,dot,x.legal_name||null,a.status||null,x.phy_state||null,x.phy_city||null,x.phone||null,x.email_address||null,null,startByDocket.get(a.docket)||null,x.company_officer_1||null,x.company_officer_2||null,x.total_drivers?Number(x.total_drivers):null,trucks,true]);
      if(batch.length>=500)await flush();
     }
    }
    await flush();
   },async(total,page)=>{const stage='Step 3/3: Census rows checked: '+total+'; DOT matches: '+matchedCensusRows+'; carriers imported: '+imported;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  if(!censusRows)throw Error('FMCSA census baseline empty. Existing records were left untouched.');
  if(imported===0)throw Error('No eligible carriers were joined. Existing records were left untouched. Census rows='+censusRows+', authority rows='+authorityRows+', authority DOT keys='+authByDot.size+', census DOT matches='+matchedCensusRows+', invalid MC docket rows='+invalidMcDockets+', history rows='+historyRows+', history dates parsed='+historyDateRows+', DOT preflight matches='+dotSampleMatches+'/'+dotSampleCount+'.');
  await assertFmcsaNotStopping();
  await updateFmcsaSyncJob('running','Finalizing carrier records and safely updating inactive entries...',null,null);
  await assertFmcsaNotStopping();
  console.log('FMCSA progress: finalizing imported records:',imported);
  await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1",[started]);
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_sync',$2)",[process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com',JSON.stringify({imported,census_rows:censusRows,authority_rows:authorityRows,history_rows:historyRows,started_at:started.toISOString()})]);
  return {ok:true,imported,censusRows,authorityRows,historyRows,matchedCensusRows,invalidMcDockets,historyDateRows,dotSampleCount,dotSampleMatches};
 }finally{if(activeFmcsaAbortController===scanController)activeFmcsaAbortController=null;try{await lockClient.query("SELECT pg_advisory_unlock(74025126)");}finally{lockClient.release();}}
}
async function scheduledScan(){
 try{
  if(process.env.FMCSA_SYNC_ENABLED==='false'){console.log('FMCSA sync disabled by explicit configuration.');return;}
  const result=await runFmcsaSync();console.log('FMCSA sync result:',result);
 }catch(e){console.error('FMCSA sync error:',e.message);}
}
async function updateFmcsaSyncJob(status,stage,result,error){
 await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,$1,$2,CASE WHEN $1='running' THEN NOW() ELSE NULL END,CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE NULL END,$3,$4) ON CONFLICT(id) DO UPDATE SET status=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN 'stopping' ELSE EXCLUDED.status END,stage=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN fmcsa_sync_jobs.stage ELSE EXCLUDED.stage END,finished_at=EXCLUDED.finished_at,result=EXCLUDED.result,error=EXCLUDED.error",
 [status,stage||null,result?JSON.stringify(result):null,error||null]);
}
app.post('/api/admin/fmcsa-sync/stop',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const r=await pool.query("UPDATE fmcsa_sync_jobs SET status='stopping',stage='Stop requested. Cancelling the current FMCSA request...',error=NULL WHERE id=1 AND status='running' RETURNING id");
 if(r.rowCount&&activeFmcsaAbortController&&!activeFmcsaAbortController.signal.aborted)activeFmcsaAbortController.abort();
 if(!r.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'idle',stage:'No running scan.'});}
 s.json({status:'stopping',stage:'Stop requested. The scan will stop after the current request.'});
})));
app.get('/api/admin/fmcsa-sync/status',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const r=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json(r.rows[0]||{status:'idle',stage:'No scan has been started.'});
})));
app.post('/api/admin/fmcsa-sync',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting FMCSA scan...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting FMCSA scan...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') OR fmcsa_sync_jobs.started_at < NOW()-INTERVAL '30 minutes' RETURNING id");
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'running',stage:'Scan already running.'});}
 s.status(202).json({status:'running',stage:'FMCSA scan started in the background.'});
 setImmediate(async()=>{
  try{
   // runFmcsaSync writes its own detailed stage updates; do not overwrite them here.
   const result=await runFmcsaSync(requestedState||null);
   if(result.skipped){await updateFmcsaSyncJob('failed','Scan could not acquire the database lock.',null,result.reason);return;}
   await updateFmcsaSyncJob('completed','FMCSA scan completed.',result,null);
  }catch(e){
   if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','FMCSA scan stopped by administrator. Existing carrier records were not deactivated.',null,null).catch(dbError=>console.error('Could not save stopped FMCSA job:',dbError));return;}
   console.error('Background FMCSA sync failed:',e);
   await updateFmcsaSyncJob('failed','FMCSA scan failed.',null,e.message).catch(dbError=>console.error('Could not save FMCSA job failure:',dbError));
  }
 });
})));
cron.schedule(process.env.FMCSA_CRON||'0 5 * * *',scheduledScan,{timezone:process.env.FMCSA_TIMEZONE||'America/New_York'});
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log('Blue Peak Carrier Finder listening on '+port))).catch(e=>{console.error(e);process.exit(1)});
