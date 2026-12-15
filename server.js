require('dotenv').config();
const express=require('express'), session=require('express-session'), PgSession=require('connect-pg-simple')(session);
const {Pool}=require('pg'), bcrypt=require('bcryptjs'), crypto=require('crypto'), cron=require('node-cron'), {parse}=require('csv-parse/sync'), helmet=require('helmet');
const {isPersistentSocrataRateLimit,isAtLeastFiveMonthsOld,isTruckCountEligibleForScan,getStatesToScan,normalizeFmcsaScanMode}=require('./scanner-policy');
const {applyCarrierAgeRangeFilter}=require('./carrier-age-filter');
const app=express(), pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.NODE_ENV==='production'?{rejectUnauthorized:false}:false});
app.set('trust proxy',1); const sessionSecret=process.env.SESSION_SECRET||crypto.randomBytes(48).toString('hex'); if(!process.env.SESSION_SECRET)console.warn('SESSION_SECRET is not configured; sessions will reset on restart. Set a stable secret in Railway.'); app.use(helmet({contentSecurityPolicy:false})); app.use(express.json({limit:'16mb'})); app.use('/api',(req,res,next)=>{res.set('Cache-Control','no-store, no-cache, must-revalidate, proxy-revalidate');res.set('Pragma','no-cache');res.set('Expires','0');next();}); app.use(session({store:new PgSession({pool,createTableIfMissing:true}),secret:sessionSecret,resave:false,saveUninitialized:false,cookie:{httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'lax',maxAge:43200000}})); app.get('/',(req,res)=>{res.set('Cache-Control','no-store, no-cache, must-revalidate, proxy-revalidate');res.set('Pragma','no-cache');res.set('Expires','0');res.sendFile(__dirname+'/index.html');}); 
async function migrateSocrataCacheKey(){await pool.query('ALTER TABLE fmcsa_socrata_page_cache ADD COLUMN IF NOT EXISTS cache_key_hash TEXT');const oldKeys=await pool.query('SELECT cache_key FROM fmcsa_socrata_page_cache WHERE cache_key_hash IS NULL');for(const row of oldKeys.rows){const hash=crypto.createHash('sha256').update(String(row.cache_key)).digest('hex');await pool.query('UPDATE fmcsa_socrata_page_cache SET cache_key_hash=$1 WHERE cache_key=$2 AND cache_key_hash IS NULL',[hash,row.cache_key]);}await pool.query('ALTER TABLE fmcsa_socrata_page_cache ALTER COLUMN cache_key_hash SET NOT NULL');await pool.query(`DO $migrate$ DECLARE pk_cols TEXT[]; BEGIN SELECT array_agg(a.attname ORDER BY k.ordinality) INTO pk_cols FROM pg_constraint c CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ordinality) JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum WHERE c.conrelid='fmcsa_socrata_page_cache'::regclass AND c.contype='p'; IF pk_cols IS DISTINCT FROM ARRAY['cache_key_hash']::TEXT[] THEN ALTER TABLE fmcsa_socrata_page_cache DROP CONSTRAINT IF EXISTS fmcsa_socrata_page_cache_pkey; ALTER TABLE fmcsa_socrata_page_cache ADD CONSTRAINT fmcsa_socrata_page_cache_pkey PRIMARY KEY(cache_key_hash); END IF; END $migraterequire('dotenv').config();
const express=require('express'), session=require('express-session'), PgSession=require('connect-pg-simple')(session);
const {Pool}=require('pg'), bcrypt=require('bcryptjs'), crypto=require('crypto'), cron=require('node-cron'), {parse}=require('csv-parse/sync'), helmet=require('helmet');
const {isPersistentSocrataRateLimit,isAtLeastFiveMonthsOld,isTruckCountEligibleForScan,getStatesToScan,normalizeFmcsaScanMode}=require('./scanner-policy');
const {applyCarrierAgeRangeFilter}=require('./carrier-age-filter');
const app=express(), pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.NODE_ENV==='production'?{rejectUnauthorized:false}:false});
app.set('trust proxy',1); const sessionSecret=process.env.SESSION_SECRET||crypto.randomBytes(48).toString('hex'); if(!process.env.SESSION_SECRET)console.warn('SESSION_SECRET is not configured; sessions will reset on restart. Set a stable secret in Railway.'); app.use(helmet({contentSecurityPolicy:false})); app.use(express.json({limit:'16mb'})); app.use('/api',(req,res,next)=>{res.set('Cache-Control','no-store, no-cache, must-revalidate, proxy-revalidate');res.set('Pragma','no-cache');res.set('Expires','0');next();}); app.use(session({store:new PgSession({pool,createTableIfMissing:true}),secret:sessionSecret,resave:false,saveUninitialized:false,cookie:{httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'lax',maxAge:43200000}})); app.get('/',(req,res)=>{res.set('Cache-Control','no-store, no-cache, must-revalidate, proxy-revalidate');res.set('Pragma','no-cache');res.set('Expires','0');res.sendFile(__dirname+'/index.html');}); 
async function migrateSocrataCacheKey(){await pool.query('ALTER TABLE fmcsa_socrata_page_cache ADD COLUMN IF NOT EXISTS cache_key_hash TEXT');const oldKeys=await pool.query('SELECT cache_key FROM fmcsa_socrata_page_cache WHERE cache_key_hash IS NULL');for(const row of oldKeys.rows){const hash=crypto.createHash('sha256').update(String(row.cache_key)).digest('hex');await pool.query('UPDATE fmcsa_socrata_page_cache SET cache_key_hash=$1 WHERE cache_key=$2 AND cache_key_hash IS NULL',[hash,row.cache_key]);}await pool.query('ALTER TABLE fmcsa_socrata_page_cache ALTER COLUMN cache_key_hash SET NOT NULL');await pool.query(`DO $migrate$ DECLARE pk_cols TEXT[]; BEGIN SELECT array_agg(a.attname ORDER BY k.ordinality) INTO pk_cols FROM pg_constraint c CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ordinality) JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum WHERE c.conrelid='fmcsa_socrata_page_cache'::regclass AND c.contype='p'; IF pk_cols IS DISTINCT FROM ARRAY['cache_key_hash']::TEXT[] THEN ALTER TABLE fmcsa_socrata_page_cache DROP CONSTRAINT IF EXISTS fmcsa_socrata_page_cache_pkey; ALTER TABLE fmcsa_socrata_page_cache ADD CONSTRAINT fmcsa_socrata_page_cache_pkey PRIMARY KEY(cache_key_hash); END IF; );}
async function init(){await pool.query(`CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY,email TEXT UNIQUE NOT NULL,password_hash TEXT,role TEXT NOT NULL CHECK(role IN('admin','member')),active BOOLEAN NOT NULL DEFAULT TRUE,access_expires_at TIMESTAMPTZ,created_at TIMESTAMPTZ DEFAULT NOW(),last_login_at TIMESTAMPTZ,expiry_count INT DEFAULT 0); CREATE TABLE IF NOT EXISTS access_keys(id SERIAL PRIMARY KEY,user_id INT REFERENCES users(id) ON DELETE CASCADE,key_hash TEXT NOT NULL,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW()); CREATE TABLE IF NOT EXISTS carriers(id BIGSERIAL PRIMARY KEY,mc_number TEXT UNIQUE,dot_number TEXT,legal_name TEXT,operating_status TEXT,state TEXT,city TEXT,phone TEXT,email TEXT,equipment TEXT,authority_start_date DATE,source_updated_at TIMESTAMPTZ,company_officer_1 TEXT,company_officer_2 TEXT,total_drivers INTEGER,truck_units INTEGER,general_freight BOOLEAN NOT NULL DEFAULT FALSE); CREATE TABLE IF NOT EXISTS activity_logs(id BIGSERIAL PRIMARY KEY,user_id INT REFERENCES users(id) ON DELETE SET NULL,email TEXT,action TEXT,details JSONB DEFAULT '{}'::jsonb,created_at TIMESTAMPTZ DEFAULT NOW()); CREATE TABLE IF NOT EXISTS fmcsa_sync_jobs(id INT PRIMARY KEY CHECK(id=1),status TEXT NOT NULL,stage TEXT,started_at TIMESTAMPTZ,finished_at TIMESTAMPTZ,result JSONB,error TEXT); CREATE TABLE IF NOT EXISTS fmcsa_socrata_page_cache(cache_key TEXT NOT NULL,dataset TEXT NOT NULL,rows JSONB NOT NULL,saved_at TIMESTAMPTZ NOT NULL DEFAULT NOW()); ALTER TABLE fmcsa_socrata_page_cache ADD COLUMN IF NOT EXISTS cache_key_hash TEXT; CREATE INDEX IF NOT EXISTS fmcsa_socrata_page_cache_saved_idx ON fmcsa_socrata_page_cache(saved_at); CREATE TABLE IF NOT EXISTS carrier_lead_status(id BIGSERIAL PRIMARY KEY,carrier_id BIGINT NOT NULL REFERENCES carriers(id) ON DELETE CASCADE,user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,status TEXT NOT NULL DEFAULT 'called' CHECK(status IN('called','not_interested')),called_at TIMESTAMPTZ DEFAULT NOW(),updated_at TIMESTAMPTZ DEFAULT NOW(),UNIQUE(carrier_id,user_id)); CREATE INDEX IF NOT EXISTS carrier_lead_status_user_idx ON carrier_lead_status(user_id,status); CREATE TABLE IF NOT EXISTS carrier_documents(id BIGSERIAL PRIMARY KEY,carrier_id BIGINT NOT NULL REFERENCES carriers(id) ON DELETE CASCADE,document_type TEXT NOT NULL CHECK(document_type IN('COI','W-9','MC Authority Letter','NOA','Voided Check','Other')),file_name TEXT NOT NULL,mime_type TEXT NOT NULL,file_data BYTEA NOT NULL,uploaded_by TEXT NOT NULL,uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()); CREATE INDEX IF NOT EXISTS carrier_documents_carrier_idx ON carrier_documents(carrier_id,uploaded_at DESC);`);await migrateSocrataCacheKey();
await pool.query("ALTER TABLE fmcsa_sync_jobs ADD COLUMN IF NOT EXISTS scan_state TEXT, ADD COLUMN IF NOT EXISTS scan_mode TEXT"); await pool.query(`CREATE TABLE IF NOT EXISTS carrier_followups(id BIGSERIAL PRIMARY KEY,carrier_id BIGINT NOT NULL REFERENCES carriers(id) ON DELETE CASCADE,user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,due_at TIMESTAMPTZ NOT NULL,note TEXT DEFAULT '',status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','done')),created_at TIMESTAMPTZ DEFAULT NOW(),completed_at TIMESTAMPTZ); CREATE INDEX IF NOT EXISTS carrier_followups_user_due_idx ON carrier_followups(user_id,status,due_at); CREATE TABLE IF NOT EXISTS carrier_assignments(id BIGSERIAL PRIMARY KEY,carrier_id BIGINT NOT NULL REFERENCES carriers(id) ON DELETE CASCADE,assigned_to INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,assigned_by INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,created_at TIMESTAMPTZ DEFAULT NOW(),UNIQUE(carrier_id));`);await pool.query(`ALTER TABLE carriers ADD COLUMN IF NOT EXISTS duplicate_of_id BIGINT REFERENCES carriers(id) ON DELETE SET NULL, ADD COLUMN IF NOT EXISTS company_officer_1 TEXT, ADD COLUMN IF NOT EXISTS company_officer_2 TEXT, ADD COLUMN IF NOT EXISTS total_drivers INTEGER, ADD COLUMN IF NOT EXISTS truck_units INTEGER, ADD COLUMN IF NOT EXISTS general_freight BOOLEAN NOT NULL DEFAULT FALSE, ADD COLUMN IF NOT EXISTS street_address TEXT, ADD COLUMN IF NOT EXISTS postal_code TEXT, ADD COLUMN IF NOT EXISTS zero_day_verified BOOLEAN NOT NULL DEFAULT FALSE, ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ, ADD COLUMN IF NOT EXISTS equipment_evidence_document_id BIGINT REFERENCES carrier_documents(id) ON DELETE SET NULL, ADD COLUMN IF NOT EXISTS equipment_evidence_type TEXT, ADD COLUMN IF NOT EXISTS equipment_evidence_ref TEXT, ADD COLUMN IF NOT EXISTS equipment_verified_at TIMESTAMPTZ, ADD COLUMN IF NOT EXISTS equipment_verified_by TEXT`); await pool.query(`UPDATE carriers SET created_at='-infinity'::timestamptz WHERE created_at IS NULL`); await pool.query(`CREATE INDEX IF NOT EXISTS carriers_duplicate_of_idx ON carriers(duplicate_of_id)`); await pool.query(`ALTER TABLE carriers ALTER COLUMN created_at SET DEFAULT NOW(), ALTER COLUMN created_at SET NOT NULL`); await pool.query(`CREATE TABLE IF NOT EXISTS fmcsa_scan_jobs(
 id BIGSERIAL PRIMARY KEY,
 user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 state TEXT NOT NULL,
 scan_mode TEXT NOT NULL,
 status TEXT NOT NULL,
 stage TEXT,
 started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 finished_at TIMESTAMPTZ,
 result JSONB,
 error TEXT,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE INDEX IF NOT EXISTS fmcsa_scan_jobs_user_started_idx ON fmcsa_scan_jobs(user_id,started_at DESC);
 CREATE UNIQUE INDEX IF NOT EXISTS fmcsa_scan_jobs_one_active_per_user_idx ON fmcsa_scan_jobs(user_id) WHERE status IN('queued','running','stopping');
 CREATE TABLE IF NOT EXISTS fmcsa_scan_results(
 scan_job_id BIGINT NOT NULL REFERENCES fmcsa_scan_jobs(id) ON DELETE CASCADE,
 carrier_id BIGINT NOT NULL REFERENCES carriers(id) ON DELETE CASCADE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 PRIMARY KEY(scan_job_id,carrier_id)
 );
 CREATE INDEX IF NOT EXISTS fmcsa_scan_results_carrier_idx ON fmcsa_scan_results(carrier_id);`);
 const email='kevinreed.bph@gmail.com', oldEmail='kevin.reed.bph@gmail.com', pw=process.env.ADMIN_PASSWORD; const client=await pool.connect(); try{await client.query('BEGIN'); const target=await client.query('SELECT id FROM users WHERE lower(email)=lower($1) FOR UPDATE',[email]); const previous=await client.query('SELECT id FROM users WHERE lower(email)=lower($1) FOR UPDATE',[oldEmail]); if(target.rowCount){await client.query("UPDATE users SET role='admin',active=TRUE WHERE id=$1",[target.rows[0].id]); if(previous.rowCount)await client.query("UPDATE users SET role='member',active=TRUE WHERE id=$1",[previous.rows[0].id]);}else if(previous.rowCount){await client.query("UPDATE users SET email=$1,role='admin',active=TRUE WHERE id=$2",[email,previous.rows[0].id]);}else if(pw){const passwordHash=await bcrypt.hash(pw,12);await client.query("INSERT INTO users(email,password_hash,role,active) VALUES($1,$2,'admin',TRUE)",[email,passwordHash]);}else console.warn('Set ADMIN_PASSWORD to bootstrap a new admin account.'); await client.query('COMMIT'); console.log('Blue Peak Admin account confirmed and promoted:',email);}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();} const recoveryClient=await pool.connect(); try{const guard=await recoveryClient.query("SELECT pg_try_advisory_lock(74025126) AS locked"); if(guard.rows[0].locked){await recoveryClient.query("UPDATE fmcsa_sync_jobs SET status='stopped',stage='Previous FMCSA scan was interrupted by a server restart.',finished_at=NOW() WHERE id=1 AND status IN ('running','stopping')"); await recoveryClient.query("SELECT pg_advisory_unlock(74025126)");}}finally{recoveryClient.release();}}
const auth=(q,s,n)=>{if(!q.session.user)return s.status(401).json({error:'Please log in.'});pool.query('SELECT id,email,role,active,access_expires_at,last_login_at,expiry_count FROM users WHERE id=$1',[q.session.user.id]).then(async r=>{let u=r.rows[0];if(!u||!u.active){return q.session.destroy(()=>s.status(401).json({error:'Account is disabled or no longer exists.'}));}if(String(u.email||'').trim().toLowerCase()===OWNER_ADMIN_EMAIL&&u.role!=='admin'){const promoted=await pool.query("UPDATE users SET role='admin',active=TRUE WHERE id=$1 RETURNING id,email,role,active,access_expires_at,last_login_at,expiry_count",[u.id]);u=promoted.rows[0];}if(u.role==='member'&&(!u.access_expires_at||new Date(u.access_expires_at)<=new Date())){await pool.query('UPDATE users SET expiry_count=expiry_count+1 WHERE id=$1',[u.id]);return q.session.destroy(()=>s.status(403).json({error:'30-day access expired. Contact admin. Saved work remains محفوظ.'}));}q.session.user=safe(u);try{await n();}catch(e){console.error('Authenticated route failed:',e);if(!s.headersSent)s.status(500).json({error:'Server error.'});}}).catch(e=>{console.error('Session validation failed:',e);if(!s.headersSent)s.status(503).json({error:'Account validation temporarily unavailable.'});});}; const OWNER_ADMIN_EMAIL='kevinreed.bph@gmail.com'; const admin=(q,s,n)=>String(q.session.user?.email||'').trim().toLowerCase()===OWNER_ADMIN_EMAIL||q.session.user?.role==='admin'?n():s.status(403).json({error:'Admin access required.'});
async function log(q,action,details={}){await pool.query('INSERT INTO activity_logs(user_id,email,action,details) VALUES($1,$2,$3,$4)',[q.session.user?.id||null,q.session.user?.email||null,action,JSON.stringify(details)]);} const safe=u=>({id:u.id,email:u.email,role:u.role,active:u.active,access_expires_at:u.access_expires_at,last_login_at:u.last_login_at,expiry_count:u.expiry_count});
app.get('/api/health',async(q,s)=>{try{await pool.query('SELECT 1');s.json({ok:true,database:'connected'});}catch(e){console.error('Health check database failure:',e.message);s.status(503).json({ok:false,database:'unavailable'});}});
app.post('/api/login',async(q,s)=>{const email=String(q.body.email||'').trim().toLowerCase(), credential=String(q.body.password||''); const r=await pool.query('SELECT * FROM users WHERE email=$1',[email]);let u=r.rows[0];if(u&&email===OWNER_ADMIN_EMAIL&&u.role!=='admin'){const promoted=await pool.query("UPDATE users SET role='admin',active=TRUE WHERE id=$1 RETURNING *",[u.id]);u=promoted.rows[0];} if(!u||!u.active)return s.status(401).json({error:'Account not found or disabled.'}); if(u.role==='admin'){if(!u.password_hash||!await bcrypt.compare(credential,u.password_hash))return s.status(401).json({error:'Invalid login details.'});}else{if(!u.access_expires_at||new Date(u.access_expires_at)<=new Date()){await pool.query('UPDATE users SET expiry_count=expiry_count+1 WHERE id=$1',[u.id]);return s.status(403).json({error:'30-day access expired. Contact admin. Saved work remains محفوظ.'});}const k=await pool.query('SELECT * FROM access_keys WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1',[u.id]);if(!k.rowCount||!await bcrypt.compare(credential,k.rows[0].key_hash))return s.status(401).json({error:'Invalid login details.'});}
await pool.query('UPDATE users SET last_login_at=NOW() WHERE id=$1',[u.id]);q.session.user=safe(u);await log(q,'login');s.json({user:safe(u)});});
app.post('/api/logout',(q,s)=>auth(q,s,async()=>{await log(q,'logout');q.session.destroy(()=>s.json({ok:true}));})); app.get('/api/me',(q,s)=>auth(q,s,()=>s.json({user:q.session.user})));

app.get('/api/admin/database-backup',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const client=await pool.connect();
 let inTransaction=false;
 try{
  await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY'); inTransaction=true;
  const found=await client.query("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename");
  const tables=[];
  for(const item of found.rows){
   const name=item.tablename,quoted='"'+name.replace(/"/g,'""')+'"';
   const columns=await client.query("SELECT column_name,data_type,udt_name,is_nullable,column_default,ordinal_position FROM information_schema.columns WHERE table_schema='public' AND table_name=$1 ORDER BY ordinal_position",[name]);
   const rows=await client.query('SELECT * FROM public.'+quoted);
   tables.push({name,columns:columns.rows, rowCount:rows.rowCount, rows:rows.rows});
  }
  await client.query('COMMIT'); inTransaction=false;
  const backup={format:'blue-peak-postgres-data-snapshot',version:1,generatedAt:new Date().toISOString(),database:'Blue Peak Carrier Finder production',warning:'Contains private business and account data, including password/access-key hashes and uploaded carrier documents. Store securely. This is a data snapshot, not a one-click restore file.',tables};
  const stamp=new Date().toISOString().replace(/[:.]/g,'-');
  s.setHeader('Content-Type','application/json; charset=utf-8');
  s.setHeader('Content-Disposition','attachment; filename="blue-peak-database-backup-'+stamp+'.json"');
  s.setHeader('Cache-Control','no-store, private');
  s.send(JSON.stringify(backup));
 }catch(e){
  if(inTransaction)await client.query('ROLLBACK').catch(()=>{});
  console.error('Admin database snapshot failed:',e);
  if(!s.headersSent)s.status(500).json({error:'Database snapshot failed. No database records were changed.'});
 }finally{client.release();}
})));
app.post('/api/admin/members',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const email=String(q.body.email||'').trim().toLowerCase();if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return s.status(400).json({error:'Enter a valid email.'});const key=crypto.randomBytes(18).toString('base64url'),hash=await bcrypt.hash(key,12),expiry=new Date(Date.now()+30*86400000);let r=await pool.query('SELECT * FROM users WHERE email=$1',[email]),u;if(r.rowCount){u=r.rows[0];if(u.role==='admin')return s.status(400).json({error:'Cannot replace admin account.'});u=(await pool.query('UPDATE users SET active=TRUE,access_expires_at=$2 WHERE id=$1 RETURNING *',[u.id,expiry])).rows[0];await pool.query('UPDATE access_keys SET expires_at=NOW() WHERE user_id=$1',[u.id]);}else u=(await pool.query("INSERT INTO users(email,role,access_expires_at) VALUES($1,'member',$2) RETURNING *",[email,expiry])).rows[0];await pool.query('INSERT INTO access_keys(user_id,key_hash,expires_at) VALUES($1,$2,$3)',[u.id,hash,expiry]);await log(q,'member_access_issued',{email,expires_at:expiry});s.json({member:safe(u),accessKey:key});})));
app.get('/api/admin/members',(q,s)=>auth(q,s,()=>admin(q,s,async()=>s.json({members:(await pool.query('SELECT id,email,role,active,access_expires_at,last_login_at,expiry_count,created_at FROM users ORDER BY role,email')).rows}))));
app.patch('/api/admin/members/:id',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{await pool.query("UPDATE users SET active=$1 WHERE id=$2 AND role='member'",[!!q.body.active,+q.params.id]);await log(q,'member_status_changed',{id:+q.params.id,active:!!q.body.active});s.json({ok:true});})));
app.delete('/api/admin/members/:id',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{await pool.query("DELETE FROM users WHERE id=$1 AND role='member'",[+q.params.id]);await log(q,'member_removed',{id:+q.params.id});s.json({ok:true});})));
app.get('/api/admin/activity',(q,s)=>auth(q,s,()=>admin(q,s,async()=>s.json({activity:(await pool.query('SELECT email,action,details,created_at FROM activity_logs ORDER BY created_at DESC LIMIT 500')).rows}))));
app.get('/api/admin/search-records',(q,s)=>auth(q,s,()=>admin(q,s,async()=>s.json({records:(await pool.query("SELECT email,details,created_at FROM activity_logs WHERE action='carrier_search' ORDER BY created_at DESC LIMIT 1000")).rows}))));
app.get('/api/carriers/export',(q,s)=>auth(q,s,async()=>{try{
 const status=String(q.query.status||''),format=String(q.query.format||'csv').toLowerCase();
 if(!['called','not_called','all'].includes(status))return s.status(400).json({error:'Choose called, not_called, or all.'});
 if(!['csv','xls'].includes(format))return s.status(400).json({error:'Choose CSV or Excel format.'});
 const leadFilter=status==='called'?"AND ls.status='called'":status==='not_called'?"AND ls.id IS NULL":'';
 const state=String(q.query.state||'').trim().toUpperCase();
 const stateFilter=state?"AND UPPER(c.state)=$2":'';
 const params=state?[q.session.user.id,state]:[q.session.user.id];
 const rows=await pool.query("SELECT c.legal_name,c.mc_number,c.dot_number,c.phone,c.email,c.city,c.state,c.street_address,c.postal_code,c.equipment,c.equipment_verified_at,c.authority_start_date,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,c.operating_status,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,CASE WHEN ls.id IS NULL THEN 'Not Called' WHEN ls.status='called' THEN 'Called' ELSE 'Not Called' END AS lead_status FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id=$1 WHERE UPPER(COALESCE(c.operating_status,''))='ACTIVE' AND c.general_freight=TRUE AND c.duplicate_of_id IS NULL AND c.authority_start_date IS NOT NULL "+stateFilter+" "+leadFilter+" ORDER BY c.authority_start_date DESC NULLS LAST",params);
 const columns=[['Company','legal_name'],['MC Number','mc_number'],['DOT Number','dot_number'],['Phone','phone'],['Email','email'],['City','city'],['State','state'],['Address','street_address'],['ZIP','postal_code'],['Truck Type','equipment'],['MC Age (Days)','mc_age_days'],['Authority Status','operating_status'],['Call Status','lead_status'],['Owner / Officer 1','company_officer_1'],['Owner / Officer 2','company_officer_2'],['Drivers','total_drivers'],['Truck Units','truck_units']];
 const safeValue=v=>{let x=String(v??''),t=x.trim();if(t&&'=+-@'.includes(t.charAt(0)))x="'"+x;return x;};
 const value=(row,key)=>key==='equipment'&&!row.equipment_verified_at?'Not Verified':row[key];
 const fileBase='blue-peak-'+(state?state.toLowerCase()+'-':'')+(status==='all'?'all':status.replace('_','-'))+'-carriers';
 if(format==='csv'){
  const cell=v=>'"'+safeValue(v).replace(/"/g,'""')+'"';
  const csv='\uFEFF'+[columns.map(x=>cell(x[0])).join(','),...rows.rows.map(row=>columns.map(x=>cell(value(row,x[1]))).join(','))].join('\r\n');
  s.setHeader('Content-Type','text/csv; charset=utf-8');s.setHeader('Content-Disposition','attachment; filename="'+fileBase+'.csv"');s.send(csv);
 }else{
  const htmlCell=v=>String(safeValue(v)).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  const sheet='<html><head><meta charset="utf-8"></head><body><table><thead><tr>'+columns.map(x=>'<th>'+htmlCell(x[0])+'</th>').join('')+'</tr></thead><tbody>'+rows.rows.map(row=>'<tr>'+columns.map(x=>'<td>'+htmlCell(value(row,x[1]))+'</td>').join('')+'</tr>').join('')+'</tbody></table></body></html>';
  s.setHeader('Content-Type','application/vnd.ms-excel; charset=utf-8');s.setHeader('Content-Disposition','attachment; filename="'+fileBase+'.xls"');s.send('\uFEFF'+sheet);
 }
 await log(q,'carrier_list_exported',{status,state:state||'ALL',format,count:rows.rowCount});
 }catch(e){s.status(500).json({error:'Could not export carrier list.'})}}));
app.get('/api/carriers',(q,s)=>auth(q,s,async()=>{
 let w=["UPPER(COALESCE(c.operating_status,''))='ACTIVE'","c.general_freight=TRUE","c.duplicate_of_id IS NULL"];
 let a=[q.session.user.id];
 const userParam='$1';
 const leadMode=q.query.lead_status||'new';
 if(leadMode==='new')w.push('ls.id IS NULL');else if(leadMode==='called')w.push("ls.status='called'");
 if(q.query.new_today==='1'){w.push("c.authority_start_date = (NOW() AT TIME ZONE 'America/New_York')::date");w.push('c.zero_day_verified=TRUE');}
 const add=(v,sql)=>{const n=a.length+1;a.push(v);w.push(sql.replace('?', '$'+n));};
 if(q.query.q){a.push('%'+q.query.q+'%');const n=a.length;w.push('(c.legal_name ILIKE $'+n+' OR c.mc_number ILIKE $'+n+' OR c.dot_number ILIKE $'+n+' OR c.phone ILIKE $'+n+' OR c.email ILIKE $'+n+')');}
 if(q.query.state)add(q.query.state.toUpperCase(),'UPPER(c.state)=?');
 if(q.query.equipment){const types=String(q.query.equipment).split(',').map(x=>x.trim().toLowerCase()).filter(Boolean);if(types.length){a.push(types);w.push("EXISTS (SELECT 1 FROM regexp_split_to_table(COALESCE(c.equipment,''),',') AS e(value) WHERE lower(trim(e.value))=ANY($"+a.length+"::text[]) AND c.equipment_verified_at IS NOT NULL)");}}
 if(q.query.date_from)add(q.query.date_from,'c.authority_start_date >= ?::date');
 if(q.query.date_to)add(q.query.date_to,'c.authority_start_date <= ?::date');
 if(q.query.age_days==='today'){w.push("c.authority_start_date = (NOW() AT TIME ZONE 'America/New_York')::date");w.push("upper(c.operating_status) = 'ACTIVE'");w.push('c.zero_day_verified=TRUE');}else if(q.query.age_days==='last-2-days')w.push("c.authority_start_date >= (CURRENT_DATE - INTERVAL '1 day')::date AND c.authority_start_date <= CURRENT_DATE AND c.truck_units IN (1,2)");else if(q.query.age_days==='last-5-months')w.push("c.authority_start_date >= (CURRENT_DATE - INTERVAL '5 months')::date AND c.authority_start_date <= CURRENT_DATE AND c.truck_units IN (1,2)");
 else if(/^month-(4|5|6|7|8|9|10|11|12)$/.test(q.query.age_days||'')){const month=Number(q.query.age_days.split('-')[1]),lowerMonths=month===4?6:month+1;a.push(lowerMonths);w.push("c.authority_start_date >= CURRENT_DATE - ($"+a.length+" * INTERVAL '1 month')");a.push(month);w.push("c.authority_start_date < CURRENT_DATE - ($"+a.length+" * INTERVAL '1 month')");if(month===4)w.push("(c.authority_start_date < CURRENT_DATE - INTERVAL '5 months' OR c.truck_units IN (1,2))");}
 else if(applyCarrierAgeRangeFilter(q.query.age_days,w,a)){}
 else if(q.query.age_days==='older-12')w.push("c.authority_start_date < CURRENT_DATE - INTERVAL '12 months'");else if(q.query.age_days==='five-plus-months')w.push("c.authority_start_date < CURRENT_DATE - INTERVAL '5 months'");
 else if(q.query.age_days&&/^\\d+-\\d+$/.test(q.query.age_days)){const [min,max]=q.query.age_days.split('-').map(Number);a.push(max);w.push("c.authority_start_date >= CURRENT_DATE - ($"+a.length+" * INTERVAL '1 day')");a.push(min);w.push("c.authority_start_date <= CURRENT_DATE - ($"+a.length+" * INTERVAL '1 day')");}
 const totalResult=await pool.query("SELECT COUNT(*)::int AS total FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND '),a);
 const limit=Math.min(500,Math.max(1,Number.parseInt(q.query.limit,10)||500)),offset=Math.max(0,Number.parseInt(q.query.offset,10)||0),pageArgs=a.concat([limit,offset]);
 const sql="SELECT c.id,c.mc_number,c.dot_number,c.legal_name,c.operating_status,c.state,c.city,c.street_address,c.postal_code,c.phone,c.email,c.equipment,c.equipment_verified_at,c.authority_start_date,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,CASE WHEN ls.id IS NULL THEN 'new' ELSE ls.status END AS lead_status FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND ') +" ORDER BY md5(COALESCE(c.mc_number,'')) LIMIT $"+(a.length+1)+" OFFSET $"+(a.length+2);
 const r=await pool.query(sql,pageArgs);await log(q,'carrier_search',{query:q.query,result_count:r.rowCount,total:totalResult.rows[0].total});s.json({carriers:r.rows,total:totalResult.rows[0].total,limit,offset,has_more:offset+r.rows.length<totalResult.rows[0].total});
}));

app.get('/api/carriers/:id/fmcsa-record',(q,s)=>auth(q,s,async()=>{const id=Number(q.params.id);if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid carrier.'});const r=await pool.query('SELECT id,mc_number,dot_number,legal_name,operating_status,state,city,street_address,postal_code,phone,email,equipment,equipment_verified_at,authority_start_date,total_drivers,truck_units,general_freight,source_updated_at FROM carriers WHERE id=$1',[id]);if(!r.rowCount)return s.status(404).json({error:'Carrier not found.'});s.json({record:r.rows[0],sources:{safer:'https://safer.fmcsa.dot.gov/CompanySnapshot.aspx',motus:'https://motus.dot.gov/public/search'}});}));
app.get('/api/admin/carriers/:id/fmcsa-record',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const id=Number(q.params.id);if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid carrier.'});const r=await pool.query('SELECT id,mc_number,dot_number,legal_name,operating_status,state,city,street_address,postal_code,phone,email,equipment,equipment_verified_at,authority_start_date,total_drivers,truck_units,general_freight,source_updated_at FROM carriers WHERE id=$1',[id]);if(!r.rowCount)return s.status(404).json({error:'Carrier not found.'});s.json({record:r.rows[0],sources:{safer:'https://safer.fmcsa.dot.gov/CompanySnapshot.aspx',motus:'https://motus.dot.gov/public/search'},note:'This is a summary of public FMCSA data imported into Blue Peak. It is not an original COI, W-9, NOA, voided check, or downloadable FMCSA certificate.'});})));const documentUploadParser=express.raw({type:['application/pdf','image/jpeg','image/png'],limit:'10mb'});
app.get('/api/carriers/:id/documents',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const id=Number(q.params.id);if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid carrier.'});const exists=await pool.query('SELECT id FROM carriers WHERE id=$1',[id]);if(!exists.rowCount)return s.status(404).json({error:'Carrier not found.'});const documents=await pool.query('SELECT id,document_type,file_name,mime_type,uploaded_by,uploaded_at FROM carrier_documents WHERE carrier_id=$1 ORDER BY uploaded_at DESC',[id]);s.json({documents:documents.rows});})));
app.post('/api/carriers/:id/documents',documentUploadParser,(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const id=Number(q.params.id),type=String(q.query.type||''),allowed=new Set(['COI','W-9','MC Authority Letter','NOA','Voided Check','Other']);if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid carrier.'});if(!allowed.has(type))return s.status(400).json({error:'Invalid document type.'});const exists=await pool.query('SELECT id FROM carriers WHERE id=$1',[id]);if(!exists.rowCount)return s.status(404).json({error:'Carrier not found.'});const data=q.body;if(!Buffer.isBuffer(data)||!data.length)return s.status(400).json({error:'Select a PDF, JPG, or PNG document.'});const mime=q.headers['content-type'];const valid=(mime==='application/pdf'&&data.subarray(0,5).toString()==='%PDF-')||(mime==='image/jpeg'&&data[0]===0xff&&data[1]===0xd8&&data[2]===0xff)||(mime==='image/png'&&data.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])));if(!valid)return s.status(400).json({error:'File content does not match an allowed PDF/JPG/PNG type.'});let name='carrier-document';try{name=decodeURIComponent(String(q.headers['x-file-name']||name)).replace(/[\\/\\\\\x00-\x1f]/g,'_').slice(0,180)||name}catch(e){return s.status(400).json({error:'Invalid file name.'})}const saved=await pool.query('INSERT INTO carrier_documents(carrier_id,document_type,file_name,mime_type,file_data,uploaded_by) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,document_type,file_name,mime_type,uploaded_by,uploaded_at',[id,type,name,mime,data,q.session.user.email]);await log(q,'carrier_document_uploaded',{carrier_id:id,document_id:saved.rows[0].id,document_type:type});s.status(201).json({document:saved.rows[0]});})));
app.get('/api/admin/carrier-documents/:id/file',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const id=Number(q.params.id);if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid document.'});const r=await pool.query('SELECT file_name,mime_type,file_data FROM carrier_documents WHERE id=$1',[id]);if(!r.rowCount)return s.status(404).json({error:'Document not found.'});s.set({'Content-Type':r.rows[0].mime_type,'Content-Disposition':"inline; filename*=UTF-8''"+encodeURIComponent(r.rows[0].file_name),'Cache-Control':'private, no-store, max-age=0','X-Content-Type-Options':'nosniff'});s.send(r.rows[0].file_data); })));
app.delete('/api/admin/carrier-documents/:id',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const id=Number(q.params.id);if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid document.'});const client=await pool.connect();try{await client.query('BEGIN');const found=await client.query('SELECT id,carrier_id FROM carrier_documents WHERE id=$1 FOR UPDATE',[id]);if(!found.rowCount){await client.query('ROLLBACK');return s.status(404).json({error:'Document not found.'});}await client.query('UPDATE carriers SET equipment_evidence_document_id=NULL,equipment_evidence_type=NULL,equipment_evidence_ref=NULL,equipment_verified_at=NULL,equipment_verified_by=NULL WHERE id=$1 AND equipment_evidence_document_id=$2',[found.rows[0].carrier_id,id]);await client.query('DELETE FROM carrier_documents WHERE id=$1',[id]);await client.query('COMMIT');await log(q,'carrier_document_deleted',{carrier_id:found.rows[0].carrier_id,document_id:id});s.json({ok:true});}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}})));

app.patch('/api/carriers/:id/equipment',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const id=Number(q.params.id),allowed=new Set(['Dry Van','Reefer','Box Truck','Hotshot','Flatbed','Step Deck','Power Only','Other']),requested=Array.isArray(q.body.equipment)?q.body.equipment:[q.body.equipment],equipment=[...new Set(requested.map(x=>String(x||'').trim()).filter(Boolean))];if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid carrier.'});if(equipment.some(x=>!allowed.has(x)))return s.status(400).json({error:'Invalid equipment type.'});let docId=null;if(equipment.length){docId=Number(q.body.documentId);if(!Number.isSafeInteger(docId)||!(await pool.query('SELECT id FROM carrier_documents WHERE id=$1 AND carrier_id=$2',[docId,id])).rowCount)return s.status(400).json({error:'Upload and select a real document belonging to this carrier.'});}const value=equipment.length?equipment.join(', '):null;const r=await pool.query('UPDATE carriers SET equipment=$1,equipment_evidence_type=CASE WHEN $2::bigint IS NULL THEN NULL ELSE (SELECT document_type FROM carrier_documents WHERE id=$2) END,equipment_evidence_ref=CASE WHEN $2::bigint IS NULL THEN NULL ELSE (SELECT file_name FROM carrier_documents WHERE id=$2) END,equipment_evidence_document_id=$2,equipment_verified_at=CASE WHEN $1::text IS NULL THEN NULL ELSE NOW() END,equipment_verified_by=CASE WHEN $1::text IS NULL THEN NULL ELSE $3 END WHERE id=$4 RETURNING id,equipment,equipment_evidence_type,equipment_verified_at',[value,docId,q.session.user.email,id]);if(!r.rowCount)return s.status(404).json({error:'Carrier not found.'});await log(q,'carrier_equipment_document_verified',{carrier_id:id,equipment,document_id:docId});s.json({ok:true,...r.rows[0]});})));

app.post('/api/workspace/remove-duplicates',(q,s)=>auth(q,s,async()=>{
 const client=await pool.connect();
 try{
  await client.query('BEGIN');
  const r=await client.query('SELECT id,mc_number,dot_number,phone,created_at FROM carriers ORDER BY created_at ASC NULLS LAST,id ASC');
  const rows=r.rows,parent=new Map(rows.map(x=>[String(x.id),String(x.id)]));
  const find=x=>{let p=parent.get(x);while(p!==parent.get(p))p=parent.get(p);let cur=x;while(parent.get(cur)!==p){const next=parent.get(cur);parent.set(cur,p);cur=next;}return p;};
  const union=(a,b)=>{const ra=find(a),rb=find(b);if(ra!==rb)parent.set(rb,ra);};
  const seen=new Map();
  for(const row of rows){
   const id=String(row.id), keys=[];
   const mc=String(row.mc_number||'').replace(/[^0-9]/g,'');if(mc)keys.push('mc:'+mc);
   const dot=String(row.dot_number||'').replace(/[^0-9]/g,'');if(dot)keys.push('dot:'+dot);
   const digits=String(row.phone||'').replace(/[^0-9]/g,'');if(digits.length>=10)keys.push('phone:'+digits.slice(-10));
   for(const key of keys){if(seen.has(key))union(id,seen.get(key));else seen.set(key,id);}
  }
  const groups=new Map();
  for(const row of rows){const root=find(String(row.id));if(!groups.has(root))groups.set(root,[]);groups.get(root).push(row);}
  const duplicateIds=[],canonicalIds=[];
  for(const group of groups.values()){
   if(group.length<2)continue;
   group.sort((a,b)=>String(a.created_at||'').localeCompare(String(b.created_at||''))||Number(a.id)-Number(b.id));
   const canonical=String(group[0].id);
   for(const item of group.slice(1)){duplicateIds.push(String(item.id));canonicalIds.push(canonical);}
  }
  await client.query('UPDATE carriers SET duplicate_of_id=NULL WHERE duplicate_of_id IS NOT NULL');
  if(duplicateIds.length)await client.query('UPDATE carriers c SET duplicate_of_id=v.canonical_id::bigint FROM unnest($1::bigint[],$2::bigint[]) AS v(id,canonical_id) WHERE c.id=v.id',[duplicateIds,canonicalIds]);
  await client.query('INSERT INTO activity_logs(user_id,email,action,details) VALUES($1,$2,$3,$4)',[q.session.user.id,q.session.user.email,'duplicate_cleanup',{removed:duplicateIds.length,kept:rows.length-duplicateIds.length}]);
  await client.query('COMMIT');
  s.json({ok:true,removed:duplicateIds.length,kept:rows.length-duplicateIds.length});
 }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));
app.get('/api/workspace/duplicates',(q,s)=>auth(q,s,async()=>{const mc=String(q.query.mc||'').trim(),dot=String(q.query.dot||'').trim(),phone=String(q.query.phone||'').trim();if(!mc&&!dot&&!phone)return s.status(400).json({error:'Enter MC, DOT, or phone.'});const terms=[],args=[];if(mc){args.push(mc);terms.push('upper(mc_number)=upper($1)')}if(dot){args.push(dot);terms.push('dot_number=$'+args.length)}if(phone){args.push('%'+phone.replace(/\D/g,'').slice(-10)+'%');terms.push("regexp_replace(COALESCE(phone,''),'[^0-9]','','g') LIKE $"+args.length)}const r=await pool.query('SELECT id,mc_number,dot_number,legal_name,phone,city,state FROM carriers WHERE '+terms.join(' OR ')+' LIMIT 50',args);s.json({duplicate:r.rowCount>0,matches:r.rows});}));
app.get('/api/workspace/followups',(q,s)=>auth(q,s,async()=>{const r=await pool.query("SELECT f.id,f.due_at,f.note,f.status,c.mc_number,c.dot_number,c.legal_name FROM carrier_followups f JOIN carriers c ON c.id=f.carrier_id WHERE f.user_id=$1 ORDER BY f.status,f.due_at LIMIT 300",[q.session.user.id]);s.json({followups:r.rows});}));
app.post('/api/workspace/followups',(q,s)=>auth(q,s,async()=>{const ref=String(q.body.carrier_ref||'').trim(),due=Date.parse(q.body.due_at);if(!ref||!Number.isFinite(due))return s.status(400).json({error:'Enter MC/DOT and due date.'});const c=await pool.query('SELECT id FROM carriers WHERE upper(mc_number)=upper($1) OR dot_number=$1 LIMIT 1',[ref]);if(!c.rowCount)return s.status(404).json({error:'Carrier not found in shared database.'});await pool.query('INSERT INTO carrier_followups(carrier_id,user_id,due_at,note) VALUES($1,$2,$3,$4)',[c.rows[0].id,q.session.user.id,new Date(due),String(q.body.note||'').slice(0,1000)]);s.json({ok:true});}));
app.patch('/api/workspace/followups/:id',(q,s)=>auth(q,s,async()=>{const r=await pool.query("UPDATE carrier_followups SET status='done',completed_at=NOW() WHERE id=$1 AND user_id=$2 RETURNING id",[Number(q.params.id),q.session.user.id]);if(!r.rowCount)return s.status(404).json({error:'Reminder not found.'});s.json({ok:true});}));
app.get('/api/admin/assignments',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const [members,assignments]=await Promise.all([pool.query("SELECT id,email FROM users WHERE role='member' AND active=TRUE ORDER BY email"),pool.query('SELECT a.id,c.mc_number,c.dot_number,c.legal_name,u.email,a.created_at FROM carrier_assignments a JOIN carriers c ON c.id=a.carrier_id JOIN users u ON u.id=a.assigned_to ORDER BY a.created_at DESC LIMIT 500')]);s.json({members:members.rows,assignments:assignments.rows});})));
app.get('/api/workspace/assignments',(q,s)=>auth(q,s,async()=>{const r=await pool.query('SELECT a.id,a.created_at,c.id AS carrier_id,c.mc_number,c.dot_number,c.legal_name,c.city,c.state,c.phone FROM carrier_assignments a JOIN carriers c ON c.id=a.carrier_id WHERE a.assigned_to=$1 ORDER BY a.created_at DESC LIMIT 500',[q.session.user.id]);s.json({assignments:r.rows});}));
app.post('/api/admin/assignments',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const ref=String(q.body.carrier_ref||'').trim(),uid=Number(q.body.member_id);const c=await pool.query('SELECT id FROM carriers WHERE upper(mc_number)=upper($1) OR dot_number=$1 LIMIT 1',[ref]);const u=await pool.query("SELECT id FROM users WHERE id=$1 AND role='member' AND active=TRUE",[uid]);if(!c.rowCount||!u.rowCount)return s.status(400).json({error:'Valid carrier MC/DOT and active team member required.'});await pool.query('INSERT INTO carrier_assignments(carrier_id,assigned_to,assigned_by) VALUES($1,$2,$3) ON CONFLICT(carrier_id) DO UPDATE SET assigned_to=EXCLUDED.assigned_to,assigned_by=EXCLUDED.assigned_by,created_at=NOW()',[c.rows[0].id,uid,q.session.user.id]);s.json({ok:true});})));
app.get('/api/admin/performance',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const members=await pool.query("SELECT u.id,u.email,COUNT(DISTINCT ls.carrier_id) FILTER(WHERE ls.status='called')::int AS called,COUNT(DISTINCT f.id) FILTER(WHERE f.status='pending')::int AS pending,COUNT(DISTINCT a.carrier_id)::int AS assigned FROM users u LEFT JOIN carrier_lead_status ls ON ls.user_id=u.id LEFT JOIN carrier_followups f ON f.user_id=u.id LEFT JOIN carrier_assignments a ON a.assigned_to=u.id WHERE u.role='member' GROUP BY u.id,u.email ORDER BY u.email");s.json({members:members.rows});})));
app.post('/api/carriers/:id/mark-called',(q,s)=>auth(q,s,async()=>{const id=Number(q.params.id);if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid carrier.'});const exists=await pool.query('SELECT id FROM carriers WHERE id=$1',[id]);if(!exists.rowCount)return s.status(404).json({error:'Carrier not found.'});await pool.query("INSERT INTO carrier_lead_status(carrier_id,user_id,status,called_at,updated_at) VALUES($1,$2,'called',NOW(),NOW()) ON CONFLICT(carrier_id,user_id) DO UPDATE SET status='called',called_at=NOW(),updated_at=NOW()",[id,q.session.user.id]);await log(q,'carrier_marked_called',{carrier_id:id});s.json({ok:true,status:'called'});}));
app.post('/api/admin/import-csv',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const csv=String(q.body.csv||'');if(!csv||csv.length>15*1024*1024)return s.status(400).json({error:'CSV required, maximum 15 MB.'});const rows=parse(csv,{columns:true,skip_empty_lines:true,relax_column_count:true}),c={mc:process.env.FMCSA_MC_COLUMN||'mc_number',dot:process.env.FMCSA_DOT_COLUMN||'dot_number',name:process.env.FMCSA_NAME_COLUMN||'legal_name',status:process.env.FMCSA_STATUS_COLUMN||'operating_status',state:process.env.FMCSA_STATE_COLUMN||'phy_state',city:process.env.FMCSA_CITY_COLUMN||'phy_city',phone:process.env.FMCSA_PHONE_COLUMN||'telephone',email:process.env.FMCSA_EMAIL_COLUMN||'email_address',equipment:process.env.FMCSA_EQUIPMENT_COLUMN||'equipment',authorityDate:process.env.FMCSA_AUTHORITY_DATE_COLUMN||'authority_start_date',officer1:process.env.FMCSA_OFFICER1_COLUMN||'company_officer_1',officer2:process.env.FMCSA_OFFICER2_COLUMN||'company_officer_2',drivers:process.env.FMCSA_DRIVERS_COLUMN||'total_drivers',trucks:process.env.FMCSA_TRUCKS_COLUMN||'truck_units',freight:process.env.FMCSA_FREIGHT_COLUMN||'crgo_genfreight'};let count=0;for(const x of rows){const mc=String(x[c.mc]||'').trim();if(!mc)continue;const duplicate=await pool.query("SELECT id FROM carriers c WHERE c.duplicate_of_id IS NULL AND c.mc_number<>$1 AND ((NULLIF(regexp_replace(COALESCE($2,''),'[^0-9]','','g'),'') IS NOT NULL AND regexp_replace(COALESCE(c.dot_number,''),'[^0-9]','','g')=regexp_replace(COALESCE($2,''),'[^0-9]','','g')) OR (length(regexp_replace(COALESCE($3,''),'[^0-9]','','g'))>=10 AND length(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'))>=10 AND right(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'),10)=right(regexp_replace(COALESCE($3,''),'[^0-9]','','g'),10))) LIMIT 1",[mc,x[c.dot]||null,x[c.phone]||null]);if(duplicate.rowCount)continue;const freight=String(x[c.freight]||'').trim().toUpperCase();await pool.query(`INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,source_updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10,'')::date,$11,$12,NULLIF($13,'')::int,NULLIF($14,'')::int,$15,NOW()) ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=COALESCE(EXCLUDED.phone,carriers.phone),email=COALESCE(EXCLUDED.email,carriers.email),equipment=COALESCE(EXCLUDED.equipment,carriers.equipment),equipment_evidence_type=CASE WHEN EXCLUDED.equipment IS NOT NULL THEN NULL ELSE carriers.equipment_evidence_type END,equipment_evidence_ref=CASE WHEN EXCLUDED.equipment IS NOT NULL THEN NULL ELSE carriers.equipment_evidence_ref END,equipment_verified_at=CASE WHEN EXCLUDED.equipment IS NOT NULL THEN NULL ELSE carriers.equipment_verified_at END,equipment_verified_by=CASE WHEN EXCLUDED.equipment IS NOT NULL THEN NULL ELSE carriers.equipment_verified_by END,authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()`,[mc,x[c.dot]||null,x[c.name]||null,x[c.status]||null,x[c.state]||null,x[c.city]||null,x[c.phone]||null,x[c.email]||null,x[c.equipment]||null,String(x[c.authorityDate]||'').replace(/^(\\d{4})(\\d{2})(\\d{2})$/,'$1-$2-$3'),x[c.officer1]||null,x[c.officer2]||null,x[c.drivers]||null,x[c.trucks]||null,['X','Y','YES','TRUE','1'].includes(freight)]);count++;}await log(q,'csv_import',{count});s.json({imported:count,note:'Authority grant date must come from FMCSA authority history; ADD_DATE is not the MC authority date.'});})));
const US_STATE_CODES=new Set('AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY'.split(' '));
const FMCSA={census:'az4n-8mr2',authority:'inys-ebih',history:'yu5v-wbh6'};
let activeFmcsaAbortController=null,activeFmcsaScanJobId=null;
const memberFmcsaScanWorkers=new Set();
function fmcsaStoppedError(){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';return e;}
const fmcsaResponseControls=new WeakMap();
async function fmcsaFetch(url){
 const requestController=new AbortController(),timeout=setTimeout(()=>requestController.abort(),60000),active=activeFmcsaAbortController;
 const stopListener=()=>requestController.abort();
 if(active){if(active.signal.aborted){clearTimeout(timeout);throw fmcsaStoppedError();}active.signal.addEventListener('abort',stopListener,{once:true});}
 try{const headers={'Accept':'application/json','User-Agent':'BluePeakCarrierFinder/1.0'};const rawSocrataToken=process.env.SOCRATA_APP_TOKEN;const socrataToken=typeof rawSocrataToken==='string'?rawSocrataToken.trim():'';if(socrataToken&&/^[\x20-\x7E]+$/.test(socrataToken)){headers['X-App-Token']=socrataToken;}else if(socrataToken){console.warn('SOCRATA_APP_TOKEN contains unsupported characters; ignoring it. Set a valid ASCII Socrata App Token in Railway.');}const response=await fetch(url,{headers,signal:requestController.signal});fmcsaResponseControls.set(response,{requestController,timeout,active,stopListener});return response;}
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
 if(activeFmcsaScanJobId){
  const r=await pool.query("SELECT status FROM fmcsa_scan_jobs WHERE id=$1",[activeFmcsaScanJobId]);
  if(!r.rowCount||['stopping','stopped','completed','failed'].includes(String(r.rows[0].status||'').toLowerCase())){const e=Error('This member scan is no longer active.');e.code='FMCSA_SCAN_STOPPED';throw e;}
  return;
 }
 const r=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(['stopping','stopped','completed','failed'].includes(String(r.rows[0]?.status||'').toLowerCase()))throw fmcsaStoppedError();
}
function normalizeDotNumber(value){const digits=String(value??'').replace(/\D/g,'');return digits||null;}
function normalizeMcDocket(value){const m=String(value??'').trim().toUpperCase().match(/MC[\s-]*0*(\d+)/);return m?'MC'+m[1]:null;}
function fmcsaUtcMonthsAgo(months){const now=new Date(),target=new Date(Date.UTC(now.getUTCFullYear(),now.getUTCMonth()-months,1)),lastDay=new Date(Date.UTC(target.getUTCFullYear(),target.getUTCMonth()+1,0)).getUTCDate();target.setUTCDate(Math.min(now.getUTCDate(),lastDay));return target.toISOString().slice(0,10);}
function authorityGrantMatchesMode(grantDay,mode,todayUtc){const match=/^age-(1|2|4|5|6|7|8|9|10|11|12)-(2|4|6|7|8|9|10|11|12|13)$/.exec(String(mode||''));if(!match)return true;const younger=Number(match[1]),older=Number(match[2]);if(younger>=older)return false;return grantDay<=fmcsaUtcMonthsAgo(younger)&&grantDay>fmcsaUtcMonthsAgo(older)&&grantDay<=todayUtc;}
function normalizeAuthorityDate(value){const v=String(value??'').trim();if(/^\d{8}$/.test(v))return v.slice(0,4)+'-'+v.slice(4,6)+'-'+v.slice(6,8);if(/^\d{4}-\d{2}-\d{2}/.test(v))return v.slice(0,10);const d=new Date(v);return Number.isNaN(d.getTime())?null:d.toISOString().slice(0,10);}
// Keep a small, short-lived page cache so restarting the same scan does not
// immediately re-download pages that were already fetched successfully.
const socrataPageCache=new Map();
let socrataNextRequestAt=0;
// Start conservatively to reduce HTTP 429 responses from the public Socrata API.
let socrataAdaptiveGapMs=10000,socrataSuccessStreak=0;
let socrataRequestQueue=Promise.resolve();
function abortableDelay(ms,signal=activeFmcsaAbortController?.signal){
 if(signal?.aborted)return Promise.reject(fmcsaStoppedError());
 return new Promise((resolve,reject)=>{
  let settled=false;
  const finish=(fn,value)=>{if(settled)return;settled=true;clearTimeout(timer);signal?.removeEventListener('abort',onAbort);fn(value);};
  const onAbort=()=>finish(reject,fmcsaStoppedError());
  const timer=setTimeout(()=>finish(resolve),Math.max(0,ms));
  signal?.addEventListener('abort',onAbort,{once:true});
  if(signal?.aborted)onAbort();
 });
}
async function waitForSocrataSlot(signal=activeFmcsaAbortController?.signal){
 let release;
 const previous=socrataRequestQueue;
 socrataRequestQueue=new Promise(resolve=>{release=resolve;});
 await previous;
 try{
  if(signal?.aborted)throw fmcsaStoppedError();
  const wait=Math.max(0,socrataNextRequestAt-Date.now());
  if(wait)await abortableDelay(wait,signal);
  if(signal?.aborted)throw fmcsaStoppedError();
  socrataNextRequestAt=Date.now()+socrataAdaptiveGapMs;
 }finally{release();}
}
async function cacheSocrataPage(key,dataset,rows){
 const now=Date.now();
 for(const [k,v] of socrataPageCache){if(now-v.savedAt>24*60*60*1000)socrataPageCache.delete(k);}
 socrataPageCache.set(key,{rows,savedAt:now});
 while(socrataPageCache.size>24)socrataPageCache.delete(socrataPageCache.keys().next().value);
 const cacheKeyHash=crypto.createHash('sha256').update(String(key)).digest('hex');
 await pool.query('INSERT INTO fmcsa_socrata_page_cache(cache_key_hash,cache_key,dataset,rows,saved_at) VALUES($1,$2,$3,$4,NOW()) ON CONFLICT(cache_key_hash) DO UPDATE SET cache_key=EXCLUDED.cache_key,rows=EXCLUDED.rows,dataset=EXCLUDED.dataset,saved_at=NOW()',[cacheKeyHash,key,dataset,JSON.stringify(rows)]);
 await pool.query("DELETE FROM fmcsa_socrata_page_cache WHERE saved_at<NOW()-INTERVAL '24 hours'");
}
async function socrataEach(dataset,where,select,order,group,onRows,onProgress){
 let offset=0,limit=50000;const configuredSocrataToken=String(process.env.SOCRATA_APP_TOKEN||'').trim(),hasAppToken=!!configuredSocrataToken&&/^[\x20-\x7E]+$/.test(configuredSocrataToken),maxAttempts=hasAppToken?12:3;
 for(;;){
  await assertFmcsaNotStopping();
  const u=new URL('https://data.transportation.gov/resource/'+dataset+'.json');
  u.searchParams.set('$limit',String(limit));u.searchParams.set('$offset',String(offset));
  if(where)u.searchParams.set('$where',where);
  if(select)u.searchParams.set('$select',select);
  if(order)u.searchParams.set('$order',order);
  if(group)u.searchParams.set('$group',group);
  const cacheKey=u.toString(),cached=socrataPageCache.get(cacheKey);
  let rows=cached&&Date.now()-cached.savedAt<24*60*60*1000?cached.rows:null,lastError=null,completed=!!rows;
  if(!completed){
   const cacheKeyHash=crypto.createHash('sha256').update(String(cacheKey)).digest('hex');
    const saved=await pool.query("SELECT rows FROM fmcsa_socrata_page_cache WHERE cache_key_hash=$1 AND saved_at>NOW()-INTERVAL '24 hours'",[cacheKeyHash]);
   if(saved.rowCount&&Array.isArray(saved.rows[0].rows)){rows=saved.rows[0].rows;completed=true;socrataPageCache.set(cacheKey,{rows,savedAt:Date.now()});console.log('FMCSA: resumed saved Socrata page for '+dataset+' at offset '+offset+'.');}
  }
  if(completed)console.log('FMCSA: using cached Socrata page for '+dataset+' at offset '+offset+'.');
  for(let attempt=0;!completed&&attempt<maxAttempts;attempt++){
   await assertFmcsaNotStopping();
   let response=null;
   try{
    await waitForSocrataSlot(activeFmcsaAbortController?.signal);
    response=await fmcsaFetch(u);
    if(response.ok){
     rows=await fmcsaReadBody(response,true);
     if(!Array.isArray(rows))throw Error('Unexpected FMCSA response for '+dataset);
     await cacheSocrataPage(cacheKey,dataset,rows);
     socrataSuccessStreak++;
     if(socrataSuccessStreak>=20){socrataAdaptiveGapMs=Math.max(10000,socrataAdaptiveGapMs-1000);socrataSuccessStreak=0;}
     completed=true;
     break;
    }
    const status=response.status,retryHeader=response.headers.get('Retry-After');
    const detail=await fmcsaReadBody(response,false).catch(()=> '');
    lastError=Error('FMCSA dataset '+dataset+' returned HTTP '+status+(detail?' — '+detail.slice(0,350):''));
    if(status===429)lastError.code='FMCSA_RATE_LIMITED';
    if(![429,500,502,503,504].includes(status))throw lastError;
    let waitMs=status===429?Math.min(1800000,60000*Math.pow(2,attempt)):Math.min(30000,2000*Math.pow(2,attempt));
    if(status===429){socrataAdaptiveGapMs=Math.min(60000,Math.max(10000,socrataAdaptiveGapMs+10000));socrataSuccessStreak=0;}
    if(retryHeader){const seconds=Number(retryHeader),retryDate=Date.parse(retryHeader);if(Number.isFinite(seconds)&&seconds>=0)waitMs=Math.max(waitMs,seconds*1000);else if(Number.isFinite(retryDate))waitMs=Math.max(waitMs,retryDate-Date.now());}
    waitMs=Math.max(1000,Math.min(3600000,waitMs));
    if(!retryHeader)waitMs=Math.round(waitMs*(0.9+Math.random()*0.2));
    const retryLimitText=String(maxAttempts),tokenHint=hasAppToken?'':' Add a valid SOCRATA_APP_TOKEN in Railway Variables for a dedicated Socrata request pool.';
    await updateFmcsaSyncJob('running','FMCSA rate limit (HTTP '+status+') for dataset '+dataset+'. Scanner is pausing '+Math.ceil(waitMs/1000)+' seconds, then will retry '+(attempt+1)+' of '+retryLimitText+'.'+tokenHint,null,null);
    console.warn('FMCSA HTTP '+status+' for '+dataset+'; Socrata request ID '+(response.headers.get('X-Socrata-RequestId')||'unavailable')+'; app token configured '+(hasAppToken?'yes':'no')+'; response '+String(detail||'').slice(0,250)+'; retrying in '+waitMs+'ms (attempt '+(attempt+1)+'/'+maxAttempts+').');
    // Apply the upstream cooldown globally BEFORE this worker sleeps. All
    // personal and admin scans share this process and must honor Retry-After;
    // otherwise another worker can keep hitting the same blocked Socrata IP.
    if(status===429){
     socrataNextRequestAt=Math.max(socrataNextRequestAt,Date.now()+waitMs);
    }
    await abortableDelay(waitMs,activeFmcsaAbortController?.signal);
   }catch(e){
    if(e.code==='FMCSA_SCAN_STOPPED')throw e;
    if(lastError===e)throw e;
    lastError=e;
    if(attempt===maxAttempts-1)throw Error(lastError.message+(hasAppToken?'':' Add SOCRATA_APP_TOKEN in Railway Variables to obtain a dedicated application request pool.'));
    const waitMs=Math.min(30000,5000*Math.pow(2,attempt));
    const errorName=String(e?.name||'Error').slice(0,80);
    const errorCode=String(e?.cause?.code||e?.code||'').slice(0,80);
    const errorMessage=String(e?.cause?.message||e?.message||e||'Unknown network error').replace(/[\\r\\n]+/g,' ').slice(0,240);
    console.warn('FMCSA network/request failure for '+dataset+' (attempt '+(attempt+1)+'/'+maxAttempts+'): '+errorName+(errorCode?' ['+errorCode+']':'')+' — '+errorMessage);
    await updateFmcsaSyncJob('running','FMCSA request issue for '+dataset+': '+errorMessage+'. Retrying in '+Math.ceil(waitMs/1000)+' seconds (attempt '+(attempt+1)+' of '+maxAttempts+').',null,null);
    await abortableDelay(waitMs,activeFmcsaAbortController?.signal);
   }
  }
  if(!completed)throw lastError||Error('FMCSA request failed for '+dataset+' after '+maxAttempts+' attempts.');
  await assertFmcsaNotStopping();
  if(rows.length)await onRows(rows);
  offset+=rows.length;
  if(onProgress)await onProgress(offset,rows.length);
  if(rows.length<limit)break;
 }
}
async function runFmcsaSync(stateCode,scanMode='last-5-months',scanJobId=null){
 const selectedState=String(stateCode||'').trim().toUpperCase();
 const mode=(scanMode==='today'||scanMode==='all-active'||scanMode==='last-5-months'||scanMode==='five-plus-months'||scanMode==='older-12'||/^age-(1|2|4|5|6|7|8|9|10|11|12)-(2|4|6|7|8|9|10|11|12|13)$/.test(String(scanMode||'')))?scanMode:'last-5-months';
 if(!US_STATE_CODES.has(selectedState))throw Error('A valid single US state is required. All-state scans are disabled.');
 const lockClient=await pool.connect();
 const lock=await lockClient.query("SELECT pg_try_advisory_lock(74025126) AS locked");
 if(!lock.rows[0].locked){lockClient.release();return {skipped:true,reason:'A sync is already running.'};}
 const started=new Date(),scanController=new AbortController();
 activeFmcsaAbortController=scanController;activeFmcsaScanJobId=scanJobId;
 let imported=0,censusRows=0,matchedCensusRows=0,authorityRows=0,historyRows=0,historyDateRows=0,invalidMcDockets=0,missingGrantDate=0;const todayVerifiedMcNumbers=new Set();
 try{
  await assertFmcsaNotStopping();
  // Fail closed: invalidate today's Zero Days rows before any external FMCSA calls.
  // Keep this inside try/finally so a database error cannot strand the advisory lock or stop controller.
  if(mode==='today'){
   const scanDate=new Intl.DateTimeFormat('en-CA',{timeZone:'America/New_York',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
   const cleared=await pool.query("UPDATE carriers SET zero_day_verified=FALSE WHERE UPPER(state)=$1 AND authority_start_date=$2::date RETURNING mc_number",[selectedState,scanDate]);
   console.log('FMCSA Zero Days: cleared '+cleared.rowCount+' prior verification flags for '+selectedState+' on '+scanDate+' before refresh.');
  }
  // Current authority status and grant history are read from FMCSA's modern Motus datasets:
  // Motus Carrier - All With History (inys-ebih) and Motus AuthHist - All With History (yu5v-wbh6).
  const censusByDot=new Map();
  const censusWhere="status_code = 'A' AND crgo_genfreight = 'X' AND phy_state = '"+selectedState+"'";
  await updateFmcsaSyncJob('running','Step 1/3: Loading eligible active general-freight carriers in '+selectedState+' only...',null,null);
  console.log('FMCSA: loading eligible Census rows for '+selectedState+'.');
  await socrataEach(FMCSA.census,censusWhere,
   "dot_number,legal_name,phy_street,phy_city,phy_state,phy_zip,phone,email_address,company_officer_1,company_officer_2,total_drivers,truck_units,crgo_genfreight",
   "dot_number",null,async rows=>{
    censusRows+=rows.length;
    for(const x of rows){     const dot=normalizeDotNumber(x.dot_number);
     if(!dot||censusByDot.has(dot))continue;
     censusByDot.set(dot,x);
    }
   },async(total)=>{const stage='Step 1/3: '+selectedState+' Census rows checked: '+total+'; eligible DOTs: '+censusByDot.size;console.log('FMCSA progress:',stage);await updateFmcsaSyncJob('running',stage,null,null);});
  if(!censusByDot.size){
   if(mode==='today'){const scanDate=new Intl.DateTimeFormat('en-CA',{timeZone:'America/New_York',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());await pool.query("UPDATE carriers SET zero_day_verified=FALSE WHERE UPPER(state)=$1 AND authority_start_date=$2::date",[selectedState,scanDate]);}
   console.log('FMCSA: no eligible Census rows for '+selectedState+'; existing records left untouched.');
   return {ok:true,state:selectedState,imported:0,censusRows,matchedCensusRows:0,authorityRows:0,historyRows:0,historyDateRows:0,note:'No eligible Census rows were returned; existing records were left untouched.'};
  }
  const chunks=(items,size)=>{const out=[];for(let i=0;i<items.length;i+=size)out.push(items.slice(i,i+size));return out;};
  const dotChunks=chunks(Array.from(censusByDot.keys()),1000),authByDot=new Map();
  await updateFmcsaSyncJob('running','Step 2/3: Checking MC property-authority dockets for '+selectedState+' DOT numbers...',null,null);
  for(let i=0;i<dotChunks.length;i++){
   const quotedDots=dotChunks[i].map(x=>"'"+x+"'").join(',');
   const where="upper(op_auth_type) like '%PROPERTY%' AND upper(op_auth_type) NOT LIKE '%BROKER%' AND usdot_number IN ("+quotedDots+")";
   await socrataEach(FMCSA.authority,where,"docket_number,usdot_number,op_auth_type,op_auth_status","docket_number",null,async rows=>{
    authorityRows+=rows.length;
    for(const a of rows){
     const dot=normalizeDotNumber(a.usdot_number),docket=String(a.docket_number||'').trim().toUpperCase(),mc=normalizeMcDocket(docket),currentStatus=String(a.op_auth_status||'').trim().toUpperCase();
     if(!dot||!censusByDot.has(dot))continue;
     if(!mc){invalidMcDockets++;continue;}
     const arr=authByDot.get(dot)||[];
     const existing=arr.find(x=>x.docket===docket);
     if(existing){if(currentStatus==='ACTIVE'||!existing.currentStatus)existing.currentStatus=currentStatus;}
     else arr.push({docket,mc,currentStatus});
     authByDot.set(dot,arr);
    }
   });
   const stage='Step 2/3: Authority batches '+(i+1)+'/'+dotChunks.length+'; property-authority rows: '+authorityRows;
   await updateFmcsaSyncJob('running',stage,null,null);
  }
  // The authority and history feeds contain multiple rows per carrier/docket.
  // Resolve the current status per docket from its latest dated history event,
  // rather than allowing a pending secondary docket to downgrade an active MC.
  const docketSet=new Set();
  for(const arr of authByDot.values())for(const a of arr)docketSet.add(a.docket);
  const docketChunks=chunks(Array.from(docketSet),1000),startByDocket=new Map(),latestHistoryByDocket=new Map();
  await updateFmcsaSyncJob('running','Step 3/3: Resolving latest authority status and original Granted dates for '+selectedState+'...',null,null);
  for(let i=0;i<docketChunks.length;i++){
   const quotedDockets=docketChunks[i].map(x=>"'"+x.replace(/'/g,"''")+"'").join(',');
   const where="upper(op_auth_type) like '%PROPERTY%' AND upper(op_auth_type) NOT LIKE '%BROKER%' AND docket_number IN ("+quotedDockets+")";
   await socrataEach(FMCSA.history,where,"docket_number,op_auth_status,reason,status_change_date","docket_number,status_change_date",null,async rows=>{
    historyRows+=rows.length;
    for(const h of rows){
     const docket=String(h.docket_number||'').trim().toUpperCase(),iso=normalizeAuthorityDate(h.status_change_date);
     if(!docket||!iso)continue;
     historyDateRows++;
     const status=String(h.op_auth_status||'').trim().toUpperCase(),reason=String(h.reason||'').trim().toUpperCase();
     let current=latestHistoryByDocket.get(docket);
     if(!current){current={latestDate:iso,latestStatus:status,latestReason:reason,latestConflict:false,firstGrantDate:null};latestHistoryByDocket.set(docket,current);}
     if(reason==='GRANTED'&&status==='ACTIVE'&&(!current.firstGrantDate||iso<current.firstGrantDate))current.firstGrantDate=iso;
     if(iso>current.latestDate){current.latestDate=iso;current.latestStatus=status;current.latestReason=reason;current.latestConflict=false;}
     else if(iso===current.latestDate&&(status!==current.latestStatus||reason!==current.latestReason)){current.latestConflict=true;}
    }
   });
   const stage='Step 3/3: History batches '+(i+1)+'/'+docketChunks.length+'; dockets with history: '+latestHistoryByDocket.size+'; grant dates matched: '+Array.from(latestHistoryByDocket.values()).filter(x=>x.firstGrantDate).length;
   await updateFmcsaSyncJob('running',stage,null,null);
  }
  for(const [docket,event] of latestHistoryByDocket)if(event.firstGrantDate)startByDocket.set(docket,event.firstGrantDate);
  if(docketSet.size&&(!historyRows||!historyDateRows))throw Error('No valid operating-authority history rows matched the selected state. Existing ACTIVE records were left unchanged.');
  // A carrier MC is eligible only when every property-authority docket found
  // for that MC is confirmed ACTIVE by both the live Authority feed and latest
  // dated history. A single pending/inactive/conflicting docket blocks the MC;
  // this prevents an ACTIVE secondary docket from re-importing a Pending MC.
  const eligibleMcNumbers=new Set(),blockedMcNumbers=new Set(),latestNonActiveByMc=new Map(),currentlyActiveMcNumbers=new Set();
  for(const arr of authByDot.values())for(const a of arr){
   const event=latestHistoryByDocket.get(a.docket);
   // AuthHist is the dated event history for each individual authority docket.
   // The Carrier "All With History" feed can contain repeated historical rows;
   // do not let an older ACTIVE row override a newer PENDING/INACTIVE event.
   const isActive=!!event&&!event.latestConflict&&event.latestStatus==='ACTIVE';
   if(isActive){eligibleMcNumbers.add(a.mc);continue;}
   blockedMcNumbers.add(a.mc);
   const status=!event?'UNKNOWN':event.latestConflict?'CONFLICT':event.latestStatus||'UNKNOWN';
   const prior=latestNonActiveByMc.get(a.mc),eventDate=event?.latestDate||'';
   if(!prior||eventDate>prior.latestDate)latestNonActiveByMc.set(a.mc,{latestDate:eventDate,status});
   else if(eventDate===prior.latestDate&&status!==prior.status)prior.status='CONFLICT';
  }
  // Fail closed at MC level: any non-active docket blocks that MC even if
  // another docket for the same MC appears ACTIVE in a separate FMCSA row.
  for(const mc of blockedMcNumbers)eligibleMcNumbers.delete(mc);
  const nonActiveEntries=Array.from(latestNonActiveByMc.entries()).map(([mc,event])=>[mc,event.status]);
  for(const part of chunks(nonActiveEntries,250)){
   if(!part.length)continue;
   const mcNumbers=part.map(x=>x[0]),statuses=part.map(x=>x[1]);
   await pool.query("UPDATE carriers AS c SET operating_status=v.status,general_freight=FALSE,zero_day_verified=FALSE,source_updated_at=NOW() FROM unnest($1::text[],$2::text[]) AS v(mc,status) WHERE c.mc_number=v.mc AND UPPER(c.state)=$3",[mcNumbers,statuses,selectedState]);
  }
  const batch=[],seenMcNumbers=new Set();
  const flush=async()=>{
   if(!batch.length)return;
   const vals=[],groups=[];let p=1;
   for(const x of batch){groups.push('('+Array.from({length:17},()=>String.fromCharCode(36)+p++).join(',')+',NOW())');vals.push(...x);}
   const saved=await pool.query("INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,street_address,postal_code,source_updated_at) VALUES "+groups.join(',')+" ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=COALESCE(EXCLUDED.phone,carriers.phone),email=COALESCE(EXCLUDED.email,carriers.email),equipment=COALESCE(EXCLUDED.equipment,carriers.equipment),street_address=COALESCE(EXCLUDED.street_address,carriers.street_address),postal_code=COALESCE(EXCLUDED.postal_code,carriers.postal_code),authority_start_date=COALESCE(EXCLUDED.authority_start_date,carriers.authority_start_date),company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW() RETURNING id",vals);
   const savedRows=saved.rows;
   if(activeFmcsaScanJobId&&savedRows.length)await pool.query("INSERT INTO fmcsa_scan_results(scan_job_id,carrier_id) SELECT $1,unnest($2::bigint[]) ON CONFLICT(scan_job_id,carrier_id) DO NOTHING",[activeFmcsaScanJobId,savedRows.map(x=>x.id)]);
   imported+=batch.length;batch.length=0;await updateFmcsaSyncJob('running','Verified MC records saved: '+imported+' so far for '+selectedState+'.',null,null);
  };
  for(const [dot,x] of censusByDot){
   const authorities=authByDot.get(dot)||[];
   if(authorities.length)matchedCensusRows++;
   for(const a of authorities){
    // The latest dated FMCSA AuthHist event is the status authority for this docket.
    // Never accept a stale ACTIVE row from the Carrier All-With-History feed.
    const latest=latestHistoryByDocket.get(a.docket);
    if(!eligibleMcNumbers.has(a.mc)||!latest||latest.latestConflict||latest.latestStatus!=='ACTIVE')continue;
    currentlyActiveMcNumbers.add(a.mc);
    if(seenMcNumbers.has(a.mc))continue;
    const originalGrantDate=startByDocket.get(a.docket)||null;
    if(!originalGrantDate){missingGrantDate++;continue;}
    const grantDay=String(originalGrantDate).slice(0,10);
    // Full active import includes every authority age; the Carrier Search filters separate 0-5 and 6-12 month buckets.
    const todayUs=new Intl.DateTimeFormat('en-CA',{timeZone:'America/New_York',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date()),todayUtc=new Date().toISOString().slice(0,10);
    if(mode==='today'&&(!grantDay||grantDay!==todayUs||latest.latestDate!==grantDay||latest.latestReason!=='GRANTED'))continue;
    const nowUtc=new Date(),targetMonth=nowUtc.getUTCMonth()-5,targetYear=nowUtc.getUTCFullYear()+Math.floor(targetMonth/12),normalizedMonth=(targetMonth%12+12)%12,targetDay=Math.min(nowUtc.getUTCDate(),new Date(Date.UTC(targetYear,normalizedMonth+1,0)).getUTCDate()),fiveMonthsAgo=new Date(Date.UTC(targetYear,normalizedMonth,targetDay));
    if(mode==='last-5-months'&&(!grantDay||grantDay<fiveMonthsAgo.toISOString().slice(0,10)||grantDay>todayUtc))continue;
    if(mode==='five-plus-months'&&(!grantDay||grantDay>=fiveMonthsAgo.toISOString().slice(0,10)))continue;
    if(mode==='older-12'&&(!grantDay||grantDay>=fmcsaUtcMonthsAgo(12)))continue;
    if(/^age-/.test(mode)&&(!grantDay||!authorityGrantMatchesMode(grantDay,mode,todayUtc)))continue;
    // The 1–2 truck rule applies only to MCs up to and including five months old.
    // The 4–6 month scan straddles the cutoff, so only its 4–5 month portion is restricted.
    if(!isTruckCountEligibleForScan(mode,grantDay,x.truck_units))continue;
    seenMcNumbers.add(a.mc);
    if(mode==='today')todayVerifiedMcNumbers.add(a.mc);
    batch.push([a.mc,dot,x.legal_name||null,'ACTIVE',x.phy_state||selectedState,x.phy_city||null,x.phone||null,x.email_address||null,null,originalGrantDate,x.company_officer_1||null,x.company_officer_2||null,x.total_drivers?Number(x.total_drivers):null,(x.truck_units!==undefined&&x.truck_units!==null&&String(x.truck_units).trim()!==''?Number(x.truck_units):null),true,x.phy_street||null,x.phy_zip||null]);
    if(batch.length>=25)await flush();
   }
  }
  await flush();
  await assertFmcsaNotStopping();
  if(mode==='today'){
   const scanDate=new Intl.DateTimeFormat('en-CA',{timeZone:'America/New_York',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
   await pool.query("UPDATE carriers SET zero_day_verified=FALSE WHERE UPPER(state)=$1 AND authority_start_date=$2::date",[selectedState,scanDate]);
   const verified=Array.from(todayVerifiedMcNumbers);
   if(verified.length)await pool.query("UPDATE carriers SET zero_day_verified=TRUE WHERE UPPER(state)=$1 AND authority_start_date=$2::date AND mc_number=ANY($3::text[])",[selectedState,scanDate,verified]);
  }
  if(mode==='all-active'){
   await updateFmcsaSyncJob('running','Reconciling current ACTIVE MCs for '+selectedState+'...',null,null);
   await assertFmcsaNotStopping();
   await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,zero_day_verified=FALSE,source_updated_at=NOW() WHERE UPPER(state)=$1 AND UPPER(COALESCE(operating_status,''))='ACTIVE' AND general_freight=TRUE AND NOT (mc_number=ANY($2::text[]))",[selectedState,Array.from(currentlyActiveMcNumbers)]);
  }
  if(imported===0)console.log('FMCSA: no eligible active property-authority leads imported for '+selectedState+'. Current non-active Motus statuses were reconciled; no new lead records were added.');
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_sync',$2)",[process.env.ADMIN_EMAIL||'kevinreed.bph@gmail.com',JSON.stringify({state:selectedState,scan_mode:mode,imported,census_rows:censusRows,matched_census_rows:matchedCensusRows,authority_rows:authorityRows,history_rows:historyRows,history_dates:historyDateRows,invalid_mc_dockets:invalidMcDockets,missing_original_grant_dates:missingGrantDate,started_at:started.toISOString()})]);
  return {ok:true,state:selectedState,scanMode:mode,imported,censusRows,authorityRows,historyRows,matchedCensusRows,historyDateRows,invalidMcDockets,missingGrantDate};
 }finally{
  if(activeFmcsaAbortController===scanController){activeFmcsaAbortController=null;activeFmcsaScanJobId=null;}
  try{await lockClient.query("SELECT pg_advisory_unlock(74025126)");}finally{lockClient.release();}
 }
}
async function scheduledScan(){
 if(process.env.FMCSA_SYNC_ENABLED==='false'){console.log('FMCSA sync disabled by explicit configuration.');return;}
 const states='AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY'.split(' ');
 const current=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status)){console.log('Scheduled 50-state scan skipped: another scan is active.');return;}
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error,scan_state,scan_mode) VALUES(1,'running',$1,NOW(),NULL,NULL,NULL,NULL,'scheduled-50') ON CONFLICT(id) DO UPDATE SET status='running',stage=EXCLUDED.stage,started_at=NOW(),finished_at=NULL,result=NULL,error=NULL,scan_state=NULL,scan_mode='scheduled-50' WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",['Scheduled daily 0-5 month refresh queued for all 50 states.']);
 if(!claimed.rowCount)return;
 const results=[],failures=[];
 try{
  for(let i=0;i<states.length;i++){   const state=states[i];
   const status=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
   if(status.rows[0]?.status==='stopping')break;
   await updateFmcsaSyncJob('running','Daily 0-5 month refresh: state '+(i+1)+'/50 — '+state+'.',null,null);
   try{
    const result=await runFmcsaSync(state,'last-5-months');
    if(result.skipped)throw Error(result.reason||'A scan is already running.');
    results.push({state,imported:result.imported||0});
    console.log('Daily 0-5 month refresh '+(i+1)+'/50 completed for '+state+': '+(result.imported||0)+' matching active MC records.');
   }catch(e){
    if(e.code==='FMCSA_SCAN_STOPPED')break;
    failures.push({state,error:e.message});
    console.error('Daily 0-5 month refresh failed for '+state+':',e);
   }
  }
  const status=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
  const summary={states_completed:results.length,states_failed:failures.length,imported:results.reduce((n,x)=>n+x.imported,0),results,failures};
  if(status.rows[0]?.status==='stopping'){
   await updateFmcsaSyncJob('stopped','Daily 50-state 0-5 month refresh stopped by administrator.',summary,null);
  }else if(failures.length){
   await updateFmcsaSyncJob('failed','Daily 50-state 0-5 month refresh finished with '+failures.length+' state error(s).',summary,failures.map(x=>x.state+': '+x.error).join('; ').slice(0,4000));
  }else{
   await updateFmcsaSyncJob('completed','Daily 0-5 month refresh completed for all 50 states.',summary,null);
  }
 }catch(e){
  await updateFmcsaSyncJob('failed','Daily 50-state 0-5 month refresh failed.',null,e.message).catch(dbError=>console.error('Could not save scheduled scan result:',dbError));
  console.error('Scheduled 50-state FMCSA scan error:',e);
 }
}
async function updateFmcsaSyncJob(status,stage,result,error,scanJobId=activeFmcsaScanJobId){
 const resultJson=result?JSON.stringify(result):null;
 if(scanJobId){
  await pool.query("UPDATE fmcsa_scan_jobs SET status=CASE WHEN fmcsa_scan_jobs.status IN ('stopping','stopped','completed','failed') AND $1='running' THEN fmcsa_scan_jobs.status ELSE $1 END,stage=CASE WHEN fmcsa_scan_jobs.status IN ('stopping','stopped','completed','failed') AND $1='running' THEN fmcsa_scan_jobs.stage ELSE $2 END,finished_at=CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE fmcsa_scan_jobs.finished_at END,result=COALESCE($3::jsonb,fmcsa_scan_jobs.result),error=$4 WHERE id=$5",
   [status,stage||null,resultJson,error||null,scanJobId]);
  return;
 }
 await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,$1,$2,CASE WHEN $1='running' THEN NOW() ELSE NULL END,CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE NULL END,$3,$4) ON CONFLICT(id) DO UPDATE SET status=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN 'stopping' ELSE EXCLUDED.status END,stage=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN fmcsa_sync_jobs.stage ELSE EXCLUDED.stage END,finished_at=EXCLUDED.finished_at,result=COALESCE(EXCLUDED.result,fmcsa_sync_jobs.result),error=EXCLUDED.error",
  [status,stage||null,resultJson,error||null]);
}
app.get('/api/admin/fmcsa-sync/coverage',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const states=Array.from(US_STATE_CODES);
 const r=await pool.query(`
 WITH state_list AS (SELECT unnest($1::text[]) AS state),
 coverage AS (
  SELECT UPPER(state) AS state,
   COUNT(*) FILTER (WHERE UPPER(COALESCE(operating_status,''))='ACTIVE')::int AS active_all,
   COUNT(*) FILTER (WHERE UPPER(COALESCE(operating_status,''))='ACTIVE' AND general_freight=TRUE)::int AS active_general_freight,
   COUNT(*) FILTER (WHERE authority_start_date >= CURRENT_DATE - INTERVAL '5 months' AND authority_start_date <= CURRENT_DATE)::int AS recent_five_months,
   COUNT(*) FILTER (WHERE UPPER(COALESCE(operating_status,''))='ACTIVE' AND general_freight=TRUE AND authority_start_date IS NOT NULL AND authority_start_date <= CURRENT_DATE - INTERVAL '5 months')::int AS five_plus_months,
   COUNT(*) FILTER (WHERE phone IS NOT NULL AND BTRIM(phone)<>'')::int AS with_phone,
   COUNT(*) FILTER (WHERE email IS NOT NULL AND BTRIM(email)<>'')::int AS with_email,
   COUNT(*) FILTER (WHERE equipment IS NOT NULL AND BTRIM(equipment)<>'')::int AS with_equipment,
   COUNT(*) FILTER (WHERE authority_start_date IS NULL)::int AS missing_authority_date
  FROM carriers GROUP BY UPPER(state)
 )
 SELECT l.state,COALESCE(c.active_all,0) AS active_all,
  COALESCE(c.active_general_freight,0) AS active_general_freight,
  COALESCE(c.recent_five_months,0) AS recent_five_months,
  COALESCE(c.five_plus_months,0) AS five_plus_months,
  COALESCE(c.with_phone,0) AS with_phone,COALESCE(c.with_email,0) AS with_email,
  COALESCE(c.with_equipment,0) AS with_equipment,
  COALESCE(c.missing_authority_date,0) AS missing_authority_date
 FROM state_list l LEFT JOIN coverage c USING(state) ORDER BY l.state
 `,[states]);
 const totals=r.rows.reduce((a,x)=>{for(const k of ['active_all','active_general_freight','recent_five_months','five_plus_months','with_phone','with_email','with_equipment','missing_authority_date'])a[k]+=Number(x[k]||0);return a;},{active_all:0,active_general_freight:0,recent_five_months:0,five_plus_months:0,with_phone:0,with_email:0,with_equipment:0,missing_authority_date:0});
 const job=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json({generated_at:new Date().toISOString(),totals,states:r.rows,scan:job.rows[0]||{status:'idle',stage:'No scan has been started.'}});
})));
app.post('/api/admin/fmcsa-sync/stop',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const controller=activeFmcsaAbortController;
 if(controller&&!controller.signal.aborted)controller.abort();
 // Keep the shared job in STOPPING until its worker acknowledges cancellation and
 // releases the advisory lock. This also covers the tiny start-before-worker race.
 const nextStatus='stopping';
 const nextStage=controller?'Stop requested. Aborting the active FMCSA request/retry wait; scan will finalize as STOPPED.':'Stop requested. Waiting for the queued scanner worker to acknowledge cancellation.';
 const r=await pool.query("UPDATE fmcsa_sync_jobs SET status=$1,stage=$2,finished_at=CASE WHEN $1='stopped' THEN NOW() ELSE finished_at END,error=NULL WHERE id=1 AND status IN ('running','stopping') RETURNING status,stage",[nextStatus,nextStage]);
 if(!r.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'idle',stage:'No running scan.'});}
 s.json(r.rows[0]);
}));

app.get('/api/fmcsa-sync/results',(q,s)=>auth(q,s,async()=>{
 try{
  const jobResult=await pool.query("SELECT status,stage,started_at,finished_at,result,error,scan_state,scan_mode FROM fmcsa_sync_jobs WHERE id=1");
  const job=jobResult.rows[0]||{status:'idle',stage:'No scan has been started.',scan_state:null,scan_mode:null};
  if(!job.started_at||!job.scan_state)return s.json({job,carriers:[],total:0,limit:30,offset:0,has_more:false});
  const limit=Math.min(100,Math.max(1,Number.parseInt(q.query.limit,10)||30));
  const offset=Math.max(0,Number.parseInt(q.query.offset,10)||0);
  const from=" FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id=$3 WHERE c.source_updated_at >= $1 AND UPPER(c.state)=$2 AND UPPER(COALESCE(c.operating_status,''))='ACTIVE' AND c.general_freight=TRUE AND c.duplicate_of_id IS NULL";
  const args=[job.started_at,job.scan_state,q.session.user.id];
  const count=await pool.query("SELECT COUNT(*)::int AS total"+from,args);
  const rows=await pool.query("SELECT c.id,c.mc_number,c.dot_number,c.legal_name,c.operating_status,c.state,c.city,c.street_address,c.postal_code,c.phone,c.email,c.equipment,c.equipment_verified_at,c.authority_start_date,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,CASE WHEN ls.id IS NULL THEN 'new' ELSE ls.status END AS lead_status"+from+" ORDER BY c.source_updated_at DESC,c.mc_number ASC LIMIT $4 OFFSET $5",args.concat([limit,offset]));
  const total=Number(count.rows[0]?.total||0);
  s.json({job,carriers:rows.rows,total,limit,offset,has_more:offset+rows.rowCount<total});
 }catch(e){console.error('Scanner live results failed:',e);s.status(500).json({error:'Could not load scanner results.'});}
}));
app.get('/api/fmcsa-sync/results/export',(q,s)=>auth(q,s,async()=>{
 try{
  const format=String(q.query.format||'csv').toLowerCase();
  if(!['csv','xls'].includes(format))return s.status(400).json({error:'Choose CSV or Excel format.'});
  const jobResult=await pool.query("SELECT status,stage,started_at,scan_state,scan_mode FROM fmcsa_sync_jobs WHERE id=1");
  const job=jobResult.rows[0];
  if(!job?.started_at||!job.scan_state)return s.status(404).json({error:'No selected-state scanner results are available yet.'});
  const rows=await pool.query("SELECT c.legal_name,c.mc_number,c.dot_number,c.phone,c.email,c.city,c.state,c.street_address,c.postal_code,c.equipment,c.equipment_verified_at,c.authority_start_date,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,c.operating_status,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,CASE WHEN ls.id IS NULL THEN 'Not Called' ELSE ls.status END AS lead_status FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id=$3 WHERE c.source_updated_at >= $1 AND UPPER(c.state)=$2 AND UPPER(COALESCE(c.operating_status,''))='ACTIVE' AND c.general_freight=TRUE AND c.duplicate_of_id IS NULL ORDER BY c.source_updated_at DESC,c.mc_number ASC",[job.started_at,job.scan_state,q.session.user.id]);
  const columns=[['Company','legal_name'],['MC Number','mc_number'],['DOT Number','dot_number'],['Phone','phone'],['Email','email'],['City','city'],['State','state'],['Address','street_address'],['ZIP','postal_code'],['Truck Type','equipment'],['MC Age (Days)','mc_age_days'],['Authority Status','operating_status'],['Call Status','lead_status'],['Owner / Officer 1','company_officer_1'],['Owner / Officer 2','company_officer_2'],['Drivers','total_drivers'],['Truck Units','truck_units']];
  const value=(row,key)=>key==='equipment'&&!row.equipment_verified_at?'Not Verified':row[key];
  const safeValue=v=>{let x=String(v??''),trimmed=x.trim();if(trimmed&&'=+-@'.includes(trimmed.charAt(0)))x="'"+x;return x;};
  const csvCell=v=>'"'+safeValue(v).replace(/"/g,'""')+'"';
  const fileBase='blue-peak-scanner-'+String(job.scan_state).toLowerCase();
  if(format==='csv'){
   const csv=String.fromCharCode(65279)+[columns.map(x=>csvCell(x[0])).join(','),...rows.rows.map(row=>columns.map(x=>csvCell(value(row,x[1]))).join(','))].join(String.fromCharCode(13,10));
   s.setHeader('Content-Type','text/csv; charset=utf-8');
   s.setHeader('Content-Disposition','attachment; filename="'+fileBase+'.csv"');
   s.send(csv);
  }else{
   const htmlCell=v=>String(safeValue(v)).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
   const sheet='<html><head><meta charset="utf-8"></head><body><table><thead><tr>'+columns.map(x=>'<th>'+htmlCell(x[0])+'</th>').join('')+'</tr></thead><tbody>'+rows.rows.map(row=>'<tr>'+columns.map(x=>'<td>'+htmlCell(value(row,x[1]))+'</td>').join('')+'</tr>').join('')+'</tbody></table></body></html>';
   s.setHeader('Content-Type','application/vnd.ms-excel; charset=utf-8');
   s.setHeader('Content-Disposition','attachment; filename="'+fileBase+'.xls"');
   s.send(String.fromCharCode(65279)+sheet);
  }
  await log(q,'scanner_results_exported',{state:job.scan_state,mode:job.scan_mode,format,count:rows.rowCount});
 }catch(e){console.error('Scanner export failed:',e);if(!s.headersSent)s.status(500).json({error:'Could not export scanner results.'});}
}));


async function processMemberFmcsaScan(scanJobId,state,mode){
 memberFmcsaScanWorkers.add(Number(scanJobId));
 try{
  for(;;){
   const current=await pool.query("SELECT status FROM fmcsa_scan_jobs WHERE id=$1",[scanJobId]);
   if(!current.rowCount)return;
   if(current.rows[0].status==='stopping'){
    await updateFmcsaSyncJob('stopped','This member scan was stopped before completion.',null,null,scanJobId);
    return;
   }
   if(['completed','failed','stopped'].includes(current.rows[0].status))return;
   try{
    const result=await runFmcsaSync(state,mode,scanJobId);
    if(result.skipped){
     await pool.query("UPDATE fmcsa_scan_jobs SET status='queued',stage='Waiting for the FMCSA scan worker to become available. Your scan and results are kept separate.' WHERE id=$1 AND status NOT IN ('stopping','stopped','completed','failed')",[scanJobId]);
     await new Promise(resolve=>setTimeout(resolve,5000));
     continue;
    }
    await updateFmcsaSyncJob('completed','Your '+mode+' scan completed for '+state+'.',result,null,scanJobId);
    return;
   }catch(e){
    if(e.code==='FMCSA_SCAN_STOPPED'){
     await updateFmcsaSyncJob('stopped','Your scan was stopped. Any already verified records remain saved.',null,null,scanJobId);
    }else{
     console.error('Member FMCSA scan '+scanJobId+' failed:',e);
     await updateFmcsaSyncJob('failed','Your scanner failed for '+state+'.',null,e.message,scanJobId);
    }
    return;
   }
  }
 }finally{memberFmcsaScanWorkers.delete(Number(scanJobId))}
}
app.get('/api/my/fmcsa-scans',(q,s)=>auth(q,s,async()=>{
 // A process restart destroys in-memory scan workers. Recover orphaned Stop requests
 // once this process confirms that no worker for the member job is alive.
 const stale=await pool.query("SELECT id FROM fmcsa_scan_jobs WHERE user_id=$1 AND status='stopping' ORDER BY id DESC",[q.session.user.id]);
 for(const row of stale.rows){
  if(!memberFmcsaScanWorkers.has(Number(row.id))) await pool.query("UPDATE fmcsa_scan_jobs SET status='stopped',stage='Stop completed. The previous scan worker is no longer active.',finished_at=COALESCE(finished_at,NOW()) WHERE id=$1 AND user_id=$2 AND status='stopping'",[row.id,q.session.user.id]);
 }
 const r=await pool.query("SELECT id,state,scan_mode,status,stage,started_at,finished_at,result,error FROM fmcsa_scan_jobs WHERE user_id=$1 ORDER BY started_at DESC,id DESC LIMIT 30",[q.session.user.id]);
 s.json({scans:r.rows});
}));
app.post('/api/my/fmcsa-scans',(q,s)=>auth(q,s,async()=>s.status(410).json({error:'Personal FMCSA scans are disabled. Use the Admin shared State scanner; all team members can view its results.'})));
app.get('/api/my/fmcsa-scans/:id',(q,s)=>auth(q,s,async()=>{
 const id=Number(q.params.id);
 if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid scan ID.'});
 const r=await pool.query("SELECT id,user_id,state,scan_mode,status,stage,started_at,finished_at,result,error FROM fmcsa_scan_jobs WHERE id=$1 AND user_id=$2",[id,q.session.user.id]);
 if(!r.rowCount)return s.status(404).json({error:'Scan not found in your account.'});
 s.json({job:r.rows[0]});
}));
app.get('/api/my/fmcsa-scans/:id/results',(q,s)=>auth(q,s,async()=>{
 const id=Number(q.params.id),limit=Math.min(100,Math.max(1,Number.parseInt(q.query.limit,10)||40)),offset=Math.max(0,Number.parseInt(q.query.offset,10)||0);
 if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid scan ID.'});
 const job=await pool.query("SELECT id,state,scan_mode,status,stage,started_at,finished_at,result,error FROM fmcsa_scan_jobs WHERE id=$1 AND user_id=$2",[id,q.session.user.id]);
 if(!job.rowCount)return s.status(404).json({error:'Scan not found in your account.'});
 const args=[id,q.session.user.id];
 const count=await pool.query("SELECT COUNT(*)::int AS total FROM fmcsa_scan_results sr JOIN fmcsa_scan_jobs j ON j.id=sr.scan_job_id WHERE sr.scan_job_id=$1 AND j.user_id=$2",args);
 const rows=await pool.query("SELECT c.id,c.mc_number,c.dot_number,c.legal_name,c.operating_status,c.state,c.city,c.street_address,c.postal_code,c.phone,c.email,c.equipment,c.equipment_verified_at,c.authority_start_date,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,CASE WHEN ls.id IS NULL THEN 'new' ELSE ls.status END AS lead_status FROM fmcsa_scan_results sr JOIN fmcsa_scan_jobs j ON j.id=sr.scan_job_id JOIN carriers c ON c.id=sr.carrier_id LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id=$2 WHERE sr.scan_job_id=$1 AND j.user_id=$2 ORDER BY sr.created_at DESC,c.mc_number ASC LIMIT $3 OFFSET $4",[id,q.session.user.id,limit,offset]);
 s.json({job:job.rows[0],carriers:rows.rows,total:Number(count.rows[0]?.total||0),limit,offset,has_more:offset+rows.rowCount<Number(count.rows[0]?.total||0)});
}));
app.get('/api/my/fmcsa-scans/:id/export',(q,s)=>auth(q,s,async()=>{
 try{
  const id=Number(q.params.id),format=String(q.query.format||'csv').toLowerCase();
  if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid scan ID.'});
  if(!['csv','xls'].includes(format))return s.status(400).json({error:'Choose CSV or Excel format.'});
  const job=await pool.query("SELECT id,state,scan_mode FROM fmcsa_scan_jobs WHERE id=$1 AND user_id=$2",[id,q.session.user.id]);
  if(!job.rowCount)return s.status(404).json({error:'Scan not found in your account.'});
  const rows=await pool.query("SELECT c.legal_name,c.mc_number,c.dot_number,c.phone,c.email,c.city,c.state,c.street_address,c.postal_code,c.equipment,c.equipment_verified_at,c.authority_start_date,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,c.operating_status,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,CASE WHEN ls.id IS NULL THEN 'Not Called' ELSE ls.status END AS lead_status FROM fmcsa_scan_results sr JOIN carriers c ON c.id=sr.carrier_id LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id=$2 WHERE sr.scan_job_id=$1 ORDER BY sr.created_at DESC,c.mc_number ASC",[id,q.session.user.id]);
  const columns=[['Company','legal_name'],['MC Number','mc_number'],['DOT Number','dot_number'],['Phone','phone'],['Email','email'],['City','city'],['State','state'],['Address','street_address'],['ZIP','postal_code'],['Truck Type','equipment'],['MC Age (Days)','mc_age_days'],['Authority Status','operating_status'],['Call Status','lead_status'],['Owner / Officer 1','company_officer_1'],['Owner / Officer 2','company_officer_2'],['Drivers','total_drivers'],['Truck Units','truck_units']];
  const value=(row,key)=>key==='equipment'&&!row.equipment_verified_at?'Not Verified':row[key];
  const safeValue=v=>{let x=String(v??''),trimmed=x.trim();if(trimmed&&'=+-@'.includes(trimmed.charAt(0)))x="'"+x;return x;};
  const csvCell=v=>'"'+safeValue(v).replace(/"/g,'""')+'"';
  const fileBase='blue-peak-'+String(job.rows[0].state).toLowerCase()+'-scan-'+id;
  if(format==='csv'){
   const csv=String.fromCharCode(65279)+[columns.map(x=>csvCell(x[0])).join(','),...rows.rows.map(row=>columns.map(x=>csvCell(value(row,x[1]))).join(','))].join(String.fromCharCode(13,10));
   s.setHeader('Content-Type','text/csv; charset=utf-8');
   s.setHeader('Content-Disposition','attachment; filename="'+fileBase+'.csv"');
   s.send(csv);
  }else{
   const htmlCell=v=>String(safeValue(v)).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
   const sheet='<html><head><meta charset="utf-8"></head><body><table><thead><tr>'+columns.map(x=>'<th>'+htmlCell(x[0])+'</th>').join('')+'</tr></thead><tbody>'+rows.rows.map(row=>'<tr>'+columns.map(x=>'<td>'+htmlCell(value(row,x[1]))+'</td>').join('')+'</tr>').join('')+'</tbody></table></body></html>';
   s.setHeader('Content-Type','application/vnd.ms-excel; charset=utf-8');
   s.setHeader('Content-Disposition','attachment; filename="'+fileBase+'.xls"');
   s.send(String.fromCharCode(65279)+sheet);
  }
  await log(q,'personal_scanner_exported',{scan_id:id,state:job.rows[0].state,format,count:rows.rowCount});
 }catch(e){console.error('Personal scanner export failed:',e);if(!s.headersSent)s.status(500).json({error:'Could not export your scanner results.'});}
}));
app.post('/api/my/fmcsa-scans/:id/stop',(q,s)=>auth(q,s,async()=>{
 const id=Number(q.params.id);
 if(!Number.isSafeInteger(id)||id<1)return s.status(400).json({error:'Invalid scan ID.'});
 const r=await pool.query("UPDATE fmcsa_scan_jobs SET status='stopping',stage='Stop requested for your personal scan.' WHERE id=$1 AND user_id=$2 AND status IN('queued','running') RETURNING id,status,stage",[id,q.session.user.id]);
 if(!r.rowCount){const current=await pool.query("SELECT id,status,stage FROM fmcsa_scan_jobs WHERE id=$1 AND user_id=$2",[id,q.session.user.id]);if(!current.rowCount)return s.status(404).json({error:'Scan not found in your account.'});return s.json({job:current.rows[0]});}
 if(Number(activeFmcsaScanJobId)===id&&activeFmcsaAbortController&&!activeFmcsaAbortController.signal.aborted)activeFmcsaAbortController.abort();
 s.json({job:r.rows[0]});
}));

app.get('/api/admin/fmcsa-sync/status',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const r=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json(r.rows[0]||{status:'idle',stage:'No scan has been started.'});
}));
app.post('/api/admin/fmcsa-sync/zero-days',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const requested=Array.isArray(q.body?.states)?[...new Set(q.body.states.map(x=>String(x).trim().toUpperCase()))]:[];
 if(requested.length!==1||!US_STATE_CODES.has(requested[0]))return s.status(400).json({error:'Select exactly one valid US State. Multi-state Zero Days scans are disabled.'});
 const state=requested[0];
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error,scan_state,scan_mode) VALUES(1,'running','Starting Zero Days scan for '+$1+'...',NOW(),NULL,NULL,NULL,$1,'today') ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting Zero Days scan for '+$1+'...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL,scan_state=EXCLUDED.scan_state,scan_mode=EXCLUDED.scan_mode WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",[state]);
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.status(409).json({error:'Another FMCSA scan is already running.',...current.rows[0]});}
 s.status(202).json({status:'running',stage:'Zero Days scan started for '+state+' only.'});
 setImmediate(async()=>{try{const result=await runFmcsaSync(state,'today');if(result.skipped)throw Error(result.reason||'A scan is already running.');await updateFmcsaSyncJob('completed','Zero Days scan completed for '+state+'.',result,null);}catch(e){if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','Zero Days scan stopped by administrator.',null,null).catch(console.error);return;}console.error('Zero Days scan failed for '+state+':',e);await updateFmcsaSyncJob('failed','Zero Days scan failed for '+state+'.',null,e.message).catch(console.error);}});
}));

app.post('/api/admin/fmcsa-sync',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const requestedState=String(q.body?.state||'').trim().toUpperCase();
 const rawMode=String(q.body?.mode||'');
 const requestedMode=normalizeFmcsaScanMode(rawMode);
 if(!US_STATE_CODES.has(requestedState))return s.status(400).json({error:'Select exactly one valid US state. All-state scans are disabled.'});
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error,scan_state,scan_mode) VALUES(1,'running','Starting FMCSA scan...',NOW(),NULL,NULL,NULL,$1,$2) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting FMCSA scan...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL,scan_state=EXCLUDED.scan_state,scan_mode=EXCLUDED.scan_mode WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",[requestedState,requestedMode]);
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.status(409).json({error:'Another FMCSA scan is already running. Stop it and wait until status is STOPPED before starting a new scan.',...(current.rows[0]||{status:'running',stage:'Scan already running.'})});}
 s.status(202).json({status:'running',stage:'FMCSA '+requestedMode+' scan started for '+requestedState+' only.'});
 setImmediate(async()=>{
  try{
   const result=await runFmcsaSync(requestedState,requestedMode);
   if(result.skipped){await updateFmcsaSyncJob('failed','Scan could not acquire the database lock.',null,result.reason);return;}
   await updateFmcsaSyncJob('completed','FMCSA scan completed for '+requestedState+'.',result,null);
  }catch(e){
   if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','FMCSA scan stopped by administrator. Existing carrier records were not deactivated.',null,null).catch(dbError=>console.error('Could not save stopped FMCSA job:',dbError));return;}
   console.error('Background FMCSA sync failed:',e);
   await updateFmcsaSyncJob('failed','FMCSA scan failed.',null,e.message).catch(dbError=>console.error('Could not save FMCSA job failure:',dbError));
  }
 });
})));
async function runFullActiveDatabaseRefresh(resumeSnapshot=null){
 const states=Array.from(US_STATE_CODES),statesToScan=getStatesToScan(states,resumeSnapshot),completedStates=new Set(states.filter(state=>!statesToScan.includes(state)));
 const results=Array.isArray(resumeSnapshot?.results)?resumeSnapshot.results.filter(x=>completedStates.has(String(x.state||'').toUpperCase())):[],failures=[];
 let stoppedForRateLimit=false;
 if(completedStates.size)console.log('Resuming all-age FMCSA import: '+completedStates.size+'/50 states already completed; continuing with '+statesToScan.length+' remaining states.');
 try{
  for(let i=0;i<states.length;i++){
   const state=states[i];
   if(completedStates.has(state))continue;
   const current=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
   if(!current.rowCount||['stopping','stopped'].includes(current.rows[0].status))break;
   await updateFmcsaSyncJob('running','Full shared database import · Active MCs of all ages · State '+(i+1)+'/50 — '+state+'.',null,null);
   try{
    const result=await runFmcsaSync(state,'all-active');
    if(result.skipped)throw Error(result.reason||'Another FMCSA sync is running.');
    results.push({state,imported:result.imported||0,censusRows:result.censusRows||0,authorityRows:result.authorityRows||0,historyRows:result.historyRows||0,missingGrantDate:result.missingGrantDate||0});
    console.log('Full active MC database import '+(i+1)+'/50 completed for '+state+': '+(result.imported||0)+' verified active MCs.');
   }catch(e){
    if(e.code==='FMCSA_SCAN_STOPPED')break;
    failures.push({state,error:e.message});
    console.error('Full active MC database import failed for '+state+':',e);
    // A persistent Socrata 429 is a shared dataset-level limit, not a state-specific
    // failure. Do not immediately hammer the same datasets for the remaining states.
    if(isPersistentSocrataRateLimit(e)){
     stoppedForRateLimit=true;
     console.warn('Full active MC database import paused after a persistent Socrata HTTP 429 in '+state+'. Previously verified records remain saved; retry after the source limit clears.');
     break;
    }
   }
   const imported=results.reduce((n,x)=>n+x.imported,0);
   await updateFmcsaSyncJob('running','Full all-age database import · '+(i+1)+'/50 states processed · '+imported+' verified MCs saved · '+failures.length+' state errors. Last state: '+state+'.',{scan_mode:'all-active-50',states_completed:results.length,states_failed:failures.length,total_imported:imported,current_state:state,results,failures},null);
  }
  const current=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
  const totalImported=results.reduce((n,x)=>n+x.imported,0);
  const summary={scan_mode:'all-active-50',states_completed:results.length,states_failed:failures.length,total_imported:totalImported,stopped_for_rate_limit:stoppedForRateLimit,results,failures};
  if(['stopping','stopped'].includes(current.rows[0]?.status)){
   await updateFmcsaSyncJob('stopped','Full all-age Active MC database import stopped. '+totalImported+' verified records saved; saved records remain in Carrier Search.',summary,null);
  }else if(failures.length){
   const stage=stoppedForRateLimit
    ?'Full all-age Active MC import paused by FMCSA rate limiting after '+results.length+'/50 states; '+totalImported+' verified records remain saved. Retry after the source limit clears.'
    :'Full all-age Active MC import partially completed: '+results.length+'/50 states, '+totalImported+' records saved. Check state errors and retry.';
   await updateFmcsaSyncJob('failed',stage,summary,failures.map(x=>x.state+': '+x.error).join('; ').slice(0,4000));
  }else{
   await updateFmcsaSyncJob('completed','Full all-age Active MC database import completed across all 50 states. '+totalImported+' verified records saved to shared Carrier Search.',summary,null);
  }
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_full_active_import',$2)",[process.env.ADMIN_EMAIL||'kevinreed.bph@gmail.com',JSON.stringify(summary)]);
 }catch(e){
  console.error('Full active MC database import failed:',e);
  await updateFmcsaSyncJob('failed','Full all-age Active MC database import failed.',null,e.message).catch(dbError=>console.error('Could not save full import failure:',dbError));
 }
}
app.post('/api/admin/fmcsa-sync/all-active',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 if(process.env.FMCSA_SYNC_ENABLED==='false')return s.status(503).json({error:'FMCSA sync is disabled by configuration.'});
 const previous=await pool.query("SELECT status,scan_mode,result FROM fmcsa_sync_jobs WHERE id=1");
 const prior=previous.rows[0];
 const resumeSnapshot=prior&&['failed','stopped'].includes(prior.status)&&prior.scan_mode==='all-active-50'&&prior.result?.scan_mode==='all-active-50'&&Number(prior.result.states_completed||0)<US_STATE_CODES.size?prior.result:null;
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error,scan_state,scan_mode) VALUES(1,'running','Starting full all-age Active MC database import across all 50 states...',NOW(),NULL,NULL,NULL,NULL,'all-active-50') ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting full all-age Active MC database import across all 50 states...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL,scan_state=NULL,scan_mode='all-active-50' WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id");
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.status(409).json({error:'Another FMCSA sync is already running.',...current.rows[0]});}
 const stage=resumeSnapshot?'Resuming previous all-age import from the first incomplete state.':'Starting a fresh all-age import across all 50 states.';
 s.status(202).json({status:'running',stage});
 setImmediate(()=>runFullActiveDatabaseRefresh(resumeSnapshot));
}));
app.post('/api/admin/fmcsa-sync/all',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 if(process.env.FMCSA_SYNC_ENABLED==='false')return s.status(503).json({error:'FMCSA sync is disabled by configuration.'});
 const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status))return s.status(409).json({error:'A 50-state or single-state scan is already running.',...current.rows[0]});
 s.status(202).json({status:'queued',stage:'Starting the 0-5 month refresh across all 50 states.'});
 setImmediate(()=>scheduledScan().catch(e=>console.error('Manual 50-state refresh failed:',e)));
}));
if(process.env.FMCSA_CRON){cron.schedule(process.env.FMCSA_CRON,scheduledScan,{timezone:process.env.FMCSA_TIMEZONE||'America/New_York'});console.log('FMCSA scheduled refresh enabled by explicit FMCSA_CRON configuration:',process.env.FMCSA_CRON);}else{console.log('FMCSA automatic 50-state refresh is disabled; use the selected-State scanner controls.');}
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log('Blue Peak Carrier Finder listening on '+port))).catch(e=>{console.error(e);process.exit(1)});
