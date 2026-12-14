require('dotenv').config();
const express=require('express'), session=require('express-session'), PgSession=require('connect-pg-simple')(session);
const {Pool}=require('pg'), bcrypt=require('bcryptjs'), crypto=require('crypto'), cron=require('node-cron'), {parse}=require('csv-parse/sync'), helmet=require('helmet');
const app=express(), pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.NODE_ENV==='production'?{rejectUnauthorized:false}:false});
app.set('trust proxy',1); const sessionSecret=process.env.SESSION_SECRET||crypto.randomBytes(48).toString('hex'); if(!process.env.SESSION_SECRET)console.warn('SESSION_SECRET is not configured; sessions will reset on restart. Set a stable secret in Railway.'); app.use(helmet({contentSecurityPolicy:false})); app.use(express.json({limit:'16mb'})); app.use(session({store:new PgSession({pool,createTableIfMissing:true}),secret:sessionSecret,resave:false,saveUninitialized:false,cookie:{httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'lax',maxAge:43200000}})); app.get('/',(req,res)=>res.sendFile(__dirname+'/index.html')); 
async function init(){await pool.query(`CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY,email TEXT UNIQUE NOT NULL,password_hash TEXT,role TEXT NOT NULL CHECK(role IN('admin','member')),active BOOLEAN NOT NULL DEFAULT TRUE,access_expires_at TIMESTAMPTZ,created_at TIMESTAMPTZ DEFAULT NOW(),last_login_at TIMESTAMPTZ,expiry_count INT DEFAULT 0); CREATE TABLE IF NOT EXISTS access_keys(id SERIAL PRIMARY KEY,user_id INT REFERENCES users(id) ON DELETE CASCADE,key_hash TEXT NOT NULL,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW()); CREATE TABLE IF NOT EXISTS carriers(id BIGSERIAL PRIMARY KEY,mc_number TEXT UNIQUE,dot_number TEXT,legal_name TEXT,operating_status TEXT,state TEXT,city TEXT,phone TEXT,email TEXT,equipment TEXT,authority_start_date DATE,source_updated_at TIMESTAMPTZ,company_officer_1 TEXT,company_officer_2 TEXT,total_drivers INTEGER,truck_units INTEGER,general_freight BOOLEAN NOT NULL DEFAULT FALSE); CREATE TABLE IF NOT EXISTS activity_logs(id BIGSERIAL PRIMARY KEY,user_id INT REFERENCES users(id) ON DELETE SET NULL,email TEXT,action TEXT,details JSONB DEFAULT '{}'::jsonb,created_at TIMESTAMPTZ DEFAULT NOW()); CREATE TABLE IF NOT EXISTS fmcsa_sync_jobs(id INT PRIMARY KEY CHECK(id=1),status TEXT NOT NULL,stage TEXT,started_at TIMESTAMPTZ,finished_at TIMESTAMPTZ,result JSONB,error TEXT); CREATE TABLE IF NOT EXISTS fmcsa_socrata_page_cache(cache_key TEXT PRIMARY KEY,dataset TEXT NOT NULL,rows JSONB NOT NULL,saved_at TIMESTAMPTZ NOT NULL DEFAULT NOW()); CREATE INDEX IF NOT EXISTS fmcsa_socrata_page_cache_saved_idx ON fmcsa_socrata_page_cache(saved_at); CREATE TABLE IF NOT EXISTS carrier_lead_status(id BIGSERIAL PRIMARY KEY,carrier_id BIGINT NOT NULL REFERENCES carriers(id) ON DELETE CASCADE,user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,status TEXT NOT NULL DEFAULT 'called' CHECK(status IN('called','not_interested')),called_at TIMESTAMPTZ DEFAULT NOW(),updated_at TIMESTAMPTZ DEFAULT NOW(),UNIQUE(carrier_id,user_id)); CREATE INDEX IF NOT EXISTS carrier_lead_status_user_idx ON carrier_lead_status(user_id,status); CREATE TABLE IF NOT EXISTS carrier_documents(id BIGSERIAL PRIMARY KEY,carrier_id BIGINT NOT NULL REFERENCES carriers(id) ON DELETE CASCADE,document_type TEXT NOT NULL CHECK(document_type IN('COI','W-9','MC Authority Letter','NOA','Voided Check','Other')),file_name TEXT NOT NULL,mime_type TEXT NOT NULL,file_data BYTEA NOT NULL,uploaded_by TEXT NOT NULL,uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()); CREATE INDEX IF NOT EXISTS carrier_documents_carrier_idx ON carrier_documents(carrier_id,uploaded_at DESC);`);
await pool.query(`CREATE TABLE IF NOT EXISTS carrier_followups(id BIGSERIAL PRIMARY KEY,carrier_id BIGINT NOT NULL REFERENCES carriers(id) ON DELETE CASCADE,user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,due_at TIMESTAMPTZ NOT NULL,note TEXT DEFAULT '',status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','done')),created_at TIMESTAMPTZ DEFAULT NOW(),completed_at TIMESTAMPTZ); CREATE INDEX IF NOT EXISTS carrier_followups_user_due_idx ON carrier_followups(user_id,status,due_at); CREATE TABLE IF NOT EXISTS carrier_assignments(id BIGSERIAL PRIMARY KEY,carrier_id BIGINT NOT NULL REFERENCES carriers(id) ON DELETE CASCADE,assigned_to INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,assigned_by INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,created_at TIMESTAMPTZ DEFAULT NOW(),UNIQUE(carrier_id));`);await pool.query(`ALTER TABLE carriers ADD COLUMN IF NOT EXISTS duplicate_of_id BIGINT REFERENCES carriers(id) ON DELETE SET NULL, ADD COLUMN IF NOT EXISTS company_officer_1 TEXT, ADD COLUMN IF NOT EXISTS company_officer_2 TEXT, ADD COLUMN IF NOT EXISTS total_drivers INTEGER, ADD COLUMN IF NOT EXISTS truck_units INTEGER, ADD COLUMN IF NOT EXISTS general_freight BOOLEAN NOT NULL DEFAULT FALSE, ADD COLUMN IF NOT EXISTS street_address TEXT, ADD COLUMN IF NOT EXISTS postal_code TEXT, ADD COLUMN IF NOT EXISTS zero_day_verified BOOLEAN NOT NULL DEFAULT FALSE, ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ, ADD COLUMN IF NOT EXISTS equipment_evidence_document_id BIGINT REFERENCES carrier_documents(id) ON DELETE SET NULL, ADD COLUMN IF NOT EXISTS equipment_evidence_type TEXT, ADD COLUMN IF NOT EXISTS equipment_evidence_ref TEXT, ADD COLUMN IF NOT EXISTS equipment_verified_at TIMESTAMPTZ, ADD COLUMN IF NOT EXISTS equipment_verified_by TEXT`); await pool.query(`UPDATE carriers SET created_at='-infinity'::timestamptz WHERE created_at IS NULL`); await pool.query(`CREATE INDEX IF NOT EXISTS carriers_duplicate_of_idx ON carriers(duplicate_of_id)`); await pool.query(`ALTER TABLE carriers ALTER COLUMN created_at SET DEFAULT NOW(), ALTER COLUMN created_at SET NOT NULL`); const email=(process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com').toLowerCase(), pw=process.env.ADMIN_PASSWORD; const r=await pool.query('SELECT id FROM users WHERE email=$1',[email]); if(!r.rowCount&&pw) await pool.query("INSERT INTO users(email,password_hash,role) VALUES($1,$2,'admin')",[email,await bcrypt.hash(pw,12)]); else if(!r.rowCount) console.warn('Set ADMIN_PASSWORD to bootstrap the admin account.'); const recoveryClient=await pool.connect(); try{const guard=await recoveryClient.query("SELECT pg_try_advisory_lock(74025126) AS locked"); if(guard.rows[0].locked){await recoveryClient.query("UPDATE fmcsa_sync_jobs SET status='stopped',stage='Previous FMCSA scan was interrupted by a server restart.',finished_at=NOW() WHERE id=1 AND status IN ('running','stopping')"); await recoveryClient.query("SELECT pg_advisory_unlock(74025126)");}}finally{recoveryClient.release();}}
const auth=(q,s,n)=>{if(!q.session.user)return s.status(401).json({error:'Please log in.'});pool.query('SELECT id,email,role,active,access_expires_at,last_login_at,expiry_count FROM users WHERE id=$1',[q.session.user.id]).then(async r=>{const u=r.rows[0];if(!u||!u.active){return q.session.destroy(()=>s.status(401).json({error:'Account is disabled or no longer exists.'}));}if(u.role==='member'&&(!u.access_expires_at||new Date(u.access_expires_at)<=new Date())){await pool.query('UPDATE users SET expiry_count=expiry_count+1 WHERE id=$1',[u.id]);return q.session.destroy(()=>s.status(403).json({error:'30-day access expired. Contact admin. Saved work remains محفوظ.'}));}q.session.user=safe(u);try{await n();}catch(e){console.error('Authenticated route failed:',e);if(!s.headersSent)s.status(500).json({error:'Server error.'});}}).catch(e=>{console.error('Session validation failed:',e);if(!s.headersSent)s.status(503).json({error:'Account validation temporarily unavailable.'});});}; const admin=(q,s,n)=>q.session.user?.role==='admin'?n():s.status(403).json({error:'Admin access required.'});
async function log(q,action,details={}){await pool.query('INSERT INTO activity_logs(user_id,email,action,details) VALUES($1,$2,$3,$4)',[q.session.user?.id||null,q.session.user?.email||null,action,JSON.stringify(details)]);} const safe=u=>({id:u.id,email:u.email,role:u.role,active:u.active,access_expires_at:u.access_expires_at,last_login_at:u.last_login_at,expiry_count:u.expiry_count});
app.get('/api/health',async(q,s)=>{try{await pool.query('SELECT 1');s.json({ok:true,database:'connected'});}catch(e){console.error('Health check database failure:',e.message);s.status(503).json({ok:false,database:'unavailable'});}});
app.post('/api/login',async(q,s)=>{const email=String(q.body.email||'').trim().toLowerCase(), credential=String(q.body.password||''); const r=await pool.query('SELECT * FROM users WHERE email=$1',[email]),u=r.rows[0]; if(!u||!u.active)return s.status(401).json({error:'Account not found or disabled.'}); if(u.role==='admin'){if(!u.password_hash||!await bcrypt.compare(credential,u.password_hash))return s.status(401).json({error:'Invalid login details.'});}else{if(!u.access_expires_at||new Date(u.access_expires_at)<=new Date()){await pool.query('UPDATE users SET expiry_count=expiry_count+1 WHERE id=$1',[u.id]);return s.status(403).json({error:'30-day access expired. Contact admin. Saved work remains محفوظ.'});}const k=await pool.query('SELECT * FROM access_keys WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1',[u.id]);if(!k.rowCount||!await bcrypt.compare(credential,k.rows[0].key_hash))return s.status(401).json({error:'Invalid login details.'});}
await pool.query('UPDATE users SET last_login_at=NOW() WHERE id=$1',[u.id]);q.session.user=safe(u);await log(q,'login');s.json({user:safe(u)});});
app.post('/api/logout',(q,s)=>auth(q,s,async()=>{await log(q,'logout');q.session.destroy(()=>s.json({ok:true}));})); app.get('/api/me',(q,s)=>auth(q,s,()=>s.json({user:q.session.user})));
app.post('/api/admin/members',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{const email=String(q.body.email||'').trim().toLowerCase();if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return s.status(400).json({error:'Enter a valid email.'});const key=crypto.randomBytes(18).toString('base64url'),hash=await bcrypt.hash(key,12),expiry=new Date(Date.now()+30*86400000);let r=await pool.query('SELECT * FROM users WHERE email=$1',[email]),u;if(r.rowCount){u=r.rows[0];if(u.role==='admin')return s.status(400).json({error:'Cannot replace admin account.'});u=(await pool.query('UPDATE users SET active=TRUE,access_expires_at=$2 WHERE id=$1 RETURNING *',[u.id,expiry])).rows[0];await pool.query('UPDATE access_keys SET expires_at=NOW() WHERE user_id=$1',[u.id]);}else u=(await pool.query("INSERT INTO users(email,role,access_expires_at) VALUES($1,'member',$2) RETURNING *",[email,expiry])).rows[0];await pool.query('INSERT INTO access_keys(user_id,key_hash,expires_at) VALUES($1,$2,$3)',[u.id,hash,expiry]);await log(q,'member_access_issued',{email,expires_at:expiry});s.json({member:safe(u),accessKey:key});})));
app.get('/api/admin/members',(q,s)=>auth(q,s,()=>admin(q,s,async()=>s.json({members:(await pool.query('SELECT id,email,role,active,access_expires_at,last_login_at,expiry_count,created_at FROM users ORDER BY role,email')).rows}))));
app.patch('/api/admin/members/:id',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{await pool.query("UPDATE users SET active=$1 WHERE id=$2 AND role='member'",[!!q.body.active,+q.params.id]);await log(q,'member_status_changed',{id:+q.params.id,active:!!q.body.active});s.json({ok:true});})));
app.delete('/api/admin/members/:id',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{await pool.query("DELETE FROM users WHERE id=$1 AND role='member'",[+q.params.id]);await log(q,'member_removed',{id:+q.params.id});s.json({ok:true});})));
app.get('/api/admin/activity',(q,s)=>auth(q,s,()=>admin(q,s,async()=>s.json({activity:(await pool.query('SELECT email,action,details,created_at FROM activity_logs ORDER BY created_at DESC LIMIT 500')).rows}))));
app.get('/api/admin/search-records',(q,s)=>auth(q,s,()=>admin(q,s,async()=>s.json({records:(await pool.query("SELECT email,details,created_at FROM activity_logs WHERE action='carrier_search' ORDER BY created_at DESC LIMIT 1000")).rows}))));
app.get('/api/carriers/export',(q,s)=>auth(q,s,async()=>{try{
 const status=String(q.query.status||'');
 if(!['called','not_called','all'].includes(status))return s.status(400).json({error:'Choose called, not_called, or all.'});
 const leadFilter=status==='called'?"AND ls.status='called'":status==='not_called'?"AND ls.id IS NULL":'';
 const rows=await pool.query("SELECT c.legal_name,c.mc_number,c.dot_number,c.phone,c.email,c.city,c.state,c.street_address,c.postal_code,c.equipment,c.equipment_verified_at,c.authority_start_date,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,c.operating_status,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,CASE WHEN ls.id IS NULL THEN 'Not Called' WHEN ls.status='called' THEN 'Called' ELSE 'Not Called' END AS lead_status FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id=$1 WHERE UPPER(COALESCE(c.operating_status,''))='ACTIVE' AND c.general_freight=TRUE AND c.duplicate_of_id IS NULL "+leadFilter+" ORDER BY c.authority_start_date DESC NULLS LAST",[q.session.user.id]);
 const columns=[['Company','legal_name'],['MC Number','mc_number'],['DOT Number','dot_number'],['Phone','phone'],['Email','email'],['City','city'],['State','state'],['Address','street_address'],['ZIP','postal_code'],['Truck Type','equipment'],['MC Age (Days)','mc_age_days'],['Authority Status','operating_status'],['Call Status','lead_status'],['Owner / Officer 1','company_officer_1'],['Owner / Officer 2','company_officer_2'],['Drivers','total_drivers'],['Truck Units','truck_units']];
 const cell=v=>'"'+String(v??'').replace(/"/g,'""')+'"';
 const csv='\uFEFF'+[
  columns.map(x=>cell(x[0])).join(','),
  ...rows.rows.map(row=>columns.map(x=>cell(x[1]==='equipment'&&!row.equipment_verified_at?'Not Verified':row[x[1]])).join(','))
 ].join('\r\n');
 s.setHeader('Content-Type','text/csv; charset=utf-8');
 s.setHeader('Content-Disposition','attachment; filename="blue-peak-'+(status==='all'?'all':status.replace('_','-'))+'-carriers.csv"');
 s.send(csv);
 await log(q,'carrier_list_exported',{status,count:rows.rowCount});
 }catch(e){s.status(500).json({error:'Could not export carrier list.'})}}));
app.get('/api/carriers',(q,s)=>auth(q,s,async()=>{
 let w=["UPPER(COALESCE(c.operating_status,''))='ACTIVE'","c.general_freight=TRUE","c.duplicate_of_id IS NULL"];
 let a=[q.session.user.id];
 const userParam='$1';
 const leadMode=q.query.lead_status||'new';
 if(leadMode==='new')w.push('ls.id IS NULL');else if(leadMode==='called')w.push("ls.status='called'");
 if(q.query.new_today==='1'){w.push("c.authority_start_date = (NOW() AT TIME ZONE 'America/New_York')::date");w.push('c.zero_day_verified=TRUE');}
 const add=(v,sql)=>{const n=a.length+1;a.push(v);w.push(sql.replace('?', '$'+n));};
 if(q.query.q){a.push('%'+q.query.q+'%');const n=a.length;w.push('(c.legal_name ILIKE $'+n+' OR c.mc_number ILIKE $'+n+' OR c.dot_number ILIKE $'+n+' OR c.phone ILIKE $'+n+')');}
 if(q.query.state)add(q.query.state.toUpperCase(),'UPPER(c.state)=?');
 if(q.query.equipment){const types=String(q.query.equipment).split(',').map(x=>x.trim().toLowerCase()).filter(Boolean);if(types.length){a.push(types);w.push("EXISTS (SELECT 1 FROM regexp_split_to_table(COALESCE(c.equipment,''),',') AS e(value) WHERE lower(trim(e.value))=ANY($"+a.length+"::text[]) AND c.equipment_verified_at IS NOT NULL)");}}
 if(q.query.date_from)add(q.query.date_from,'c.authority_start_date >= ?::date');
 if(q.query.date_to)add(q.query.date_to,'c.authority_start_date <= ?::date');
 if(q.query.age_days==='today'){w.push("c.authority_start_date = (NOW() AT TIME ZONE 'America/New_York')::date");w.push("upper(c.operating_status) = 'ACTIVE'");w.push('c.zero_day_verified=TRUE');}else if(q.query.age_days==='last-2-days')w.push("c.authority_start_date >= (CURRENT_DATE - INTERVAL '1 day')::date AND c.authority_start_date <= CURRENT_DATE");else if(q.query.age_days==='last-5-months')w.push("c.authority_start_date >= (CURRENT_DATE - INTERVAL '5 months')::date AND c.authority_start_date <= CURRENT_DATE");
 else if(/^month-(6|7|8|9|10|11|12)$/.test(q.query.age_days||'')){const month=Number(q.query.age_days.split('-')[1]);a.push(month+1);w.push("c.authority_start_date >= CURRENT_DATE - ($"+a.length+" * INTERVAL '1 month')");a.push(month);w.push("c.authority_start_date < CURRENT_DATE - ($"+a.length+" * INTERVAL '1 month')");}
 else if(q.query.age_days==='older-12')w.push("c.authority_start_date < CURRENT_DATE - INTERVAL '12 months'");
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
let activeFmcsaAbortController=null;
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
 const r=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(r.rows[0]?.status==='stopping'){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';throw e;}
}
function normalizeDotNumber(value){const digits=String(value??'').replace(/\D/g,'');return digits||null;}
function normalizeMcDocket(value){const m=String(value??'').trim().toUpperCase().match(/MC[\s-]*0*(\d+)/);return m?'MC'+m[1]:null;}
function normalizeAuthorityDate(value){const v=String(value??'').trim();if(/^\d{8}$/.test(v))return v.slice(0,4)+'-'+v.slice(4,6)+'-'+v.slice(6,8);if(/^\d{4}-\d{2}-\d{2}/.test(v))return v.slice(0,10);const d=new Date(v);return Number.isNaN(d.getTime())?null:d.toISOString().slice(0,10);}
// Keep a small, short-lived page cache so restarting the same scan does not
// immediately re-download pages that were already fetched successfully.
const socrataPageCache=new Map();
let socrataNextRequestAt=0;
let socrataRequestQueue=Promise.resolve();
async function waitForSocrataSlot(){
 let release;
 const previous=socrataRequestQueue;
 socrataRequestQueue=new Promise(resolve=>{release=resolve;});
 await previous;
 try{
  const wait=Math.max(0,socrataNextRequestAt-Date.now());
  if(wait)await new Promise(resolve=>setTimeout(resolve,wait));
  socrataNextRequestAt=Date.now()+3000;
 }finally{release();}
}
async function cacheSocrataPage(key,dataset,rows){
 const now=Date.now();
 for(const [k,v] of socrataPageCache){if(now-v.savedAt>24*60*60*1000)socrataPageCache.delete(k);}
 socrataPageCache.set(key,{rows,savedAt:now});
 while(socrataPageCache.size>24)socrataPageCache.delete(socrataPageCache.keys().next().value);
 await pool.query('INSERT INTO fmcsa_socrata_page_cache(cache_key,dataset,rows,saved_at) VALUES($1,$2,$3,NOW()) ON CONFLICT(cache_key) DO UPDATE SET rows=EXCLUDED.rows,dataset=EXCLUDED.dataset,saved_at=NOW()',[key,dataset,JSON.stringify(rows)]);
 await pool.query("DELETE FROM fmcsa_socrata_page_cache WHERE saved_at<NOW()-INTERVAL '24 hours'");
}
async function socrataEach(dataset,where,select,order,group,onRows,onProgress){
 let offset=0,limit=5000;const configuredSocrataToken=String(process.env.SOCRATA_APP_TOKEN||'').trim(),hasAppToken=!!configuredSocrataToken&&/^[\x20-\x7E]+$/.test(configuredSocrataToken),maxAttempts=hasAppToken?7:3;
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
   const saved=await pool.query("SELECT rows FROM fmcsa_socrata_page_cache WHERE cache_key=$1 AND saved_at>NOW()-INTERVAL '24 hours'",[cacheKey]);
   if(saved.rowCount&&Array.isArray(saved.rows[0].rows)){rows=saved.rows[0].rows;completed=true;socrataPageCache.set(cacheKey,{rows,savedAt:Date.now()});console.log('FMCSA: resumed saved Socrata page for '+dataset+' at offset '+offset+'.');}
  }
  if(completed)console.log('FMCSA: using cached Socrata page for '+dataset+' at offset '+offset+'.');
  for(let attempt=0;!completed&&attempt<maxAttempts;attempt++){
   await assertFmcsaNotStopping();
   let response=null;
   try{
    await waitForSocrataSlot();
    response=await fmcsaFetch(u);
    if(response.ok){
     rows=await fmcsaReadBody(response,true);
     if(!Array.isArray(rows))throw Error('Unexpected FMCSA response for '+dataset);
     await cacheSocrataPage(cacheKey,dataset,rows);
     completed=true;
     break;
    }
    const status=response.status,retryHeader=response.headers.get('Retry-After');
    const detail=await fmcsaReadBody(response,false).catch(()=> '');
    lastError=Error('FMCSA dataset '+dataset+' returned HTTP '+status+(detail?' — '+detail.slice(0,350):''));
    if(![429,500,502,503,504].includes(status))throw lastError;
    let waitMs=status===429?Math.min(900000,30000*Math.pow(2,attempt)):Math.min(30000,2000*Math.pow(2,attempt));
    if(retryHeader){const seconds=Number(retryHeader),retryDate=Date.parse(retryHeader);if(Number.isFinite(seconds)&&seconds>=0)waitMs=Math.max(waitMs,seconds*1000);else if(Number.isFinite(retryDate))waitMs=Math.max(waitMs,retryDate-Date.now());}
    waitMs=Math.max(1000,Math.min(3600000,waitMs));
    if(!retryHeader)waitMs=Math.round(waitMs*(0.9+Math.random()*0.2));
    const retryLimitText=String(maxAttempts),tokenHint=hasAppToken?'':' Add a valid SOCRATA_APP_TOKEN in Railway Variables for a dedicated Socrata request pool.';
    await updateFmcsaSyncJob('running','FMCSA rate limit (HTTP '+status+') for dataset '+dataset+'. Scanner is pausing '+Math.ceil(waitMs/1000)+' seconds, then will retry '+(attempt+1)+' of '+retryLimitText+'.'+tokenHint,null,null);
    console.warn('FMCSA HTTP '+status+' for '+dataset+'; retrying in '+waitMs+'ms (attempt '+(attempt+1)+'/'+maxAttempts+').');
    await new Promise(resolve=>setTimeout(resolve,waitMs));
   }catch(e){
    if(e.code==='FMCSA_SCAN_STOPPED')throw e;
    if(lastError===e)throw e;
    lastError=e;
    if(attempt===maxAttempts-1)throw Error(lastError.message+(hasAppToken?'':' Add SOCRATA_APP_TOKEN in Railway Variables to obtain a dedicated application request pool.'));
    const waitMs=Math.min(30000,2000*Math.pow(2,attempt));
    await updateFmcsaSyncJob('running','FMCSA request issue for '+dataset+'. Retrying in '+Math.ceil(waitMs/1000)+' seconds…',null,null);
    await new Promise(resolve=>setTimeout(resolve,waitMs));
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
async function runFmcsaSync(stateCode,scanMode='last-5-months'){
 const selectedState=String(stateCode||'').trim().toUpperCase();
 const mode=scanMode==='today'?'today':'last-5-months';
 if(!US_STATE_CODES.has(selectedState))throw Error('A valid single US state is required. All-state scans are disabled.');
 const lockClient=await pool.connect();
 const lock=await lockClient.query("SELECT pg_try_advisory_lock(74025126) AS locked");
 if(!lock.rows[0].locked){lockClient.release();return {skipped:true,reason:'A sync is already running.'};}
 const started=new Date(),scanController=new AbortController();
 activeFmcsaAbortController=scanController;
 let imported=0,censusRows=0,matchedCensusRows=0,authorityRows=0,historyRows=0,historyDateRows=0,invalidMcDockets=0,missingGrantDate=0;const todayVerifiedMcNumbers=new Set();
 try{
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
  const censusWhere="status_code = 'A' AND crgo_genfreight = 'X' AND upper(phy_state) = '"+selectedState+"'";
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
  const dotChunks=chunks(Array.from(censusByDot.keys()),500),authByDot=new Map();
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
  const docketChunks=chunks(Array.from(docketSet),500),startByDocket=new Map(),latestHistoryByDocket=new Map();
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
  const eligibleMcNumbers=new Set(),blockedMcNumbers=new Set(),latestNonActiveByMc=new Map();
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
  const batch=[],seenMcNumbers=new Set(),seenDotNumbers=new Set(),seenPhoneNumbers=new Set();
  const flush=async()=>{
   if(!batch.length)return;
   const dotValues=batch.map(x=>String(x[1]||'').replace(/[^0-9]/g,'')),phoneValues=batch.map(x=>String(x[6]||'').replace(/[^0-9]/g,'').slice(-10));
   const existing=await pool.query("SELECT v.mc FROM unnest($1::text[],$2::text[],$3::text[]) AS v(mc,dot,phone) WHERE EXISTS(SELECT 1 FROM carriers c WHERE c.duplicate_of_id IS NULL AND c.mc_number<>v.mc AND ((v.dot<>'' AND regexp_replace(COALESCE(c.dot_number,''),'[^0-9]','','g')=v.dot) OR (length(v.phone)=10 AND length(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'))>=10 AND right(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'),10)=v.phone)))",[batch.map(x=>x[0]),dotValues,phoneValues]);
   const blocked=new Set(existing.rows.map(x=>x.mc));
   const accepted=batch.filter(x=>!blocked.has(x[0]));
   const vals=[],groups=[];let p=1;
   for(const x of accepted){groups.push('('+Array.from({length:17},()=>String.fromCharCode(36)+p++).join(',')+',NOW())');vals.push(...x);}
   if(!accepted.length){batch.length=0;return;}
   if(accepted.length)await pool.query("INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,street_address,postal_code,source_updated_at) VALUES "+groups.join(',')+" ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=COALESCE(EXCLUDED.phone,carriers.phone),email=COALESCE(EXCLUDED.email,carriers.email),equipment=COALESCE(EXCLUDED.equipment,carriers.equipment),street_address=COALESCE(EXCLUDED.street_address,carriers.street_address),postal_code=COALESCE(EXCLUDED.postal_code,carriers.postal_code),authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()",vals);
   imported+=accepted.length;batch.length=0;
  };
  for(const [dot,x] of censusByDot){
   const authorities=authByDot.get(dot)||[];
   if(authorities.length)matchedCensusRows++;
   for(const a of authorities){
    // The latest dated FMCSA AuthHist event is the status authority for this docket.
    // Never accept a stale ACTIVE row from the Carrier All-With-History feed.
    const latest=latestHistoryByDocket.get(a.docket);
    if(!eligibleMcNumbers.has(a.mc)||!latest||latest.latestConflict||latest.latestStatus!=='ACTIVE')continue;
    if(seenMcNumbers.has(a.mc))continue;
    const originalGrantDate=startByDocket.get(a.docket);
    if(!originalGrantDate){missingGrantDate++;continue;}
    const grantDay=String(originalGrantDate).slice(0,10);
    const todayUs=new Intl.DateTimeFormat('en-CA',{timeZone:'America/New_York',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date()),todayUtc=new Date().toISOString().slice(0,10);
    if(mode==='today'&&(grantDay!==todayUs||latest.latestDate!==grantDay||latest.latestReason!=='GRANTED'))continue;
    const nowUtc=new Date(),targetMonth=nowUtc.getUTCMonth()-5,targetYear=nowUtc.getUTCFullYear()+Math.floor(targetMonth/12),normalizedMonth=(targetMonth%12+12)%12,targetDay=Math.min(nowUtc.getUTCDate(),new Date(Date.UTC(targetYear,normalizedMonth+1,0)).getUTCDate()),fiveMonthsAgo=new Date(Date.UTC(targetYear,normalizedMonth,targetDay));
    if(mode==='last-5-months'&&(grantDay<fiveMonthsAgo.toISOString().slice(0,10)||grantDay>todayUtc))continue;
    const normalizedDot=String(dot||'').replace(/[^0-9]/g,''),normalizedPhone=String(x.phone||'').replace(/[^0-9]/g,'').slice(-10);
    if((normalizedDot&&seenDotNumbers.has(normalizedDot))||(normalizedPhone.length===10&&seenPhoneNumbers.has(normalizedPhone)))continue;
    seenMcNumbers.add(a.mc);if(normalizedDot)seenDotNumbers.add(normalizedDot);if(normalizedPhone.length===10)seenPhoneNumbers.add(normalizedPhone);
    if(mode==='today')todayVerifiedMcNumbers.add(a.mc);
    batch.push([a.mc,dot,x.legal_name||null,'ACTIVE',x.phy_state||selectedState,x.phy_city||null,x.phone||null,x.email_address||null,null,originalGrantDate,x.company_officer_1||null,x.company_officer_2||null,x.total_drivers?Number(x.total_drivers):null,(x.truck_units!==undefined&&x.truck_units!==null&&String(x.truck_units).trim()!==''?Number(x.truck_units):null),true,x.phy_street||null,x.phy_zip||null]);
    if(batch.length>=500)await flush();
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
  if(mode==='last-5-months'){
   await updateFmcsaSyncJob('running','Finalizing '+selectedState+' records only...',null,null);
   await assertFmcsaNotStopping();
   await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,zero_day_verified=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1 AND UPPER(state)=$2",[started,selectedState]);
  }
  if(imported===0)console.log('FMCSA: no eligible active property-authority leads imported for '+selectedState+'. Current non-active Motus statuses were reconciled; no new lead records were added.');
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_sync',$2)",[process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com',JSON.stringify({state:selectedState,scan_mode:mode,imported,census_rows:censusRows,matched_census_rows:matchedCensusRows,authority_rows:authorityRows,history_rows:historyRows,history_dates:historyDateRows,invalid_mc_dockets:invalidMcDockets,missing_original_grant_dates:missingGrantDate,started_at:started.toISOString()})]);
  return {ok:true,state:selectedState,scanMode:mode,imported,censusRows,authorityRows,historyRows,matchedCensusRows,historyDateRows,invalidMcDockets,missingGrantDate};
 }finally{
  if(activeFmcsaAbortController===scanController)activeFmcsaAbortController=null;
  try{await lockClient.query("SELECT pg_advisory_unlock(74025126)");}finally{lockClient.release();}
 }
}
async function scheduledScan(){
 if(process.env.FMCSA_SYNC_ENABLED==='false'){console.log('FMCSA sync disabled by explicit configuration.');return;}
 const states='AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY'.split(' ');
 const current=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status)){console.log('Scheduled 50-state scan skipped: another scan is active.');return;}
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running',$1,NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage=EXCLUDED.stage,started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",['Scheduled daily 0-5 month refresh queued for all 50 states.']);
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
async function updateFmcsaSyncJob(status,stage,result,error){
 await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,$1,$2,CASE WHEN $1='running' THEN NOW() ELSE NULL END,CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE NULL END,$3,$4) ON CONFLICT(id) DO UPDATE SET status=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN 'stopping' ELSE EXCLUDED.status END,stage=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN fmcsa_sync_jobs.stage ELSE EXCLUDED.stage END,finished_at=EXCLUDED.finished_at,result=COALESCE(EXCLUDED.result,fmcsa_sync_jobs.result),error=EXCLUDED.error",
 [status,stage||null,result?JSON.stringify(result):null,error||null]);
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
   COUNT(*) FILTER (WHERE phone IS NOT NULL AND BTRIM(phone)<>'')::int AS with_phone,
   COUNT(*) FILTER (WHERE email IS NOT NULL AND BTRIM(email)<>'')::int AS with_email,
   COUNT(*) FILTER (WHERE equipment IS NOT NULL AND BTRIM(equipment)<>'')::int AS with_equipment,
   COUNT(*) FILTER (WHERE authority_start_date IS NULL)::int AS missing_authority_date
  FROM carriers GROUP BY UPPER(state)
 )
 SELECT l.state,COALESCE(c.active_all,0) AS active_all,
  COALESCE(c.active_general_freight,0) AS active_general_freight,
  COALESCE(c.recent_five_months,0) AS recent_five_months,
  COALESCE(c.with_phone,0) AS with_phone,COALESCE(c.with_email,0) AS with_email,
  COALESCE(c.with_equipment,0) AS with_equipment,
  COALESCE(c.missing_authority_date,0) AS missing_authority_date
 FROM state_list l LEFT JOIN coverage c USING(state) ORDER BY l.state
 `,[states]);
 const totals=r.rows.reduce((a,x)=>{for(const k of ['active_all','active_general_freight','recent_five_months','with_phone','with_email','with_equipment','missing_authority_date'])a[k]+=Number(x[k]||0);return a;},{active_all:0,active_general_freight:0,recent_five_months:0,with_phone:0,with_email:0,with_equipment:0,missing_authority_date:0});
 const job=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json({generated_at:new Date().toISOString(),totals,states:r.rows,scan:job.rows[0]||{status:'idle',stage:'No scan has been started.'}});
})));
app.post('/api/admin/fmcsa-sync/stop',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const controller=activeFmcsaAbortController;
 if(controller&&!controller.signal.aborted)controller.abort();
 const nextStatus=controller?'stopping':'stopped';
 const nextStage=controller?'Stop requested. Aborting the active FMCSA request; scan will finalize as STOPPED.':'Scan stopped. No active FMCSA request is running.';
 const r=await pool.query("UPDATE fmcsa_sync_jobs SET status=$1,stage=$2,finished_at=CASE WHEN $1='stopped' THEN NOW() ELSE finished_at END,error=NULL WHERE id=1 AND status IN ('running','stopping') RETURNING status,stage",[nextStatus,nextStage]);
 if(!r.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'idle',stage:'No running scan.'});}
 s.json(r.rows[0]);
}));
app.get('/api/admin/fmcsa-sync/status',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const r=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json(r.rows[0]||{status:'idle',stage:'No scan has been started.'});
}));
app.post('/api/admin/fmcsa-sync/zero-days',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const requested=Array.isArray(q.body?.states)?[...new Set(q.body.states.map(x=>String(x).trim().toUpperCase()))]:[];
 if(requested.length!==1||!US_STATE_CODES.has(requested[0]))return s.status(400).json({error:'Select exactly one valid US State. Multi-state Zero Days scans are disabled.'});
 const state=requested[0];
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting Zero Days scan for '+$1+'...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting Zero Days scan for '+$1+'...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",[state]);
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.status(409).json({error:'Another FMCSA scan is already running.',...current.rows[0]});}
 s.status(202).json({status:'running',stage:'Zero Days scan started for '+state+' only.'});
 setImmediate(async()=>{try{const result=await runFmcsaSync(state,'today');if(result.skipped)throw Error(result.reason||'A scan is already running.');await updateFmcsaSyncJob('completed','Zero Days scan completed for '+state+'.',result,null);}catch(e){if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','Zero Days scan stopped by administrator.',null,null).catch(console.error);return;}console.error('Zero Days scan failed for '+state+':',e);await updateFmcsaSyncJob('failed','Zero Days scan failed for '+state+'.',null,e.message).catch(console.error);}});
}));

app.post('/api/admin/fmcsa-sync',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const requestedState=String(q.body?.state||'').trim().toUpperCase();
 const requestedMode=q.body?.mode==='today'?'today':'last-5-months';
 if(!US_STATE_CODES.has(requestedState))return s.status(400).json({error:'Select exactly one valid US state. All-state scans are disabled.'});
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting FMCSA scan...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting FMCSA scan...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id");
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'running',stage:'Scan already running.'});}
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
app.post('/api/admin/fmcsa-sync/all',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 if(process.env.FMCSA_SYNC_ENABLED==='false')return s.status(503).json({error:'FMCSA sync is disabled by configuration.'});
 const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status))return s.status(409).json({error:'A 50-state or single-state scan is already running.',...current.rows[0]});
 s.status(202).json({status:'queued',stage:'Starting the 0-5 month refresh across all 50 states.'});
 setImmediate(()=>scheduledScan().catch(e=>console.error('Manual 50-state refresh failed:',e)));
}));
if(process.env.FMCSA_CRON){cron.schedule(process.env.FMCSA_CRON,scheduledScan,{timezone:process.env.FMCSA_TIMEZONE||'America/New_York'});console.log('FMCSA scheduled refresh enabled by explicit FMCSA_CRON configuration:',process.env.FMCSA_CRON);}else{console.log('FMCSA automatic 50-state refresh is disabled; use the selected-State scanner controls.');}
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log('Blue Peak Carrier Finder listening on '+port))).catch(e=>{console.error(e);process.exit(1)});+a.length+' * INTERVAL \'1 month\')');a.push(month);w.push('c.authority_start_date < CURRENT_DATE - (
 const totalResult=await pool.query("SELECT COUNT(*)::int AS total FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND '),a);
 const limit=Math.min(500,Math.max(1,Number.parseInt(q.query.limit,10)||500)),offset=Math.max(0,Number.parseInt(q.query.offset,10)||0),pageArgs=a.concat([limit,offset]);
 const sql="SELECT c.id,c.mc_number,c.dot_number,c.legal_name,c.operating_status,c.state,c.city,c.street_address,c.postal_code,c.phone,c.email,c.equipment,c.equipment_verified_at,c.authority_start_date,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,CASE WHEN ls.id IS NULL THEN 'new' ELSE ls.status END AS lead_status FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND ') +" ORDER BY c.authority_start_date DESC NULLS LAST LIMIT $"+(a.length+1)+" OFFSET $"+(a.length+2);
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
let activeFmcsaAbortController=null;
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
 const r=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(r.rows[0]?.status==='stopping'){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';throw e;}
}
function normalizeDotNumber(value){const digits=String(value??'').replace(/\D/g,'');return digits||null;}
function normalizeMcDocket(value){const m=String(value??'').trim().toUpperCase().match(/MC[\s-]*0*(\d+)/);return m?'MC'+m[1]:null;}
function normalizeAuthorityDate(value){const v=String(value??'').trim();if(/^\d{8}$/.test(v))return v.slice(0,4)+'-'+v.slice(4,6)+'-'+v.slice(6,8);if(/^\d{4}-\d{2}-\d{2}/.test(v))return v.slice(0,10);const d=new Date(v);return Number.isNaN(d.getTime())?null:d.toISOString().slice(0,10);}
// Keep a small, short-lived page cache so restarting the same scan does not
// immediately re-download pages that were already fetched successfully.
const socrataPageCache=new Map();
let socrataNextRequestAt=0;
let socrataRequestQueue=Promise.resolve();
async function waitForSocrataSlot(){
 let release;
 const previous=socrataRequestQueue;
 socrataRequestQueue=new Promise(resolve=>{release=resolve;});
 await previous;
 try{
  const wait=Math.max(0,socrataNextRequestAt-Date.now());
  if(wait)await new Promise(resolve=>setTimeout(resolve,wait));
  socrataNextRequestAt=Date.now()+3000;
 }finally{release();}
}
async function cacheSocrataPage(key,dataset,rows){
 const now=Date.now();
 for(const [k,v] of socrataPageCache){if(now-v.savedAt>24*60*60*1000)socrataPageCache.delete(k);}
 socrataPageCache.set(key,{rows,savedAt:now});
 while(socrataPageCache.size>24)socrataPageCache.delete(socrataPageCache.keys().next().value);
 await pool.query('INSERT INTO fmcsa_socrata_page_cache(cache_key,dataset,rows,saved_at) VALUES($1,$2,$3,NOW()) ON CONFLICT(cache_key) DO UPDATE SET rows=EXCLUDED.rows,dataset=EXCLUDED.dataset,saved_at=NOW()',[key,dataset,JSON.stringify(rows)]);
 await pool.query("DELETE FROM fmcsa_socrata_page_cache WHERE saved_at<NOW()-INTERVAL '24 hours'");
}
async function socrataEach(dataset,where,select,order,group,onRows,onProgress){
 let offset=0,limit=5000;const configuredSocrataToken=String(process.env.SOCRATA_APP_TOKEN||'').trim(),hasAppToken=!!configuredSocrataToken&&/^[\x20-\x7E]+$/.test(configuredSocrataToken),maxAttempts=hasAppToken?7:3;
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
   const saved=await pool.query("SELECT rows FROM fmcsa_socrata_page_cache WHERE cache_key=$1 AND saved_at>NOW()-INTERVAL '24 hours'",[cacheKey]);
   if(saved.rowCount&&Array.isArray(saved.rows[0].rows)){rows=saved.rows[0].rows;completed=true;socrataPageCache.set(cacheKey,{rows,savedAt:Date.now()});console.log('FMCSA: resumed saved Socrata page for '+dataset+' at offset '+offset+'.');}
  }
  if(completed)console.log('FMCSA: using cached Socrata page for '+dataset+' at offset '+offset+'.');
  for(let attempt=0;!completed&&attempt<maxAttempts;attempt++){
   await assertFmcsaNotStopping();
   let response=null;
   try{
    await waitForSocrataSlot();
    response=await fmcsaFetch(u);
    if(response.ok){
     rows=await fmcsaReadBody(response,true);
     if(!Array.isArray(rows))throw Error('Unexpected FMCSA response for '+dataset);
     await cacheSocrataPage(cacheKey,dataset,rows);
     completed=true;
     break;
    }
    const status=response.status,retryHeader=response.headers.get('Retry-After');
    const detail=await fmcsaReadBody(response,false).catch(()=> '');
    lastError=Error('FMCSA dataset '+dataset+' returned HTTP '+status+(detail?' — '+detail.slice(0,350):''));
    if(![429,500,502,503,504].includes(status))throw lastError;
    let waitMs=status===429?Math.min(900000,30000*Math.pow(2,attempt)):Math.min(30000,2000*Math.pow(2,attempt));
    if(retryHeader){const seconds=Number(retryHeader),retryDate=Date.parse(retryHeader);if(Number.isFinite(seconds)&&seconds>=0)waitMs=Math.max(waitMs,seconds*1000);else if(Number.isFinite(retryDate))waitMs=Math.max(waitMs,retryDate-Date.now());}
    waitMs=Math.max(1000,Math.min(3600000,waitMs));
    if(!retryHeader)waitMs=Math.round(waitMs*(0.9+Math.random()*0.2));
    const retryLimitText=String(maxAttempts),tokenHint=hasAppToken?'':' Add a valid SOCRATA_APP_TOKEN in Railway Variables for a dedicated Socrata request pool.';
    await updateFmcsaSyncJob('running','FMCSA rate limit (HTTP '+status+') for dataset '+dataset+'. Scanner is pausing '+Math.ceil(waitMs/1000)+' seconds, then will retry '+(attempt+1)+' of '+retryLimitText+'.'+tokenHint,null,null);
    console.warn('FMCSA HTTP '+status+' for '+dataset+'; retrying in '+waitMs+'ms (attempt '+(attempt+1)+'/'+maxAttempts+').');
    await new Promise(resolve=>setTimeout(resolve,waitMs));
   }catch(e){
    if(e.code==='FMCSA_SCAN_STOPPED')throw e;
    if(lastError===e)throw e;
    lastError=e;
    if(attempt===maxAttempts-1)throw Error(lastError.message+(hasAppToken?'':' Add SOCRATA_APP_TOKEN in Railway Variables to obtain a dedicated application request pool.'));
    const waitMs=Math.min(30000,2000*Math.pow(2,attempt));
    await updateFmcsaSyncJob('running','FMCSA request issue for '+dataset+'. Retrying in '+Math.ceil(waitMs/1000)+' seconds…',null,null);
    await new Promise(resolve=>setTimeout(resolve,waitMs));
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
async function runFmcsaSync(stateCode,scanMode='last-5-months'){
 const selectedState=String(stateCode||'').trim().toUpperCase();
 const mode=scanMode==='today'?'today':'last-5-months';
 if(!US_STATE_CODES.has(selectedState))throw Error('A valid single US state is required. All-state scans are disabled.');
 const lockClient=await pool.connect();
 const lock=await lockClient.query("SELECT pg_try_advisory_lock(74025126) AS locked");
 if(!lock.rows[0].locked){lockClient.release();return {skipped:true,reason:'A sync is already running.'};}
 const started=new Date(),scanController=new AbortController();
 activeFmcsaAbortController=scanController;
 let imported=0,censusRows=0,matchedCensusRows=0,authorityRows=0,historyRows=0,historyDateRows=0,invalidMcDockets=0,missingGrantDate=0;const todayVerifiedMcNumbers=new Set();
 try{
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
  const censusWhere="status_code = 'A' AND crgo_genfreight = 'X' AND upper(phy_state) = '"+selectedState+"'";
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
  const dotChunks=chunks(Array.from(censusByDot.keys()),500),authByDot=new Map();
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
  const docketChunks=chunks(Array.from(docketSet),500),startByDocket=new Map(),latestHistoryByDocket=new Map();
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
  const eligibleMcNumbers=new Set(),blockedMcNumbers=new Set(),latestNonActiveByMc=new Map();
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
  const batch=[],seenMcNumbers=new Set(),seenDotNumbers=new Set(),seenPhoneNumbers=new Set();
  const flush=async()=>{
   if(!batch.length)return;
   const dotValues=batch.map(x=>String(x[1]||'').replace(/[^0-9]/g,'')),phoneValues=batch.map(x=>String(x[6]||'').replace(/[^0-9]/g,'').slice(-10));
   const existing=await pool.query("SELECT v.mc FROM unnest($1::text[],$2::text[],$3::text[]) AS v(mc,dot,phone) WHERE EXISTS(SELECT 1 FROM carriers c WHERE c.duplicate_of_id IS NULL AND c.mc_number<>v.mc AND ((v.dot<>'' AND regexp_replace(COALESCE(c.dot_number,''),'[^0-9]','','g')=v.dot) OR (length(v.phone)=10 AND length(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'))>=10 AND right(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'),10)=v.phone)))",[batch.map(x=>x[0]),dotValues,phoneValues]);
   const blocked=new Set(existing.rows.map(x=>x.mc));
   const accepted=batch.filter(x=>!blocked.has(x[0]));
   const vals=[],groups=[];let p=1;
   for(const x of accepted){groups.push('('+Array.from({length:17},()=>String.fromCharCode(36)+p++).join(',')+',NOW())');vals.push(...x);}
   if(!accepted.length){batch.length=0;return;}
   if(accepted.length)await pool.query("INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,street_address,postal_code,source_updated_at) VALUES "+groups.join(',')+" ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=COALESCE(EXCLUDED.phone,carriers.phone),email=COALESCE(EXCLUDED.email,carriers.email),equipment=COALESCE(EXCLUDED.equipment,carriers.equipment),street_address=COALESCE(EXCLUDED.street_address,carriers.street_address),postal_code=COALESCE(EXCLUDED.postal_code,carriers.postal_code),authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()",vals);
   imported+=accepted.length;batch.length=0;
  };
  for(const [dot,x] of censusByDot){
   const authorities=authByDot.get(dot)||[];
   if(authorities.length)matchedCensusRows++;
   for(const a of authorities){
    // The latest dated FMCSA AuthHist event is the status authority for this docket.
    // Never accept a stale ACTIVE row from the Carrier All-With-History feed.
    const latest=latestHistoryByDocket.get(a.docket);
    if(!eligibleMcNumbers.has(a.mc)||!latest||latest.latestConflict||latest.latestStatus!=='ACTIVE')continue;
    if(seenMcNumbers.has(a.mc))continue;
    const originalGrantDate=startByDocket.get(a.docket);
    if(!originalGrantDate){missingGrantDate++;continue;}
    const grantDay=String(originalGrantDate).slice(0,10);
    const todayUs=new Intl.DateTimeFormat('en-CA',{timeZone:'America/New_York',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date()),todayUtc=new Date().toISOString().slice(0,10);
    if(mode==='today'&&(grantDay!==todayUs||latest.latestDate!==grantDay||latest.latestReason!=='GRANTED'))continue;
    const nowUtc=new Date(),targetMonth=nowUtc.getUTCMonth()-5,targetYear=nowUtc.getUTCFullYear()+Math.floor(targetMonth/12),normalizedMonth=(targetMonth%12+12)%12,targetDay=Math.min(nowUtc.getUTCDate(),new Date(Date.UTC(targetYear,normalizedMonth+1,0)).getUTCDate()),fiveMonthsAgo=new Date(Date.UTC(targetYear,normalizedMonth,targetDay));
    if(mode==='last-5-months'&&(grantDay<fiveMonthsAgo.toISOString().slice(0,10)||grantDay>todayUtc))continue;
    const normalizedDot=String(dot||'').replace(/[^0-9]/g,''),normalizedPhone=String(x.phone||'').replace(/[^0-9]/g,'').slice(-10);
    if((normalizedDot&&seenDotNumbers.has(normalizedDot))||(normalizedPhone.length===10&&seenPhoneNumbers.has(normalizedPhone)))continue;
    seenMcNumbers.add(a.mc);if(normalizedDot)seenDotNumbers.add(normalizedDot);if(normalizedPhone.length===10)seenPhoneNumbers.add(normalizedPhone);
    if(mode==='today')todayVerifiedMcNumbers.add(a.mc);
    batch.push([a.mc,dot,x.legal_name||null,'ACTIVE',x.phy_state||selectedState,x.phy_city||null,x.phone||null,x.email_address||null,null,originalGrantDate,x.company_officer_1||null,x.company_officer_2||null,x.total_drivers?Number(x.total_drivers):null,(x.truck_units!==undefined&&x.truck_units!==null&&String(x.truck_units).trim()!==''?Number(x.truck_units):null),true,x.phy_street||null,x.phy_zip||null]);
    if(batch.length>=500)await flush();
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
  if(mode==='last-5-months'){
   await updateFmcsaSyncJob('running','Finalizing '+selectedState+' records only...',null,null);
   await assertFmcsaNotStopping();
   await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,zero_day_verified=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1 AND UPPER(state)=$2",[started,selectedState]);
  }
  if(imported===0)console.log('FMCSA: no eligible active property-authority leads imported for '+selectedState+'. Current non-active Motus statuses were reconciled; no new lead records were added.');
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_sync',$2)",[process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com',JSON.stringify({state:selectedState,scan_mode:mode,imported,census_rows:censusRows,matched_census_rows:matchedCensusRows,authority_rows:authorityRows,history_rows:historyRows,history_dates:historyDateRows,invalid_mc_dockets:invalidMcDockets,missing_original_grant_dates:missingGrantDate,started_at:started.toISOString()})]);
  return {ok:true,state:selectedState,scanMode:mode,imported,censusRows,authorityRows,historyRows,matchedCensusRows,historyDateRows,invalidMcDockets,missingGrantDate};
 }finally{
  if(activeFmcsaAbortController===scanController)activeFmcsaAbortController=null;
  try{await lockClient.query("SELECT pg_advisory_unlock(74025126)");}finally{lockClient.release();}
 }
}
async function scheduledScan(){
 if(process.env.FMCSA_SYNC_ENABLED==='false'){console.log('FMCSA sync disabled by explicit configuration.');return;}
 const states='AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY'.split(' ');
 const current=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status)){console.log('Scheduled 50-state scan skipped: another scan is active.');return;}
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running',$1,NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage=EXCLUDED.stage,started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",['Scheduled daily 0-5 month refresh queued for all 50 states.']);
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
async function updateFmcsaSyncJob(status,stage,result,error){
 await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,$1,$2,CASE WHEN $1='running' THEN NOW() ELSE NULL END,CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE NULL END,$3,$4) ON CONFLICT(id) DO UPDATE SET status=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN 'stopping' ELSE EXCLUDED.status END,stage=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN fmcsa_sync_jobs.stage ELSE EXCLUDED.stage END,finished_at=EXCLUDED.finished_at,result=COALESCE(EXCLUDED.result,fmcsa_sync_jobs.result),error=EXCLUDED.error",
 [status,stage||null,result?JSON.stringify(result):null,error||null]);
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
   COUNT(*) FILTER (WHERE phone IS NOT NULL AND BTRIM(phone)<>'')::int AS with_phone,
   COUNT(*) FILTER (WHERE email IS NOT NULL AND BTRIM(email)<>'')::int AS with_email,
   COUNT(*) FILTER (WHERE equipment IS NOT NULL AND BTRIM(equipment)<>'')::int AS with_equipment,
   COUNT(*) FILTER (WHERE authority_start_date IS NULL)::int AS missing_authority_date
  FROM carriers GROUP BY UPPER(state)
 )
 SELECT l.state,COALESCE(c.active_all,0) AS active_all,
  COALESCE(c.active_general_freight,0) AS active_general_freight,
  COALESCE(c.recent_five_months,0) AS recent_five_months,
  COALESCE(c.with_phone,0) AS with_phone,COALESCE(c.with_email,0) AS with_email,
  COALESCE(c.with_equipment,0) AS with_equipment,
  COALESCE(c.missing_authority_date,0) AS missing_authority_date
 FROM state_list l LEFT JOIN coverage c USING(state) ORDER BY l.state
 `,[states]);
 const totals=r.rows.reduce((a,x)=>{for(const k of ['active_all','active_general_freight','recent_five_months','with_phone','with_email','with_equipment','missing_authority_date'])a[k]+=Number(x[k]||0);return a;},{active_all:0,active_general_freight:0,recent_five_months:0,with_phone:0,with_email:0,with_equipment:0,missing_authority_date:0});
 const job=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json({generated_at:new Date().toISOString(),totals,states:r.rows,scan:job.rows[0]||{status:'idle',stage:'No scan has been started.'}});
})));
app.post('/api/admin/fmcsa-sync/stop',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const controller=activeFmcsaAbortController;
 if(controller&&!controller.signal.aborted)controller.abort();
 const nextStatus=controller?'stopping':'stopped';
 const nextStage=controller?'Stop requested. Aborting the active FMCSA request; scan will finalize as STOPPED.':'Scan stopped. No active FMCSA request is running.';
 const r=await pool.query("UPDATE fmcsa_sync_jobs SET status=$1,stage=$2,finished_at=CASE WHEN $1='stopped' THEN NOW() ELSE finished_at END,error=NULL WHERE id=1 AND status IN ('running','stopping') RETURNING status,stage",[nextStatus,nextStage]);
 if(!r.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'idle',stage:'No running scan.'});}
 s.json(r.rows[0]);
}));
app.get('/api/admin/fmcsa-sync/status',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const r=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json(r.rows[0]||{status:'idle',stage:'No scan has been started.'});
}));
app.post('/api/admin/fmcsa-sync/zero-days',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const requested=Array.isArray(q.body?.states)?[...new Set(q.body.states.map(x=>String(x).trim().toUpperCase()))]:[];
 if(requested.length!==1||!US_STATE_CODES.has(requested[0]))return s.status(400).json({error:'Select exactly one valid US State. Multi-state Zero Days scans are disabled.'});
 const state=requested[0];
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting Zero Days scan for '+$1+'...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting Zero Days scan for '+$1+'...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",[state]);
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.status(409).json({error:'Another FMCSA scan is already running.',...current.rows[0]});}
 s.status(202).json({status:'running',stage:'Zero Days scan started for '+state+' only.'});
 setImmediate(async()=>{try{const result=await runFmcsaSync(state,'today');if(result.skipped)throw Error(result.reason||'A scan is already running.');await updateFmcsaSyncJob('completed','Zero Days scan completed for '+state+'.',result,null);}catch(e){if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','Zero Days scan stopped by administrator.',null,null).catch(console.error);return;}console.error('Zero Days scan failed for '+state+':',e);await updateFmcsaSyncJob('failed','Zero Days scan failed for '+state+'.',null,e.message).catch(console.error);}});
}));

app.post('/api/admin/fmcsa-sync',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const requestedState=String(q.body?.state||'').trim().toUpperCase();
 const requestedMode=q.body?.mode==='today'?'today':'last-5-months';
 if(!US_STATE_CODES.has(requestedState))return s.status(400).json({error:'Select exactly one valid US state. All-state scans are disabled.'});
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting FMCSA scan...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting FMCSA scan...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id");
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'running',stage:'Scan already running.'});}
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
app.post('/api/admin/fmcsa-sync/all',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 if(process.env.FMCSA_SYNC_ENABLED==='false')return s.status(503).json({error:'FMCSA sync is disabled by configuration.'});
 const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status))return s.status(409).json({error:'A 50-state or single-state scan is already running.',...current.rows[0]});
 s.status(202).json({status:'queued',stage:'Starting the 0-5 month refresh across all 50 states.'});
 setImmediate(()=>scheduledScan().catch(e=>console.error('Manual 50-state refresh failed:',e)));
}));
if(process.env.FMCSA_CRON){cron.schedule(process.env.FMCSA_CRON,scheduledScan,{timezone:process.env.FMCSA_TIMEZONE||'America/New_York'});console.log('FMCSA scheduled refresh enabled by explicit FMCSA_CRON configuration:',process.env.FMCSA_CRON);}else{console.log('FMCSA automatic 50-state refresh is disabled; use the selected-State scanner controls.');}
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log('Blue Peak Carrier Finder listening on '+port))).catch(e=>{console.error(e);process.exit(1)});+a.length+' * INTERVAL \'1 month\')');}
 else if(q.query.age_days==='older-12')w.push("c.authority_start_date < CURRENT_DATE - INTERVAL '12 months'");
 else if(q.query.age_days&&/^\d+-\d+$/.test(q.query.age_days)){const [min,max]=q.query.age_days.split('-').map(Number);a.push(max);w.push('c.authority_start_date >= CURRENT_DATE - (
 const totalResult=await pool.query("SELECT COUNT(*)::int AS total FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND '),a);
 const limit=Math.min(500,Math.max(1,Number.parseInt(q.query.limit,10)||500)),offset=Math.max(0,Number.parseInt(q.query.offset,10)||0),pageArgs=a.concat([limit,offset]);
 const sql="SELECT c.id,c.mc_number,c.dot_number,c.legal_name,c.operating_status,c.state,c.city,c.street_address,c.postal_code,c.phone,c.email,c.equipment,c.equipment_verified_at,c.authority_start_date,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,CASE WHEN ls.id IS NULL THEN 'new' ELSE ls.status END AS lead_status FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND ') +" ORDER BY c.authority_start_date DESC NULLS LAST LIMIT $"+(a.length+1)+" OFFSET $"+(a.length+2);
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
let activeFmcsaAbortController=null;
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
 const r=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(r.rows[0]?.status==='stopping'){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';throw e;}
}
function normalizeDotNumber(value){const digits=String(value??'').replace(/\D/g,'');return digits||null;}
function normalizeMcDocket(value){const m=String(value??'').trim().toUpperCase().match(/MC[\s-]*0*(\d+)/);return m?'MC'+m[1]:null;}
function normalizeAuthorityDate(value){const v=String(value??'').trim();if(/^\d{8}$/.test(v))return v.slice(0,4)+'-'+v.slice(4,6)+'-'+v.slice(6,8);if(/^\d{4}-\d{2}-\d{2}/.test(v))return v.slice(0,10);const d=new Date(v);return Number.isNaN(d.getTime())?null:d.toISOString().slice(0,10);}
// Keep a small, short-lived page cache so restarting the same scan does not
// immediately re-download pages that were already fetched successfully.
const socrataPageCache=new Map();
let socrataNextRequestAt=0;
let socrataRequestQueue=Promise.resolve();
async function waitForSocrataSlot(){
 let release;
 const previous=socrataRequestQueue;
 socrataRequestQueue=new Promise(resolve=>{release=resolve;});
 await previous;
 try{
  const wait=Math.max(0,socrataNextRequestAt-Date.now());
  if(wait)await new Promise(resolve=>setTimeout(resolve,wait));
  socrataNextRequestAt=Date.now()+3000;
 }finally{release();}
}
async function cacheSocrataPage(key,dataset,rows){
 const now=Date.now();
 for(const [k,v] of socrataPageCache){if(now-v.savedAt>24*60*60*1000)socrataPageCache.delete(k);}
 socrataPageCache.set(key,{rows,savedAt:now});
 while(socrataPageCache.size>24)socrataPageCache.delete(socrataPageCache.keys().next().value);
 await pool.query('INSERT INTO fmcsa_socrata_page_cache(cache_key,dataset,rows,saved_at) VALUES($1,$2,$3,NOW()) ON CONFLICT(cache_key) DO UPDATE SET rows=EXCLUDED.rows,dataset=EXCLUDED.dataset,saved_at=NOW()',[key,dataset,JSON.stringify(rows)]);
 await pool.query("DELETE FROM fmcsa_socrata_page_cache WHERE saved_at<NOW()-INTERVAL '24 hours'");
}
async function socrataEach(dataset,where,select,order,group,onRows,onProgress){
 let offset=0,limit=5000;const configuredSocrataToken=String(process.env.SOCRATA_APP_TOKEN||'').trim(),hasAppToken=!!configuredSocrataToken&&/^[\x20-\x7E]+$/.test(configuredSocrataToken),maxAttempts=hasAppToken?7:3;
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
   const saved=await pool.query("SELECT rows FROM fmcsa_socrata_page_cache WHERE cache_key=$1 AND saved_at>NOW()-INTERVAL '24 hours'",[cacheKey]);
   if(saved.rowCount&&Array.isArray(saved.rows[0].rows)){rows=saved.rows[0].rows;completed=true;socrataPageCache.set(cacheKey,{rows,savedAt:Date.now()});console.log('FMCSA: resumed saved Socrata page for '+dataset+' at offset '+offset+'.');}
  }
  if(completed)console.log('FMCSA: using cached Socrata page for '+dataset+' at offset '+offset+'.');
  for(let attempt=0;!completed&&attempt<maxAttempts;attempt++){
   await assertFmcsaNotStopping();
   let response=null;
   try{
    await waitForSocrataSlot();
    response=await fmcsaFetch(u);
    if(response.ok){
     rows=await fmcsaReadBody(response,true);
     if(!Array.isArray(rows))throw Error('Unexpected FMCSA response for '+dataset);
     await cacheSocrataPage(cacheKey,dataset,rows);
     completed=true;
     break;
    }
    const status=response.status,retryHeader=response.headers.get('Retry-After');
    const detail=await fmcsaReadBody(response,false).catch(()=> '');
    lastError=Error('FMCSA dataset '+dataset+' returned HTTP '+status+(detail?' — '+detail.slice(0,350):''));
    if(![429,500,502,503,504].includes(status))throw lastError;
    let waitMs=status===429?Math.min(900000,30000*Math.pow(2,attempt)):Math.min(30000,2000*Math.pow(2,attempt));
    if(retryHeader){const seconds=Number(retryHeader),retryDate=Date.parse(retryHeader);if(Number.isFinite(seconds)&&seconds>=0)waitMs=Math.max(waitMs,seconds*1000);else if(Number.isFinite(retryDate))waitMs=Math.max(waitMs,retryDate-Date.now());}
    waitMs=Math.max(1000,Math.min(3600000,waitMs));
    if(!retryHeader)waitMs=Math.round(waitMs*(0.9+Math.random()*0.2));
    const retryLimitText=String(maxAttempts),tokenHint=hasAppToken?'':' Add a valid SOCRATA_APP_TOKEN in Railway Variables for a dedicated Socrata request pool.';
    await updateFmcsaSyncJob('running','FMCSA rate limit (HTTP '+status+') for dataset '+dataset+'. Scanner is pausing '+Math.ceil(waitMs/1000)+' seconds, then will retry '+(attempt+1)+' of '+retryLimitText+'.'+tokenHint,null,null);
    console.warn('FMCSA HTTP '+status+' for '+dataset+'; retrying in '+waitMs+'ms (attempt '+(attempt+1)+'/'+maxAttempts+').');
    await new Promise(resolve=>setTimeout(resolve,waitMs));
   }catch(e){
    if(e.code==='FMCSA_SCAN_STOPPED')throw e;
    if(lastError===e)throw e;
    lastError=e;
    if(attempt===maxAttempts-1)throw Error(lastError.message+(hasAppToken?'':' Add SOCRATA_APP_TOKEN in Railway Variables to obtain a dedicated application request pool.'));
    const waitMs=Math.min(30000,2000*Math.pow(2,attempt));
    await updateFmcsaSyncJob('running','FMCSA request issue for '+dataset+'. Retrying in '+Math.ceil(waitMs/1000)+' seconds…',null,null);
    await new Promise(resolve=>setTimeout(resolve,waitMs));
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
async function runFmcsaSync(stateCode,scanMode='last-5-months'){
 const selectedState=String(stateCode||'').trim().toUpperCase();
 const mode=scanMode==='today'?'today':'last-5-months';
 if(!US_STATE_CODES.has(selectedState))throw Error('A valid single US state is required. All-state scans are disabled.');
 const lockClient=await pool.connect();
 const lock=await lockClient.query("SELECT pg_try_advisory_lock(74025126) AS locked");
 if(!lock.rows[0].locked){lockClient.release();return {skipped:true,reason:'A sync is already running.'};}
 const started=new Date(),scanController=new AbortController();
 activeFmcsaAbortController=scanController;
 let imported=0,censusRows=0,matchedCensusRows=0,authorityRows=0,historyRows=0,historyDateRows=0,invalidMcDockets=0,missingGrantDate=0;const todayVerifiedMcNumbers=new Set();
 try{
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
  const censusWhere="status_code = 'A' AND crgo_genfreight = 'X' AND upper(phy_state) = '"+selectedState+"'";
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
  const dotChunks=chunks(Array.from(censusByDot.keys()),500),authByDot=new Map();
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
  const docketChunks=chunks(Array.from(docketSet),500),startByDocket=new Map(),latestHistoryByDocket=new Map();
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
  const eligibleMcNumbers=new Set(),blockedMcNumbers=new Set(),latestNonActiveByMc=new Map();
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
  const batch=[],seenMcNumbers=new Set(),seenDotNumbers=new Set(),seenPhoneNumbers=new Set();
  const flush=async()=>{
   if(!batch.length)return;
   const dotValues=batch.map(x=>String(x[1]||'').replace(/[^0-9]/g,'')),phoneValues=batch.map(x=>String(x[6]||'').replace(/[^0-9]/g,'').slice(-10));
   const existing=await pool.query("SELECT v.mc FROM unnest($1::text[],$2::text[],$3::text[]) AS v(mc,dot,phone) WHERE EXISTS(SELECT 1 FROM carriers c WHERE c.duplicate_of_id IS NULL AND c.mc_number<>v.mc AND ((v.dot<>'' AND regexp_replace(COALESCE(c.dot_number,''),'[^0-9]','','g')=v.dot) OR (length(v.phone)=10 AND length(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'))>=10 AND right(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'),10)=v.phone)))",[batch.map(x=>x[0]),dotValues,phoneValues]);
   const blocked=new Set(existing.rows.map(x=>x.mc));
   const accepted=batch.filter(x=>!blocked.has(x[0]));
   const vals=[],groups=[];let p=1;
   for(const x of accepted){groups.push('('+Array.from({length:17},()=>String.fromCharCode(36)+p++).join(',')+',NOW())');vals.push(...x);}
   if(!accepted.length){batch.length=0;return;}
   if(accepted.length)await pool.query("INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,street_address,postal_code,source_updated_at) VALUES "+groups.join(',')+" ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=COALESCE(EXCLUDED.phone,carriers.phone),email=COALESCE(EXCLUDED.email,carriers.email),equipment=COALESCE(EXCLUDED.equipment,carriers.equipment),street_address=COALESCE(EXCLUDED.street_address,carriers.street_address),postal_code=COALESCE(EXCLUDED.postal_code,carriers.postal_code),authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()",vals);
   imported+=accepted.length;batch.length=0;
  };
  for(const [dot,x] of censusByDot){
   const authorities=authByDot.get(dot)||[];
   if(authorities.length)matchedCensusRows++;
   for(const a of authorities){
    // The latest dated FMCSA AuthHist event is the status authority for this docket.
    // Never accept a stale ACTIVE row from the Carrier All-With-History feed.
    const latest=latestHistoryByDocket.get(a.docket);
    if(!eligibleMcNumbers.has(a.mc)||!latest||latest.latestConflict||latest.latestStatus!=='ACTIVE')continue;
    if(seenMcNumbers.has(a.mc))continue;
    const originalGrantDate=startByDocket.get(a.docket);
    if(!originalGrantDate){missingGrantDate++;continue;}
    const grantDay=String(originalGrantDate).slice(0,10);
    const todayUs=new Intl.DateTimeFormat('en-CA',{timeZone:'America/New_York',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date()),todayUtc=new Date().toISOString().slice(0,10);
    if(mode==='today'&&(grantDay!==todayUs||latest.latestDate!==grantDay||latest.latestReason!=='GRANTED'))continue;
    const nowUtc=new Date(),targetMonth=nowUtc.getUTCMonth()-5,targetYear=nowUtc.getUTCFullYear()+Math.floor(targetMonth/12),normalizedMonth=(targetMonth%12+12)%12,targetDay=Math.min(nowUtc.getUTCDate(),new Date(Date.UTC(targetYear,normalizedMonth+1,0)).getUTCDate()),fiveMonthsAgo=new Date(Date.UTC(targetYear,normalizedMonth,targetDay));
    if(mode==='last-5-months'&&(grantDay<fiveMonthsAgo.toISOString().slice(0,10)||grantDay>todayUtc))continue;
    const normalizedDot=String(dot||'').replace(/[^0-9]/g,''),normalizedPhone=String(x.phone||'').replace(/[^0-9]/g,'').slice(-10);
    if((normalizedDot&&seenDotNumbers.has(normalizedDot))||(normalizedPhone.length===10&&seenPhoneNumbers.has(normalizedPhone)))continue;
    seenMcNumbers.add(a.mc);if(normalizedDot)seenDotNumbers.add(normalizedDot);if(normalizedPhone.length===10)seenPhoneNumbers.add(normalizedPhone);
    if(mode==='today')todayVerifiedMcNumbers.add(a.mc);
    batch.push([a.mc,dot,x.legal_name||null,'ACTIVE',x.phy_state||selectedState,x.phy_city||null,x.phone||null,x.email_address||null,null,originalGrantDate,x.company_officer_1||null,x.company_officer_2||null,x.total_drivers?Number(x.total_drivers):null,(x.truck_units!==undefined&&x.truck_units!==null&&String(x.truck_units).trim()!==''?Number(x.truck_units):null),true,x.phy_street||null,x.phy_zip||null]);
    if(batch.length>=500)await flush();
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
  if(mode==='last-5-months'){
   await updateFmcsaSyncJob('running','Finalizing '+selectedState+' records only...',null,null);
   await assertFmcsaNotStopping();
   await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,zero_day_verified=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1 AND UPPER(state)=$2",[started,selectedState]);
  }
  if(imported===0)console.log('FMCSA: no eligible active property-authority leads imported for '+selectedState+'. Current non-active Motus statuses were reconciled; no new lead records were added.');
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_sync',$2)",[process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com',JSON.stringify({state:selectedState,scan_mode:mode,imported,census_rows:censusRows,matched_census_rows:matchedCensusRows,authority_rows:authorityRows,history_rows:historyRows,history_dates:historyDateRows,invalid_mc_dockets:invalidMcDockets,missing_original_grant_dates:missingGrantDate,started_at:started.toISOString()})]);
  return {ok:true,state:selectedState,scanMode:mode,imported,censusRows,authorityRows,historyRows,matchedCensusRows,historyDateRows,invalidMcDockets,missingGrantDate};
 }finally{
  if(activeFmcsaAbortController===scanController)activeFmcsaAbortController=null;
  try{await lockClient.query("SELECT pg_advisory_unlock(74025126)");}finally{lockClient.release();}
 }
}
async function scheduledScan(){
 if(process.env.FMCSA_SYNC_ENABLED==='false'){console.log('FMCSA sync disabled by explicit configuration.');return;}
 const states='AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY'.split(' ');
 const current=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status)){console.log('Scheduled 50-state scan skipped: another scan is active.');return;}
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running',$1,NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage=EXCLUDED.stage,started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",['Scheduled daily 0-5 month refresh queued for all 50 states.']);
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
async function updateFmcsaSyncJob(status,stage,result,error){
 await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,$1,$2,CASE WHEN $1='running' THEN NOW() ELSE NULL END,CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE NULL END,$3,$4) ON CONFLICT(id) DO UPDATE SET status=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN 'stopping' ELSE EXCLUDED.status END,stage=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN fmcsa_sync_jobs.stage ELSE EXCLUDED.stage END,finished_at=EXCLUDED.finished_at,result=COALESCE(EXCLUDED.result,fmcsa_sync_jobs.result),error=EXCLUDED.error",
 [status,stage||null,result?JSON.stringify(result):null,error||null]);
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
   COUNT(*) FILTER (WHERE phone IS NOT NULL AND BTRIM(phone)<>'')::int AS with_phone,
   COUNT(*) FILTER (WHERE email IS NOT NULL AND BTRIM(email)<>'')::int AS with_email,
   COUNT(*) FILTER (WHERE equipment IS NOT NULL AND BTRIM(equipment)<>'')::int AS with_equipment,
   COUNT(*) FILTER (WHERE authority_start_date IS NULL)::int AS missing_authority_date
  FROM carriers GROUP BY UPPER(state)
 )
 SELECT l.state,COALESCE(c.active_all,0) AS active_all,
  COALESCE(c.active_general_freight,0) AS active_general_freight,
  COALESCE(c.recent_five_months,0) AS recent_five_months,
  COALESCE(c.with_phone,0) AS with_phone,COALESCE(c.with_email,0) AS with_email,
  COALESCE(c.with_equipment,0) AS with_equipment,
  COALESCE(c.missing_authority_date,0) AS missing_authority_date
 FROM state_list l LEFT JOIN coverage c USING(state) ORDER BY l.state
 `,[states]);
 const totals=r.rows.reduce((a,x)=>{for(const k of ['active_all','active_general_freight','recent_five_months','with_phone','with_email','with_equipment','missing_authority_date'])a[k]+=Number(x[k]||0);return a;},{active_all:0,active_general_freight:0,recent_five_months:0,with_phone:0,with_email:0,with_equipment:0,missing_authority_date:0});
 const job=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json({generated_at:new Date().toISOString(),totals,states:r.rows,scan:job.rows[0]||{status:'idle',stage:'No scan has been started.'}});
})));
app.post('/api/admin/fmcsa-sync/stop',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const controller=activeFmcsaAbortController;
 if(controller&&!controller.signal.aborted)controller.abort();
 const nextStatus=controller?'stopping':'stopped';
 const nextStage=controller?'Stop requested. Aborting the active FMCSA request; scan will finalize as STOPPED.':'Scan stopped. No active FMCSA request is running.';
 const r=await pool.query("UPDATE fmcsa_sync_jobs SET status=$1,stage=$2,finished_at=CASE WHEN $1='stopped' THEN NOW() ELSE finished_at END,error=NULL WHERE id=1 AND status IN ('running','stopping') RETURNING status,stage",[nextStatus,nextStage]);
 if(!r.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'idle',stage:'No running scan.'});}
 s.json(r.rows[0]);
}));
app.get('/api/admin/fmcsa-sync/status',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const r=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json(r.rows[0]||{status:'idle',stage:'No scan has been started.'});
}));
app.post('/api/admin/fmcsa-sync/zero-days',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const requested=Array.isArray(q.body?.states)?[...new Set(q.body.states.map(x=>String(x).trim().toUpperCase()))]:[];
 if(requested.length!==1||!US_STATE_CODES.has(requested[0]))return s.status(400).json({error:'Select exactly one valid US State. Multi-state Zero Days scans are disabled.'});
 const state=requested[0];
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting Zero Days scan for '+$1+'...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting Zero Days scan for '+$1+'...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",[state]);
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.status(409).json({error:'Another FMCSA scan is already running.',...current.rows[0]});}
 s.status(202).json({status:'running',stage:'Zero Days scan started for '+state+' only.'});
 setImmediate(async()=>{try{const result=await runFmcsaSync(state,'today');if(result.skipped)throw Error(result.reason||'A scan is already running.');await updateFmcsaSyncJob('completed','Zero Days scan completed for '+state+'.',result,null);}catch(e){if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','Zero Days scan stopped by administrator.',null,null).catch(console.error);return;}console.error('Zero Days scan failed for '+state+':',e);await updateFmcsaSyncJob('failed','Zero Days scan failed for '+state+'.',null,e.message).catch(console.error);}});
}));

app.post('/api/admin/fmcsa-sync',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const requestedState=String(q.body?.state||'').trim().toUpperCase();
 const requestedMode=q.body?.mode==='today'?'today':'last-5-months';
 if(!US_STATE_CODES.has(requestedState))return s.status(400).json({error:'Select exactly one valid US state. All-state scans are disabled.'});
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting FMCSA scan...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting FMCSA scan...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id");
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'running',stage:'Scan already running.'});}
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
app.post('/api/admin/fmcsa-sync/all',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 if(process.env.FMCSA_SYNC_ENABLED==='false')return s.status(503).json({error:'FMCSA sync is disabled by configuration.'});
 const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status))return s.status(409).json({error:'A 50-state or single-state scan is already running.',...current.rows[0]});
 s.status(202).json({status:'queued',stage:'Starting the 0-5 month refresh across all 50 states.'});
 setImmediate(()=>scheduledScan().catch(e=>console.error('Manual 50-state refresh failed:',e)));
}));
if(process.env.FMCSA_CRON){cron.schedule(process.env.FMCSA_CRON,scheduledScan,{timezone:process.env.FMCSA_TIMEZONE||'America/New_York'});console.log('FMCSA scheduled refresh enabled by explicit FMCSA_CRON configuration:',process.env.FMCSA_CRON);}else{console.log('FMCSA automatic 50-state refresh is disabled; use the selected-State scanner controls.');}
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log('Blue Peak Carrier Finder listening on '+port))).catch(e=>{console.error(e);process.exit(1)});+a.length+' * INTERVAL \'1 day\')');a.push(min);w.push('c.authority_start_date <= CURRENT_DATE - (
 const totalResult=await pool.query("SELECT COUNT(*)::int AS total FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND '),a);
 const limit=Math.min(500,Math.max(1,Number.parseInt(q.query.limit,10)||500)),offset=Math.max(0,Number.parseInt(q.query.offset,10)||0),pageArgs=a.concat([limit,offset]);
 const sql="SELECT c.id,c.mc_number,c.dot_number,c.legal_name,c.operating_status,c.state,c.city,c.street_address,c.postal_code,c.phone,c.email,c.equipment,c.equipment_verified_at,c.authority_start_date,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,CASE WHEN ls.id IS NULL THEN 'new' ELSE ls.status END AS lead_status FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND ') +" ORDER BY c.authority_start_date DESC NULLS LAST LIMIT $"+(a.length+1)+" OFFSET $"+(a.length+2);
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
let activeFmcsaAbortController=null;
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
 const r=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(r.rows[0]?.status==='stopping'){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';throw e;}
}
function normalizeDotNumber(value){const digits=String(value??'').replace(/\D/g,'');return digits||null;}
function normalizeMcDocket(value){const m=String(value??'').trim().toUpperCase().match(/MC[\s-]*0*(\d+)/);return m?'MC'+m[1]:null;}
function normalizeAuthorityDate(value){const v=String(value??'').trim();if(/^\d{8}$/.test(v))return v.slice(0,4)+'-'+v.slice(4,6)+'-'+v.slice(6,8);if(/^\d{4}-\d{2}-\d{2}/.test(v))return v.slice(0,10);const d=new Date(v);return Number.isNaN(d.getTime())?null:d.toISOString().slice(0,10);}
// Keep a small, short-lived page cache so restarting the same scan does not
// immediately re-download pages that were already fetched successfully.
const socrataPageCache=new Map();
let socrataNextRequestAt=0;
let socrataRequestQueue=Promise.resolve();
async function waitForSocrataSlot(){
 let release;
 const previous=socrataRequestQueue;
 socrataRequestQueue=new Promise(resolve=>{release=resolve;});
 await previous;
 try{
  const wait=Math.max(0,socrataNextRequestAt-Date.now());
  if(wait)await new Promise(resolve=>setTimeout(resolve,wait));
  socrataNextRequestAt=Date.now()+3000;
 }finally{release();}
}
async function cacheSocrataPage(key,dataset,rows){
 const now=Date.now();
 for(const [k,v] of socrataPageCache){if(now-v.savedAt>24*60*60*1000)socrataPageCache.delete(k);}
 socrataPageCache.set(key,{rows,savedAt:now});
 while(socrataPageCache.size>24)socrataPageCache.delete(socrataPageCache.keys().next().value);
 await pool.query('INSERT INTO fmcsa_socrata_page_cache(cache_key,dataset,rows,saved_at) VALUES($1,$2,$3,NOW()) ON CONFLICT(cache_key) DO UPDATE SET rows=EXCLUDED.rows,dataset=EXCLUDED.dataset,saved_at=NOW()',[key,dataset,JSON.stringify(rows)]);
 await pool.query("DELETE FROM fmcsa_socrata_page_cache WHERE saved_at<NOW()-INTERVAL '24 hours'");
}
async function socrataEach(dataset,where,select,order,group,onRows,onProgress){
 let offset=0,limit=5000;const configuredSocrataToken=String(process.env.SOCRATA_APP_TOKEN||'').trim(),hasAppToken=!!configuredSocrataToken&&/^[\x20-\x7E]+$/.test(configuredSocrataToken),maxAttempts=hasAppToken?7:3;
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
   const saved=await pool.query("SELECT rows FROM fmcsa_socrata_page_cache WHERE cache_key=$1 AND saved_at>NOW()-INTERVAL '24 hours'",[cacheKey]);
   if(saved.rowCount&&Array.isArray(saved.rows[0].rows)){rows=saved.rows[0].rows;completed=true;socrataPageCache.set(cacheKey,{rows,savedAt:Date.now()});console.log('FMCSA: resumed saved Socrata page for '+dataset+' at offset '+offset+'.');}
  }
  if(completed)console.log('FMCSA: using cached Socrata page for '+dataset+' at offset '+offset+'.');
  for(let attempt=0;!completed&&attempt<maxAttempts;attempt++){
   await assertFmcsaNotStopping();
   let response=null;
   try{
    await waitForSocrataSlot();
    response=await fmcsaFetch(u);
    if(response.ok){
     rows=await fmcsaReadBody(response,true);
     if(!Array.isArray(rows))throw Error('Unexpected FMCSA response for '+dataset);
     await cacheSocrataPage(cacheKey,dataset,rows);
     completed=true;
     break;
    }
    const status=response.status,retryHeader=response.headers.get('Retry-After');
    const detail=await fmcsaReadBody(response,false).catch(()=> '');
    lastError=Error('FMCSA dataset '+dataset+' returned HTTP '+status+(detail?' — '+detail.slice(0,350):''));
    if(![429,500,502,503,504].includes(status))throw lastError;
    let waitMs=status===429?Math.min(900000,30000*Math.pow(2,attempt)):Math.min(30000,2000*Math.pow(2,attempt));
    if(retryHeader){const seconds=Number(retryHeader),retryDate=Date.parse(retryHeader);if(Number.isFinite(seconds)&&seconds>=0)waitMs=Math.max(waitMs,seconds*1000);else if(Number.isFinite(retryDate))waitMs=Math.max(waitMs,retryDate-Date.now());}
    waitMs=Math.max(1000,Math.min(3600000,waitMs));
    if(!retryHeader)waitMs=Math.round(waitMs*(0.9+Math.random()*0.2));
    const retryLimitText=String(maxAttempts),tokenHint=hasAppToken?'':' Add a valid SOCRATA_APP_TOKEN in Railway Variables for a dedicated Socrata request pool.';
    await updateFmcsaSyncJob('running','FMCSA rate limit (HTTP '+status+') for dataset '+dataset+'. Scanner is pausing '+Math.ceil(waitMs/1000)+' seconds, then will retry '+(attempt+1)+' of '+retryLimitText+'.'+tokenHint,null,null);
    console.warn('FMCSA HTTP '+status+' for '+dataset+'; retrying in '+waitMs+'ms (attempt '+(attempt+1)+'/'+maxAttempts+').');
    await new Promise(resolve=>setTimeout(resolve,waitMs));
   }catch(e){
    if(e.code==='FMCSA_SCAN_STOPPED')throw e;
    if(lastError===e)throw e;
    lastError=e;
    if(attempt===maxAttempts-1)throw Error(lastError.message+(hasAppToken?'':' Add SOCRATA_APP_TOKEN in Railway Variables to obtain a dedicated application request pool.'));
    const waitMs=Math.min(30000,2000*Math.pow(2,attempt));
    await updateFmcsaSyncJob('running','FMCSA request issue for '+dataset+'. Retrying in '+Math.ceil(waitMs/1000)+' seconds…',null,null);
    await new Promise(resolve=>setTimeout(resolve,waitMs));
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
async function runFmcsaSync(stateCode,scanMode='last-5-months'){
 const selectedState=String(stateCode||'').trim().toUpperCase();
 const mode=scanMode==='today'?'today':'last-5-months';
 if(!US_STATE_CODES.has(selectedState))throw Error('A valid single US state is required. All-state scans are disabled.');
 const lockClient=await pool.connect();
 const lock=await lockClient.query("SELECT pg_try_advisory_lock(74025126) AS locked");
 if(!lock.rows[0].locked){lockClient.release();return {skipped:true,reason:'A sync is already running.'};}
 const started=new Date(),scanController=new AbortController();
 activeFmcsaAbortController=scanController;
 let imported=0,censusRows=0,matchedCensusRows=0,authorityRows=0,historyRows=0,historyDateRows=0,invalidMcDockets=0,missingGrantDate=0;const todayVerifiedMcNumbers=new Set();
 try{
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
  const censusWhere="status_code = 'A' AND crgo_genfreight = 'X' AND upper(phy_state) = '"+selectedState+"'";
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
  const dotChunks=chunks(Array.from(censusByDot.keys()),500),authByDot=new Map();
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
  const docketChunks=chunks(Array.from(docketSet),500),startByDocket=new Map(),latestHistoryByDocket=new Map();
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
  const eligibleMcNumbers=new Set(),blockedMcNumbers=new Set(),latestNonActiveByMc=new Map();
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
  const batch=[],seenMcNumbers=new Set(),seenDotNumbers=new Set(),seenPhoneNumbers=new Set();
  const flush=async()=>{
   if(!batch.length)return;
   const dotValues=batch.map(x=>String(x[1]||'').replace(/[^0-9]/g,'')),phoneValues=batch.map(x=>String(x[6]||'').replace(/[^0-9]/g,'').slice(-10));
   const existing=await pool.query("SELECT v.mc FROM unnest($1::text[],$2::text[],$3::text[]) AS v(mc,dot,phone) WHERE EXISTS(SELECT 1 FROM carriers c WHERE c.duplicate_of_id IS NULL AND c.mc_number<>v.mc AND ((v.dot<>'' AND regexp_replace(COALESCE(c.dot_number,''),'[^0-9]','','g')=v.dot) OR (length(v.phone)=10 AND length(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'))>=10 AND right(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'),10)=v.phone)))",[batch.map(x=>x[0]),dotValues,phoneValues]);
   const blocked=new Set(existing.rows.map(x=>x.mc));
   const accepted=batch.filter(x=>!blocked.has(x[0]));
   const vals=[],groups=[];let p=1;
   for(const x of accepted){groups.push('('+Array.from({length:17},()=>String.fromCharCode(36)+p++).join(',')+',NOW())');vals.push(...x);}
   if(!accepted.length){batch.length=0;return;}
   if(accepted.length)await pool.query("INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,street_address,postal_code,source_updated_at) VALUES "+groups.join(',')+" ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=COALESCE(EXCLUDED.phone,carriers.phone),email=COALESCE(EXCLUDED.email,carriers.email),equipment=COALESCE(EXCLUDED.equipment,carriers.equipment),street_address=COALESCE(EXCLUDED.street_address,carriers.street_address),postal_code=COALESCE(EXCLUDED.postal_code,carriers.postal_code),authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()",vals);
   imported+=accepted.length;batch.length=0;
  };
  for(const [dot,x] of censusByDot){
   const authorities=authByDot.get(dot)||[];
   if(authorities.length)matchedCensusRows++;
   for(const a of authorities){
    // The latest dated FMCSA AuthHist event is the status authority for this docket.
    // Never accept a stale ACTIVE row from the Carrier All-With-History feed.
    const latest=latestHistoryByDocket.get(a.docket);
    if(!eligibleMcNumbers.has(a.mc)||!latest||latest.latestConflict||latest.latestStatus!=='ACTIVE')continue;
    if(seenMcNumbers.has(a.mc))continue;
    const originalGrantDate=startByDocket.get(a.docket);
    if(!originalGrantDate){missingGrantDate++;continue;}
    const grantDay=String(originalGrantDate).slice(0,10);
    const todayUs=new Intl.DateTimeFormat('en-CA',{timeZone:'America/New_York',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date()),todayUtc=new Date().toISOString().slice(0,10);
    if(mode==='today'&&(grantDay!==todayUs||latest.latestDate!==grantDay||latest.latestReason!=='GRANTED'))continue;
    const nowUtc=new Date(),targetMonth=nowUtc.getUTCMonth()-5,targetYear=nowUtc.getUTCFullYear()+Math.floor(targetMonth/12),normalizedMonth=(targetMonth%12+12)%12,targetDay=Math.min(nowUtc.getUTCDate(),new Date(Date.UTC(targetYear,normalizedMonth+1,0)).getUTCDate()),fiveMonthsAgo=new Date(Date.UTC(targetYear,normalizedMonth,targetDay));
    if(mode==='last-5-months'&&(grantDay<fiveMonthsAgo.toISOString().slice(0,10)||grantDay>todayUtc))continue;
    const normalizedDot=String(dot||'').replace(/[^0-9]/g,''),normalizedPhone=String(x.phone||'').replace(/[^0-9]/g,'').slice(-10);
    if((normalizedDot&&seenDotNumbers.has(normalizedDot))||(normalizedPhone.length===10&&seenPhoneNumbers.has(normalizedPhone)))continue;
    seenMcNumbers.add(a.mc);if(normalizedDot)seenDotNumbers.add(normalizedDot);if(normalizedPhone.length===10)seenPhoneNumbers.add(normalizedPhone);
    if(mode==='today')todayVerifiedMcNumbers.add(a.mc);
    batch.push([a.mc,dot,x.legal_name||null,'ACTIVE',x.phy_state||selectedState,x.phy_city||null,x.phone||null,x.email_address||null,null,originalGrantDate,x.company_officer_1||null,x.company_officer_2||null,x.total_drivers?Number(x.total_drivers):null,(x.truck_units!==undefined&&x.truck_units!==null&&String(x.truck_units).trim()!==''?Number(x.truck_units):null),true,x.phy_street||null,x.phy_zip||null]);
    if(batch.length>=500)await flush();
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
  if(mode==='last-5-months'){
   await updateFmcsaSyncJob('running','Finalizing '+selectedState+' records only...',null,null);
   await assertFmcsaNotStopping();
   await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,zero_day_verified=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1 AND UPPER(state)=$2",[started,selectedState]);
  }
  if(imported===0)console.log('FMCSA: no eligible active property-authority leads imported for '+selectedState+'. Current non-active Motus statuses were reconciled; no new lead records were added.');
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_sync',$2)",[process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com',JSON.stringify({state:selectedState,scan_mode:mode,imported,census_rows:censusRows,matched_census_rows:matchedCensusRows,authority_rows:authorityRows,history_rows:historyRows,history_dates:historyDateRows,invalid_mc_dockets:invalidMcDockets,missing_original_grant_dates:missingGrantDate,started_at:started.toISOString()})]);
  return {ok:true,state:selectedState,scanMode:mode,imported,censusRows,authorityRows,historyRows,matchedCensusRows,historyDateRows,invalidMcDockets,missingGrantDate};
 }finally{
  if(activeFmcsaAbortController===scanController)activeFmcsaAbortController=null;
  try{await lockClient.query("SELECT pg_advisory_unlock(74025126)");}finally{lockClient.release();}
 }
}
async function scheduledScan(){
 if(process.env.FMCSA_SYNC_ENABLED==='false'){console.log('FMCSA sync disabled by explicit configuration.');return;}
 const states='AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY'.split(' ');
 const current=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status)){console.log('Scheduled 50-state scan skipped: another scan is active.');return;}
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running',$1,NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage=EXCLUDED.stage,started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",['Scheduled daily 0-5 month refresh queued for all 50 states.']);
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
async function updateFmcsaSyncJob(status,stage,result,error){
 await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,$1,$2,CASE WHEN $1='running' THEN NOW() ELSE NULL END,CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE NULL END,$3,$4) ON CONFLICT(id) DO UPDATE SET status=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN 'stopping' ELSE EXCLUDED.status END,stage=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN fmcsa_sync_jobs.stage ELSE EXCLUDED.stage END,finished_at=EXCLUDED.finished_at,result=COALESCE(EXCLUDED.result,fmcsa_sync_jobs.result),error=EXCLUDED.error",
 [status,stage||null,result?JSON.stringify(result):null,error||null]);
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
   COUNT(*) FILTER (WHERE phone IS NOT NULL AND BTRIM(phone)<>'')::int AS with_phone,
   COUNT(*) FILTER (WHERE email IS NOT NULL AND BTRIM(email)<>'')::int AS with_email,
   COUNT(*) FILTER (WHERE equipment IS NOT NULL AND BTRIM(equipment)<>'')::int AS with_equipment,
   COUNT(*) FILTER (WHERE authority_start_date IS NULL)::int AS missing_authority_date
  FROM carriers GROUP BY UPPER(state)
 )
 SELECT l.state,COALESCE(c.active_all,0) AS active_all,
  COALESCE(c.active_general_freight,0) AS active_general_freight,
  COALESCE(c.recent_five_months,0) AS recent_five_months,
  COALESCE(c.with_phone,0) AS with_phone,COALESCE(c.with_email,0) AS with_email,
  COALESCE(c.with_equipment,0) AS with_equipment,
  COALESCE(c.missing_authority_date,0) AS missing_authority_date
 FROM state_list l LEFT JOIN coverage c USING(state) ORDER BY l.state
 `,[states]);
 const totals=r.rows.reduce((a,x)=>{for(const k of ['active_all','active_general_freight','recent_five_months','with_phone','with_email','with_equipment','missing_authority_date'])a[k]+=Number(x[k]||0);return a;},{active_all:0,active_general_freight:0,recent_five_months:0,with_phone:0,with_email:0,with_equipment:0,missing_authority_date:0});
 const job=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json({generated_at:new Date().toISOString(),totals,states:r.rows,scan:job.rows[0]||{status:'idle',stage:'No scan has been started.'}});
})));
app.post('/api/admin/fmcsa-sync/stop',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const controller=activeFmcsaAbortController;
 if(controller&&!controller.signal.aborted)controller.abort();
 const nextStatus=controller?'stopping':'stopped';
 const nextStage=controller?'Stop requested. Aborting the active FMCSA request; scan will finalize as STOPPED.':'Scan stopped. No active FMCSA request is running.';
 const r=await pool.query("UPDATE fmcsa_sync_jobs SET status=$1,stage=$2,finished_at=CASE WHEN $1='stopped' THEN NOW() ELSE finished_at END,error=NULL WHERE id=1 AND status IN ('running','stopping') RETURNING status,stage",[nextStatus,nextStage]);
 if(!r.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'idle',stage:'No running scan.'});}
 s.json(r.rows[0]);
}));
app.get('/api/admin/fmcsa-sync/status',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const r=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json(r.rows[0]||{status:'idle',stage:'No scan has been started.'});
}));
app.post('/api/admin/fmcsa-sync/zero-days',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const requested=Array.isArray(q.body?.states)?[...new Set(q.body.states.map(x=>String(x).trim().toUpperCase()))]:[];
 if(requested.length!==1||!US_STATE_CODES.has(requested[0]))return s.status(400).json({error:'Select exactly one valid US State. Multi-state Zero Days scans are disabled.'});
 const state=requested[0];
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting Zero Days scan for '+$1+'...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting Zero Days scan for '+$1+'...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",[state]);
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.status(409).json({error:'Another FMCSA scan is already running.',...current.rows[0]});}
 s.status(202).json({status:'running',stage:'Zero Days scan started for '+state+' only.'});
 setImmediate(async()=>{try{const result=await runFmcsaSync(state,'today');if(result.skipped)throw Error(result.reason||'A scan is already running.');await updateFmcsaSyncJob('completed','Zero Days scan completed for '+state+'.',result,null);}catch(e){if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','Zero Days scan stopped by administrator.',null,null).catch(console.error);return;}console.error('Zero Days scan failed for '+state+':',e);await updateFmcsaSyncJob('failed','Zero Days scan failed for '+state+'.',null,e.message).catch(console.error);}});
}));

app.post('/api/admin/fmcsa-sync',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const requestedState=String(q.body?.state||'').trim().toUpperCase();
 const requestedMode=q.body?.mode==='today'?'today':'last-5-months';
 if(!US_STATE_CODES.has(requestedState))return s.status(400).json({error:'Select exactly one valid US state. All-state scans are disabled.'});
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting FMCSA scan...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting FMCSA scan...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id");
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'running',stage:'Scan already running.'});}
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
app.post('/api/admin/fmcsa-sync/all',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 if(process.env.FMCSA_SYNC_ENABLED==='false')return s.status(503).json({error:'FMCSA sync is disabled by configuration.'});
 const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status))return s.status(409).json({error:'A 50-state or single-state scan is already running.',...current.rows[0]});
 s.status(202).json({status:'queued',stage:'Starting the 0-5 month refresh across all 50 states.'});
 setImmediate(()=>scheduledScan().catch(e=>console.error('Manual 50-state refresh failed:',e)));
}));
if(process.env.FMCSA_CRON){cron.schedule(process.env.FMCSA_CRON,scheduledScan,{timezone:process.env.FMCSA_TIMEZONE||'America/New_York'});console.log('FMCSA scheduled refresh enabled by explicit FMCSA_CRON configuration:',process.env.FMCSA_CRON);}else{console.log('FMCSA automatic 50-state refresh is disabled; use the selected-State scanner controls.');}
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log('Blue Peak Carrier Finder listening on '+port))).catch(e=>{console.error(e);process.exit(1)});+a.length+' * INTERVAL \'1 day\')');}
 const totalResult=await pool.query("SELECT COUNT(*)::int AS total FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND '),a);
 const limit=Math.min(500,Math.max(1,Number.parseInt(q.query.limit,10)||500)),offset=Math.max(0,Number.parseInt(q.query.offset,10)||0),pageArgs=a.concat([limit,offset]);
 const sql="SELECT c.id,c.mc_number,c.dot_number,c.legal_name,c.operating_status,c.state,c.city,c.street_address,c.postal_code,c.phone,c.email,c.equipment,c.equipment_verified_at,c.authority_start_date,c.company_officer_1,c.company_officer_2,c.total_drivers,c.truck_units,(CURRENT_DATE-c.authority_start_date) AS mc_age_days,CASE WHEN ls.id IS NULL THEN 'new' ELSE ls.status END AS lead_status FROM carriers c LEFT JOIN carrier_lead_status ls ON ls.carrier_id=c.id AND ls.user_id="+userParam+" WHERE "+w.join(' AND ') +" ORDER BY c.authority_start_date DESC NULLS LAST LIMIT $"+(a.length+1)+" OFFSET $"+(a.length+2);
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
let activeFmcsaAbortController=null;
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
 const r=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(r.rows[0]?.status==='stopping'){const e=Error('FMCSA scan stopped by administrator.');e.code='FMCSA_SCAN_STOPPED';throw e;}
}
function normalizeDotNumber(value){const digits=String(value??'').replace(/\D/g,'');return digits||null;}
function normalizeMcDocket(value){const m=String(value??'').trim().toUpperCase().match(/MC[\s-]*0*(\d+)/);return m?'MC'+m[1]:null;}
function normalizeAuthorityDate(value){const v=String(value??'').trim();if(/^\d{8}$/.test(v))return v.slice(0,4)+'-'+v.slice(4,6)+'-'+v.slice(6,8);if(/^\d{4}-\d{2}-\d{2}/.test(v))return v.slice(0,10);const d=new Date(v);return Number.isNaN(d.getTime())?null:d.toISOString().slice(0,10);}
// Keep a small, short-lived page cache so restarting the same scan does not
// immediately re-download pages that were already fetched successfully.
const socrataPageCache=new Map();
let socrataNextRequestAt=0;
let socrataRequestQueue=Promise.resolve();
async function waitForSocrataSlot(){
 let release;
 const previous=socrataRequestQueue;
 socrataRequestQueue=new Promise(resolve=>{release=resolve;});
 await previous;
 try{
  const wait=Math.max(0,socrataNextRequestAt-Date.now());
  if(wait)await new Promise(resolve=>setTimeout(resolve,wait));
  socrataNextRequestAt=Date.now()+3000;
 }finally{release();}
}
async function cacheSocrataPage(key,dataset,rows){
 const now=Date.now();
 for(const [k,v] of socrataPageCache){if(now-v.savedAt>24*60*60*1000)socrataPageCache.delete(k);}
 socrataPageCache.set(key,{rows,savedAt:now});
 while(socrataPageCache.size>24)socrataPageCache.delete(socrataPageCache.keys().next().value);
 await pool.query('INSERT INTO fmcsa_socrata_page_cache(cache_key,dataset,rows,saved_at) VALUES($1,$2,$3,NOW()) ON CONFLICT(cache_key) DO UPDATE SET rows=EXCLUDED.rows,dataset=EXCLUDED.dataset,saved_at=NOW()',[key,dataset,JSON.stringify(rows)]);
 await pool.query("DELETE FROM fmcsa_socrata_page_cache WHERE saved_at<NOW()-INTERVAL '24 hours'");
}
async function socrataEach(dataset,where,select,order,group,onRows,onProgress){
 let offset=0,limit=5000;const configuredSocrataToken=String(process.env.SOCRATA_APP_TOKEN||'').trim(),hasAppToken=!!configuredSocrataToken&&/^[\x20-\x7E]+$/.test(configuredSocrataToken),maxAttempts=hasAppToken?7:3;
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
   const saved=await pool.query("SELECT rows FROM fmcsa_socrata_page_cache WHERE cache_key=$1 AND saved_at>NOW()-INTERVAL '24 hours'",[cacheKey]);
   if(saved.rowCount&&Array.isArray(saved.rows[0].rows)){rows=saved.rows[0].rows;completed=true;socrataPageCache.set(cacheKey,{rows,savedAt:Date.now()});console.log('FMCSA: resumed saved Socrata page for '+dataset+' at offset '+offset+'.');}
  }
  if(completed)console.log('FMCSA: using cached Socrata page for '+dataset+' at offset '+offset+'.');
  for(let attempt=0;!completed&&attempt<maxAttempts;attempt++){
   await assertFmcsaNotStopping();
   let response=null;
   try{
    await waitForSocrataSlot();
    response=await fmcsaFetch(u);
    if(response.ok){
     rows=await fmcsaReadBody(response,true);
     if(!Array.isArray(rows))throw Error('Unexpected FMCSA response for '+dataset);
     await cacheSocrataPage(cacheKey,dataset,rows);
     completed=true;
     break;
    }
    const status=response.status,retryHeader=response.headers.get('Retry-After');
    const detail=await fmcsaReadBody(response,false).catch(()=> '');
    lastError=Error('FMCSA dataset '+dataset+' returned HTTP '+status+(detail?' — '+detail.slice(0,350):''));
    if(![429,500,502,503,504].includes(status))throw lastError;
    let waitMs=status===429?Math.min(900000,30000*Math.pow(2,attempt)):Math.min(30000,2000*Math.pow(2,attempt));
    if(retryHeader){const seconds=Number(retryHeader),retryDate=Date.parse(retryHeader);if(Number.isFinite(seconds)&&seconds>=0)waitMs=Math.max(waitMs,seconds*1000);else if(Number.isFinite(retryDate))waitMs=Math.max(waitMs,retryDate-Date.now());}
    waitMs=Math.max(1000,Math.min(3600000,waitMs));
    if(!retryHeader)waitMs=Math.round(waitMs*(0.9+Math.random()*0.2));
    const retryLimitText=String(maxAttempts),tokenHint=hasAppToken?'':' Add a valid SOCRATA_APP_TOKEN in Railway Variables for a dedicated Socrata request pool.';
    await updateFmcsaSyncJob('running','FMCSA rate limit (HTTP '+status+') for dataset '+dataset+'. Scanner is pausing '+Math.ceil(waitMs/1000)+' seconds, then will retry '+(attempt+1)+' of '+retryLimitText+'.'+tokenHint,null,null);
    console.warn('FMCSA HTTP '+status+' for '+dataset+'; retrying in '+waitMs+'ms (attempt '+(attempt+1)+'/'+maxAttempts+').');
    await new Promise(resolve=>setTimeout(resolve,waitMs));
   }catch(e){
    if(e.code==='FMCSA_SCAN_STOPPED')throw e;
    if(lastError===e)throw e;
    lastError=e;
    if(attempt===maxAttempts-1)throw Error(lastError.message+(hasAppToken?'':' Add SOCRATA_APP_TOKEN in Railway Variables to obtain a dedicated application request pool.'));
    const waitMs=Math.min(30000,2000*Math.pow(2,attempt));
    await updateFmcsaSyncJob('running','FMCSA request issue for '+dataset+'. Retrying in '+Math.ceil(waitMs/1000)+' seconds…',null,null);
    await new Promise(resolve=>setTimeout(resolve,waitMs));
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
async function runFmcsaSync(stateCode,scanMode='last-5-months'){
 const selectedState=String(stateCode||'').trim().toUpperCase();
 const mode=scanMode==='today'?'today':'last-5-months';
 if(!US_STATE_CODES.has(selectedState))throw Error('A valid single US state is required. All-state scans are disabled.');
 const lockClient=await pool.connect();
 const lock=await lockClient.query("SELECT pg_try_advisory_lock(74025126) AS locked");
 if(!lock.rows[0].locked){lockClient.release();return {skipped:true,reason:'A sync is already running.'};}
 const started=new Date(),scanController=new AbortController();
 activeFmcsaAbortController=scanController;
 let imported=0,censusRows=0,matchedCensusRows=0,authorityRows=0,historyRows=0,historyDateRows=0,invalidMcDockets=0,missingGrantDate=0;const todayVerifiedMcNumbers=new Set();
 try{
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
  const censusWhere="status_code = 'A' AND crgo_genfreight = 'X' AND upper(phy_state) = '"+selectedState+"'";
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
  const dotChunks=chunks(Array.from(censusByDot.keys()),500),authByDot=new Map();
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
  const docketChunks=chunks(Array.from(docketSet),500),startByDocket=new Map(),latestHistoryByDocket=new Map();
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
  const eligibleMcNumbers=new Set(),blockedMcNumbers=new Set(),latestNonActiveByMc=new Map();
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
  const batch=[],seenMcNumbers=new Set(),seenDotNumbers=new Set(),seenPhoneNumbers=new Set();
  const flush=async()=>{
   if(!batch.length)return;
   const dotValues=batch.map(x=>String(x[1]||'').replace(/[^0-9]/g,'')),phoneValues=batch.map(x=>String(x[6]||'').replace(/[^0-9]/g,'').slice(-10));
   const existing=await pool.query("SELECT v.mc FROM unnest($1::text[],$2::text[],$3::text[]) AS v(mc,dot,phone) WHERE EXISTS(SELECT 1 FROM carriers c WHERE c.duplicate_of_id IS NULL AND c.mc_number<>v.mc AND ((v.dot<>'' AND regexp_replace(COALESCE(c.dot_number,''),'[^0-9]','','g')=v.dot) OR (length(v.phone)=10 AND length(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'))>=10 AND right(regexp_replace(COALESCE(c.phone,''),'[^0-9]','','g'),10)=v.phone)))",[batch.map(x=>x[0]),dotValues,phoneValues]);
   const blocked=new Set(existing.rows.map(x=>x.mc));
   const accepted=batch.filter(x=>!blocked.has(x[0]));
   const vals=[],groups=[];let p=1;
   for(const x of accepted){groups.push('('+Array.from({length:17},()=>String.fromCharCode(36)+p++).join(',')+',NOW())');vals.push(...x);}
   if(!accepted.length){batch.length=0;return;}
   if(accepted.length)await pool.query("INSERT INTO carriers(mc_number,dot_number,legal_name,operating_status,state,city,phone,email,equipment,authority_start_date,company_officer_1,company_officer_2,total_drivers,truck_units,general_freight,street_address,postal_code,source_updated_at) VALUES "+groups.join(',')+" ON CONFLICT(mc_number) DO UPDATE SET dot_number=EXCLUDED.dot_number,legal_name=EXCLUDED.legal_name,operating_status=EXCLUDED.operating_status,state=EXCLUDED.state,city=EXCLUDED.city,phone=COALESCE(EXCLUDED.phone,carriers.phone),email=COALESCE(EXCLUDED.email,carriers.email),equipment=COALESCE(EXCLUDED.equipment,carriers.equipment),street_address=COALESCE(EXCLUDED.street_address,carriers.street_address),postal_code=COALESCE(EXCLUDED.postal_code,carriers.postal_code),authority_start_date=EXCLUDED.authority_start_date,company_officer_1=EXCLUDED.company_officer_1,company_officer_2=EXCLUDED.company_officer_2,total_drivers=EXCLUDED.total_drivers,truck_units=EXCLUDED.truck_units,general_freight=EXCLUDED.general_freight,source_updated_at=NOW()",vals);
   imported+=accepted.length;batch.length=0;
  };
  for(const [dot,x] of censusByDot){
   const authorities=authByDot.get(dot)||[];
   if(authorities.length)matchedCensusRows++;
   for(const a of authorities){
    // The latest dated FMCSA AuthHist event is the status authority for this docket.
    // Never accept a stale ACTIVE row from the Carrier All-With-History feed.
    const latest=latestHistoryByDocket.get(a.docket);
    if(!eligibleMcNumbers.has(a.mc)||!latest||latest.latestConflict||latest.latestStatus!=='ACTIVE')continue;
    if(seenMcNumbers.has(a.mc))continue;
    const originalGrantDate=startByDocket.get(a.docket);
    if(!originalGrantDate){missingGrantDate++;continue;}
    const grantDay=String(originalGrantDate).slice(0,10);
    const todayUs=new Intl.DateTimeFormat('en-CA',{timeZone:'America/New_York',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date()),todayUtc=new Date().toISOString().slice(0,10);
    if(mode==='today'&&(grantDay!==todayUs||latest.latestDate!==grantDay||latest.latestReason!=='GRANTED'))continue;
    const nowUtc=new Date(),targetMonth=nowUtc.getUTCMonth()-5,targetYear=nowUtc.getUTCFullYear()+Math.floor(targetMonth/12),normalizedMonth=(targetMonth%12+12)%12,targetDay=Math.min(nowUtc.getUTCDate(),new Date(Date.UTC(targetYear,normalizedMonth+1,0)).getUTCDate()),fiveMonthsAgo=new Date(Date.UTC(targetYear,normalizedMonth,targetDay));
    if(mode==='last-5-months'&&(grantDay<fiveMonthsAgo.toISOString().slice(0,10)||grantDay>todayUtc))continue;
    const normalizedDot=String(dot||'').replace(/[^0-9]/g,''),normalizedPhone=String(x.phone||'').replace(/[^0-9]/g,'').slice(-10);
    if((normalizedDot&&seenDotNumbers.has(normalizedDot))||(normalizedPhone.length===10&&seenPhoneNumbers.has(normalizedPhone)))continue;
    seenMcNumbers.add(a.mc);if(normalizedDot)seenDotNumbers.add(normalizedDot);if(normalizedPhone.length===10)seenPhoneNumbers.add(normalizedPhone);
    if(mode==='today')todayVerifiedMcNumbers.add(a.mc);
    batch.push([a.mc,dot,x.legal_name||null,'ACTIVE',x.phy_state||selectedState,x.phy_city||null,x.phone||null,x.email_address||null,null,originalGrantDate,x.company_officer_1||null,x.company_officer_2||null,x.total_drivers?Number(x.total_drivers):null,(x.truck_units!==undefined&&x.truck_units!==null&&String(x.truck_units).trim()!==''?Number(x.truck_units):null),true,x.phy_street||null,x.phy_zip||null]);
    if(batch.length>=500)await flush();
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
  if(mode==='last-5-months'){
   await updateFmcsaSyncJob('running','Finalizing '+selectedState+' records only...',null,null);
   await assertFmcsaNotStopping();
   await pool.query("UPDATE carriers SET operating_status='INACTIVE',general_freight=FALSE,zero_day_verified=FALSE,source_updated_at=NOW() WHERE source_updated_at < $1 AND UPPER(state)=$2",[started,selectedState]);
  }
  if(imported===0)console.log('FMCSA: no eligible active property-authority leads imported for '+selectedState+'. Current non-active Motus statuses were reconciled; no new lead records were added.');
  await pool.query("INSERT INTO activity_logs(email,action,details) VALUES($1,'fmcsa_sync',$2)",[process.env.ADMIN_EMAIL||'kevin.reed.bph@gmail.com',JSON.stringify({state:selectedState,scan_mode:mode,imported,census_rows:censusRows,matched_census_rows:matchedCensusRows,authority_rows:authorityRows,history_rows:historyRows,history_dates:historyDateRows,invalid_mc_dockets:invalidMcDockets,missing_original_grant_dates:missingGrantDate,started_at:started.toISOString()})]);
  return {ok:true,state:selectedState,scanMode:mode,imported,censusRows,authorityRows,historyRows,matchedCensusRows,historyDateRows,invalidMcDockets,missingGrantDate};
 }finally{
  if(activeFmcsaAbortController===scanController)activeFmcsaAbortController=null;
  try{await lockClient.query("SELECT pg_advisory_unlock(74025126)");}finally{lockClient.release();}
 }
}
async function scheduledScan(){
 if(process.env.FMCSA_SYNC_ENABLED==='false'){console.log('FMCSA sync disabled by explicit configuration.');return;}
 const states='AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY'.split(' ');
 const current=await pool.query("SELECT status FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status)){console.log('Scheduled 50-state scan skipped: another scan is active.');return;}
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running',$1,NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage=EXCLUDED.stage,started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",['Scheduled daily 0-5 month refresh queued for all 50 states.']);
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
async function updateFmcsaSyncJob(status,stage,result,error){
 await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,$1,$2,CASE WHEN $1='running' THEN NOW() ELSE NULL END,CASE WHEN $1 IN ('completed','failed','stopped') THEN NOW() ELSE NULL END,$3,$4) ON CONFLICT(id) DO UPDATE SET status=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN 'stopping' ELSE EXCLUDED.status END,stage=CASE WHEN fmcsa_sync_jobs.status='stopping' AND EXCLUDED.status='running' THEN fmcsa_sync_jobs.stage ELSE EXCLUDED.stage END,finished_at=EXCLUDED.finished_at,result=COALESCE(EXCLUDED.result,fmcsa_sync_jobs.result),error=EXCLUDED.error",
 [status,stage||null,result?JSON.stringify(result):null,error||null]);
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
   COUNT(*) FILTER (WHERE phone IS NOT NULL AND BTRIM(phone)<>'')::int AS with_phone,
   COUNT(*) FILTER (WHERE email IS NOT NULL AND BTRIM(email)<>'')::int AS with_email,
   COUNT(*) FILTER (WHERE equipment IS NOT NULL AND BTRIM(equipment)<>'')::int AS with_equipment,
   COUNT(*) FILTER (WHERE authority_start_date IS NULL)::int AS missing_authority_date
  FROM carriers GROUP BY UPPER(state)
 )
 SELECT l.state,COALESCE(c.active_all,0) AS active_all,
  COALESCE(c.active_general_freight,0) AS active_general_freight,
  COALESCE(c.recent_five_months,0) AS recent_five_months,
  COALESCE(c.with_phone,0) AS with_phone,COALESCE(c.with_email,0) AS with_email,
  COALESCE(c.with_equipment,0) AS with_equipment,
  COALESCE(c.missing_authority_date,0) AS missing_authority_date
 FROM state_list l LEFT JOIN coverage c USING(state) ORDER BY l.state
 `,[states]);
 const totals=r.rows.reduce((a,x)=>{for(const k of ['active_all','active_general_freight','recent_five_months','with_phone','with_email','with_equipment','missing_authority_date'])a[k]+=Number(x[k]||0);return a;},{active_all:0,active_general_freight:0,recent_five_months:0,with_phone:0,with_email:0,with_equipment:0,missing_authority_date:0});
 const job=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json({generated_at:new Date().toISOString(),totals,states:r.rows,scan:job.rows[0]||{status:'idle',stage:'No scan has been started.'}});
})));
app.post('/api/admin/fmcsa-sync/stop',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const controller=activeFmcsaAbortController;
 if(controller&&!controller.signal.aborted)controller.abort();
 const nextStatus=controller?'stopping':'stopped';
 const nextStage=controller?'Stop requested. Aborting the active FMCSA request; scan will finalize as STOPPED.':'Scan stopped. No active FMCSA request is running.';
 const r=await pool.query("UPDATE fmcsa_sync_jobs SET status=$1,stage=$2,finished_at=CASE WHEN $1='stopped' THEN NOW() ELSE finished_at END,error=NULL WHERE id=1 AND status IN ('running','stopping') RETURNING status,stage",[nextStatus,nextStage]);
 if(!r.rowCount){const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'idle',stage:'No running scan.'});}
 s.json(r.rows[0]);
}));
app.get('/api/admin/fmcsa-sync/status',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const r=await pool.query("SELECT status,stage,started_at,finished_at,result,error FROM fmcsa_sync_jobs WHERE id=1");
 s.json(r.rows[0]||{status:'idle',stage:'No scan has been started.'});
}));
app.post('/api/admin/fmcsa-sync/zero-days',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 const requested=Array.isArray(q.body?.states)?[...new Set(q.body.states.map(x=>String(x).trim().toUpperCase()))]:[];
 if(requested.length!==1||!US_STATE_CODES.has(requested[0]))return s.status(400).json({error:'Select exactly one valid US State. Multi-state Zero Days scans are disabled.'});
 const state=requested[0];
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting Zero Days scan for '+$1+'...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting Zero Days scan for '+$1+'...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id",[state]);
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.status(409).json({error:'Another FMCSA scan is already running.',...current.rows[0]});}
 s.status(202).json({status:'running',stage:'Zero Days scan started for '+state+' only.'});
 setImmediate(async()=>{try{const result=await runFmcsaSync(state,'today');if(result.skipped)throw Error(result.reason||'A scan is already running.');await updateFmcsaSyncJob('completed','Zero Days scan completed for '+state+'.',result,null);}catch(e){if(e.code==='FMCSA_SCAN_STOPPED'){await updateFmcsaSyncJob('stopped','Zero Days scan stopped by administrator.',null,null).catch(console.error);return;}console.error('Zero Days scan failed for '+state+':',e);await updateFmcsaSyncJob('failed','Zero Days scan failed for '+state+'.',null,e.message).catch(console.error);}});
}));

app.post('/api/admin/fmcsa-sync',(q,s)=>auth(q,s,()=>admin(q,s,async()=>{
 const requestedState=String(q.body?.state||'').trim().toUpperCase();
 const requestedMode=q.body?.mode==='today'?'today':'last-5-months';
 if(!US_STATE_CODES.has(requestedState))return s.status(400).json({error:'Select exactly one valid US state. All-state scans are disabled.'});
 const claimed=await pool.query("INSERT INTO fmcsa_sync_jobs(id,status,stage,started_at,finished_at,result,error) VALUES(1,'running','Starting FMCSA scan...',NOW(),NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET status='running',stage='Starting FMCSA scan...',started_at=NOW(),finished_at=NULL,result=NULL,error=NULL WHERE fmcsa_sync_jobs.status NOT IN ('running','stopping') RETURNING id");
 if(!claimed.rowCount){const current=await pool.query("SELECT status,stage,started_at FROM fmcsa_sync_jobs WHERE id=1");return s.json(current.rows[0]||{status:'running',stage:'Scan already running.'});}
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
app.post('/api/admin/fmcsa-sync/all',(q,s)=>auth(q,s,async()=>{if(q.session.user?.role!=='admin')return s.status(403).json({error:'Admin access required.'});
 if(process.env.FMCSA_SYNC_ENABLED==='false')return s.status(503).json({error:'FMCSA sync is disabled by configuration.'});
 const current=await pool.query("SELECT status,stage FROM fmcsa_sync_jobs WHERE id=1");
 if(['running','stopping'].includes(current.rows[0]?.status))return s.status(409).json({error:'A 50-state or single-state scan is already running.',...current.rows[0]});
 s.status(202).json({status:'queued',stage:'Starting the 0-5 month refresh across all 50 states.'});
 setImmediate(()=>scheduledScan().catch(e=>console.error('Manual 50-state refresh failed:',e)));
}));
if(process.env.FMCSA_CRON){cron.schedule(process.env.FMCSA_CRON,scheduledScan,{timezone:process.env.FMCSA_TIMEZONE||'America/New_York'});console.log('FMCSA scheduled refresh enabled by explicit FMCSA_CRON configuration:',process.env.FMCSA_CRON);}else{console.log('FMCSA automatic 50-state refresh is disabled; use the selected-State scanner controls.');}
const port=process.env.PORT||3000;init().then(()=>app.listen(port,()=>console.log('Blue Peak Carrier Finder listening on '+port))).catch(e=>{console.error(e);process.exit(1)});