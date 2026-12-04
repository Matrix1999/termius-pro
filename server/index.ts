import archiver from 'archiver';
import express, {Request, Response, NextFunction} from 'express';
import {createServer} from 'node:http';
import {randomBytes, createHash, timingSafeEqual} from 'node:crypto';
import {pipeline} from 'node:stream/promises';
import path from 'node:path';
import {Client, SFTPWrapper, ClientChannel} from 'ssh2';
import {WebSocketServer, WebSocket} from 'ws';

const app=express(), server=createServer(app);
const port=Number(process.env.PORT||3001), host=process.env.HOST||'127.0.0.1';
const password=process.env.MATRIX_PASSWORD || randomBytes(24).toString('base64url');
const secureCookie=process.env.MATRIX_SECURE_COOKIE==='1';
const ttl=12*60*60*1000;
type Remote={client:Client;sftp:SFTPWrapper;host:string;username:string;port:number;fingerprint:string;system?:{os:string;kernel:string;arch:string;hostname:string}};
type Session={archives?:Map<string,{paths:string[];expires:number}>;expires:number;remote?:Remote;pending?:Client;revision:number;sockets:Set<WebSocket>};
const sessions=new Map<string,Session>();
const attempts=new Map<string,{count:number;until:number}>();
const digest=(x:string)=>createHash('sha256').update(x).digest();
const matches=(a:string,b:string)=>timingSafeEqual(digest(a),digest(b));
function cookieId(raw:string|undefined){return /(?:^|;\s*)matrix_session=([A-Za-z0-9_-]+)/.exec(raw||'')?.[1]||'';}
function lookup(raw:string|undefined){const s=sessions.get(cookieId(raw));return s&&s.expires>Date.now()?s:undefined;}
function disconnect(s:Session){s.revision++;s.archives?.clear();for(const ws of s.sockets)ws.close(1000,'Disconnected');s.sockets.clear();s.pending?.end();s.pending=undefined;s.remote?.client.end();s.remote=undefined;}
function expire(id:string,s:Session){disconnect(s);sessions.delete(id);}
function validOrigin(origin:string|undefined,requestHost:string|undefined){if(!origin||!requestHost)return false;try{const u=new URL(origin);return process.env.MATRIX_ORIGIN?u.origin===new URL(process.env.MATRIX_ORIGIN).origin:u.host===requestHost&&(u.protocol==='http:'||u.protocol==='https:');}catch{return false;}}
function auth(req:Request,res:Response,next:NextFunction){const s=lookup(req.headers.cookie);if(!s){res.status(401).json({error:'Unlock workspace first'});return;}res.locals.session=s;next();}
function wrap(fn:(req:Request,res:Response)=>Promise<void>|void){return (req:Request,res:Response,next:NextFunction)=>{Promise.resolve().then(()=>fn(req,res)).catch(next);};}
function remote(res:Response):Remote{const r=(res.locals.session as Session).remote;if(!r)throw Object.assign(new Error('No SSH connection'),{status:409});return r;}
function remotePath(v:unknown){if(typeof v!=='string'||!v.startsWith('/')||v.includes('\0')||v.length>4096)throw Object.assign(new Error('Invalid absolute remote path'),{status:400});return v;}
function str(v:unknown,max=512){return typeof v==='string'&&v.length<=max?v:'';}
function sftpCall<T>(fn:(cb:(err:any,result:T)=>void)=>void){return new Promise<T>((resolve,reject)=>fn((err,result)=>err?reject(err):resolve(result)));}
const shellQuote=(v:string)=>"'"+v.replace(/'/g,"'\\''")+"'";
async function detectSystem(client:Client){
 const fallback={os:'Unknown OS',kernel:'',arch:'',hostname:''};
 return new Promise<typeof fallback>(resolve=>{
 let done=false,output='',channel:ClientChannel|undefined;
 const finish=(value:typeof fallback)=>{if(done)return;done=true;clearTimeout(timer);resolve(value);};
 const timer=setTimeout(()=>{channel?.close();finish(fallback);},5000);
 client.exec("uname -s 2>/dev/null; uname -r 2>/dev/null; uname -m 2>/dev/null; hostname 2>/dev/null; if test -r /etc/os-release; then cat /etc/os-release; fi",(err,stream)=>{
 if(err||done){stream?.close();finish(fallback);return;}channel=stream;
 stream.on('data',(b:Buffer)=>{output+=b.toString();if(output.length>32768){stream.close();finish(fallback);}});
 stream.stderr.on('data',()=>{});stream.on('error',()=>finish(fallback));stream.on('close',()=>{const lines=output.split(/\r?\n/);const name=lines.slice(4).find(x=>x.startsWith('PRETTY_NAME='))?.slice(12).replace(/^["']|["']$/g,'');finish({os:name||lines[0]||fallback.os,kernel:lines[1]||'',arch:lines[2]||'',hostname:lines[3]||''});});
 });});
}
app.disable('x-powered-by');
app.use((req,res,next)=>{res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");if(req.path.startsWith('/api/')){res.setHeader('Cache-Control','no-store');if(!['GET','HEAD','OPTIONS'].includes(req.method)&&!validOrigin(req.headers.origin,req.headers.host)){res.status(403).json({error:'Invalid request origin'});return;}}next();});
app.use(express.json({limit:'256kb'}));
app.get('/api/session',(req,res)=>res.json({authenticated:!!lookup(req.headers.cookie)}));
app.post('/api/login',(req,res)=>{const ip=req.socket.remoteAddress||'local';let a=attempts.get(ip);if(!a||a.until<Date.now()){a={count:0,until:Date.now()+60_000};attempts.set(ip,a);}if(a.count>=8){res.status(429).json({error:'Too many attempts; retry in one minute'});return;}a.count++;if(!matches(str(req.body?.password,4096),password)){res.status(401).json({error:'Incorrect workspace password'});return;}attempts.delete(ip);const previous=lookup(req.headers.cookie);if(previous)expire(cookieId(req.headers.cookie),previous);const id=randomBytes(32).toString('base64url');sessions.set(id,{expires:Date.now()+ttl,revision:0,sockets:new Set()});res.cookie('matrix_session',id,{httpOnly:true,sameSite:'strict',secure:secureCookie,path:'/',maxAge:ttl});res.json({ok:true});});
app.use('/api',auth);
app.post('/api/logout',(req,res)=>{expire(cookieId(req.headers.cookie),res.locals.session);res.clearCookie('matrix_session',{path:'/',sameSite:'strict',httpOnly:true,secure:secureCookie});res.json({ok:true});});
app.get('/api/status',(_req,res)=>{const r=(res.locals.session as Session).remote;res.json(r?{connected:true,host:r.host,username:r.username,port:r.port,fingerprint:r.fingerprint,system:r.system}:{connected:false});});
app.post('/api/disconnect',(_req,res)=>{disconnect(res.locals.session);res.json({ok:true});});
app.post('/api/connect',wrap(async(req,res)=>{
 const b=req.body||{}, hostname=str(b.host,253).trim(), username=str(b.username,256).trim(), sshPort=Number(b.port||22), approved=str(b.fingerprint,128);
 if(!hostname||!username||!Number.isInteger(sshPort)||sshPort<1||sshPort>65535||!['password','key'].includes(b.auth)) {res.status(400).json({error:'Enter a valid host, port, username and authentication method'});return;}
 const secret=b.auth==='key'?str(b.privateKey,200_000):str(b.password,4096);if(!secret){res.status(400).json({error:'SSH credentials required'});return;}
 const s:Session=res.locals.session;disconnect(s);const revision=s.revision;const client=new Client();s.pending=client;let fingerprint='',rejected=false;
 try{
 const sf=await new Promise<SFTPWrapper>((resolve,reject)=>{
 client.on('error',reject);client.once('close',()=>reject(new Error('SSH connection closed')));
 client.once('ready',()=>client.sftp((err,sftp)=>err?reject(err):resolve(sftp)));
 client.connect({host:hostname,port:sshPort,username,...(b.auth==='key'?{privateKey:secret,passphrase:str(b.passphrase,4096)||undefined}:{password:secret}),readyTimeout:20000,keepaliveInterval:15000,keepaliveCountMax:3,hostVerifier:(key:Buffer)=>{fingerprint='SHA256:'+createHash('sha256').update(key).digest('base64').replace(/=+$/,'');rejected=!approved||!matches(approved,fingerprint);return !rejected;}});
 });
 if(s.revision!==revision){client.end();res.status(409).json({error:'Connection superseded'});return;}
 s.pending=undefined;s.remote={client,sftp:sf,host:hostname,username,port:sshPort,fingerprint};
 const clear=()=>{if(s.remote?.client===client)disconnect(s);};client.on('close',clear);client.on('error',clear);
 const home=await sftpCall<string>(cb=>sf.realpath('.',cb));
 const system=await detectSystem(client);if(s.remote?.client===client)s.remote.system=system;
 res.json({connected:true,host:hostname,username,port:sshPort,fingerprint,home,system});
 }catch(e){client.end();if(s.pending===client)s.pending=undefined;if(s.remote?.client===client)disconnect(s);if(rejected){res.status(409).json({error:approved?'SSH host key changed. Verify it independently.':'Verify SSH server host key before connecting',fingerprint,changed:!!approved});return;}throw e;}
}));
app.get('/api/files',wrap(async(req,res)=>{const r=remote(res);const requested=req.query.path===undefined?await sftpCall<string>(cb=>r.sftp.realpath('.',cb)):remotePath(req.query.path);const actual=await sftpCall<string>(cb=>r.sftp.realpath(requested,cb));const entries=await sftpCall<any[]>(cb=>r.sftp.readdir(actual,cb));res.json({path:actual,files:entries.filter(f=>f.filename!=='.'&&f.filename!=='..').map(f=>({name:f.filename,type:f.attrs.isDirectory()?'directory':f.attrs.isSymbolicLink()?'link':f.attrs.isFile()?'file':'other',size:f.attrs.size,mtime:f.attrs.mtime,mode:f.attrs.mode}))});}));
app.get('/api/download',wrap(async(req,res)=>{const r=remote(res),p=remotePath(req.query.path);const info=await sftpCall<any>(cb=>r.sftp.stat(p,cb));if(!info.isFile()){res.status(400).json({error:'Not a regular file'});return;}res.attachment(path.posix.basename(p));res.setHeader('Content-Type','application/octet-stream');res.setHeader('Content-Length',String(info.size));await pipeline(r.sftp.createReadStream(p),res);}));
app.get('/api/preview',wrap(async(req,res)=>{const r=remote(res),p=remotePath(req.query.path);const info=await sftpCall<any>(cb=>r.sftp.stat(p,cb));if(!info.isFile()||info.size>1024*1024){res.status(400).json({error:'Preview supports regular text files up to 1 MB'});return;}const chunks:Buffer[]=[];let size=0;for await(const chunk of r.sftp.createReadStream(p)){size+=chunk.length;if(size>1024*1024)throw Object.assign(new Error('File grew beyond preview limit'),{status:400});chunks.push(Buffer.from(chunk));}const data=Buffer.concat(chunks);if(data.includes(0)){res.status(400).json({error:'Binary file cannot be edited as text'});return;}res.json({text:new TextDecoder('utf-8',{fatal:true}).decode(data)});}));
app.put('/api/upload',wrap(async(req,res)=>{const r=remote(res),p=remotePath(req.query.path);if(req.is('application/json')){res.status(415).json({error:'Use application/octet-stream for file uploads'});return;}const tmp=path.posix.join(path.posix.dirname(p),'.matrix-upload-'+randomBytes(12).toString('hex'));try{await pipeline(req,r.sftp.createWriteStream(tmp,{flags:'wx',mode:0o600}));if(req.query.overwrite==='1'){try{const old=await sftpCall<any>(cb=>r.sftp.lstat(p,cb));if(!old.isFile())throw new Error('Only regular files may be overwritten');await sftpCall<void>(cb=>r.sftp.chmod(tmp,old.mode&0o777,cb));}catch(e:any){if(e?.code!==2)throw e;}await sftpCall<void>(cb=>r.sftp.ext_openssh_rename(tmp,p,cb));}else{await sftpCall<void>(cb=>r.sftp.rename(tmp,p,cb));}res.json({ok:true});}catch(e){r.sftp.unlink(tmp,()=>{});throw e;}}));
app.post('/api/mkdir',wrap(async(req,res)=>{await sftpCall<void>(cb=>remote(res).sftp.mkdir(remotePath(req.body?.path),cb));res.json({ok:true});}));
app.post('/api/rename',wrap(async(req,res)=>{const r=remote(res);const from=remotePath(req.body?.from),to=remotePath(req.body?.to);if(await exists(r.sftp,to))throw new Error('Destination already exists: '+to);await sftpCall<void>(cb=>r.sftp.rename(from,to,cb));res.json({ok:true});}));
app.post('/api/delete',wrap(async(req,res)=>{const r=remote(res),p=remotePath(req.body?.path);const info=await sftpCall<any>(cb=>r.sftp.lstat(p,cb));if(info.isDirectory())await sftpCall<void>(cb=>r.sftp.rmdir(p,cb));else await sftpCall<void>(cb=>r.sftp.unlink(p,cb));res.json({ok:true});}));
app.post('/api/archive-selection',express.urlencoded({extended:false,limit:'256kb'}),(req,res,next)=>{try{req.body.paths=JSON.parse(req.body.paths);req.url='/api/archive';next();}catch(e){next(e);}});
app.post('/api/archive-ticket',wrap(async(req,res)=>{
 remote(res);const s=res.locals.session as Session,paths=selectedPaths(req.body?.paths),now=Date.now();s.archives??=new Map();for(const [id,t] of s.archives)if(t.expires<now)s.archives.delete(id);if(s.archives.size>=20)throw new Error('Too many pending downloads');const id=randomBytes(24).toString('base64url');s.archives.set(id,{paths,expires:now+120000});res.json({url:'/api/archive?ticket='+id,filename:paths.length===1?path.posix.basename(paths[0])+'.zip':'matrix-selection.zip'});
}));
app.all('/api/archive',wrap(async(req,res)=>{
 const r=remote(res),s=res.locals.session as Session;let roots:string[];
 if(typeof req.query.ticket==='string'){const t=s.archives?.get(req.query.ticket);s.archives?.delete(req.query.ticket);if(!t||t.expires<Date.now())throw new Error('Download selection expired; select again');roots=t.paths;}
 else roots=req.method==='POST'?selectedPaths(req.body?.paths):selectedPaths([req.query.path]);
 type Item={full:string;name:string;attrs:any;target?:string};
 const base=roots.length===1?path.posix.basename(roots[0]):'matrix-selection',items:Item[]=[],pending=roots.map(full=>({full,name:path.posix.basename(full)}));let canceled=false;
 const stop=()=>{canceled=true;};res.once('close',stop);
 // Preflight every entry before emitting ZIP headers. Never silently omit a file.
 while(pending.length){if(canceled)return;const item=pending.pop()!;const attrs=await sftpCall<any>(cb=>r.sftp.lstat(item.full,cb));
 if(item.name.includes('\\')||item.name.includes('\0')||/^[a-z]:/i.test(item.name))throw new Error('Cannot preserve this filename safely in a portable ZIP: '+item.full);
 if(attrs.isSymbolicLink()){const target=await sftpCall<string>(cb=>r.sftp.readlink(item.full,cb));items.push({...item,attrs,target});}
 else if(attrs.isDirectory()){items.push({...item,attrs});const children=await sftpCall<any[]>(cb=>r.sftp.readdir(item.full,cb));for(const child of children.reverse()){const n=child.filename;if(n==='.'||n==='..')continue;if(!n||n.includes('/')||n.includes('\\')||n.includes('\0'))throw new Error('Cannot preserve this filename safely in ZIP: '+item.full+'/'+n);pending.push({full:path.posix.join(item.full,n),name:item.name+'/'+n});}}
 else if(attrs.isFile())items.push({...item,attrs});
 else throw new Error('ZIP cannot faithfully archive a live socket, FIFO or device: '+item.full+'. No files were skipped or downloaded.');
 }
 if(canceled)return;
 const zip=archiver('zip',{zlib:{level:5},forceZip64:true});let active:ReturnType<SFTPWrapper['createReadStream']>|undefined;
 const abort=()=>{canceled=true;active?.destroy();zip.abort();zip.destroy();};
 res.once('close',()=>{if(!res.writableFinished)abort();});zip.on('error',err=>{abort();res.destroy(err);});zip.on('warning',err=>{abort();res.destroy(err);});
 res.attachment(base+'.zip');res.setHeader('Content-Type','application/zip');zip.pipe(res);
 const append=async(item:Item)=>{if(canceled)throw new Error('Download canceled');const a=item.attrs;const source=a.isFile()?(active=r.sftp.createReadStream(item.full)):Buffer.alloc(0);
 await new Promise<void>((resolve,reject)=>{const clean=()=>{zip.off('entry',ok);zip.off('error',bad);zip.off('warning',bad);res.off('close',closed);if(!Buffer.isBuffer(source))source.off('error',bad);};const ok=()=>{clean();resolve();};const bad=(e:Error)=>{clean();reject(e);};const closed=()=>bad(new Error('Download canceled'));zip.once('entry',ok);zip.once('error',bad);zip.once('warning',bad);res.once('close',closed);if(!Buffer.isBuffer(source))source.once('error',bad);
 if(item.target!==undefined){zip.append(Buffer.alloc(0),{name:item.name,type:'symlink',linkname:item.target,date:new Date(a.mtime*1000),mode:a.mode} as archiver.EntryData);}
 else zip.append(source,{name:item.name+(a.isDirectory()?'/':''),date:new Date(a.mtime*1000),mode:a.mode});});active=undefined;};
 try{for(const item of items)await append(item);await zip.finalize();}catch(e){abort();if(!res.headersSent)throw e;res.destroy(e instanceof Error?e:undefined);}
}));

function selectedPaths(value:unknown):string[]{
 if(!Array.isArray(value)||!value.length)throw new Error('Select at least one item');
 const paths=[...new Set(value.map(v=>path.posix.normalize(remotePath(v))))];
 if(paths.includes('/'))throw new Error('Filesystem root is not a selectable item');
 if(new Set(paths.map(p=>path.posix.dirname(p))).size!==1)throw new Error('Select items from one directory');
 return paths;
}
async function exists(sf:SFTPWrapper,p:string){try{await sftpCall<any>(cb=>sf.lstat(p,cb));return true;}catch(e:any){if(e?.code===2)return false;throw e;}}
async function removeTree(sf:SFTPWrapper,p:string):Promise<void>{
 const a=await sftpCall<any>(cb=>sf.lstat(p,cb));
 if(a.isDirectory()){const children=await sftpCall<any[]>(cb=>sf.readdir(p,cb));for(const c of children){if(c.filename==='.'||c.filename==='..')continue;if(!c.filename||c.filename.includes('/')||c.filename.includes('\0'))throw new Error('Invalid remote filename');await removeTree(sf,path.posix.join(p,c.filename));}await sftpCall<void>(cb=>sf.rmdir(p,cb));}
 else await sftpCall<void>(cb=>sf.unlink(p,cb));
}
async function copyTree(sf:SFTPWrapper,src:string,dst:string):Promise<void>{
 const a=await sftpCall<any>(cb=>sf.lstat(src,cb));
 if(a.isSymbolicLink()){const target=await sftpCall<string>(cb=>sf.readlink(src,cb));await sftpCall<void>(cb=>sf.symlink(target,dst,cb));return;}
 if(a.isDirectory()){await sftpCall<void>(cb=>sf.mkdir(dst,{mode:0o700},cb));const children=await sftpCall<any[]>(cb=>sf.readdir(src,cb));for(const c of children){if(c.filename==='.'||c.filename==='..')continue;if(!c.filename||c.filename.includes('/')||c.filename.includes('\0'))throw new Error('Invalid remote filename');await copyTree(sf,path.posix.join(src,c.filename),path.posix.join(dst,c.filename));}}
 else if(a.isFile())await pipeline(sf.createReadStream(src),sf.createWriteStream(dst,{flags:'wx',mode:0o600}));
 else throw new Error('Unsupported special file: '+src);
 await sftpCall<void>(cb=>sf.chmod(dst,a.mode&0o777,cb));await sftpCall<void>(cb=>sf.utimes(dst,a.atime,a.mtime,cb));
}
app.post('/api/bulk',wrap(async(req,res)=>{
 const sf=remote(res).sftp,paths=selectedPaths(req.body?.paths),kind=req.body?.kind;
 if(!['copy','move','delete'].includes(kind))throw new Error('Invalid operation');
 if(kind==='delete'&&req.body?.confirmed!==true)throw new Error('Deletion requires confirmation');
 let dest='';if(kind!=='delete'){dest=await sftpCall<string>(cb=>sf.realpath(remotePath(req.body?.destination),cb));const a=await sftpCall<any>(cb=>sf.stat(dest,cb));if(!a.isDirectory())throw new Error('Destination must be a directory');for(const src of paths){const target=path.posix.join(dest,path.posix.basename(src));const realParent=await sftpCall<string>(cb=>sf.realpath(path.posix.dirname(src),cb));const realSrc=path.posix.join(realParent,path.posix.basename(src));if(dest===realSrc||dest.startsWith(realSrc+'/')||await exists(sf,target))throw new Error('Destination conflict: '+target);}}
 const results:{path:string;ok:boolean;error?:string}[]=[];
 for(const src of paths){try{if(kind==='delete')await removeTree(sf,src);else{const target=path.posix.join(dest,path.posix.basename(src));if(kind==='move'){if(await exists(sf,target))throw new Error('Destination already exists: '+target);await sftpCall<void>(cb=>sf.rename(src,target,cb));}else{const temp=path.posix.join(dest,'.matrix-copy-'+randomBytes(16).toString('hex'));try{await copyTree(sf,src,temp);if(await exists(sf,target))throw new Error('Destination exists');await sftpCall<void>(cb=>sf.rename(temp,target,cb));}catch(e){try{if(await exists(sf,temp))await removeTree(sf,temp);}catch{throw new Error((e instanceof Error?e.message:String(e))+'; temporary copy cleanup failed: '+temp);}throw e;}}}results.push({path:src,ok:true});}catch(e){results.push({path:src,ok:false,error:e instanceof Error?e.message:String(e)});}}
 res.json({results});
}));

app.post('/api/chmod',wrap(async(req,res)=>{const r=remote(res),p=remotePath(req.body?.path),mode=str(req.body?.mode,4);if(!/^[0-7]{3,4}$/.test(mode))throw new Error('Use an octal permission such as 755');const a=await sftpCall<any>(cb=>r.sftp.lstat(p,cb));if(a.isSymbolicLink())throw new Error('Cannot chmod symbolic links');await sftpCall<void>(cb=>r.sftp.chmod(p,parseInt(mode,8),cb));res.json({ok:true});}));
app.use('/api',(_req,res)=>res.status(404).json({error:'Unknown API endpoint'}));
app.use(express.static(path.resolve('dist'),{index:'index.html'}));
app.get('*',(_req,res)=>res.sendFile(path.resolve('dist/index.html')));
app.use((err:any,_req:Request,res:Response,_next:NextFunction)=>{if(res.headersSent){res.destroy();return;}res.status(Number.isInteger(err?.status)&&err.status>=400&&err.status<=599?err.status:400).json({error:err instanceof Error?err.message:'Operation failed'});});

const wss=new WebSocketServer({noServer:true,maxPayload:64*1024,perMessageDeflate:false});
server.on('upgrade',(req,socket,head)=>{const s=lookup(req.headers.cookie);if(req.url!=='/api/terminal'||!s?.remote||!validOrigin(req.headers.origin,req.headers.host)){socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');socket.destroy();return;}wss.handleUpgrade(req,socket,head,ws=>{const r=s.remote!;s.sockets.add(ws);let channel:ClientChannel|undefined;let closed=false;let cols=80,rows=24;const send=(msg:string|Buffer)=>{if(ws.readyState===WebSocket.OPEN){if(ws.bufferedAmount>4*1024*1024){ws.close(1013,'Terminal consumer too slow');return;}ws.send(msg);}};const cleanup=()=>{if(closed)return;closed=true;s.sockets.delete(ws);channel?.close();};ws.on('close',cleanup);ws.on('error',cleanup);ws.on('message',data=>{try{const m=JSON.parse(data.toString());if(m.type==='input'&&typeof m.data==='string'&&m.data.length<=32768)channel?.write(m.data);if(m.type==='resize'){cols=Math.max(2,Math.min(500,Math.floor(Number(m.cols)||80)));rows=Math.max(2,Math.min(300,Math.floor(Number(m.rows)||24)));channel?.setWindow(rows,cols,0,0);}}catch{ws.close(1003,'Invalid message');}});r.client.shell({term:'xterm-256color',cols,rows},(err,stream)=>{if(err){send('\r\n'+err.message+'\r\n');ws.close();return;}if(closed){stream.close();return;}channel=stream;stream.setWindow(rows,cols,0,0);stream.on('data',(b:Buffer)=>send(b));stream.stderr.on('data',(b:Buffer)=>send(b));stream.on('close',()=>ws.close(1000,'Shell closed'));stream.on('error',()=>ws.close(1011,'Shell error'));});});});
setInterval(()=>{for(const [id,s] of sessions)if(s.expires<Date.now())expire(id,s);for(const [ip,a] of attempts)if(a.until<Date.now())attempts.delete(ip);},30000).unref();
server.listen(port,host,()=>{console.log('MATRIX SSH listening on http://'+host+':'+port);if(!process.env.MATRIX_PASSWORD)console.log('Workspace unlock password (this process only): '+password);});
