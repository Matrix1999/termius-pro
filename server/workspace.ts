import {createCipheriv,createDecipheriv,randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync,renameSync,chmodSync,openSync,fsyncSync,closeSync,unlinkSync} from 'node:fs';
import {homedir} from 'node:os';
import path from 'node:path';
export type Link={host:string;username:string;port:number;auth:'password'|'key';secret:string;passphrase?:string;fingerprint:string;terminalId:string};
type State={tokenHash?:string;passwordHash?:string;generatedPassword?:string;link?:Link};
export const dir=path.resolve(process.env.MATRIX_DATA_DIR||path.join(homedir(),'.matrix-ssh'));
mkdirSync(dir,{recursive:true,mode:0o700});chmodSync(dir,0o700);
const keyPath=path.join(dir,'vault.key'),statePath=path.join(dir,'workspace.enc');
function atomic(file:string,data:Buffer){const tmp=file+'.'+randomBytes(8).toString('hex');let fd:number|undefined;try{fd=openSync(tmp,'wx',0o600);writeFileSync(fd,data);fsyncSync(fd);closeSync(fd);fd=undefined;renameSync(tmp,file);}catch(e){if(fd!==undefined)closeSync(fd);try{unlinkSync(tmp);}catch{}throw e;}}
let key:Buffer;
try{key=readFileSync(keyPath);}catch(e:any){if(e.code!=='ENOENT')throw e;key=randomBytes(32);try{writeFileSync(keyPath,key,{flag:'wx',mode:0o600});}catch(err:any){if(err.code!=='EEXIST')throw err;key=readFileSync(keyPath);}}
if(key.length!==32)throw new Error('Invalid vault key');chmodSync(keyPath,0o600);
let state:State={};
try{const raw=readFileSync(statePath);if(raw.length<29||raw[0]!==1)throw Error('Invalid vault format');const d=createDecipheriv('aes-256-gcm',key,raw.subarray(1,13));d.setAuthTag(raw.subarray(13,29));state=JSON.parse(Buffer.concat([d.update(raw.subarray(29)),d.final()]).toString());chmodSync(statePath,0o600);}catch(e:any){if(e.code!=='ENOENT')throw Error('Cannot read MATRIX vault: '+e.message);}
function save(next:State){const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv),b=Buffer.concat([c.update(JSON.stringify(next)),c.final()]);atomic(statePath,Buffer.concat([Buffer.from([1]),iv,c.getAuthTag(),b]));state=next;}
const hash=(v:string)=>createHash('sha256').update(v).digest('hex');
export const password=process.env.MATRIX_PASSWORD||state.generatedPassword||randomBytes(24).toString('base64url');
if(state.passwordHash!==hash(password)||(!process.env.MATRIX_PASSWORD&&!state.generatedPassword))save({...state,passwordHash:hash(password),tokenHash:undefined,generatedPassword:process.env.MATRIX_PASSWORD?undefined:password});
export function authenticate(token:string){return !!token&&!!state.tokenHash&&timingSafeEqual(Buffer.from(hash(token),'hex'),Buffer.from(state.tokenHash,'hex'));}
export function issue(){const token=randomBytes(32).toString('base64url');save({...state,tokenHash:hash(token)});return token;}
export function revoke(){save({...state,tokenHash:undefined});}
export function linked(){return state.link;}
export function persist(link?:Link){save({...state,link});}
