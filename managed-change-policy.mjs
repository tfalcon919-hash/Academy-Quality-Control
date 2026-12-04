// Generic change lifecycle policy. Pure local validation; no network or storage.
// A proposal can open or begin work, but cannot attest completion, scientific
// acceptance, publication, or evidence validity on behalf of the trusted reviewer.
const plain=x=>x!==null&&typeof x==="object"&&Object.getPrototypeOf(x)===Object.prototype;
const id=x=>typeof x==="string"&&/^[A-Za-z0-9_.:-]{1,180}$/.test(x);
const hex=x=>typeof x==="string"&&/^[a-f0-9]{40}$/.test(x);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join("\0")===k.slice().sort().join("\0");
const canonical=x=>JSON.stringify(x,(_,v)=>plain(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
const same=(a,b)=>canonical(a)===canonical(b);
const path=x=>typeof x==="string"&&x.length<=512&&x.split("/").every(s=>s&&s!=="."&&s!==".."&&s.toLowerCase()!==".git"&&!/[\\\u0000-\u001f]/.test(s));
const stamp=x=>typeof x==="string"&&/(Z|[+-]\d\d:\d\d)$/.test(x)&&Number.isFinite(Date.parse(x));
function json(v,depth=0,budget={n:0}){
 if(++budget.n>250000||depth>48)return false;
 if(v===null||typeof v==="string"||typeof v==="boolean")return true;
 if(typeof v==="number")return Number.isFinite(v)&&!Object.is(v,-0);
 if(Array.isArray(v))return Object.getPrototypeOf(v)===Array.prototype&&Object.getOwnPropertyNames(v).length===v.length+1&&!Object.getOwnPropertySymbols(v).length&&Array.from({length:v.length},(_,i)=>i).every(i=>{const d=Object.getOwnPropertyDescriptor(v,String(i));return d&&d.enumerable&&"value"in d&&json(d.value,depth+1,budget);});
 return plain(v)&&!Object.getOwnPropertySymbols(v).length&&Object.getOwnPropertyNames(v).every(k=>{const d=Object.getOwnPropertyDescriptor(v,k);return !["__proto__","prototype","constructor"].includes(k)&&d&&d.enumerable&&"value"in d&&json(d.value,depth+1,budget);});
}
const transitions={OPEN:["IN_PROGRESS","BLOCKED"],IN_PROGRESS:["BLOCKED"],BLOCKED:["OPEN","IN_PROGRESS"]};
const mutableStates=["OPEN","IN_PROGRESS","BLOCKED"];
const statusVocabulary=["OPEN","IN_PROGRESS","READY","INTEGRATED_IN_CANDIDATE","INTEGRATED_IN_CANONICAL","CLOSED","BLOCKED","SUPERSEDED"];
const allowedKinds=["CURRICULUM_GAP","CONTENT_SUPPLEMENT","SCIENTIFIC_CORRECTION","ASSESSMENT_CORRECTION","PROJECT_CHANGE","SOURCE_CHANGE","VISUAL_OR_TECHNICAL_FINDING","OTHER"];
function uniqueIds(rows){return Array.isArray(rows)&&rows.every(x=>plain(x)&&id(x.id))&&new Set(rows.map(x=>x.id)).size===rows.length;}
function snapshot(s){
 if(!exact(s,["entries","requested","working","ready","published","events","cursor","protectedMetadata"])||
  !uniqueIds(s.entries)||!s.entries.every(x=>statusVocabulary.includes(x.status)&&["MANAGED_CHANGE","IMPORTED_OBSERVATION"].includes(x.recordForm))||
  ![s.requested,s.working,s.ready,s.published].every(uniqueIds)||
  new Set([...s.requested,...s.working,...s.ready].map(x=>x.id)).size!==s.requested.length+s.working.length+s.ready.length||
  ![...s.requested,...s.working,...s.ready].every(x=>s.entries.some(y=>x.id===y.id))||
  !s.requested.every(x=>s.entries.some(y=>x.id===y.id&&["OPEN","BLOCKED"].includes(y.status)))||
  !s.working.every(x=>s.entries.some(y=>x.id===y.id&&["IN_PROGRESS","READY","INTEGRATED_IN_CANDIDATE","INTEGRATED_IN_CANONICAL"].includes(y.status)))||
  !Array.isArray(s.events)||!s.events.every((e,i)=>plain(e)&&id(e.id)&&e.sequence===i+1)||
  new Set(s.events.map(e=>e.id)).size!==s.events.length||
  !exact(s.cursor,["sequence","eventId"])||s.cursor.sequence!==s.events.length||
  s.cursor.eventId!==(s.events.at(-1)?.id??null)||!plain(s.protectedMetadata))return false;
 // A managed row must agree with its canonical register entry before any
 // transition is evaluated. Imported historical rows retain their legacy shape.
 const byId=new Map(s.entries.map(x=>[x.id,x]));
 for(const row of [...s.requested,...s.working]){
  const entry=byId.get(row.id);
  if(entry.recordForm==="MANAGED_CHANGE"&&
   (!exact(row,["id","status","target"])||row.status!==entry.status||row.target!==entry.target?.path))return false;
 }
 return true;
}
const deny=reason=>({decision:"DENY",reason});
export function verifyManagedChangeTransaction(input){
 try{
  if(!json(input)||!exact(input,["before","after","request"]))return deny("INVALID_ENVELOPE");
  const {before:b,after:a,request:q}=input;
  if(!snapshot(b)||!snapshot(a))return deny("INVALID_SNAPSHOT");
  if(!exact(q,["id","kind","target","status","eventId","recordedAt","evidenceRefs","reason"])||!id(q.id)||!allowedKinds.includes(q.kind)||!exact(q.target,["path"])||!path(q.target.path)||!mutableStates.includes(q.status)||!id(q.eventId)||!stamp(q.recordedAt)||!Array.isArray(q.evidenceRefs)||q.evidenceRefs.length<1||!q.evidenceRefs.every(path)||new Set(q.evidenceRefs).size!==q.evidenceRefs.length||typeof q.reason!=="string"||q.reason.length>4096||(q.status==="BLOCKED"&&!q.reason.trim()))return deny("INVALID_OR_UNSUPPORTED_REQUEST");
  if(b.events.some(x=>x.id===q.eventId))return deny("DUPLICATE_EVENT");
  if(!same(b.protectedMetadata,a.protectedMetadata)||!same(b.ready,a.ready)||!same(b.published,a.published))return deny("PROTECTED_DATA_CHANGED");
  const current=b.entries.find(x=>x.id===q.id);
  if(current){
   if(current.recordForm!=="MANAGED_CHANGE"||!mutableStates.includes(current.status)||!transitions[current.status]?.includes(q.status)||current.kind!==q.kind||!same(current.target,q.target)||!Array.isArray(current.history)||!current.history.length||current.history[0].status!=="OPEN"||current.history.at(-1).status!==current.status||current.history.some((x,i)=>!plain(x)||!mutableStates.includes(x.status)||!id(x.eventId)||!Array.isArray(x.evidenceRefs)||!x.evidenceRefs.length||(i>0&&!transitions[current.history[i-1].status]?.includes(x.status))))return deny("CHANGE_NOT_ELIGIBLE");
  }else if(q.status!=="OPEN")return deny("MUST_OPEN_FIRST");
  const membership=b.requested.filter(x=>x.id===q.id).length+b.working.filter(x=>x.id===q.id).length;
  if(current?(membership!==1||(current.status==="IN_PROGRESS"? !b.working.some(x=>x.id===q.id):!b.requested.some(x=>x.id===q.id))):membership!==0)return deny("QUEUE_BASELINE_MISMATCH");
  if(b.ready.some(x=>x.id===q.id)||b.published.some(x=>x.id===q.id))return deny("FINAL_OR_PUBLISHED_CHANGE");
  const history={status:q.status,eventId:q.eventId,evidenceRefs:q.evidenceRefs,...(q.reason?{reason:q.reason}:{})};
  const expected=current?{...current,status:q.status,history:[...current.history,history]}:{id:q.id,recordForm:"MANAGED_CHANGE",kind:q.kind,status:"OPEN",target:q.target,history:[history]};
  const entries=current?b.entries.map(x=>x.id===q.id?expected:x):[...b.entries,expected];
  if(!same(a.entries,entries))return deny("REGISTER_DELTA_MISMATCH");
  const queueRow={id:q.id,status:q.status,target:q.target.path};
  const requested=b.requested.filter(x=>x.id!==q.id),working=b.working.filter(x=>x.id!==q.id);
  (q.status==="IN_PROGRESS"?working:requested).push(queueRow);
  if(!same(a.requested,requested)||!same(a.working,working))return deny("QUEUE_DELTA_MISMATCH");
  const event={id:q.eventId,sequence:b.events.length+1,kind:"CHANGE",changeId:q.id,status:q.status,recordedAt:q.recordedAt,evidenceRefs:q.evidenceRefs,reason:q.reason};
  if(!same(a.events,[...b.events,event])||!same(a.cursor,{sequence:event.sequence,eventId:event.id}))return deny("EVENT_OR_CURSOR_MISMATCH");
  return {decision:"ALLOW_PROPOSAL",eventId:q.eventId,changeId:q.id,finalAcceptance:false,publicationAllowed:false,executionAuthorized:false};
 }catch{return deny("VALIDATION_FAILED");}
}
