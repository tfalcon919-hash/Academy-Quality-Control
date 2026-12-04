// Generic append-only archive classification policy. Local evaluation only.
// The trusted adapter verifies actual file references independently.
const plain=x=>x&&Object.getPrototypeOf(x)===Object.prototype;
const exact=(x,keys)=>plain(x)&&Object.keys(x).sort().join("\0")===keys.slice().sort().join("\0");
const canonical=x=>JSON.stringify(x,(_,v)=>plain(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
const same=(a,b)=>canonical(a)===canonical(b);
const hex=x=>typeof x==="string"&&/^[a-f0-9]{40}$/.test(x);
const id=x=>typeof x==="string"&&/^[A-Za-z0-9_.:-]{1,180}$/.test(x);
const path=x=>typeof x==="string"&&x.length<=512&&x.split("/").every(s=>s&&s!=="."&&s!==".."&&s.toLowerCase()!==".git"&&!/[\\\u0000-\u001f]/.test(s));
const ref=x=>exact(x,["path","commit","blob"])&&path(x.path)&&hex(x.commit)&&hex(x.blob);
const deny=reason=>({decision:"DENY",reason});
function json(x,depth=0,budget={n:0}){
 if(++budget.n>250000||depth>48)return false;
 if(x===null||typeof x==="string"||typeof x==="boolean")return true;
 if(typeof x==="number")return Number.isFinite(x)&&!Object.is(x,-0);
 if(Array.isArray(x))return Object.getPrototypeOf(x)===Array.prototype&&Object.getOwnPropertyNames(x).length===x.length+1&&!Object.getOwnPropertySymbols(x).length&&Array.from({length:x.length},(_,i)=>i).every(i=>{const d=Object.getOwnPropertyDescriptor(x,String(i));return d&&d.enumerable&&"value"in d&&json(d.value,depth+1,budget);});
 return plain(x)&&!Object.getOwnPropertySymbols(x).length&&Object.getOwnPropertyNames(x).every(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return !["__proto__","prototype","constructor"].includes(k)&&d&&d.enumerable&&"value"in d&&json(d.value,depth+1,budget);});
}
const classification=["COMPLETE","INCOMPLETE","UNKNOWN"],modification=["MODIFIED","UNMODIFIED","UNMODIFIED_FOR_REQUEST","UNKNOWN"];
const specs=[
 ["complete-work","work","completion",["COMPLETE"]],
 ["incomplete-work","work","completion",["INCOMPLETE"]],
 ["unknown-work","work","completion",["UNKNOWN"]],
 ["modified-work","work","modification",["MODIFIED"]],
 ["unmodified-work","work","modification",["UNMODIFIED","UNMODIFIED_FOR_REQUEST"]],
 ["unknown-modification","work","modification",["UNKNOWN"]],
 ["complete-indexes","indexes","completion",["COMPLETE"]],
 ["incomplete-indexes","indexes","completion",["INCOMPLETE"]],
 ["unknown-indexes","indexes","completion",["UNKNOWN"]]
];
function viewRows(c){return specs.map(([key,collection,field,states])=>{const ids=c[collection].filter(x=>states.includes(x[field])).map(x=>x.id);return {key,ids,count:ids.length};});}
function valid(s){
 if(!exact(s,["work","indexes","views","protectedMetadata"])||!plain(s.protectedMetadata))return false;
 for(const collection of ["work","indexes"]){
  const rows=s[collection];if(!Array.isArray(rows)||!rows.every(x=>plain(x)&&(collection==="indexes"?path(x.id):id(x.id))&&classification.includes(x.completion)&&(collection==="indexes"||modification.includes(x.modification))&&ref(x.source)&&(!Object.hasOwn(x,"evidence")||Array.isArray(x.evidence)&&x.evidence.every(ref)))||new Set(rows.map(x=>x.id)).size!==rows.length)return false;
 }
 return same(s.views,viewRows(s));
}
export function verifyArchiveProposalAppend(input){
 try{
  if(!json(input)||!exact(input,["before","after","request"]))return deny("INVALID_ENVELOPE");
  const {before:b,after:a,request:q}=input;
  if(!valid(b)||!valid(a))return deny("INVALID_ARCHIVE");
  if(!exact(q,["id","baseline","evidence"])||!id(q.id)||!hex(q.baseline)||!Array.isArray(q.evidence)||q.evidence.length===0||!q.evidence.every(x=>ref(x)&&x.commit===q.baseline)||new Set(q.evidence.map(x=>x.path)).size!==q.evidence.length)return deny("INVALID_REQUEST");
  if(b.work.some(x=>x.id===q.id)||!same(b.protectedMetadata,a.protectedMetadata)||!same(b.indexes,a.indexes))return deny("PROTECTED_ARCHIVE_CHANGED");
  const entry={id:q.id,title:q.id,domain:"CHANGE",completion:"INCOMPLETE",modification:"UNMODIFIED_FOR_REQUEST",source:q.evidence[0],detail:"Administrative request proposal; no implementation or acceptance recorded.",evidence:q.evidence};
  if(!same(a.work,[...b.work,entry]))return deny("ARCHIVE_DELTA_MISMATCH");
  return {decision:"ALLOW_ARCHIVE_PROPOSAL",changeId:q.id,executionAuthorized:false,publicationAllowed:false,finalAcceptance:false};
 }catch{return deny("ARCHIVE_VALIDATION_FAILED");}
}

// Lifecycle-only archive update: preserve the original classification and
// references; append exactly one observation from the pinned baseline.
const legal={OPEN:["IN_PROGRESS","BLOCKED"],IN_PROGRESS:["BLOCKED"],BLOCKED:["OPEN","IN_PROGRESS"]};
export function verifyArchiveProposalTransition(input){
 try{
  if(!json(input)||!exact(input,["before","after","request"]))return deny("INVALID_ENVELOPE");
  const {before:b,after:a,request:q}=input;
  if(!valid(b)||!valid(a)||!exact(q,["id","baseline","previousStatus","status","eventId","evidence"])||!id(q.id)||!hex(q.baseline)||!id(q.eventId)||!Object.hasOwn(legal,q.previousStatus)||!legal[q.previousStatus].includes(q.status)||!Array.isArray(q.evidence)||!q.evidence.length||!q.evidence.every(x=>ref(x)&&x.commit===q.baseline)||new Set(q.evidence.map(x=>x.path)).size!==q.evidence.length)return deny("INVALID_TRANSITION");
  const row=b.work.find(x=>x.id===q.id);
  if(!row||row.domain!=="CHANGE"||row.completion!=="INCOMPLETE"||row.modification!=="UNMODIFIED_FOR_REQUEST"||row.detail!=="Administrative request proposal; no implementation or acceptance recorded.")return deny("ARCHIVE_TARGET_NOT_QUALIFIED");
  const history=row.lifecycleObservations??[];
  if(!Array.isArray(history)||history.some((x,i)=>!exact(x,["previousStatus","status","eventId","evidence"])||!Object.hasOwn(legal,x.previousStatus)||!legal[x.previousStatus].includes(x.status)||!id(x.eventId)||!Array.isArray(x.evidence)||!x.evidence.length||!x.evidence.every(ref)||x.previousStatus!==(i?history[i-1].status:"OPEN"))||new Set(history.map(x=>x.eventId)).size!==history.length||history.some(x=>x.eventId===q.eventId)||(history.at(-1)?.status??"OPEN")!==q.previousStatus)return deny("ARCHIVE_HISTORY_INVALID");
  if(!same(b.protectedMetadata,a.protectedMetadata)||!same(b.indexes,a.indexes)||!same(b.views,a.views))return deny("PROTECTED_ARCHIVE_CHANGED");
  const next={...row,lifecycleObservations:[...history,{previousStatus:q.previousStatus,status:q.status,eventId:q.eventId,evidence:q.evidence}]};
  if(!same(a.work,b.work.map(x=>x.id===q.id?next:x)))return deny("ARCHIVE_DELTA_MISMATCH");
  return {decision:"ALLOW_ARCHIVE_TRANSITION",changeId:q.id,eventId:q.eventId,executionAuthorized:false,publicationAllowed:false,finalAcceptance:false};
 }catch{return deny("ARCHIVE_VALIDATION_FAILED");}
}
