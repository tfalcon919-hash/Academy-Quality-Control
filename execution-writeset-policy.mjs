// Verify a staged candidate's exact file delta against an independently loaded
// plan. Pure comparison, NOT an approval or an authorization to execute/write.
const plain=x=>x!==null&&typeof x==="object"&&Object.getPrototypeOf(x)===Object.prototype;
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join("\0")===k.slice().sort().join("\0")&&Object.getOwnPropertyNames(x).length===k.length&&!Object.getOwnPropertySymbols(x).length&&Object.keys(x).every(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return d&&"value"in d&&d.enumerable;});
const hex=x=>typeof x==="string"&&/^[a-f0-9]{40}$/.test(x);
const id=x=>typeof x==="string"&&/^[A-Za-z0-9_.:-]{1,180}$/.test(x);
const validPath=x=>typeof x==="string"&&x.length<=512&&x===x.normalize("NFC")&&x.split("/").every(s=>s&&s!=="."&&s!==".."&&s.toLowerCase()!==".git"&&!/[\\\u0000-\u001f]/.test(s));
const key=x=>x.normalize("NFC").toLowerCase();
const list=x=>Array.isArray(x)&&Object.getPrototypeOf(x)===Array.prototype&&x.length<=50000&&Object.getOwnPropertyNames(x).length===x.length+1&&!Object.getOwnPropertySymbols(x).length&&Array.from({length:x.length},(_,i)=>{const d=Object.getOwnPropertyDescriptor(x,String(i));return d&&d.enumerable&&"value"in d;}).every(Boolean);
const deny=reason=>({decision:"DENY",reason});
function mapTree(tree){
 if(!exact(tree,["revision","files"])||!hex(tree.revision)||!list(tree.files))return null;
 const rows=new Map(),names=new Set();
 for(const f of tree.files){
  if(!exact(f,["path","blob","mode"])||!validPath(f.path)||!hex(f.blob)||!["100644","100755","120000","160000"].includes(f.mode)||names.has(key(f.path)))return null;
  rows.set(f.path,f);names.add(key(f.path));
 }
 // File paths cannot be ancestors of other files.
 for(const p of rows.keys()){const parts=p.split("/");for(let i=1;i<parts.length;i++)if(names.has(key(parts.slice(0,i).join("/"))))return null;}
 return rows;
}
export function verifyExecutionWriteSet(input){
 try{
  if(!exact(input,["before","after","plan","request"]))return deny("INVALID_ENVELOPE");
  const {before,after,plan,request}=input,b=mapTree(before),a=mapTree(after);
  if(!b||!a)return deny("INVALID_TREE");
  if(!exact(request,["taskId","expectedHead","revision"])||!id(request.taskId)||!hex(request.expectedHead)||!hex(request.revision)||request.expectedHead!==before.revision||request.revision!==after.revision||request.expectedHead===request.revision)return deny("REQUEST_REVISION_MISMATCH");
  if(!exact(plan,["taskId","base","revision","changes"])||plan.taskId!==request.taskId||plan.base!==request.expectedHead||plan.revision!==request.revision||!list(plan.changes)||plan.changes.length<1||plan.changes.length>100)return deny("TRUSTED_PLAN_MISMATCH");
  const changes=new Map();
  for(const c of plan.changes){
   if(!exact(c,["path","beforeBlob","afterBlob"])||!validPath(c.path)||!(c.beforeBlob===null||hex(c.beforeBlob))||!hex(c.afterBlob)||c.afterBlob===c.beforeBlob||changes.has(key(c.path)))return deny("INVALID_PLANNED_CHANGE");
   changes.set(key(c.path),c);
  }
  let count=0;
  for(const [p,x] of b){
   const y=a.get(p);if(!y)return deny("DELETE_OR_RENAME_NOT_SUPPORTED");
   if(x.mode!==y.mode)return deny("MODE_CHANGE_NOT_SUPPORTED");
   if(x.blob!==y.blob){const c=changes.get(key(p));if(!c||c.path!==p||c.beforeBlob!==x.blob||c.afterBlob!==y.blob||y.mode!=="100644")return deny("UNPLANNED_FILE_CHANGE");count++;}
  }
  for(const [p,y] of a){if(!b.has(p)){const c=changes.get(key(p));if(!c||c.path!==p||c.beforeBlob!==null||c.afterBlob!==y.blob||y.mode!=="100644")return deny("UNPLANNED_NEW_FILE");count++;}}
  if(count!==plan.changes.length)return deny("INCOMPLETE_PLANNED_CHANGESET");
  return {decision:"WRITESET_MATCHED",taskId:request.taskId,revision:request.revision,changedFiles:count,executionAuthorized:false,writeAuthorized:false,publicationAllowed:false,finalAcceptance:false};
 }catch{return deny("WRITESET_VALIDATION_FAILED");}
}
