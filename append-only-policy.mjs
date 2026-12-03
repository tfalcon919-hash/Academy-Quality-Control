// Generic policy: evaluate locally inside a trusted controller. No network or persistence.
export function verifyAppendTransaction({before,after,request}={}){
  const fail=reason=>({decision:"DENY",reason});
  const str=v=>typeof v==="string"&&v.trim().length>0;
  const canon=v=>JSON.stringify(v,(_,x)=>x&&typeof x==="object"&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x);
  const eq=(a,b)=>canon(a)===canon(b);
  const plain=v=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&Object.getPrototypeOf(v)===Object.prototype;
  try{
    if(![before,after,request].every(plain))return fail("invalid envelope");
    if(![before,after].every(x=>Array.isArray(x.messages)&&Array.isArray(x.events)&&plain(x.cursor)))return fail("invalid snapshots");
    if(!str(request.id)||!str(request.eventId)||!["user","assistant"].includes(request.role)||!str(request.content)||!str(request.recordedAt)||!/(Z|[+-]\d\d:\d\d)$/.test(request.recordedAt)||!Number.isFinite(Date.parse(request.recordedAt)))return fail("invalid request");
    const b=before,a=after;
    if(!Number.isSafeInteger(b.cursor.sequence)||b.cursor.sequence<0||!Number.isSafeInteger(b.cursor.messageCount)||b.cursor.messageCount!==b.messages.length)return fail("invalid baseline cursor");
    if(b.events.length!==b.cursor.sequence||b.events.some((x,i)=>!plain(x)||x.sequence!==i+1||!str(x.id))||new Set(b.events.map(x=>x.id)).size!==b.events.length)return fail("invalid baseline events");
    if((b.events.at(-1)?.id??null)!==b.cursor.eventId)return fail("baseline event mismatch");
    if(b.messages.some((x,i)=>!plain(x)||x.sequence!==i+1))return fail("invalid baseline messages");
    const ids=b.messages.map(x=>x.id).filter(str);
    if(new Set(ids).size!==ids.length||ids.includes(request.id)||b.events.some(e=>e.id===request.eventId))return fail("duplicate identity");
    if(a.messages.length!==b.messages.length+1||a.events.length!==b.events.length+1)return fail("exactly one append required");
    if(!eq(a.messages.slice(0,-1),b.messages)||!eq(a.events.slice(0,-1),b.events))return fail("history changed");
    const expectedMessage={id:request.id,eventId:request.eventId,sequence:b.messages.length+1,role:request.role,content:request.content,recordedAt:request.recordedAt};
    const expectedEvent={id:request.eventId,messageId:request.id,messageSequence:b.messages.length+1,sequence:b.cursor.sequence+1,role:request.role,recordedAt:request.recordedAt};
    const expectedCursor={...b.cursor,sequence:b.cursor.sequence+1,messageCount:b.messages.length+1,eventId:request.eventId};
    if(!eq(a.messages.at(-1),expectedMessage)||!eq(a.events.at(-1),expectedEvent)||!eq(a.cursor,expectedCursor))return fail("append or cursor mismatch");
    if(!eq(a.protectedMetadata,b.protectedMetadata))return fail("unrelated metadata changed");
    return {decision:"ALLOW",eventId:request.eventId};
  }catch{return fail("malformed input");}
}
