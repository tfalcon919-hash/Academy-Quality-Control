import {verifyAppendTransaction} from './append-only-policy.mjs';
import test from 'node:test';
test('synthetic append-only transaction policy',async()=>{const run=async verify=>{
 const rq={id:"m1",eventId:"e2",role:"user",content:"synthetic",recordedAt:"2026-01-01T00:00:00Z"};
 const fixture=()=>({request:{...rq},before:{messages:[{sequence:1,id:"m0",content:"history"}],events:[{sequence:1,id:"e1",kind:"seed"}],cursor:{sequence:1,messageCount:1,eventId:"e1"},protectedMetadata:{scope:"fixture"}},after:{messages:[{sequence:1,id:"m0",content:"history"},{id:"m1",eventId:"e2",sequence:2,role:"user",content:"synthetic",recordedAt:rq.recordedAt}],events:[{sequence:1,id:"e1",kind:"seed"},{id:"e2",messageId:"m1",messageSequence:2,sequence:2,role:"user",recordedAt:rq.recordedAt}],cursor:{sequence:2,messageCount:2,eventId:"e2"},protectedMetadata:{scope:"fixture"}}});
 const cases=[
 ["valid append",()=>{},"ALLOW"],
 ["missing append",x=>x.after.messages.pop(),"DENY"],
 ["extra append",x=>x.after.messages.push({sequence:3}),"DENY"],
 ["rewritten message",x=>x.after.messages[0].content="changed","DENY"],
 ["rewritten event",x=>x.after.events[0].kind="changed","DENY"],
 ["substituted content",x=>x.after.messages[1].content="different","DENY"],
 ["wrong role",x=>x.after.events[1].role="assistant","DENY"],
 ["wrong linkage",x=>x.after.events[1].messageId="another","DENY"],
 ["wrong message sequence",x=>x.after.events[1].messageSequence=3,"DENY"],
 ["stale cursor",x=>x.after.cursor.sequence=1,"DENY"],
 ["unrelated metadata",x=>x.after.protectedMetadata.scope="changed","DENY"],
 ["duplicate identity",x=>x.request.id="m0","DENY"],
 ["duplicate event",x=>x.request.eventId="e1","DENY"],
 ["baseline event mismatch",x=>x.before.cursor.eventId="wrong","DENY"],
 ["baseline count mismatch",x=>x.before.cursor.messageCount=4,"DENY"],
 ["invalid timestamp",x=>x.request.recordedAt="yesterday","DENY"],
 ["missing snapshot",x=>delete x.before,"DENY"]
 ];
 return cases.map(([name,mut,want])=>{const x=fixture();mut(x);const result=verify(x);if(result.decision!==want)throw Error(name);return {name,result:result.decision,pass:true}});
}; const results=await run(verifyAppendTransaction); console.log(JSON.stringify(results));});
