import test from 'node:test';
import assert from 'node:assert/strict';
import {verifyAppendTransaction as verify} from './append-only-policy.mjs';
function fixture(){
 const request={id:"m2",eventId:"e2",role:"user",content:"test",recordedAt:"2026-12-03T20:00:00Z"};
 const before={messages:[{id:null,sequence:1,content:"old"}],events:[{id:"e1",sequence:1}],cursor:{eventId:"e1",sequence:1,messageCount:1},protectedMetadata:{scope:"synthetic",nested:{preserved:true}}};
 const after=JSON.parse(JSON.stringify(before));
 after.messages.push({...request,sequence:2});after.events.push({id:"e2",messageId:"m2",messageSequence:2,sequence:2,role:"user",recordedAt:request.recordedAt});after.cursor={eventId:"e2",sequence:2,messageCount:2};
 return {before,after,request};
}
const cases=[
 ["valid legacy fixture",()=>{},"ALLOW"],
 ["metadata missing both",x=>{delete x.before.protectedMetadata;delete x.after.protectedMetadata},"DENY"],
 ["metadata null both",x=>{x.before.protectedMetadata=null;x.after.protectedMetadata=null},"DENY"],
 ["extra request approval",x=>x.request.approved=true,"DENY"],
 ["extra envelope approval",x=>x.approval=true,"DENY"],
 ["extra snapshot field",x=>x.after.approved=true,"DENY"],
 ["metadata rewritten",x=>x.after.protectedMetadata.nested.preserved=false,"DENY"],
 ["non-JSON undefined",x=>{x.before.protectedMetadata.flag=undefined;x.after.protectedMetadata.flag=undefined},"DENY"],
 ["non-finite number",x=>{x.before.protectedMetadata.n=NaN;x.after.protectedMetadata.n=NaN},"DENY"],
 ["negative zero",x=>{x.before.protectedMetadata.n=-0;x.after.protectedMetadata.n=0},"DENY"],
 ["array hole",x=>{x.before.protectedMetadata.list=Array(1);x.after.protectedMetadata.list=[null]},"DENY"],
 ["accessor rejected",x=>Object.defineProperty(x.request,"approved",{enumerable:true,get(){throw Error("getter executed")}}),"DENY"],
 ["symbol rejected",x=>x.before[Symbol("hidden")]=true,"DENY"],
 ["cycle rejected",x=>x.before.protectedMetadata.self=x.before,"DENY"],
 ["null input",()=>{},"DENY"],
 ["null-prototype rejected",x=>Object.setPrototypeOf(x.request,null),"DENY"]
];
for(const [name,mut,want] of cases)test(name,()=>{const x=fixture();mut(x);assert.equal(verify(name==="null input"?null:x).decision,want);});
