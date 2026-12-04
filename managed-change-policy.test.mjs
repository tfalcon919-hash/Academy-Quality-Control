import test from 'node:test';
import assert from 'node:assert/strict';
import {verifyManagedChangeTransaction as verify} from './managed-change-policy.mjs';
const clone=x=>JSON.parse(JSON.stringify(x));
function fixture(status="OPEN",prior=null){
 const q={id:"change-1",kind:"OTHER",target:{path:"work/target.txt"},status,eventId:"evt-2",recordedAt:"2026-12-03T20:00:00Z",evidenceRefs:["evidence/request.json"],reason:status==="BLOCKED"?"Missing evidence":""};
 const legacy={id:"legacy",recordForm:"IMPORTED_OBSERVATION",status:"OPEN",target:null,history:[]};
 const b={entries:[legacy],requested:[{id:"legacy",reference:"old"}],working:[],ready:[],published:[],events:[{id:"evt-1",sequence:1,kind:"historical"}],cursor:{sequence:1,eventId:"evt-1"},protectedMetadata:{progress:"unchanged",other:"unchanged"}};
 if(prior){const row={id:q.id,recordForm:"MANAGED_CHANGE",kind:q.kind,status:prior,target:q.target,history:[{status:"OPEN",eventId:"old-1",evidenceRefs:["evidence/request.json"]},...(prior==="OPEN"?[]:[{status:prior,eventId:"old-2",evidenceRefs:["evidence/request.json"],reason:"old"}])]};b.entries.push(row);(prior==="IN_PROGRESS"?b.working:b.requested).push({id:q.id,status:prior,target:q.target.path});}
 const a=clone(b),hist={status:q.status,eventId:q.eventId,evidenceRefs:q.evidenceRefs,...(q.reason?{reason:q.reason}:{})};
 if(prior){const row=a.entries.at(-1);row.status=status;row.history.push(hist);}else a.entries.push({id:q.id,recordForm:"MANAGED_CHANGE",kind:q.kind,status:"OPEN",target:q.target,history:[hist]});
 a.requested=a.requested.filter(x=>x.id!==q.id);a.working=a.working.filter(x=>x.id!==q.id);
 (q.status==="IN_PROGRESS"?a.working:a.requested).push({id:q.id,status:q.status,target:q.target.path});
 a.events.push({id:q.eventId,sequence:2,kind:"CHANGE",changeId:q.id,status:q.status,recordedAt:q.recordedAt,evidenceRefs:q.evidenceRefs,reason:q.reason});a.cursor={sequence:2,eventId:q.eventId};
 return {before:b,after:a,request:q};
}
for(const [name,status,prior] of [["open request","OPEN",null],["begin work","IN_PROGRESS","OPEN"],["block open","BLOCKED","OPEN"],["block running","BLOCKED","IN_PROGRESS"],["reopen blocked","OPEN","BLOCKED"],["resume blocked","IN_PROGRESS","BLOCKED"]])test(name,()=>{const r=verify(fixture(status,prior));assert.equal(r.decision,"ALLOW_PROPOSAL");assert.equal(r.executionAuthorized,false);assert.equal(r.publicationAllowed,false);assert.equal(r.finalAcceptance,false);});
const cases=[
 ["skip open",()=>fixture("IN_PROGRESS")],
 ["claim ready",()=>fixture("READY","IN_PROGRESS")],
 ["claim closed",()=>fixture("CLOSED","IN_PROGRESS")],
 ["claim publication",()=>{const x=fixture();x.after.published.push({id:x.request.id});return x;}],
 ["change learning",()=>{const x=fixture();x.after.protectedMetadata.progress="passed";return x;}],
 ["rewrite legacy",()=>{const x=fixture();x.after.entries[0].target={path:"work/a"};return x;}],
 ["rewrite old history",()=>{const x=fixture("IN_PROGRESS","OPEN");x.after.entries.at(-1).history[0].eventId="fake";return x;}],
 ["duplicate register ID",()=>{const x=fixture();x.after.entries.push(x.after.entries[0]);return x;}],
 ["duplicate queued ID",()=>{const x=fixture();x.after.working.push(x.after.requested.at(-1));return x;}],
 ["missing queue row",()=>{const x=fixture();x.after.requested.pop();return x;}],
 ["wrong queue stage",()=>{const x=fixture();x.after.working.push(x.after.requested.pop());return x;}],
 ["baseline managed requested status mismatch",()=>{const x=fixture("IN_PROGRESS","OPEN");x.before.requested.at(-1).status="BLOCKED";return x;}],
 ["baseline managed requested target mismatch",()=>{const x=fixture("IN_PROGRESS","OPEN");x.before.requested.at(-1).target="wrong/path";return x;}],
 ["baseline managed working status mismatch",()=>{const x=fixture("BLOCKED","IN_PROGRESS");x.before.working.at(-1).status="READY";return x;}],
 ["baseline managed working target mismatch",()=>{const x=fixture("BLOCKED","IN_PROGRESS");x.before.working.at(-1).target="wrong/path";return x;}],
 ["extra managed queue field",()=>{const x=fixture("IN_PROGRESS","OPEN");x.before.requested.at(-1).extra=true;return x;}],
 ["unrelated queue edit",()=>{const x=fixture();x.after.requested[0].reference="fake";return x;}],
 ["rewrite event",()=>{const x=fixture();x.after.events[0].kind="fake";return x;}],
 ["duplicate event",()=>{const x=fixture();x.request.eventId="evt-1";return x;}],
 ["wrong cursor",()=>{const x=fixture();x.after.cursor.sequence=1;return x;}],
 ["executor authorization field",()=>{const x=fixture();x.request.verified=true;return x;}],
 ["missing evidence",()=>{const x=fixture();x.request.evidenceRefs=[];return x;}],
 ["duplicate evidence",()=>{const x=fixture();x.request.evidenceRefs.push(x.request.evidenceRefs[0]);return x;}],
 ["invalid path",()=>{const x=fixture();x.request.target.path="../outside";return x;}],
 ["no reason for blocking",()=>{const x=fixture("BLOCKED","OPEN");x.request.reason="";return x;}],
 ["change target",()=>{const x=fixture("IN_PROGRESS","OPEN");x.request.target.path="different/file";return x;}],
 ["invalid time",()=>{const x=fixture();x.request.recordedAt="today";return x;}],
 ["invalid historical sequence",()=>{const x=fixture();x.before.events[0].sequence=4;return x;}],
 ["extra envelope field",()=>{const x=fixture();x.approved=true;return x;}],
 ["unknown operation status",()=>fixture("PUBLISHED","OPEN")],
 ["accessor",()=>{const x=fixture();Object.defineProperty(x.request,"hidden",{enumerable:true,get(){throw Error("getter invoked")}});return x;}],
 ["array hole",()=>{const x=fixture();x.before.protectedMetadata.a=Array(1);return x;}],
 ["missing metadata",()=>{const x=fixture();delete x.before.protectedMetadata;delete x.after.protectedMetadata;return x;}]
];
for(const [name,make] of cases)test(name,()=>assert.equal(verify(make()).decision,"DENY"));
