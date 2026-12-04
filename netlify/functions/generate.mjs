import {createHash} from 'node:crypto';
import {getStore} from '@netlify/blobs';
import {json,verifyTurnstile,clientIp} from './_shared.mjs';
import {validate,aiAdvice,buildToolkit} from './_builder.mjs';

const MAX_IP_DAILY = Math.max(1,Math.min(30,Number(process.env.DAILY_PER_IP_LIMIT)||3));
const MAX_GLOBAL_DAILY = Math.max(1,Math.min(10000,Number(process.env.DAILY_GLOBAL_LIMIT)||200));
// Best-effort daily limits; blob read/modify/write is not an atomic counter.
// These limits mitigate casual abuse, but are not a per-paying-member entitlement system.
export default async request => {
  if(request.method!=='POST')return json({error:'Method not allowed'},405);
  try {
    const raw=await request.text();
    if(Buffer.byteLength(raw)>32000)return json({error:'Request too large.'},413);
    let body;try{body=JSON.parse(raw)}catch{return json({error:'Invalid request.'},400)}
    if(!body||typeof body!=='object')return json({error:'Invalid request.'},400);
    if(!await verifyTurnstile(body.turnstileToken,request)) return json({error:'Please complete the security check and try again.'},403);
    let input;try{input=validate(body)}catch(e){return json({error:e.message},400)}
    const store=getStore('hiring-generation-limits');
    const today=new Date().toISOString().slice(0,10);
    const ipHash=createHash('sha256').update(clientIp(request)).digest('hex');
    const ipKey=`ip-${today}-${ipHash}`;
    const globalKey=`global-${today}`;
    const [ipCurrent,globalCurrent]=await Promise.all([store.get(ipKey,{type:'json'}),store.get(globalKey,{type:'json'})]);
    if((ipCurrent?.count||0)>=MAX_IP_DAILY || (globalCurrent?.count||0)>=MAX_GLOBAL_DAILY) return json({error:'Daily generation limit reached. Please try again tomorrow or contact support.'},429);

    await Promise.all([
      store.setJSON(ipKey,{count:(ipCurrent?.count||0)+1}),
      store.setJSON(globalKey,{count:(globalCurrent?.count||0)+1})
    ]);
    const advice=await aiAdvice(input);
    const file=buildToolkit(input,advice);
    const safeName=input.company.replace(/[^a-z0-9-_ ]/gi,'').trim().replace(/\s+/g,'-').slice(0,45)||'business';
    return new Response(new Uint8Array(file),{status:200,headers:{
      'Content-Type':'application/zip',
      'Content-Disposition':`attachment; filename="Cash-Out-Hiring-${safeName}.zip"`,
      'Cache-Control':'no-store',
      'X-Content-Type-Options':'nosniff'
    }});
  } catch (e) {
    console.error('Hiring generation failed');
    return json({error:e.message?.startsWith('Enter ') ? e.message : 'Unable to generate the hiring toolkit. Please try again or contact support.'},502);
  }
};
