// The Dossier client (open-source build). Accuracy rules:
// - A failed/malformed check is "unknown"; it is never reported as
//   missing, clean, or not found, and it never deducts points.
// - Unknowns cap the score by weighted coverage: peripheral sources
//   (archive, certificate records) weigh little, so their timeout
//   caps a secure domain at 89, not a C. But near-zero confirmed
//   coverage is no grade at all, and half-confirmed caps at 74.
//   Deductions and cap reasons are listed under the grade.
// - If nothing could be confirmed, or a checked domain does not exist
//   (NXDOMAIN, domain-only input), there is no grade at all.
// - GitHub and Keybase are checked directly from the browser and are
//   deduped out of the Worker footprint results, so they are never
//   counted or probed twice.
// - Dynamic links are only rendered for https: URLs.
const $=s=>document.querySelector(s);
// Helper endpoint (footprint + headers chapters). Set in config.js.
// "" disables those chapters: they report unknown, never clear.
const HELPER=(typeof window!=="undefined"&&typeof window.DOSSIER_HELPER==="string")
  ?window.DOSSIER_HELPER.replace(/\/$/,""):"https://ascendsecurity.co";
const helperUrl=path=>HELPER?HELPER+path:null;
const esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const isObj=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
const safeHttps=u=>{try{const x=new URL(String(u));return x.protocol==="https:"?x.href:null}catch(e){return null}};
const extLink=(u,text)=>{const h=safeHttps(u);return h?`<a href="${esc(h)}" target="_blank" rel="noopener">${esc(text)}</a>`:esc(text)};
async function jget(u,ms){try{const r=await fetch(u,{signal:AbortSignal.timeout(ms||9000)});if(!r.ok)return null;return await r.json()}catch(e){return null}}
async function jgetS(u){try{const r=await fetch(u,{signal:AbortSignal.timeout(9000)});let d=null;try{d=await r.json()}catch(e){}return{status:r.status,data:d}}catch(e){return{status:0,data:null}}}
async function sha256hex(s){const b=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s));return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("")}
function chapter(num,title,inner){return `<div class="chapter"><button type="button"><span class="t">${esc(title)}</span><span class="n">${esc(num)} +</span></button><div class="body">${inner}</div></div>`}
function row(a,b){return `<div class="row"><span>${a}</span><span>${b}</span></div>`}
const TAG={good:'<span class="tag good">',warn:'<span class="tag warn">',bad:'<span class="tag bad">'};
const tag=(kind,text)=>TAG[kind]+esc(text)+"</span>";
const scanLines=["Locating public records","Checking breach archives","Tracing linked accounts","Reading domain infrastructure","Assembling your file"];

// ---------- input validation (never truncate or silently rewrite) ----------
function validDomain(d){
 if(typeof d!=="string"||d.length<4||d.length>253)return false;
 const labels=d.split(".");
 if(labels.length<2)return false;
 if(!/^(?:[a-z]{2,}|xn--[a-z0-9-]{2,})$/i.test(labels[labels.length-1]))return false;
 return labels.every(l=>l.length>=1&&l.length<=63&&/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(l));
}
function validateInput(raw){
 const q0=String(raw==null?"":raw).trim();
 const bad=error=>({ok:false,error});
 if(!q0)return bad("Type an email, username, or domain first — then run the check.");
 if(q0.length>254)return bad("That is too long to be an email, username, or domain (254 characters max). Nothing was checked — shorten it and try again.");
 if(/[\s<>"'\\]/.test(q0)||q0.includes("://")||/[/?#]/.test(q0))
  return bad("Enter just an email, username, or domain — not a web address or link. Nothing was checked.");
 if(q0.includes("@")){
  const parts=q0.split("@");
  if(parts.length!==2)return bad("That email address does not look valid. Nothing was checked.");
  const local=parts[0],domain=parts[1].toLowerCase().replace(/\.$/,"");
  if(!local||local.length>64||local.startsWith(".")||local.endsWith(".")||local.includes("..")||
     !/^[A-Za-z0-9.!#$%&'*+\-=^_`{|}~]+$/.test(local)||!validDomain(domain))
   return bad("That email address does not look valid. Nothing was checked.");
  return{ok:true,q:local+"@"+domain,isEmail:true,isDomain:false,username:local,domain};
 }
 const lower=q0.toLowerCase().replace(/\.$/,"");
 if(validDomain(lower)){
  const stripped=lower.replace(/^www\./,"");
  return{ok:true,q:stripped,isEmail:false,isDomain:true,username:null,domain:stripped,
         enteredDomain:stripped!==lower?lower:null};
 }
 // Domain-shaped but invalid (e.g. underscores / bad labels): say so
 // instead of checking a different identity than the one entered.
 if(/^[A-Za-z0-9._-]+\.[A-Za-z]{2,}$/.test(q0)&&q0.includes("_")===false&&q0.split(".").length>2)
  return bad("That domain does not look valid. Nothing was checked.");
 const username=q0.replace(/^@/,"");
 if(!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(username))
  return bad("Usernames here can use letters, numbers, dots, underscores, and hyphens (64 characters max). Nothing was checked.");
 return{ok:true,q:username,isEmail:false,isDomain:false,username,domain:null};
}

// ---------- header value validation ----------
function parseDirectives(v){
 const map={};
 for(const part of String(v).split(";")){
  const t=part.trim();if(!t)continue;
  const sp=t.indexOf(" ");
  const name=(sp<0?t:t.slice(0,sp)).toLowerCase();
  map[name]=sp<0?"":t.slice(sp+1).trim();
 }
 return map;
}
// Returns {state:"good"|"weak"|"missing"|"invalid", note}
function validateHeader(name,value,cspDirectives){
 if(value===null||value===undefined||String(value).trim()==="")return{state:"missing",note:""};
 const v=String(value).trim();
 switch(name){
  case "strict-transport-security":{
   const m=v.match(/(?:^|;)\s*max-age\s*=\s*"?(\d+)"?/i);
   if(!m)return{state:"invalid",note:"no max-age"};
   const age=Number(m[1]);
   if(age===0)return{state:"invalid",note:"max-age=0 turns it off"};
   if(age<15552000)return{state:"weak",note:"max-age="+age+" is short"};
   return{state:"good",note:"max-age="+age};
  }
  case "content-security-policy":{
   const d=cspDirectives||parseDirectives(v);
   if(!Object.keys(d).length)return{state:"invalid",note:"no directives"};
   const script=(d["script-src"]||d["default-src"]||"");
   if(/(?:^|\s)\*(?:\s|$)/.test(script))return{state:"weak",note:"allows scripts from anywhere (*)"};
   if(script.includes("'unsafe-inline'")||script.includes("'unsafe-eval'"))
    return{state:"weak",note:"allows unsafe inline/eval scripts"};
   return{state:"good",note:d["frame-ancestors"]!==undefined?"frame-ancestors "+(d["frame-ancestors"]||"(empty)"):""};
  }
  case "x-content-type-options":
   return v.toLowerCase()==="nosniff"?{state:"good",note:"nosniff"}:{state:"invalid",note:v.slice(0,60)};
  case "x-frame-options":{
   const up=v.toUpperCase();
   if(up==="DENY"||up==="SAMEORIGIN")return{state:"good",note:up};
   if(up.startsWith("ALLOW-FROM"))return{state:"weak",note:"ALLOW-FROM is obsolete"};
   return{state:"invalid",note:v.slice(0,60)};
  }
  case "referrer-policy":{
   const ok=["no-referrer","no-referrer-when-downgrade","origin","origin-when-cross-origin",
             "same-origin","strict-origin","strict-origin-when-cross-origin","unsafe-url"];
   const tokens=v.toLowerCase().split(",").map(t=>t.trim()).filter(Boolean);
   const valid=tokens.filter(t=>ok.includes(t));
   if(!valid.length)return{state:"invalid",note:v.slice(0,60)};
   const last=valid[valid.length-1];
   if(last==="unsafe-url"||last==="no-referrer-when-downgrade")
    return{state:"weak",note:last+" leaks full addresses"};
   return{state:"good",note:last};
  }
  case "permissions-policy":
   return /^[a-z][a-z0-9-]*\s*=/.test(v.toLowerCase())
     ?{state:"good",note:""}:{state:"invalid",note:v.slice(0,60)};
  default:return{state:"good",note:""};
 }
}

let runSeq=0;
async function run(rawQ){
 const parsed=validateInput(rawQ);
 const hint=$("#hint");
 if(!parsed.ok){
  if(hint){hint.textContent=parsed.error;hint.style.display="block"}
  const qi=$("#q");if(qi){qi.style.borderColor="var(--warn)";qi.focus()}
  return;
 }
 if(hint)hint.style.display="none";
 const token=++runSeq; // a newer run supersedes this one entirely
 const{isEmail,isDomain,username,domain,enteredDomain}=parsed;
 const q=parsed.q;
 const scan=$("#scan"),res=$("#results");res.style.display="none";res.innerHTML="";
 scan.style.display="block";scan.innerHTML=scanLines.map((l,i)=>`<div id="sl${i}"><span class="dot">◦</span> ${l}…</div>`).join("");
 let step=0;const tick=setInterval(()=>{if(token!==runSeq){clearInterval(tick);return}
  if(step<scanLines.length){const el=$("#sl"+step);if(el){el.classList.add("on");const d=el.querySelector(".dot");if(d)d.textContent="●"}step++}},650);
 let score=100;let incomplete=0;const findings=[];const chapters=[];const timeline=[];const links=[];
 // Deductions and cap reasons, shown under the grade ("why this score").
 const deductions=[];const capReasons=[];const capNotes=[];
 const deduct=(points,label)=>{if(points>0){score-=points;deductions.push({points,label})}};
 // Weighted coverage gates the grade (see cap below); cap reasons
 // name which checks could not confirm.
 let checksTotal=0,checksOk=0,nxDomain=false;
 const cover=(okFraction,total=1,label=null,weight=1)=>{checksTotal+=weight;
  checksOk+=weight*Math.max(0,Math.min(1,okFraction/total));
  if(okFraction<total){incomplete++;if(label&&!capReasons.includes(label))capReasons.push(label)}};
 const jobs=[];
 if(isEmail){
  jobs.push((async()=>{const r=await jgetS("https://api.xposedornot.com/v1/check-email/"+encodeURIComponent(q));const d=r.data;
   let inner="";
   const wellFormed=isObj(d)&&Array.isArray(d.breaches)&&
     d.breaches.every(x=>Array.isArray(x)&&x.every(b=>typeof b==="string"&&b.length>0));
   const breaches=wellFormed&&d.breaches.length?d.breaches[0]:[];
   if(r.status===200&&wellFormed&&breaches.length){cover(1,1,null,3);deduct(Math.min(45,breaches.length*7),breaches.length+" known breach"+(breaches.length>1?"es expose":" exposes")+" this email"+(breaches.length*7>45?" (deduction capped at 45)":""));
    findings.push(breaches.length+" known breach"+(breaches.length>1?"es":"")+" expose this email");
    inner=breaches.map(b=>row(esc(b),tag("bad","breached"))).join("")+`<p class="muted" style="margin-top:10px">Change reused passwords, turn on two-step verification everywhere this email signs in.</p>`}
   else if(r.status===404||(r.status===200&&wellFormed)){cover(1,1,null,3);
    inner=row("No known breaches found for this email",tag("good","none found"))}
   else {cover(0,1,"breach archive",3);inner=row("Breach archive could not be checked right now",tag("warn","unknown"))}
   chapters.push([1,"Breach archive",inner])})());
  jobs.push((async()=>{if(!window.crypto||!crypto.subtle){cover(0,1,"public avatar");
    chapters.push([2,"Identity","Public avatar check could not be confirmed right now (this page is not in a secure context)."]);return}
   const h=await sha256hex(q.trim().toLowerCase());const url=`https://www.gravatar.com/avatar/${h}?d=404&s=128`;
   let has=null;try{const gr=await fetch(url,{signal:AbortSignal.timeout(9000)});has=gr.ok?true:(gr.status===404?false:null)}catch(e){}
   cover(has===null?0:1,1,"public avatar");
   if(has){deduct(5,"A public avatar is tied to this email");findings.push("A public avatar is tied to this email");links.push("email → public avatar")}
   chapters.push([2,"Identity",has?`<img class="avatar" src="${url}" alt="Public avatar for this email">This photo is publicly tied to the email. Anyone who has the address can pull it up — and reverse-search it to your other accounts.`:has===false?"No public avatar found for this email. One less thread to pull.":"Public avatar check could not be confirmed right now."])})());
 }
 if(username){
  jobs.push((async()=>{
   // Invalid-for-GitHub handle is not applicable, not unknown.
   if(!/^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/.test(username)){
    chapters.push([3,"GitHub excavation",row("This handle can't be a GitHub username (letters, numbers, and single hyphens only, 39 characters max)",tag("warn","not applicable"))]);return}
   const r=await jgetS("https://api.github.com/users/"+encodeURIComponent(username));const g=r.data;
   let inner="";
   if(r.status===200&&isObj(g)&&typeof g.login==="string"&&g.login.toLowerCase()===username.toLowerCase()){
    cover(1,1,null,2);deduct(8,"GitHub profile under this handle");findings.push("GitHub profile exists under this handle");links.push("username → GitHub");
    if(typeof g.created_at==="string"&&/^\d{4}-\d{2}-\d{2}/.test(g.created_at))
     timeline.push([g.created_at.slice(0,10),"GitHub account created"]);
    const profile=safeHttps(g.html_url)||("https://github.com/"+encodeURIComponent(g.login));
    inner=row(extLink(profile,"@"+g.login),esc(typeof g.name==="string"?g.name:""))+
     (typeof g.location==="string"&&g.location?row("Location",esc(g.location)):"")+
     (typeof g.company==="string"&&g.company?row("Company",esc(g.company)):"")+
     (typeof g.blog==="string"&&g.blog?row("Website",esc(g.blog)):"")+
     (Number.isFinite(g.public_repos)?row("Public repos",esc(g.public_repos)):"")+
     (Number.isFinite(g.followers)?row("Followers",esc(g.followers)):"");
    if(g.name||g.location)findings.push("GitHub links this handle to a real name or place");
   }else if(r.status===404){cover(1,1,null,2);inner=row("No GitHub account under this exact handle",tag("good","not found"))}
   else {cover(0,1,"GitHub",2);inner=row("GitHub could not be checked right now",tag("warn","unknown"))}
   chapters.push([3,"GitHub excavation",inner])})());
  jobs.push((async()=>{
   if(!/^[A-Za-z0-9_]{2,}$/.test(username)){
    chapters.push([4,"Linked identities",row("This handle can't be a Keybase username (letters, numbers, and underscores only)",tag("warn","not applicable"))]);return}
   const r=await jgetS("https://keybase.io/_/api/1.0/user/lookup.json?usernames="+encodeURIComponent(username));
   const k=r.data;let inner="";
   const statusOk=isObj(k)&&(!isObj(k.status)||k.status.code===0||k.status.code===undefined);
   if(r.status===200&&statusOk&&Array.isArray(k.them)){
    const them=k.them[0];
    if(them===null||them===undefined){cover(1,1,null,2);inner=row("No Keybase identity proofs found",tag("good","not found"))}
    else if(isObj(them)&&isObj(them.proofs_summary)&&Array.isArray(them.proofs_summary.all)&&
            them.proofs_summary.all.every(p=>isObj(p)&&typeof p.proof_type==="string"&&typeof p.nametag==="string")){
     cover(1,1,null,2);
     if(them.proofs_summary.all.length){deduct(10,"Keybase publicly links accounts together");links.push("username → Keybase proofs");
      findings.push("Keybase publicly links "+them.proofs_summary.all.length+" of your accounts together");
      inner=them.proofs_summary.all.map(p=>row(esc(p.proof_type),esc(p.nametag))).join("")}
     else{deduct(3,"Keybase account under this handle");findings.push("Keybase account exists under this handle");inner=row("Keybase account exists, but no linked identity proofs are public",tag("warn","account found"));}
    }else{cover(0,1,"Keybase",2);inner=row("Keybase could not be checked right now",tag("warn","unknown"))}
   }else{cover(0,1,"Keybase",2);inner=row("Keybase could not be checked right now",tag("warn","unknown"))}
   chapters.push([4,"Linked identities",inner])})());
  jobs.push((async()=>{
   if(!/^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$/.test(username)){
    chapters.push([5,"Account footprint",row("This handle is not in a form the profile sites accept, so this check does not apply",tag("warn","not applicable"))]);return}
   const d=HELPER?await jget(helperUrl("/api/lookup?kind=username&u="+encodeURIComponent(username))):null;
   let inner="";
   if(isObj(d)&&Array.isArray(d.results)){
    const seen=new Set(),found=[],unknown=[],notApplicable=[];let malformed=0,applicable=0,confirmed=0;
    for(const r of d.results){
     if(!isObj(r)||typeof r.name!=="string"||!r.name){malformed++;applicable++;unknown.push("a malformed result");continue}
     const key=r.name.toLowerCase();
     if(seen.has(key))continue;seen.add(key);
     if(key==="github"||key==="keybase")continue; // checked directly above; never double-counted
     if(r.exists==="not_applicable"||r.not_applicable===true){notApplicable.push(r.name);continue}
     applicable++;
     if(r.exists===true){
      if(safeHttps(r.link)){found.push(r);confirmed++}
      else{malformed++;unknown.push(r.name)}
     }else if(r.exists===false)confirmed++;
     else if(r.exists===null)unknown.push(r.name);
     else{malformed++;unknown.push(r.name)}
    }
    if(applicable===0&&notApplicable.length&&!malformed){
     inner=row("No profile sites accept a handle in this form",tag("warn","not applicable"));
    }else if(applicable===0){
     // Empty/only-excluded helper output is unknown, never clear.
     cover(0,1,"profile sites",3);
     inner=row("Profile check returned no usable results",tag("warn","unknown"));
    }else{
     cover(confirmed/applicable,1,unknown.length+" of "+applicable+" profile sites",3);
     if(found.length){deduct(Math.min(20,found.length*3),"Handle found on "+found.length+" checked site"+(found.length>1?"s":"")+" (may be someone else)"+(found.length*3>20?" (deduction capped at 20)":""));links.push("username → "+found.length+" public profiles");
      findings.push("This handle exists on "+found.length+" of "+confirmed+" sites that answered (may be someone else)")}
     inner=(found.length?row('<span class="muted">Same handle does not mean same person — these may belong to someone else.</span>',""):"")+
      found.map(r=>row(extLink(r.link,r.name),tag("warn","profile found"))).join("")+
      (unknown.length?row('<span class="muted">Could not confirm: '+[...new Set(unknown)].map(esc).join(", ")+"</span>",""):"")+
      (notApplicable.length?row('<span class="muted">Not applicable for this handle: '+notApplicable.map(esc).join(", ")+"</span>",""):"")+
      (malformed?row('<span class="muted">'+malformed+" result"+(malformed>1?"s were":" was")+" malformed and counted as unknown.</span>",""):"")+
      (found.length?"":row(unknown.length?"No profiles found on the sites that answered":"No profiles found on checked sites",
        unknown.length?tag("warn","not confirmed everywhere"):tag("good","not found")));
    }
   }else{cover(0,1,"profile sites",3);inner=row(HELPER?"Profile check unavailable right now":"Profile check is off — no helper is configured in config.js",tag("warn","unknown"))}
   inner+=row('<span class="muted">GitHub and Keybase are checked separately above and are not counted again here. Detection rules adapted from <a href="https://github.com/sherlock-project/sherlock" target="_blank" rel="noopener">Sherlock</a> (MIT). The full Sherlock scanner checks 400+ sites, but it needs a computer and some technical knowledge to install.</span>',"");
   chapters.push([5,"Account footprint",inner])})());
 }
 if(domain){
  jobs.push((async()=>{
   // A failed/malformed lookup is "unknown", never "missing": only a
   // successful DNS answer with no record counts as missing.
   const TYPE={A:1,AAAA:28,MX:15,TXT:16};
   const doh=async(name,type)=>{
    for(const u of [`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
                    `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`]){
     try{const r=await fetch(u,{headers:{accept:"application/dns-json"},signal:AbortSignal.timeout(9000)});
      if(!r.ok)continue;const d=await r.json();
      if(!isObj(d)||typeof d.Status!=="number")continue;
      if(d.Status!==0&&d.Status!==3)continue;
      if(d.Answer!==undefined&&!Array.isArray(d.Answer))continue;
      const answers=(d.Answer||[])
        .filter(x=>isObj(x)&&x.type===TYPE[type]&&typeof x.data==="string")
        .map(x=>x.data);
      // Answer present but none of the requested type/shape = malformed.
      if(Array.isArray(d.Answer)&&d.Answer.length&&!answers.length&&d.Status===0)continue;
      return{status:d.Status,answers};}catch(e){}}
    return null;};
   const txtRecords=d=>(d?d.answers.map(t=>{
     const quoted=[...t.matchAll(/"([^"]*)"/g)].map(m=>m[1]);
     return (quoted.length?quoted.join(""):t).trim();
   }):[]);
   const[a,aaaa,mx,txt,dmarc]=await Promise.all(
     [doh(domain,"A"),doh(domain,"AAAA"),doh(domain,"MX"),doh(domain,"TXT"),doh("_dmarc."+domain,"TXT")]);
   const nameQueries=[a,aaaa,mx,txt];
   const anyAnswer=nameQueries.some(d=>d&&d.answers.length);
   const nx=nameQueries.some(d=>d&&d.status===3)&&!anyAnswer;
   if(nx){
    // Confirmed non-existent: no grade for a domain-only check, and
    // dependent checks (headers, certificates, archive, ports) are
    // suppressed instead of piling up misleading "unknown" chapters.
    nxDomain=true;incomplete++;capNotes.push("Capped: the domain does not appear to exist (confirmed, not unknown).");cover(1,1,null,3);
    findings.push("That domain does not appear to exist — check the spelling");
    chapters.push([6,"Domain infrastructure",
      row("This domain does not appear to exist (NXDOMAIN — no DNS records) — check the spelling",tag("warn","not found"))+
      row('<span class="muted">Website, certificate, archive, and port checks were skipped because there is no domain to check.</span>',"")]);
    return;
   }
   const queries=[a,aaaa,mx,txt,dmarc];
   cover(queries.filter(Boolean).length/queries.length,1,"DNS "+["A","AAAA","MX","TXT/SPF","DMARC"].filter((_,i)=>!queries[i]).join("/")+" lookup",3);
   const unk=tag("warn","unknown");
   // --- SPF: anchored record, multiple records, +all / ?all ---
   const spfRecords=txt?txtRecords(txt).filter(t=>/^v=spf1(?:\s|$)/i.test(t)):[];
   let spfRow,spfDeduction=0;const spfFindings=[];
   if(!txt)spfRow=unk;
   else if(!spfRecords.length){spfRow=tag("bad","missing");spfDeduction=6;
    spfFindings.push("No SPF record — email from this domain can likely be spoofed")}
   else if(spfRecords.length>1){spfRow=tag("bad","invalid: multiple records");spfDeduction=6;
    spfFindings.push("Multiple SPF records are invalid — mail authentication may fail")}
   else{
    const tokens=spfRecords[0].toLowerCase().split(/\s+/);
    const allMechs=tokens.filter(t=>["+all","-all","~all","?all","all"].includes(t));
    if(allMechs.length>1){spfRow=tag("bad","invalid: multiple all mechanisms");spfDeduction=6;
     spfFindings.push("SPF has multiple all mechanisms — mail authentication may fail")}
    else if(tokens.includes("+all")||tokens.includes("all")){spfRow=tag("bad","present but +all");spfDeduction=8;
     spfFindings.push("SPF ends in +all — anyone is allowed to send as this domain")}
    else if(tokens.includes("?all")){spfRow=tag("warn","present but ?all");spfDeduction=3;
     spfFindings.push("SPF ends in ?all (neutral) — spoofed mail is not clearly rejected")}
    else if(tokens.includes("~all")){spfRow=tag("warn","present, ~all softfail");spfDeduction=5;
     spfFindings.push("SPF ends in ~all (softfail) — -all is stronger once senders are confirmed")}
    else if(!allMechs.length&&!tokens.some(t=>t.startsWith("redirect="))){
     spfRow=tag("warn","present, no all mechanism");spfDeduction=3;
     spfFindings.push("SPF has no all mechanism — treated as neutral, spoofed mail is not clearly rejected")}
    else spfRow=tag("good","present");
   }
   // --- DMARC: anchored record, exact p tag, missing p deducts ---
   const dmRecords=dmarc?txtRecords(dmarc).filter(t=>/^v=DMARC1(?:\s*;|\s*$)/i.test(t)):[];
   let dmRow,dmDeduction=0;const dmFindings=[];
   if(!dmarc)dmRow=unk;
   else if(!dmRecords.length){dmRow=tag("bad","missing");dmDeduction=6;
    dmFindings.push("No DMARC record — email from this domain can likely be spoofed")}
   else if(dmRecords.length>1){dmRow=tag("bad","invalid: multiple records");dmDeduction=6;
    dmFindings.push("Multiple DMARC records are invalid — mail authentication may fail")}
   else{
    const tags={};
    for(const part of dmRecords[0].split(";")){
     const eq=part.indexOf("=");if(eq<0)continue;
     const k=part.slice(0,eq).trim().toLowerCase();
     if(k&&!(k in tags))tags[k]=part.slice(eq+1).trim().toLowerCase();
    }
    const shown=dmRecords[0].replace(/;?\s*ru[af]\s*=[^;]*/gi,"");
    if(!("p" in tags)){dmRow=esc(shown)+" "+tag("bad","invalid: no p tag");dmDeduction=6;
     dmFindings.push("DMARC record has no p policy tag — it is invalid and protects nothing")}
    else if(!["none","quarantine","reject"].includes(tags.p)){
     dmRow=esc(shown)+" "+tag("bad","invalid p value");dmDeduction=6;
     dmFindings.push("DMARC p policy value is not valid — mail authentication may fail")}
    else{
     const pct=tags.pct===undefined?100:(/^\d+$/.test(tags.pct)?Number(tags.pct):NaN);
     if(tags.p==="none"){dmDeduction=6;
      dmFindings.push("DMARC policy is p=none — spoofed mail is only reported, not blocked")}
     else if(tags.p==="quarantine"){dmDeduction=2;
      dmFindings.push("DMARC is quarantine, not reject — spoofed mail may still land in spam folders")}
     if(!Number.isInteger(pct)||pct>100){dmDeduction=Math.max(dmDeduction,6);
      dmFindings.push("DMARC pct value is not valid — mail authentication may fail")}
     else if(pct===0&&tags.p!=="none"){dmDeduction=6;
      dmFindings.push("DMARC pct=0 means the "+tags.p+" policy applies to no mail")}
     else if(pct<50&&tags.p==="reject"){dmDeduction=Math.max(dmDeduction,6);
      dmFindings.push("DMARC pct="+pct+" means reject applies to under half of mail")}
     else if(pct<100&&tags.p!=="none"){dmDeduction=Math.max(dmDeduction,3);
      dmFindings.push("DMARC pct="+pct+" leaves some mail outside the "+tags.p+" policy")}
     if(tags.sp==="none"&&tags.p!=="none"){dmDeduction=Math.max(dmDeduction,4);
      dmFindings.push("DMARC sp=none leaves subdomains unprotected")}
     else if(tags.sp==="quarantine"&&tags.p==="reject"){dmDeduction=Math.max(dmDeduction,2);
      dmFindings.push("DMARC sp=quarantine protects subdomains less than the main domain")}
     else if(tags.sp!==undefined&&!["none","quarantine","reject"].includes(tags.sp)){
      dmDeduction=Math.max(dmDeduction,6);
      dmFindings.push("DMARC sp value is not valid — subdomain policy may fail")}
     dmRow=esc(shown)+" "+(dmDeduction>=6?tag("bad","p="+tags.p+(pct<100?", pct="+tags.pct:"")):
       dmDeduction?tag("warn","p="+tags.p+(pct<100?", pct="+tags.pct:"")):tag("good","p=reject"));
    }
   }
   if(spfDeduction)deduct(spfDeduction,spfFindings.join("; ")||"SPF problem");
   if(dmDeduction)deduct(dmDeduction,dmFindings.join("; ")||"DMARC problem");
   findings.push(...spfFindings,...dmFindings);
   let inner=(enteredDomain?row('<span class="muted">Checked '+esc(domain)+" (entered "+esc(enteredDomain)+").</span>",""):"")+
    row("Mail servers (MX)",!mx?unk:mx.answers.length?
      (mx.answers.join(" ").trim()==="0 ."?"none — this domain does not receive email":esc(mx.answers.join(" · "))):"none found")+
    row("SPF record",spfRow)+
    row("DMARC record",dmRow);
   const ipv4=a?a.answers.find(x=>/^\d{1,3}(?:\.\d{1,3}){3}$/.test(x)&&x.split(".").every(o=>Number(o)<=255)):null;
   const ipv6=aaaa?aaaa.answers.find(x=>/^[0-9a-f:]+$/i.test(x)&&x.includes(":")):null;
   const depJobs=[];
   if(ipv4){
    depJobs.push((async()=>{const sh=await jget("https://internetdb.shodan.io/"+encodeURIComponent(ipv4));
     const portsOk=isObj(sh)&&(sh.ports===undefined||(Array.isArray(sh.ports)&&sh.ports.every(p=>Number.isFinite(p))));
     const vulnsOk=isObj(sh)&&(sh.vulns===undefined||(Array.isArray(sh.vulns)&&sh.vulns.every(v=>typeof v==="string")));
     if(!isObj(sh)||!portsOk||!vulnsOk){cover(0,1,"open ports / vulnerabilities",2);
      inner+=row("Server IP",esc(ipv4))+row("Open ports / vulnerabilities",tag("warn","unknown"))}
     else{cover(ipv6?0.5:1,1,"IPv6 port check",2);
      inner+=row("Server IP",esc(ipv4)+(ipv6?" · IPv6 "+esc(ipv6)+" (port check covers IPv4 only)":""))+
       row("Open ports (doors the server answers on — web ports 80/443 are normal)",
         Array.isArray(sh.ports)&&sh.ports.length?sh.ports.length+" listed":"none listed")+
       row("Known vulnerabilities",Array.isArray(sh.vulns)&&sh.vulns.length?
         tag("bad",sh.vulns.length+" listed"):tag("good","none listed"));
      if(Array.isArray(sh.vulns)&&sh.vulns.length){deduct(15,sh.vulns.length+" known vulnerabilities listed for the server");
       findings.push(sh.vulns.length+" known vulnerabilities listed for the server")}
      links.push("domain → "+ipv4)}})());
   }else if(ipv6){
    // IPv6-only: the port/vulnerability source cannot confirm it, so
    // this is incomplete coverage, never silently skipped.
    cover(0,1,"open ports / vulnerabilities",2);
    inner+=row("Server IP (IPv6)",esc(ipv6))+
     row("Open ports / vulnerabilities",tag("warn","unknown — IPv6 not covered"));
    links.push("domain → "+ipv6);
   }else if(a&&aaaa){
    inner+=row("Server address","none found in DNS");
   }else{
    // DNS failed, so the port check never ran: unknown, counted.
    cover(0,1,"open ports / vulnerabilities",2);
    inner+=row("Open ports / vulnerabilities",tag("warn","unknown"));
   }
   depJobs.push((async()=>{const c=await jget("https://crt.sh/?q=%25."+encodeURIComponent(domain)+"&output=json");
    let cInner="";
    if(Array.isArray(c)&&(c.length===0||c.some(x=>isObj(x)&&typeof x.name_value==="string"))){
     cover(1,1,null,0.5);
     const allSubs=[...new Set(c.filter(x=>isObj(x)&&typeof x.name_value==="string")
       .map(x=>x.name_value).join("\n").split("\n").map(s=>s.trim().toLowerCase())
       .filter(s=>s&&!s.startsWith("*")&&(s===domain||s.endsWith("."+domain))))];
     const subs=allSubs.slice(0,40);
     if(allSubs.length>3){deduct(6,allSubs.length+" subdomains visible in certificate records");findings.push(allSubs.length+" subdomains visible in certificate records")}
     cInner=row("Subdomains in certificate records",esc(allSubs.length)+(allSubs.length>subs.length?" (first "+subs.length+" shown)":""))+
      (subs.length?`<p class="muted" style="margin-top:8px">${subs.map(esc).join("<br>")}</p>`:"");
    }else{cover(0,1,"certificate records",0.5);cInner=row("Certificate records unavailable",tag("warn","unknown"))}
    chapters.push([7,"Hidden subdomains",cInner])})());
   depJobs.push((async()=>{let h=HELPER?await jget(helperUrl("/api/lookup?kind=headers&d="+encodeURIComponent(domain))):null;
    if(HELPER&&!h)h=await jget(helperUrl("/api/lookup?kind=headers&d="+encodeURIComponent(domain)));
    let hInner="";
    const WANT=["strict-transport-security","content-security-policy","x-content-type-options",
                "x-frame-options","referrer-policy","permissions-policy"];
    const shapeOk=isObj(h)&&Number.isInteger(h.status)&&isObj(h.headers)&&
      WANT.every(k=>k in h.headers&&(h.headers[k]===null||typeof h.headers[k]==="string"||typeof h.headers[k]==="boolean"));
    // An error page (403/429/5xx) is not the site's real headers:
    // report unknown, never "missing".
    if(shapeOk&&h.status>0&&h.status<400){
     const legacy=WANT.some(k=>typeof h.headers[k]==="boolean");
     const cspVal=typeof h.headers["content-security-policy"]==="string"?h.headers["content-security-policy"]:null;
     const cspDir=cspVal?parseDirectives(cspVal):{};
     const results=WANT.map(k=>{
      if(typeof h.headers[k]==="boolean")
       return{name:k,state:h.headers[k]?"good":"missing",note:h.headers[k]?"set (value not checked)":""};
      return{name:k,...validateHeader(k,h.headers[k],cspDir)};
     });
     // CSP frame-ancestors is framing protection even without
     // X-Frame-Options; a wildcard frame-ancestors is only weak.
     const xfo=results.find(r=>r.name==="x-frame-options");
     const fa=cspDir["frame-ancestors"];
     if(xfo&&(xfo.state==="missing"||xfo.state==="invalid")&&fa!==undefined){
      if(fa.trim()==="*"){xfo.state="weak";xfo.note="CSP frame-ancestors * allows any site to frame this one"}
      else if(fa.trim()!==""){xfo.state="good";xfo.note="set via CSP frame-ancestors "+fa.trim()}
     }
     cover(legacy?0.5:1,1,"security header values",2);
     const finalUrl=safeHttps(h.final_url);
     hInner=(h.redirected&&finalUrl?row('<span class="muted">Site redirects to '+esc(finalUrl)+" — headers below are from there.</span>",""):"")+
      results.map(r=>row(esc(r.name)+(r.note?' <span class="muted">('+esc(r.note)+")</span>":""),
        r.state==="good"?tag("good","set"):r.state==="weak"?tag("warn","weak"):
        r.state==="invalid"?tag("bad","invalid"):tag("warn","missing"))).join("")+
      (legacy?row('<span class="muted">Header values could not be validated with the current helper — presence only.</span>',""):"");
     const bad=results.filter(r=>r.state==="missing"||r.state==="invalid").length;
     const weak=results.filter(r=>r.state==="weak").length;
     const points=bad+weak*0.5;
     if(points>0){deduct(Math.min(8,Math.round(points*2)),[bad?bad+" security header"+(bad>1?"s":"")+" missing or invalid":null,weak?weak+" set weakly":null].filter(Boolean).join(", ")+(points*2>8?" (deduction capped at 8)":""));
      findings.push((bad?bad+" security header"+(bad>1?"s":"")+" missing or invalid on the website":
        weak+" security header"+(weak>1?"s are":" is")+" set weakly on the website"))}
    }else{cover(0,1,"security headers",2);hInner=row(HELPER?"Header check unavailable — the site did not answer normally":"Header check is off — no helper is configured in config.js",tag("warn","unknown"))}
    chapters.push([8,"Website armour",hInner])})());
   depJobs.push((async()=>{const w=await jget(`https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&output=json&limit=1&from=1996`,14000);
    let wInner="";
    const ts=Array.isArray(w)&&w.length>1&&Array.isArray(w[1])?w[1][1]:null;
    const tsOk=typeof ts==="string"&&/^\d{14}$/.test(ts)&&
      Number(ts.slice(4,6))>=1&&Number(ts.slice(4,6))<=12&&
      Number(ts.slice(6,8))>=1&&Number(ts.slice(6,8))<=31;
    if(tsOk){cover(1,1,null,0.5);
     timeline.push([ts.slice(0,4)+"-"+ts.slice(4,6)+"-"+ts.slice(6,8),"First archived snapshot"]);
     wInner=row("First archived snapshot",esc(ts.slice(0,4)))+
      row(extLink("https://web.archive.org/web/*/"+domain,"Browse the archive"),"old pages, staff, numbers")}
    else if(Array.isArray(w)&&w.length<=1){cover(1,1,null,0.5);
     wInner=row("No archived snapshots found",tag("good","none found"))}
    else{cover(0,1,"the archive",0.5);wInner=row("Archive could not be checked right now",tag("warn","unknown"))}
    chapters.push([9,"The archive",wInner])})());
   await Promise.allSettled(depJobs);
   chapters.push([6,"Domain infrastructure",inner]);
  })());
 }
 await Promise.allSettled(jobs);clearInterval(tick);
 if(token!==runSeq)return; // superseded: never render or store stale results
 // Headline = most serious finding, not whichever job finished first.
 const rank=f=>/breach/.test(f)?0:/vulnerabilities|does not appear to exist/.test(f)?1:
  /softfail|quarantine|no all mechanism|neutral/.test(f)?7:
  /spoofed|\+all|SPF|DMARC/.test(f)?2:/real name/.test(f)?3:/Keybase/.test(f)?4:
  /sites that answered/.test(f)?5:/avatar|GitHub profile/.test(f)?6:/subdomains/.test(f)?8:/security header/.test(f)?9:10;
 findings.sort((a,b)=>rank(a)-rank(b));
 const coverage=checksTotal?checksOk/checksTotal:0;
 const noGrade=(nxDomain&&isDomain)||checksTotal===0||checksOk===0||coverage<0.5;
 // Weighted cap: peripheral unknowns (archive, certificates) barely
 // move coverage, so a secure domain caps at 89, not a C. Half-
 // confirmed caps at 74; under half confirmed is no grade at all.
 const cap=!incomplete?100:coverage>=0.75?89:74;
 const preCapScore=score;
 if(incomplete)score=Math.min(score,cap);
 score=Math.max(5,Math.min(100,score));
 const grade=noGrade?"—":score>=90?"A":score>=75?"B":score>=60?"C":score>=45?"D":"F";
 const gcol=noGrade?"var(--muted)":score>=75?"var(--good)":score>=55?"var(--warn)":"var(--bad)";
 const dorks=[["Documents mentioning it",`https://www.google.com/search?q=${encodeURIComponent('"'+q+'" filetype:pdf OR filetype:doc OR filetype:xls')}`],
  ["Paste sites",`https://www.google.com/search?q=${encodeURIComponent('"'+q+'" site:pastebin.com OR site:gist.github.com')}`],
  ["Exact-match web search",`https://www.google.com/search?q=${encodeURIComponent('"'+q+'"')}`]];
 chapters.push([10,"Dig further yourself",dorks.map(([t,u])=>row(extLink(u,t),"opens search")).join("")+
  row(extLink("https://tineye.com/","Reverse-search a photo on TinEye (free)"),"upload it there")]);
 chapters.sort((a,b)=>a[0]-b[0]);
 const fileNo="ASC-"+Math.abs([...q].reduce((a,c)=>a*31+c.charCodeAt(0)|0,7)%9000+1000);
 scan.style.display="none";
 const headline=findings.length?findings[0]:
   noGrade?"No grade — the checks could not be confirmed.":
   incomplete?"No exposure findings — but some checks could not confirm.":
   "A quiet file. Well kept.";
 const scoreLine=noGrade
   ?(nxDomain&&isDomain
     ?"No score: this domain does not appear to exist, so there is nothing to grade."
     :"No score: too few of the checks could be confirmed, so a grade would be a guess.")
   :"Score "+score+"/100 from public records only.";
 const whyLines=noGrade?[]:[
  ...[...deductions].sort((a,b)=>b.points-a.points).map(d=>"-"+d.points+": "+d.label),
  ...(preCapScore<5?["Score floor is 5."]:[]),
  ...capNotes,
  ...(incomplete&&capReasons.length?[(preCapScore>cap?"Capped at "+cap+": ":"Unknowns cap this at "+cap+": ")+
    capReasons.join(", ")+" could not be confirmed — unknown is not clear."]:[]),
  ...(!deductions.length&&!incomplete?["No deductions from the checks that answered."]:[])];
 const whyHtml=whyLines.length?`<p class="why">Why this score:<br>${whyLines.map(esc).join("<br>")}</p>`:"";
 res.innerHTML=`<div class="verdict"><div class="grade" style="color:${gcol}">${grade}</div><div>
  <p class="k">File ${fileNo} · ${noGrade?"No exposure grade":"Exposure grade"}</p><h2>${esc(headline)}</h2>
  <p>${findings.length>1?esc(findings.slice(1,4).join(". "))+".":""} ${esc(scoreLine)} Open each chapter below — everything found is listed, nothing is exaggerated.</p>${whyHtml}</div></div>`+
  (links.length?chapter("The threads","How it connects",[...new Set(links)].map(l=>row(esc(l),"")).join("")):"")+
  chapters.map(([n,t,inner],i)=>chapter("Chapter "+(i+1),t,inner)).join("")+
  (timeline.length?chapter("Timeline","First traces",timeline.sort().map(([d,t])=>row(esc(d),esc(t))).join("")):"")+
  `<div class="result-actions"><button type="button" id="againBtn">Check another →</button><button type="button" id="printBtn">Print / save report</button></div>`+
  `<div class="cta"><h2>Want this file thinner?</h2><p>Ascend Security cleans up exposure for people and small businesses, remotely anywhere. The first talk-through is free, and we never ask for your passwords.</p><a class="btn" href="https://ascendsecurity.co/contact">Book a free consultation</a></div>`;
 res.style.display="block";
 res.querySelectorAll(".chapter>button").forEach(b=>b.addEventListener("click",()=>b.parentElement.classList.toggle("open")));
 const first=res.querySelector(".chapter");if(first)first.classList.add("open");
 try{let rec=JSON.parse(localStorage.getItem("ascend-recent")||"[]");
  if(!Array.isArray(rec))rec=[];
  rec=rec.filter(r=>isObj(r)&&typeof r.q==="string"&&r.q.length<=254&&typeof r.grade==="string");
  rec=[{q,grade},...rec.filter(r=>r.q!==q)].slice(0,5);
  localStorage.setItem("ascend-recent",JSON.stringify(rec));showRecent();}catch(e){}
 const ab=$("#againBtn");if(ab)ab.addEventListener("click",()=>{$("#q").value="";window.scrollTo({top:0,behavior:"smooth"});setTimeout(()=>$("#q").focus(),400);});
 const pb=$("#printBtn");if(pb)pb.addEventListener("click",()=>window.print());
 res.scrollIntoView({behavior:"smooth"});
}
$("#f").addEventListener("submit",e=>{e.preventDefault();run($("#q").value)});

// ---------- photo EXIF (local only, partial results labelled) ----------
const EXIF_MAX_BYTES=32*1024*1024;   // refuse larger files outright
const EXIF_READ_BYTES=4*1024*1024;   // EXIF lives near the start
let photoSeq=0;
$("#photo").addEventListener("change",async e=>{
 const file=e.target.files[0];if(!file)return;
 const token=++photoSeq;
 const out=$("#exif");
 const tineye=row(extLink("https://tineye.com/","See where this photo appears online — TinEye (free)"),"you upload it there");
 if(!file.size){out.innerHTML=row("That file is empty — nothing could be checked.",tag("warn","not checked"))+tineye;return}
 if(file.size>EXIF_MAX_BYTES){
  out.innerHTML=row("That photo is over 32 MB, so it was not read here. That doesn't mean it is clean.",tag("warn","not checked"))+tineye;return}
 let buf;
 try{buf=await file.slice(0,EXIF_READ_BYTES).arrayBuffer()}
 catch(err){if(token===photoSeq)out.innerHTML=row("This photo could not be read here — that doesn't mean it is clean.",tag("warn","not checked"))+tineye;return}
 if(token!==photoSeq)return;
 const truncated=file.size>buf.byteLength;
 const v=new DataView(buf);
 let html="",partial=false,isJpeg=false,otherMetadata=false,scanComplete=false;
 try{
  if(v.byteLength>=2&&v.getUint16(0)===0xFFD8){
   isJpeg=true;let off=2;
   while(off+4<=v.byteLength){
    const marker=v.getUint16(off);
    if((marker&0xFF00)!==0xFF00){partial=true;break}
    if(marker===0xFFDA||marker===0xFFD9){scanComplete=true;break} // start of image data / end
    if(marker>=0xFFD0&&marker<=0xFFD7||marker===0xFF01){off+=2;continue} // standalone, no length
    const len=v.getUint16(off+2);
    if(len<2||off+2+len>v.byteLength){partial=true;break}
    if(marker===0xFFE1&&len>=8&&v.getUint32(off+4)===0x45786966&&v.getUint16(off+8)===0){
     const parsed=parseExif(v,off+10,off+2+len);
     html=parsed.rows;partial=partial||parsed.partial;scanComplete=true;break;
    }
    if(marker===0xFFE1||marker===0xFFED||marker===0xFFFE)otherMetadata=true; // XMP / IPTC / comment
    off+=2+len;
   }
  }
 }catch(err){partial=true;
  html=row("This photo could not be fully read here — that doesn't mean it is clean.",tag("warn","not checked"))}
 if(!html){
  html=isJpeg
   ?row("No checked EXIF fields found in this photo — other metadata types were not checked",tag("warn","partial"))
   :row("This format can't be read here — EXIF check works on JPEG photos. That doesn't mean this file is clean.",tag("warn","not checked"));
 }else if(partial||otherMetadata||truncated||!scanComplete){
  html+=row('<span class="muted">Partial check: some metadata could not be read or was not checked, so this list may be incomplete.</span>',tag("warn","partial"));
 }
 out.innerHTML=html+tineye;
});
function parseExif(v,base,limit){
 let partial=false;
 const end=Math.min(limit||v.byteLength,v.byteLength);
 const need=(o,n)=>{if(o<0||n<0||o+n>end)throw new RangeError("exif bounds")};
 need(base,8);
 const le=v.getUint16(base)===0x4949;
 if(!le&&v.getUint16(base)!==0x4D4D)throw new Error("bad tiff order");
 const g16=o=>{need(o,2);return v.getUint16(o,le)};
 const g32=o=>{need(o,4);return v.getUint32(o,le)};
 if(g16(base+2)!==42)throw new Error("bad tiff magic");
 const types={1:1,2:1,3:2,4:4,5:8,7:1,9:4,10:8};
 function readIFD(off){
  const n=g16(off);
  if(n>256){partial=true;return{}}
  need(off+2,n*12);
  const tags={};
  for(let i=0;i<n;i++){
   const e=off+2+i*12,tagId=g16(e),type=g16(e+2),count=g32(e+4);
   if(!(type in types)||count>100000){partial=true;continue}
   const size=types[type]*count;
   const valOff=size<=4?e+8:base+g32(e+8);
   if(valOff<base||valOff+size>end){partial=true;continue}
   tags[tagId]={type,count,valOff};
  }
  return tags;
 }
 function ascii(t){
  if(!t||t.type!==2)return null;
  let s="";
  for(let i=0;i<Math.min(t.count,200);i++){
   const c=v.getUint8(t.valOff+i);if(!c)break;
   s+=c>=32&&c<=126?String.fromCharCode(c):" ";
  }
  s=s.trim();return s||null;
 }
 function rationals(t){
  if(!t||t.type!==5)return null;
  const out=[];
  for(let i=0;i<t.count;i++){
   const num=g32(t.valOff+i*8),den=g32(t.valOff+i*8+4);
   if(!den)return null;
   out.push(num/den);
  }
  return out;
 }
 const ifd0=readIFD(base+g32(base+4));
 let rows="";
 const make=ascii(ifd0[0x010F]),model=ascii(ifd0[0x0110]),soft=ascii(ifd0[0x0131]);
 let dt=ascii(ifd0[0x0132]);
 if(ifd0[0x8769]){try{const ex=readIFD(base+g32(ifd0[0x8769].valOff));dt=ascii(ex[0x9003])||dt}catch(e){partial=true}}
 if(make||model)rows+=row("Device",esc([make,model].filter(Boolean).join(" ")));
 if(soft)rows+=row("Software",esc(soft));
 if(dt){
  const m=dt.match(/^(\d{4}):(\d{2}):(\d{2}) (\d{2}):(\d{2}):(\d{2})$/);
  const valid=m&&Number(m[2])>=1&&Number(m[2])<=12&&Number(m[3])>=1&&Number(m[3])<=31&&
    Number(m[4])<=23&&Number(m[5])<=59&&Number(m[6])<=60;
  if(valid)rows+=row("Taken / modified",esc(dt));
  else partial=true;
 }
 if(ifd0[0x8825]){
  try{
   const gps=readIFD(base+g32(ifd0[0x8825].valOff));
   const lat=rationals(gps[2]),lon=rationals(gps[4]);
   const latRef=ascii(gps[1]),lonRef=ascii(gps[3]);
   const dmsOk=x=>Array.isArray(x)&&x.length===3&&x.every(n=>Number.isFinite(n)&&n>=0)&&x[1]<60&&x[2]<60;
   let shown=false;
   if(dmsOk(lat)&&dmsOk(lon)&&(latRef==="N"||latRef==="S")&&(lonRef==="E"||lonRef==="W")){
    let la=lat[0]+lat[1]/60+lat[2]/3600,lo=lon[0]+lon[1]/60+lon[2]/3600;
    if(latRef==="S")la=-la;
    if(lonRef==="W")lo=-lo;
    if(Math.abs(la)<=90&&Math.abs(lo)<=180&&!(la===0&&lo===0)){
     rows+=row('<span class="bad">GPS coordinates embedded</span>',
       extLink("https://www.openstreetmap.org/?mlat="+la+"&mlon="+lo+"#map=15/"+la+"/"+lo,
               la.toFixed(5)+", "+lo.toFixed(5)));
     shown=true;
    }
   }
   if(!shown){partial=true;
    rows+=row("GPS data is present but could not be validated — treat the location as exposed",tag("warn","partial"))}
  }catch(e){partial=true;
   rows+=row("GPS data is present but could not be read — treat the location as exposed",tag("warn","partial"))}
 }
 return{rows,partial};
}

const st=document.getElementById("srcToggle");if(st)st.addEventListener("click",e=>{e.preventDefault();const l=document.getElementById("srcList");l.hidden=!l.hidden;st.textContent=l.hidden?"Read more":"Hide";});

function showRecent(){try{
 const rec=JSON.parse(localStorage.getItem("ascend-recent")||"[]");
 const el=$("#recent");if(!el||!Array.isArray(rec))return;
 const clean=rec.filter(r=>isObj(r)&&typeof r.q==="string"&&r.q.length<=254&&typeof r.grade==="string").slice(0,5);
 if(!clean.length){el.innerHTML="";return}
 el.innerHTML="Recent checks (saved only in this browser): "+
  clean.map(r=>`<button type="button" data-q="${esc(r.q)}">${esc(r.q)} · ${esc(r.grade)}</button>`).join("")+
  '<button type="button" id="clearRecent">Clear</button>';
 el.querySelectorAll("button[data-q]").forEach(b=>b.addEventListener("click",()=>{$("#q").value=b.dataset.q;run(b.dataset.q);}));
 const cb=$("#clearRecent");
 if(cb)cb.addEventListener("click",()=>{try{localStorage.removeItem("ascend-recent")}catch(e){}el.innerHTML="";});
}catch(e){}}
showRecent();
