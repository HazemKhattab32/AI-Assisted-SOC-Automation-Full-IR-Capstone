const fs=require('fs');
const w=JSON.parse(fs.readFileSync(__dirname+'/../workflows/SOAR_Main_Router_v2.json','utf8'));
const code=w.nodes.find(x=>x.name==='Normalize and Classify').parameters.jsCode;
const names=["[SOC] Brute Force - Windows Failed Logon","[SOC] Phishing - Office Spawning Shell","[SOC] Malware - Execution from Temp or AppData","[SOC] Exfiltration - Large Outbound Transfer"];
for(const n of names){
 const p={rule_name:n,severity:"high",host:"WIN10-01",user:"bob",source_ip:"203.0.113.9",destination_ip:"198.51.100.4",process_name:"powershell.exe",timestamp:"2026-01-01T00:00:00Z",alert_id:"abc-123"};
 const r=new Function('$input',code)({first:()=>({json:p}),all:()=>[{json:p}]})[0].json;
 console.log(n.slice(6,30),'->',r.scenario,'| host',JSON.stringify(r.alert.host),'user',JSON.stringify(r.alert.user),'src',JSON.stringify(r.alert.source),'id',r.alert.alert_id);
}
