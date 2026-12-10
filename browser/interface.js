const $=id=>document.getElementById(id);
let current=makeTriage(), generation=0, following=false;
const status=text=>{$("counts").textContent=text};
function render(state) {
  status(state.seen+" accepted · "+state.rejected+" rejected · "+state.late+" out of order · "+
         state.discarded+" groups evicted · "+state.total_findings+" reviews"+(state.pending?" · partial record waiting":""));
  $("findings").textContent=state.findings.length ? JSON.stringify(state.findings,null,2):"No findings.";
}
function reset() {
  const [t,w]=[Number($("threshold").value),Number($("minutes").value)];
  if(!Number.isInteger(t)||t<1||t>100||!Number.isInteger(w)||w<1||w>1440) {status("Enter valid rule limits first.");return false}
  stop(); current=makeTriage(w,t);render(current.feed("")); return true;
}
$("reset").onclick=reset;
$("append").onclick=()=>{if(following) {status("Stop following before mixing input sources.");return}
  if($("input").value.length>2000000) {status("Input exceeds the two-million-character session import limit.");return}
  render(current.feed($("input").value,true));$("input").value=""};
$("file").onchange=async e=>{
  if(following) {status("Stop following before mixing input sources.");e.target.value="";return}
  const f=e.target.files[0], run=generation;
  e.target.value="";
  try { if(f&&f.size<=2000000){const raw=await f.text();if(run===generation&&!following)render(current.feed(raw,true))}
    else if(f)status("Import limit is 2 MB per file."); }
  catch {status("Cannot read the selected file.")} };
function stop(){generation++;following=false;}
$("stop").onclick=()=>{stop();status("Local follow stopped.");};
$("select").onclick=async()=>{
  if(!window.showOpenFilePicker){status("This browser does not expose local follow; use import or paste.");return}
  if(!reset())return;
  const run=generation;
  try {
    const [binding]=await window.showOpenFilePicker({multiple:false});
    if(run!==generation)return;
    let f=await binding.getFile(),offset=f.size;
    if(run!==generation)return;
    following=true;
    let sample=new Uint8Array(await f.slice(Math.max(0,offset-128),offset).arrayBuffer());
    let continuation=sample.length>0&&sample[sample.length-1]!==10, decoder=new TextDecoder();
    status("Following new bytes from the selected local file.");
    while(run===generation) {
      await new Promise(done=>setTimeout(done,600)); if(run!==generation)break;
      f=await binding.getFile();
      const old=new Uint8Array(await f.slice(Math.max(0,offset-sample.length),offset).arrayBuffer());
      if(run!==generation)break;
      if(f.size<offset||old.length!==sample.length||old.some((b,i)=>b!==sample[i])){
        stop(); status("File was truncated or changed. Follow stopped to avoid double counting."); break;
      }
      if(f.size===offset)continue;
      const end=Math.min(f.size,offset+65536);
      let data=await f.slice(offset,end).arrayBuffer();
      const next=new Uint8Array(await f.slice(Math.max(0,end-128),end).arrayBuffer());
      if(run!==generation)break;
      offset=end; sample=next;
      let decoded=decoder.decode(data,{stream:true});
      if(continuation){const lf=decoded.indexOf("\n");if(lf<0)continue;decoded=decoded.slice(lf+1);continuation=false;}
      render(current.feed(decoded));
    }
  } catch { if (run===generation){stop();status("Local follow ended. If you cancelled file selection, no data was read.");} }
};
