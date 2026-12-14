use crate::model::{Report, State};
use std::{fs, io::{self, Read}, path::Path, collections::{BTreeMap,BTreeSet}};
pub fn read(path: impl AsRef<Path>) -> io::Result<String> {
    let mut bytes = Vec::new(); fs::File::open(path)?.take(4_194_305).read_to_end(&mut bytes)?;
    if bytes.len() > 4_194_304 { return Err(io::Error::other("input exceeds limit")); }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
fn fields(s: &str) -> BTreeMap<&str,&str> { s.lines().filter_map(|l| l.split_once(':')).map(|(k,v)|(k.trim(),v.trim())).collect() }
fn number(s: &str) -> Option<u64> { s.split_whitespace().next()?.parse().ok() }
fn threshold(r: &mut Report, engine: &str, id: &str, value: Option<u64>, limit: u64, advice: &str) {
    if let Some(v)=value { r.metric(id,v); r.check(engine,id,if v>=limit {State::Warn} else {State::Pass},format!("value={v}; advisory threshold={limit}"),advice); }
    else { r.check(engine,id,State::Unknown,"unavailable or invalid",advice); }
}
pub fn processes(r: &mut Report, limit: usize) {
    let Ok(entries)=fs::read_dir("/proc") else {r.check("processes","proc.visibility",State::Unknown,"cannot enumerate /proc","Check procfs");return;};
    let mut pids: Vec<u32>=entries.filter_map(Result::ok).filter_map(|e|e.file_name().to_str()?.parse::<u32>().ok()).collect(); pids.sort_unstable();
    let total=pids.len(); let mut visible=0; let mut zombies=0; let mut deleted=0; let mut fd_count=0; let mut fd_visible=0; let mut fd_limited=0; let mut fd_high=0; let mut namespaces=BTreeSet::new(); let mut ns_visible=0; let mut seccomp=0;
    for pid in pids.into_iter().take(limit) {
        let base=format!("/proc/{pid}");
        if let Ok(status)=read(format!("{base}/status")) { let f=fields(&status); visible+=1; if f.get("State").is_some_and(|s|s.starts_with('Z')) {zombies+=1;} if f.get("Seccomp").is_some_and(|s|*s=="2") {seccomp+=1;} }
        if let Ok(exe)=fs::read_link(format!("{base}/exe")) {if exe.to_string_lossy().ends_with(" (deleted)") {deleted+=1;}}
        if let Ok(fds)=fs::read_dir(format!("{base}/fd")) {fd_visible+=1; let n=fds.take(65537).filter_map(Result::ok).count(); fd_count+=n; if n>65536 {fd_limited+=1;} if let Ok(limits)=read(format!("{base}/limits")) {if let Some(soft)=limits.lines().find_map(|l|l.strip_prefix("Max open files")).and_then(number) {if soft>0 && n as u64 >= soft.saturating_mul(9)/10 {fd_high+=1;}}}}
        if let Ok(ns)=fs::read_dir(format!("{base}/ns")) {let mut found=false; for entry in ns.filter_map(Result::ok) {if let Ok(target)=fs::read_link(entry.path()) {namespaces.insert(target);found=true;}} if found {ns_visible+=1;}}
    }
    for (k,v) in [("processes.discovered",total),("processes.visible",visible),("processes.zombies",zombies),("processes.deleted_executables",deleted),("descriptors.observed",fd_count),("descriptors.visible_processes",fd_visible),("descriptors.capped_processes",fd_limited),("namespaces.observed",namespaces.len()),("namespaces.visible_processes",ns_visible),("security.seccomp_filter_processes",seccomp)] {r.metric(k,v as u64);}
    for (engine,id,count,coverage,advice) in [("processes","processes.zombies",zombies,visible,"Inspect parent processes"),("processes","processes.deleted_executables",deleted,0,"Review service restart requirements"),("descriptors","descriptors.near_limit",fd_high,0,"Inspect per-process descriptor limits")] {r.check(engine,id,if count>0 {State::Warn} else if coverage==total && total>0 {State::Pass} else {State::Unknown},format!("observed {count}; process population {total}; scan cap {limit}"),advice);}
    r.check("namespaces","namespaces.visibility",if ns_visible>0 {State::Pass} else {State::Unknown},format!("{ns_visible} processes exposed namespace links"),"Namespace count is observational, not a security verdict");
}
pub fn memory(r: &mut Report) {
    let data=read("/proc/meminfo").unwrap_or_default(); let f=fields(&data);
    let total=f.get("MemTotal").and_then(|v|number(v)); let available=f.get("MemAvailable").and_then(|v|number(v));
    if let Some(v)=total {r.metric("memory.total_kib",v);} if let Some(v)=available {r.metric("memory.available_kib",v);}
    threshold(r,"memory","memory.used_percent",total.zip(available).filter(|(t,_)|*t>0).map(|(t,a)|t.saturating_sub(a).saturating_mul(100)/t),90,"Inspect workload and reclaim pressure");
    for resource in ["cpu","memory","io"] {let value=read(format!("/proc/pressure/{resource}")).ok().and_then(|s|s.lines().find(|l|l.starts_with("some ")).and_then(|l|l.split_whitespace().find_map(|p|p.strip_prefix("avg10="))).and_then(|v|v.parse::<f64>().ok())).filter(|v|v.is_finite()&&*v>=0.0).map(|v|(v*100.0) as u64); threshold(r,"memory",&format!("psi.{resource}.some_avg10_basis_points"),value,2000,"Inspect sustained resource contention");}
}
pub fn kernel(r: &mut Report) {
    threshold(r,"kernel","kernel.taint",read("/proc/sys/kernel/tainted").ok().and_then(|s|number(&s)),1,"Decode kernel taint flags before troubleshooting");
    if let Ok(s)=read("/proc/modules") {r.metric("kernel.modules",s.lines().count() as u64);}
    let aslr=read("/proc/sys/kernel/randomize_va_space").ok().and_then(|s|number(&s)); r.check("security","security.aslr",match aslr {Some(0)=>State::Warn,Some(1|2)=>State::Pass,_=>State::Unknown},format!("ASLR={aslr:?}"),"Review ASLR policy");
    let selinux=read("/sys/fs/selinux/enforce").ok().and_then(|s|number(&s)); r.check("security","security.selinux",match selinux {Some(1)=>State::Pass,Some(0)=>State::Warn,_=>State::Unknown},format!("SELinux enforce={selinux:?}"),"Verify intended security policy; missing interface does not prove disabled SELinux");
}
pub fn cgroups(r: &mut Report) {
    let base="/sys/fs/cgroup"; let current=read(format!("{base}/memory.current")).ok().and_then(|s|number(&s)); let max=read(format!("{base}/memory.max")).ok();
    let limit=max.as_deref().and_then(number); if let Some(v)=current {r.metric("cgroup.memory_current",v);} if let Some(v)=limit {r.metric("cgroup.memory_max",v);}
    threshold(r,"cgroups","cgroup.memory_percent",current.zip(limit).filter(|(_,m)|*m>0).map(|(c,m)|c.saturating_mul(100)/m),90,"Inspect visible cgroup memory limits");
    for (file,prefix) in [("memory.events","cgroup.memory_events"),("cpu.stat","cgroup.cpu_stat")] {if let Ok(s)=read(format!("{base}/{file}")) {for line in s.lines() {if let Some((k,v))=line.split_once(' ') {if let Some(n)=number(v) {r.metric(&format!("{prefix}.{k}"),n);}}}}}
    r.check("cgroups","cgroup.scope",if current.is_some(){State::Pass}else{State::Unknown},"Visible cgroup mount root only; counters are cumulative","Inspect individual workload cgroups for attribution");
}
pub fn network(r: &mut Report) {
    let mut states=BTreeMap::<String,u64>::new(); let mut tables=0;
    for table in ["tcp","tcp6"] {if let Ok(s)=read(format!("/proc/net/{table}")) {tables+=1;for line in s.lines().skip(1) {if let Some(state)=line.split_whitespace().nth(3) {*states.entry(state.into()).or_default()+=1;}}}}
    for (k,v) in states {r.metric(&format!("network.tcp_state.{k}"),v);}
    r.check("network","network.visibility",if tables==2{State::Pass}else{State::Unknown},format!("{tables}/2 TCP tables; current network namespace"),"Inspect other namespaces separately");
}
pub fn storage(r: &mut Report) {
    let mounts=read("/proc/self/mountinfo"); if let Ok(s)=mounts {r.metric("storage.mounts",s.lines().count() as u64);r.check("storage","storage.mount_visibility",State::Pass,"mountinfo readable in current namespace","Inspect capacity separately");} else {r.check("storage","storage.mount_visibility",State::Unknown,"mountinfo unavailable","Check procfs");}
}
