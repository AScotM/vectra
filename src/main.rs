mod model;
mod collect;
mod snapshot;
use model::{Report,State};
use std::{time::{Duration,SystemTime,UNIX_EPOCH},path::Path};
fn audit(limit:usize)->Report {
    let mut r=Report{schema:1,timestamp:SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),boot_id:collect::read("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().into(),..Default::default()};
    collect::processes(&mut r,limit);collect::memory(&mut r);collect::kernel(&mut r);collect::cgroups(&mut r);collect::network(&mut r);collect::storage(&mut r);
    let pressure=r.metrics.get("psi.memory.some_avg10_basis_points").copied();let usage=r.metrics.get("cgroup.memory_percent").copied();
    if let (Some(p),Some(u))=(pressure,usage){if p>=2000&&u>=90{r.check("correlation","correlation.memory",State::Warn,"Host-visible PSI and visible cgroup memory usage both elevated; attribution not established","Inspect workload-level pressure and limits");}}
    r
}
fn render(r:&Report,json:bool,engine:Option<&str>)->Result<(),Box<dyn std::error::Error>> {
    if json {println!("{}",serde_json::to_string_pretty(r)?);return Ok(());}
    println!("\nV E C T R A  /  LINUX RUNTIME INTEGRITY\n{}", "─".repeat(64));
    let evaluated=r.findings.iter().filter(|f|f.state!=State::Unknown).count();
    println!("Score: {} | Coverage: {}/{}",r.score().map(|s|format!("{s:.1}%")).unwrap_or("N/A".into()),evaluated,r.findings.len());
    for f in &r.findings {if engine.is_none_or(|e|e==f.engine){println!("{:7} {:35} {}",format!("{:?}",f.state).to_uppercase(),f.id,f.evidence);if matches!(f.state,State::Warn|State::Fail){println!("        Advice: {}",f.advice);}}}
    println!("{}","─".repeat(64));for (k,v) in &r.metrics {if engine.is_none_or(|e|k.starts_with(e)){println!("{k:45} {v:>12}");}} Ok(())
}
fn run()->Result<i32,Box<dyn std::error::Error>> {
    let mut args=std::env::args().skip(1);let command=args.next().unwrap_or("dashboard".into());
    if matches!(command.as_str(),"help"|"--help"|"-h"){println!("vectra [dashboard|audit|processes|namespaces|watch|snapshot FILE|diff FILE|self-test] [--format json] [--limit N] [--interval SEC] [--count N]");return Ok(0);}
    if command=="--version"{println!("vectra 1.0.0");return Ok(0);}
    let path=if matches!(command.as_str(),"snapshot"|"diff"){Some(args.next().ok_or("snapshot path required")?)}else{None};
    let(mut json,mut limit,mut interval,mut count)=(false,4096usize,5u64,0u64);
    while let Some(a)=args.next(){let v=args.next().ok_or("option requires value")?;match a.as_str(){"--format"=>{if v!="json"&&v!="text"{return Err("invalid format".into());}json=v=="json";},"--limit"=>limit=v.parse()?,"--interval"=>interval=v.parse()?,"--count"=>count=v.parse()?,_=>return Err(format!("unknown option {a}").into())}}
    if limit==0||limit>100000||interval==0{return Err("invalid limit or interval".into());}
    if command=="self-test"{let mut r=Report::default();r.check("test","a",State::Pass,""," ");r.check("test","b",State::Unknown,"","");if r.score()!=Some(100.0){return Err("score test failed".into());}println!("Scoring smoke test passed; run cargo test for regression tests");return Ok(0);}
    if !matches!(command.as_str(),"dashboard"|"audit"|"processes"|"namespaces"|"watch"|"snapshot"|"diff"){return Err("unknown command".into());}
    if json&&matches!(command.as_str(),"diff"|"snapshot"){return Err("JSON format is not supported for snapshot/diff commands".into());}
    let mut cycle=0;loop{let r=audit(limit);match command.as_str(){"snapshot"=>{snapshot::save(Path::new(path.as_ref().unwrap()),&r)?;println!("Snapshot saved");},"diff"=>snapshot::diff(&snapshot::load(Path::new(path.as_ref().unwrap()))?,&r),"processes"|"namespaces"=>render(&r,json,Some(&command))?,_=>render(&r,json,None)?};cycle+=1;if command!="watch"||(count>0&&cycle>=count){break;}std::thread::sleep(Duration::from_secs(interval));}Ok(0)
}
fn main(){match run(){Ok(code)=>std::process::exit(code),Err(e)=>{eprintln!("vectra: {e}");std::process::exit(2);}}}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn unknown_excluded(){let mut r=Report::default();assert_eq!(r.score(),None);r.check("x","x",State::Unknown,"","");assert_eq!(r.score(),None);r.check("x","y",State::Warn,"","");assert_eq!(r.score(),Some(50.0));}
    #[test] fn snapshot_roundtrip(){let p=std::env::temp_dir().join(format!("vectra-test-{}.json",std::process::id()));let r=Report{schema:1,..Default::default()};snapshot::save(&p,&r).unwrap();assert_eq!(snapshot::load(&p).unwrap().schema,1);std::fs::remove_file(p).unwrap();}
}
