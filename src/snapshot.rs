use crate::model::Report;
use serde::{Serialize,Deserialize};
use sha2::{Digest,Sha256};
use std::{fs,io::Write,path::Path};
type Error = Box<dyn std::error::Error>;
#[derive(Serialize,Deserialize)]
struct Snapshot { version: u32, digest: String, report: Report }
fn fingerprint(report: &Report) -> Result<String,Error> { Ok(format!("{:x}",Sha256::digest(serde_json::to_vec(report)?))) }
pub fn save(path: &Path, report: &Report) -> Result<(),Error> {
    let snapshot=Snapshot{version:1,digest:fingerprint(report)?,report:report.clone()};
    let temp=path.with_extension(format!("tmp.{}",std::process::id()));
    let result=(|| -> Result<(),Error> {let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&temp)?; let written=(|| -> Result<(),Error>{serde_json::to_writer_pretty(&mut f,&snapshot)?;f.write_all(b"\n")?;f.sync_all()?;fs::rename(&temp,path)?;Ok(())})();if written.is_err(){let _=fs::remove_file(&temp);}written})(); result
}
pub fn load(path: &Path) -> Result<Report,Error> {let s:Snapshot=serde_json::from_str(&crate::collect::read(path)?)?;if s.version!=1||s.report.schema!=1||s.digest!=fingerprint(&s.report)? {return Err("invalid snapshot version or fingerprint".into());}Ok(s.report)}
pub fn diff(old:&Report,new:&Report) {println!("Boot context: {}",if !old.boot_id.is_empty()&&old.boot_id==new.boot_id {"same boot"}else{"different or unknown boot"});for (k,v) in &new.metrics {match old.metrics.get(k){Some(o) if o!=v=>println!("{k}: {o} -> {v}"),None=>println!("{k}: newly observed ({v})"),_=>{}}}for k in old.metrics.keys(){if !new.metrics.contains_key(k){println!("{k}: no longer observed");}}}
