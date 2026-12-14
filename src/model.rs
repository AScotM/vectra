use serde::{Serialize, Deserialize};
use std::collections::BTreeMap;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum State { Pass, Warn, Fail, Unknown }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding { pub engine: String, pub id: String, pub state: State, pub evidence: String, pub advice: String }
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Report { pub schema: u32, pub timestamp: u64, pub boot_id: String, pub metrics: BTreeMap<String,u64>, pub findings: Vec<Finding> }
impl Report {
    pub fn check(&mut self, engine: &str, id: &str, state: State, evidence: impl Into<String>, advice: &str) {
        self.findings.push(Finding { engine: engine.into(), id: id.into(), state, evidence: evidence.into(), advice: advice.into() });
    }
    pub fn metric(&mut self, key: &str, value: u64) { self.metrics.insert(key.into(),value); }
    pub fn score(&self) -> Option<f64> {
        let mut total = 0; let mut points = 0.0;
        for f in &self.findings { match f.state { State::Unknown => continue, State::Pass => points += 1.0, State::Warn => points += 0.5, State::Fail => {} } total += 1; }
        if total == 0 { None } else { Some(points * 100.0 / total as f64) }
    }
}
