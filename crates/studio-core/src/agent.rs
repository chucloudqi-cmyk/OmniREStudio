use serde::{Deserialize, Serialize};
use crate::util::now_iso;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentState { Intake, Plan, Act, Validate, Done, Failed, Recover }

impl AgentState {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentState::Intake => "intake",
            AgentState::Plan => "plan",
            AgentState::Act => "act",
            AgentState::Validate => "validate",
            AgentState::Done => "done",
            AgentState::Failed => "failed",
            AgentState::Recover => "recover",
        }
    }
    pub fn is_terminal(&self) -> bool { matches!(self, AgentState::Done) }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentBudget {
    pub max_steps: u32,
    pub max_tool_calls: u32,
    pub steps_used: u32,
    pub tool_calls_used: u32,
}

impl AgentBudget {
    pub fn new(max_steps: u32, max_tool_calls: u32) -> Self { Self { max_steps, max_tool_calls, steps_used: 0, tool_calls_used: 0 } }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalEntry {
    pub seq: u64,
    pub from: String,
    pub to: String,
    pub detail: String,
    pub at: String,
}

#[derive(Clone, Debug)]
pub struct AgentRuntime {
    pub state: AgentState,
    pub budget: AgentBudget,
    pub journal: Vec<JournalEntry>,
    pub last_error: Option<String>,
}

impl AgentRuntime {
    pub fn new(max_steps: u32, max_tool_calls: u32) -> Self {
        Self { state: AgentState::Intake, budget: AgentBudget::new(max_steps, max_tool_calls), journal: Vec::new(), last_error: None }
    }

    fn allowed(from: &AgentState, to: &AgentState) -> bool {
        matches!(
            (from, to),
            (AgentState::Intake, AgentState::Plan)
                | (AgentState::Plan, AgentState::Act)
                | (AgentState::Plan, AgentState::Done)
                | (AgentState::Act, AgentState::Validate)
                | (AgentState::Validate, AgentState::Done)
                | (AgentState::Intake, AgentState::Failed)
                | (AgentState::Plan, AgentState::Failed)
                | (AgentState::Act, AgentState::Failed)
                | (AgentState::Validate, AgentState::Failed)
                | (AgentState::Failed, AgentState::Recover)
                | (AgentState::Recover, AgentState::Plan)
        )
    }

    pub fn transition(&mut self, to: AgentState, detail: &str) -> Result<(), String> {
        if !Self::allowed(&self.state, &to) {
            return Err(format!("illegal transition {} -> {}", self.state.as_str(), to.as_str()));
        }
        if self.state.is_terminal() {
            return Err("agent already done (terminal state)".into());
        }
        if self.budget.steps_used >= self.budget.max_steps {
            return Err("step budget exhausted".into());
        }
        let from = self.state.as_str().to_string();
        self.budget.steps_used += 1;
        self.state = to;
        self.journal.push(JournalEntry {
            seq: self.journal.len() as u64 + 1,
            from,
            to: self.state.as_str().into(),
            detail: detail.into(),
            at: now_iso(),
        });
        Ok(())
    }

    pub fn fail(&mut self, reason: &str) -> Result<(), String> {
        self.last_error = Some(reason.into());
        self.transition(AgentState::Failed, reason)
    }

    pub fn recover(&mut self, note: &str) -> Result<(), String> {
        self.transition(AgentState::Recover, note)
    }

    pub fn consume_tool_call(&mut self) -> Result<(), String> {
        if self.budget.tool_calls_used >= self.budget.max_tool_calls {
            return Err("tool call budget exhausted".into());
        }
        self.budget.tool_calls_used += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_happy_path_records_journal() {
        let mut rt = AgentRuntime::new(10, 4);
        rt.transition(AgentState::Plan, "plan created").unwrap();
        rt.transition(AgentState::Act, "run static tool").unwrap();
        rt.transition(AgentState::Validate, "check evidence").unwrap();
        rt.transition(AgentState::Done, "report written").unwrap();
        assert_eq!(rt.state, AgentState::Done);
        assert_eq!(rt.journal.len(), 4);
        assert_eq!(rt.budget.steps_used, 4);
        assert!(rt.transition(AgentState::Act, "after done").is_err());
    }

    #[test]
    fn illegal_transition_and_budget_are_rejected() {
        let mut rt = AgentRuntime::new(2, 1);
        assert!(rt.transition(AgentState::Done, "skip plan").is_err());
        rt.transition(AgentState::Plan, "p").unwrap();
        rt.transition(AgentState::Act, "a").unwrap();
        assert!(rt.transition(AgentState::Validate, "budget exceeded").is_err());
        assert!(rt.consume_tool_call().is_ok());
        assert!(rt.consume_tool_call().is_err());
    }

    #[test]
    fn failure_can_recover() {
        let mut rt = AgentRuntime::new(10, 2);
        rt.transition(AgentState::Plan, "p").unwrap();
        rt.fail("tool schema invalid").unwrap();
        assert_eq!(rt.state, AgentState::Failed);
        rt.recover("retry with fallback").unwrap();
        rt.transition(AgentState::Plan, "replan").unwrap();
        assert_eq!(rt.state, AgentState::Plan);
    }
}
