//! Agent Access protocol state machine (Phase 9 foundation).
//!
//! Models the Deep-Clean Agent API's safety core, independent of transport
//! (the .NET service hosts the localhost HTTP API; this state machine is the
//! reference logic its gate implements, and the rules are identical):
//!
//!   * Agent Access is DISABLED by default. The owner enables it locally.
//!   * The agent may *propose* a remediation plan. Execution is impossible
//!     until the owner grants consent for THAT plan id, locally in the UI
//!     (consent can never arrive through the agent channel itself).
//!   * Consent is single-use: execution consumes it.
//!   * A kill switch (owner, local) drops the machine to Disabled from any
//!     state and clears any outstanding consent.
//!   * Token rotation invalidates the current session immediately.
//!   * Every transition is appended to an audit log.
//!
//! See docs/AGENT_ACCESS.md for the full architecture.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentState {
    Disabled,
    EnabledIdle,
    PlanProposed { plan_id: String },
    ConsentGranted { plan_id: String },
    Executing { plan_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentEvent {
    OwnerEnable,
    OwnerDisable, // kill switch — same transition, from any state
    ProposePlan { plan_id: String },
    OwnerGrantConsent { plan_id: String },
    OwnerRevokeConsent,
    Execute { plan_id: String },
    ExecutionFinished { plan_id: String },
    RotateToken,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    Disabled,
    WrongState,
    PlanMismatch,
    ConsentRequired,
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub seq: u64,
    pub event: String,
    pub accepted: bool,
    pub state_after: String,
}

pub struct AgentGate {
    state: AgentState,
    audit: Vec<AuditEntry>,
    seq: u64,
    /// Increments on every token rotation; sessions carry the generation
    /// they authenticated with and are rejected when it moves.
    pub token_generation: u64,
}

impl Default for AgentGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentGate {
    pub fn new() -> Self {
        Self {
            state: AgentState::Disabled,
            audit: Vec::new(),
            seq: 0,
            token_generation: 1,
        }
    }
    pub fn state(&self) -> &AgentState {
        &self.state
    }
    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
    pub fn session_valid(&self, generation: u64) -> bool {
        generation == self.token_generation && self.state != AgentState::Disabled
    }

    fn log(&mut self, event: &str, accepted: bool) {
        self.seq += 1;
        self.audit.push(AuditEntry {
            seq: self.seq,
            event: event.to_string(),
            accepted,
            state_after: format!("{:?}", self.state),
        });
    }

    pub fn apply(&mut self, ev: AgentEvent) -> Result<(), AgentError> {
        let label = format!("{ev:?}");
        let result = self.transition(ev);
        self.log(&label, result.is_ok());
        result
    }

    fn transition(&mut self, ev: AgentEvent) -> Result<(), AgentError> {
        use AgentEvent::*;
        use AgentState::*;
        match (self.state.clone(), ev) {
            (_, OwnerDisable) => {
                self.state = Disabled;
                Ok(())
            }
            (Disabled, OwnerEnable) => {
                self.state = EnabledIdle;
                Ok(())
            }
            (Disabled, _) => Err(AgentError::Disabled),
            (EnabledIdle, ProposePlan { plan_id }) => {
                self.state = PlanProposed { plan_id };
                Ok(())
            }
            (PlanProposed { plan_id }, OwnerGrantConsent { plan_id: grant }) => {
                if grant == plan_id {
                    self.state = ConsentGranted { plan_id };
                    Ok(())
                } else {
                    Err(AgentError::PlanMismatch)
                }
            }
            (PlanProposed { .. }, ProposePlan { plan_id }) => {
                // A newer proposal replaces the old one (consent never existed for it).
                self.state = PlanProposed { plan_id };
                Ok(())
            }
            (ConsentGranted { .. }, OwnerRevokeConsent) => {
                self.state = EnabledIdle;
                Ok(())
            }
            (ConsentGranted { plan_id }, Execute { plan_id: exec }) => {
                if exec == plan_id {
                    self.state = Executing { plan_id };
                    Ok(())
                } else {
                    Err(AgentError::PlanMismatch)
                }
            }
            (PlanProposed { .. }, Execute { .. }) => Err(AgentError::ConsentRequired),
            (EnabledIdle, Execute { .. }) => Err(AgentError::ConsentRequired),
            (Executing { plan_id }, ExecutionFinished { plan_id: fin }) => {
                if fin == plan_id {
                    self.state = EnabledIdle; // consent consumed
                    Ok(())
                } else {
                    Err(AgentError::PlanMismatch)
                }
            }
            (_, RotateToken) => {
                self.token_generation += 1;
                // Rotation drops any in-flight proposal/consent.
                if matches!(self.state, PlanProposed { .. } | ConsentGranted { .. }) {
                    self.state = EnabledIdle;
                }
                Ok(())
            }
            _ => Err(AgentError::WrongState),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled() -> AgentGate {
        let mut g = AgentGate::new();
        g.apply(AgentEvent::OwnerEnable).unwrap();
        g
    }

    #[test]
    fn disabled_by_default_and_agent_cannot_self_enable() {
        let mut g = AgentGate::new();
        assert_eq!(g.state(), &AgentState::Disabled);
        assert_eq!(
            g.apply(AgentEvent::ProposePlan {
                plan_id: "p1".into()
            }),
            Err(AgentError::Disabled)
        );
    }

    #[test]
    fn execution_requires_owner_consent_for_that_plan() {
        let mut g = enabled();
        g.apply(AgentEvent::ProposePlan {
            plan_id: "p1".into(),
        })
        .unwrap();
        assert_eq!(
            g.apply(AgentEvent::Execute {
                plan_id: "p1".into()
            }),
            Err(AgentError::ConsentRequired)
        );
        assert_eq!(
            g.apply(AgentEvent::OwnerGrantConsent {
                plan_id: "other".into()
            }),
            Err(AgentError::PlanMismatch)
        );
        g.apply(AgentEvent::OwnerGrantConsent {
            plan_id: "p1".into(),
        })
        .unwrap();
        g.apply(AgentEvent::Execute {
            plan_id: "p1".into(),
        })
        .unwrap();
        g.apply(AgentEvent::ExecutionFinished {
            plan_id: "p1".into(),
        })
        .unwrap();
        // Consent was consumed: a second execute needs a new proposal+consent.
        assert_eq!(
            g.apply(AgentEvent::Execute {
                plan_id: "p1".into()
            }),
            Err(AgentError::ConsentRequired)
        );
    }

    #[test]
    fn kill_switch_clears_consent() {
        let mut g = enabled();
        g.apply(AgentEvent::ProposePlan {
            plan_id: "p1".into(),
        })
        .unwrap();
        g.apply(AgentEvent::OwnerGrantConsent {
            plan_id: "p1".into(),
        })
        .unwrap();
        g.apply(AgentEvent::OwnerDisable).unwrap();
        assert_eq!(g.state(), &AgentState::Disabled);
        g.apply(AgentEvent::OwnerEnable).unwrap();
        assert_eq!(
            g.apply(AgentEvent::Execute {
                plan_id: "p1".into()
            }),
            Err(AgentError::ConsentRequired)
        );
    }

    #[test]
    fn token_rotation_invalidates_sessions_and_proposals() {
        let mut g = enabled();
        let gen = g.token_generation;
        assert!(g.session_valid(gen));
        g.apply(AgentEvent::ProposePlan {
            plan_id: "p1".into(),
        })
        .unwrap();
        g.apply(AgentEvent::RotateToken).unwrap();
        assert!(!g.session_valid(gen));
        assert_eq!(g.state(), &AgentState::EnabledIdle);
    }

    #[test]
    fn every_transition_is_audited() {
        let mut g = enabled();
        let _ = g.apply(AgentEvent::Execute {
            plan_id: "x".into(),
        }); // rejected, still logged
        assert!(g.audit().len() >= 2);
        assert!(g.audit().iter().any(|a| !a.accepted));
        assert!(g.audit().iter().all(|a| a.seq > 0));
    }
}
