//! End-to-end pairing flow at the protocol level (Phase 9, tunnel milestone).
//!
//! Mirrors exactly the sequence the localhost Agent API performs:
//!   token issue (generation) → pair → propose plan → owner approve via the
//!   local gate → execute → audit log entries for every step.
//! Transport (HTTP, cloudflared) is the service's job; the safety rules the
//! transport must obey are proven here against the reference state machine.

use novaclean_engine::agent_proto::{AgentError, AgentEvent, AgentGate, SESSION_TTL_SECS};

const T0: u64 = 1_700_000_000;

#[test]
fn full_pairing_flow_pair_propose_approve_execute() {
    let mut gate = AgentGate::new();

    // 1. Pairing is refused while Agent Access is disabled (the default).
    assert_eq!(
        gate.pair(gate.token_generation, "sess-1".into(), T0),
        Err(AgentError::Disabled)
    );

    // 2. Owner enables Agent Access locally (UI/IPC side — never the agent).
    gate.apply(AgentEvent::OwnerEnable).unwrap();

    // 3. Pairing with a stale generation (token rotated since) is refused.
    assert_eq!(
        gate.pair(gate.token_generation + 99, "sess-x".into(), T0),
        Err(AgentError::PlanMismatch)
    );

    // 4. Pair: agent presents the current pairing token, gets a session.
    let session = gate
        .pair(gate.token_generation, "sess-1".into(), T0)
        .unwrap();
    assert!(gate.paired_session_valid(&session, T0 + 60));
    assert_eq!(gate.active_session_count(), 1);

    // 5. Agent proposes a remediation plan.
    gate.apply(AgentEvent::ProposePlan {
        plan_id: "plan-1".into(),
    })
    .unwrap();

    // 6. Execution before owner consent is refused.
    assert_eq!(
        gate.apply(AgentEvent::Execute {
            plan_id: "plan-1".into()
        }),
        Err(AgentError::ConsentRequired)
    );

    // 7. Consent for the WRONG plan is refused; for the right plan it opens
    //    the gate. (In the product this event can only originate from the
    //    local UI over the named pipe — the agent channel has no route.)
    assert_eq!(
        gate.apply(AgentEvent::OwnerGrantConsent {
            plan_id: "plan-2".into()
        }),
        Err(AgentError::PlanMismatch)
    );
    gate.apply(AgentEvent::OwnerGrantConsent {
        plan_id: "plan-1".into(),
    })
    .unwrap();

    // 8. Execute + finish: consent is consumed, the session survives.
    gate.apply(AgentEvent::Execute {
        plan_id: "plan-1".into(),
    })
    .unwrap();
    gate.apply(AgentEvent::ExecutionFinished {
        plan_id: "plan-1".into(),
    })
    .unwrap();
    assert!(gate.paired_session_valid(&session, T0 + 120));
    assert_eq!(
        gate.apply(AgentEvent::Execute {
            plan_id: "plan-1".into()
        }),
        Err(AgentError::ConsentRequired)
    );

    // 9. Sessions expire.
    assert!(!gate.paired_session_valid(&session, T0 + SESSION_TTL_SECS + 1));

    // 10. Every step — accepted and refused — is in the audit log.
    let audit = gate.audit();
    assert!(audit.len() >= 10, "audit too short: {}", audit.len());
    assert!(audit.iter().any(|a| !a.accepted));
    assert!(audit.iter().any(|a| a.event.contains("PairSessionIssued")));
}

#[test]
fn kill_switch_and_rotation_revoke_paired_sessions() {
    let mut gate = AgentGate::new();
    gate.apply(AgentEvent::OwnerEnable).unwrap();
    let s1 = gate
        .pair(gate.token_generation, "sess-a".into(), T0)
        .unwrap();
    assert!(gate.paired_session_valid(&s1, T0));

    // Rotation revokes.
    gate.apply(AgentEvent::RotateToken).unwrap();
    assert!(!gate.paired_session_valid(&s1, T0));
    assert_eq!(gate.active_session_count(), 0);

    // Re-pair under the new generation works; the kill switch revokes it.
    let s2 = gate
        .pair(gate.token_generation, "sess-b".into(), T0)
        .unwrap();
    assert!(gate.paired_session_valid(&s2, T0));
    gate.apply(AgentEvent::OwnerDisable).unwrap();
    assert!(!gate.paired_session_valid(&s2, T0));
    assert_eq!(gate.active_session_count(), 0);
}
