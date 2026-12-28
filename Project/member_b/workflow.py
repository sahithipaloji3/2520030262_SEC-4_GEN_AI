import re
from typing import TypedDict, Any

from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver
from langgraph.types import interrupt

from agents.triage_agent import TriageAgent
from agents.investigator_agent import InvestigatorAgent
from agents.verifier_agent import VerifierAgent
from agents.responder_agent import ResponderAgent
from security.policy import evaluate_risk


class SecurityState(TypedDict):
    user_input: str
    triage_result: str
    investigation_report: str
    verification_report: str
    response_report: str
    attack_graph: dict[str, Any]
    risk_level: str
    policy_decision: str
    approval_decision: str


triage = TriageAgent()
investigator = InvestigatorAgent()
verifier = VerifierAgent()
responder = ResponderAgent()


def triage_node(state: SecurityState):
    result = triage.analyze(state["user_input"])
    return {"triage_result": result}


def investigator_node(state: SecurityState):
    report = investigator.investigate(
        content=state["user_input"],
        triage_result=state["triage_result"]
    )

    return {
        "investigation_report": report,
        "attack_graph": investigator.last_attack_graph
    }


def verifier_node(state: SecurityState):
    report = verifier.verify(
        state["investigation_report"],
        original_input=state["user_input"]
    )

    return {"verification_report": report}


def approval_gate_node(state: SecurityState):
    report = state["verification_report"]

    match = re.search(
        r"(?:Final\s+)?Risk Level:\s*(HIGH|MEDIUM|LOW)",
        report,
        re.IGNORECASE
    )

    risk_level = match.group(1).upper() if match else "UNKNOWN"

    policy_result = evaluate_risk(risk_level)

    if isinstance(policy_result, dict):
        policy_decision = policy_result.get(
            "decision", "HUMAN_REVIEW"
        )
    else:
        policy_decision = str(policy_result)

    policy_decision = str(policy_decision).upper().strip()

    if policy_decision not in [
        "ALLOW",
        "BLOCK",
        "HUMAN_REVIEW"
    ]:
        policy_decision = "HUMAN_REVIEW"

    return {
        "risk_level": risk_level,
        "policy_decision": policy_decision
    }


def human_approval_node(state: SecurityState):
    decision = interrupt({
        "message": "Human approval is required.",
        "risk_level": state["risk_level"],
        "policy_decision": state["policy_decision"],
        "incident_input": state["user_input"]
    })

    if isinstance(decision, dict):
        decision = decision.get("decision", "REJECT")

    decision = str(decision).upper().strip()

    if decision not in ["APPROVE", "REJECT"]:
        decision = "REJECT"

    return {
        "approval_decision": decision
    }


def route_after_policy(state: SecurityState):
    decision = state["policy_decision"]

    if decision == "BLOCK":
        return "blocked"

    if decision == "ALLOW":
        return "responder"

    return "human_approval"


def route_after_approval(state: SecurityState):
    if state["approval_decision"] == "APPROVE":
        return "responder"

    return "rejected"


def responder_node(state: SecurityState):
    report = responder.respond(
        state["verification_report"],
        approval_decision=state.get("approval_decision")
    )

    return {"response_report": report}


def blocked_node(state: SecurityState):
    return {
        "response_report": (
            "SECURITY POLICY: BLOCKED.\n"
            "The detected threat has a HIGH risk level.\n"
            "The policy engine denied the response workflow.\n"
            "No responder action was executed."
        )
    }


def rejected_node(state: SecurityState):
    return {
        "response_report": (
            "Workflow stopped safely. "
            "Human reviewer rejected the proposed response. "
            "No responder action was continued."
        )
    }


builder = StateGraph(SecurityState)

builder.add_node("triage", triage_node)
builder.add_node("investigator", investigator_node)
builder.add_node("verifier", verifier_node)
builder.add_node("approval_gate", approval_gate_node)
builder.add_node("human_approval", human_approval_node)
builder.add_node("responder", responder_node)
builder.add_node("blocked", blocked_node)
builder.add_node("rejected", rejected_node)

builder.add_edge(START, "triage")
builder.add_edge("triage", "investigator")
builder.add_edge("investigator", "verifier")
builder.add_edge("verifier", "approval_gate")

builder.add_conditional_edges(
    "approval_gate",
    route_after_policy,
    {
        "human_approval": "human_approval",
        "responder": "responder",
        "blocked": "blocked"
    }
)

builder.add_conditional_edges(
    "human_approval",
    route_after_approval,
    {
        "responder": "responder",
        "rejected": "rejected"
    }
)

builder.add_edge("responder", END)
builder.add_edge("blocked", END)
builder.add_edge("rejected", END)

memory = MemorySaver()

security_workflow = builder.compile(checkpointer=memory)


if __name__ == "__main__":
    test_input = (
        "User: admin accessed server: WEB-SERVER-01 "
        "from IP address 192.168.1.10. "
        "A phishing email contains a malicious attachment."
    )

    initial_state = {
        "user_input": test_input,
        "triage_result": "",
        "investigation_report": "",
        "verification_report": "",
        "response_report": "",
        "attack_graph": {},
        "risk_level": "",
        "policy_decision": "",
        "approval_decision": ""
    }

    config = {
        "configurable": {
            "thread_id": "workflow-test-001"
        }
    }

    result = security_workflow.invoke(
        initial_state,
        config=config
    )

    print("\n========== SECURITY WORKFLOW ==========")
    print("Risk:", result.get("risk_level"))
    print("Policy:", result.get("policy_decision"))

    if "__interrupt__" in result:
        print("\nWorkflow paused. Human approval required.")
        print(result["__interrupt__"])
    else:
        print("\nWorkflow completed.")
        print(result.get("response_report"))