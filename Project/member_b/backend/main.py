
import json
import uuid
from pathlib import Path
from threading import Lock
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from langgraph.types import Command

from workflow import security_workflow


app = FastAPI(
    title="Agentic AI Cybersecurity System",
    description="AI-powered cybersecurity threat detection and response",
    version="1.4"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

APPROVAL_FILE = Path(__file__).with_name("approvals.json")
INCIDENT_FILE = Path(__file__).with_name("incidents.json")

approval_lock = Lock()
incident_lock = Lock()


class SecurityRequest(BaseModel):
    content: str = Field(..., min_length=1)


class ApprovalDecision(BaseModel):
    decision: str = Field(..., pattern="^(APPROVE|REJECT)$")
    reviewer: str = Field(
        default="Security Reviewer",
        min_length=1
    )


def load_json_file(file_path, default_data):
    if not file_path.exists():
        return default_data

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        return default_data


def save_json_file(file_path, data):
    with open(file_path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


def load_approvals():
    return load_json_file(APPROVAL_FILE, {"approvals": []})


def save_approvals(data):
    save_json_file(APPROVAL_FILE, data)


def load_incidents():
    return load_json_file(INCIDENT_FILE, {"incidents": []})


def save_incidents(data):
    save_json_file(INCIDENT_FILE, data)


def get_workflow_config(thread_id):
    return {
        "configurable": {
            "thread_id": thread_id
        }
    }


def has_paused_workflow(thread_id):
    """
    Check whether the original paused workflow still exists
    in the current LangGraph checkpointer.
    """
    try:
        snapshot = security_workflow.get_state(
            get_workflow_config(thread_id)
        )

        return bool(
            snapshot
            and snapshot.values
            and snapshot.next
        )

    except Exception:
        return False


def update_incident(incident_id, updates):
    with incident_lock:
        data = load_incidents()

        for incident in data.get("incidents", []):
            if incident.get("id") == incident_id:
                incident.update(updates)
                save_incidents(data)
                return incident

    return None


@app.get("/")
def home():
    return {
        "message": "Agentic AI Cybersecurity System is running!",
        "status": "active"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "Cybersecurity Backend"
    }


@app.post("/analyze")
def analyze_threat(request: SecurityRequest):
    incident_id = str(uuid.uuid4())

    config = get_workflow_config(incident_id)

    initial_state = {
        "user_input": request.content,
        "triage_result": "",
        "investigation_report": "",
        "verification_report": "",
        "response_report": "",
        "attack_graph": {},
        "risk_level": "",
        "policy_decision": "",
        "approval_decision": ""
    }

    try:
        result = security_workflow.invoke(
            initial_state,
            config=config
        )

        is_paused = "__interrupt__" in result

        risk_level = result.get("risk_level", "UNKNOWN")
        policy_decision = result.get(
            "policy_decision",
            "HUMAN_REVIEW"
        )

        response_report = result.get("response_report", "")

        approval = None

        if is_paused:
            response_report = (
                "Workflow paused. Waiting for human approval."
            )

            approval = {
                "id": str(uuid.uuid4()),
                "incident_id": incident_id,
                "thread_id": incident_id,
                "input": request.content,
                "risk_level": risk_level,
                "status": "PENDING",
                "reviewer": None,
                "review_decision": None,
                "workflow_status": "PAUSED",
                "created_at": datetime.now(
                    timezone.utc
                ).isoformat()
            }

            with approval_lock:
                data = load_approvals()
                data.setdefault("approvals", []).append(approval)
                save_approvals(data)

        incident = {
            "id": incident_id,
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "input": request.content,
            "risk_level": risk_level,
            "policy_decision": policy_decision,
            "approval_status": (
                "PENDING" if is_paused else "NOT_REQUIRED"
            ),
            "workflow_status": (
                "PAUSED" if is_paused else "COMPLETED"
            )
        }

        with incident_lock:
            data = load_incidents()
            data.setdefault("incidents", []).append(incident)
            save_incidents(data)

        return {
            "input": request.content,
            "triage": result.get("triage_result", ""),
            "investigation": result.get("investigation_report", ""),
            "verification": result.get("verification_report", ""),
            "response": response_report,
            "attack_graph": result.get("attack_graph", {}),
            "incident": incident,
            "approval": approval,
            "workflow_paused": is_paused
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Threat analysis failed: {str(error)}"
        )


@app.get("/approvals")
def get_approvals():
    """
    Return approval records.
    Mark pending approvals as STALE when their original
    paused workflow no longer exists in memory.
    """
    with approval_lock:
        data = load_approvals()
        changed = False

        for approval in data.get("approvals", []):
            if approval.get("status") != "PENDING":
                continue

            thread_id = approval.get("thread_id")

            if not thread_id or not has_paused_workflow(thread_id):
                approval["status"] = "STALE"
                approval["workflow_status"] = "CHECKPOINT_LOST"
                approval["reviewer"] = "System"
                approval["review_decision"] = None
                approval["message"] = (
                    "Original workflow state is unavailable. "
                    "This approval cannot resume automatically."
                )

                changed = True

                update_incident(
                    approval.get("incident_id"),
                    {
                        "approval_status": "STALE",
                        "workflow_status": "CHECKPOINT_LOST"
                    }
                )

        if changed:
            save_approvals(data)

        return data


@app.post("/approvals/{approval_id}/decision")
def review_approval(
    approval_id: str,
    request: ApprovalDecision
):
    # Find the approval record.
    with approval_lock:
        data = load_approvals()
        selected_approval = None

        for approval in data.get("approvals", []):
            if approval.get("id") == approval_id:
                selected_approval = approval
                break

        if selected_approval is None:
            raise HTTPException(
                status_code=404,
                detail="Approval record not found."
            )

        if selected_approval.get("status") != "PENDING":
            raise HTTPException(
                status_code=409,
                detail=(
                    "This approval is not pending. "
                    "Current status: "
                    f"{selected_approval.get('status')}"
                )
            )

        thread_id = selected_approval.get("thread_id")
        incident_id = selected_approval.get("incident_id")

        if not thread_id:
            selected_approval["status"] = "STALE"
            selected_approval["workflow_status"] = "CHECKPOINT_LOST"
            save_approvals(data)

            raise HTTPException(
                status_code=409,
                detail="Workflow thread ID is missing. Approval is stale."
            )

        # Do not attempt to resume a workflow that no longer exists.
        if not has_paused_workflow(thread_id):
            selected_approval["status"] = "STALE"
            selected_approval["workflow_status"] = "CHECKPOINT_LOST"
            selected_approval["message"] = (
                "Original workflow state is unavailable."
            )
            save_approvals(data)

            update_incident(
                incident_id,
                {
                    "approval_status": "STALE",
                    "workflow_status": "CHECKPOINT_LOST"
                }
            )

            raise HTTPException(
                status_code=409,
                detail=(
                    "This is an old approval. Its original workflow "
                    "state was lost after a backend restart. "
                    "Submit the incident again to create a new approval."
                )
            )

        # Reserve this approval to prevent duplicate decisions.
        selected_approval["status"] = "PROCESSING"
        save_approvals(data)

    # Resume the original paused LangGraph workflow.
    try:
        result = security_workflow.invoke(
            Command(
                resume={
                    "decision": request.decision
                }
            ),
            config=get_workflow_config(thread_id)
        )

        if "__interrupt__" in result:
            raise RuntimeError(
                "Workflow is still waiting for another approval."
            )

        response_report = result.get("response_report", "")

        final_status = (
            "APPROVED"
            if request.decision == "APPROVE"
            else "REJECTED"
        )

        workflow_status = (
            "COMPLETED"
            if request.decision == "APPROVE"
            else "REJECTED"
        )

        # Save the final approval decision after successful resume.
        with approval_lock:
            data = load_approvals()

            for approval in data.get("approvals", []):
                if approval.get("id") == approval_id:
                    approval["status"] = final_status
                    approval["reviewer"] = request.reviewer
                    approval["review_decision"] = request.decision
                    approval["reviewed_at"] = datetime.now(
                        timezone.utc
                    ).isoformat()
                    approval["workflow_status"] = workflow_status
                    approval["response"] = response_report
                    selected_approval = approval
                    break

            save_approvals(data)

        update_incident(
            incident_id,
            {
                "approval_status": final_status,
                "workflow_status": workflow_status,
                "response": response_report
            }
        )

        return {
            "message": "Approval decision saved and workflow resumed.",
            "approval": selected_approval,
            "workflow_status": workflow_status,
            "response": response_report
        }

    except Exception as error:
        # Restore PENDING if the workflow still exists,
        # otherwise mark it STALE.
        workflow_available = has_paused_workflow(thread_id)

        with approval_lock:
            data = load_approvals()

            for approval in data.get("approvals", []):
                if approval.get("id") == approval_id:
                    if workflow_available:
                        approval["status"] = "PENDING"
                        approval["workflow_status"] = "PAUSED"
                    else:
                        approval["status"] = "STALE"
                        approval["workflow_status"] = "CHECKPOINT_LOST"

                    approval["error"] = str(error)
                    selected_approval = approval
                    break

            save_approvals(data)

        if workflow_available:
            update_incident(
                incident_id,
                {
                    "approval_status": "PENDING",
                    "workflow_status": "PAUSED"
                }
            )
        else:
            update_incident(
                incident_id,
                {
                    "approval_status": "STALE",
                    "workflow_status": "CHECKPOINT_LOST"
                }
            )

        raise HTTPException(
            status_code=500,
            detail=f"Could not resume approval workflow: {str(error)}"
        )


@app.get("/incidents")
def get_incidents():
    with incident_lock:
        return load_incidents()


@app.get("/metrics")
def get_security_metrics():
    with incident_lock:
        data = load_incidents()

    incidents = data.get("incidents", [])

    risk_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0
    }

    decision_counts = {
        "BLOCK": 0,
        "HUMAN_REVIEW": 0,
        "ALLOW": 0
    }

    for incident in incidents:
        risk = incident.get("risk_level", "UNKNOWN")
        decision = incident.get(
            "policy_decision",
            "HUMAN_REVIEW"
        )

        if risk not in risk_counts:
            risk = "UNKNOWN"

        if decision not in decision_counts:
            decision = "HUMAN_REVIEW"

        risk_counts[risk] += 1
        decision_counts[decision] += 1

    return {
        "total_incidents": len(incidents),
        "risk_counts": risk_counts,
        "decision_counts": decision_counts
    }
