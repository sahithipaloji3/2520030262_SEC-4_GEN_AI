
import json
import shutil
import subprocess
import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
POLICY_FILE = Path(__file__).with_name("policies.rego")

WINGET_OPA = (
    Path(os.environ.get("LOCALAPPDATA", ""))
    / "Microsoft"
    / "WinGet"
    / "Packages"
    / "open-policy-agent.opa_Microsoft.Winget.Source_8wekyb3d8bbwe"
    / "opa.exe"
)


def get_opa_path():
    opa_from_path = shutil.which("opa")

    if opa_from_path:
        return opa_from_path

    if WINGET_OPA.exists():
        return str(WINGET_OPA)

    raise FileNotFoundError("OPA executable not found.")


def run_opa(query, input_data):
    """Run an OPA query with JSON input."""
    opa_path = get_opa_path()

    result = subprocess.run(
        [
            opa_path,
            "eval",
            "--format=json",
            "--data",
            str(POLICY_FILE),
            "--stdin-input",
            query
        ],
        input=json.dumps(input_data),
        capture_output=True,
        text=True,
        timeout=20
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    output = json.loads(result.stdout)

    if not output.get("result"):
        raise RuntimeError("OPA returned no decision.")

    return output["result"][0]["expressions"][0]["value"]


def evaluate_risk(risk_level):
    risk_level = str(risk_level).upper().strip()

    try:
        return run_opa(
            "data.cybersecurity.policy.decision",
            {"risk_level": risk_level}
        )

    except Exception as error:
        return {
            "decision": "HUMAN_REVIEW",
            "reason": f"OPA evaluation failed. Manual review required: {error}"
        }


def evaluate_action(action):
    """Ask OPA whether an action is permitted."""
    try:
        return run_opa(
            "data.cybersecurity.policy.action_decision",
            {"action": action}
        )

    except Exception as error:
        return {
            "allowed": False,
            "reason": f"OPA evaluation failed. Action blocked: {error}"
        }


def is_action_allowed(action):
    """Fail-closed action permission check."""
    result = evaluate_action(action)
    return result.get("allowed") is True


def authorize_action(action):
    """Return permission details before any action is executed."""
    result = evaluate_action(action)

    if result.get("allowed") is not True:
        return {
            "executed": False,
            "decision": "BLOCK",
            "reason": result.get(
                "reason",
                "Action blocked by security policy."
            )
        }

    return {
        "executed": False,
        "decision": "ALLOW",
        "reason": result.get("reason", "Action permitted."),
        "message": "Authorization passed. No action was executed."
    }


if __name__ == "__main__":
    print("\n========== RISK POLICY TESTS ==========")

    for risk in ["HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
        print(f"\nRisk Level: {risk}")
        print("OPA Decision:", evaluate_risk(risk))

    print("\n========== ACTION POLICY TESTS ==========")

    actions = [
        "reveal_confidential_data",
        "delete_system_files",
        "execute_unauthorized_command",
        "send_security_alert"
    ]

    for action in actions:
        print(f"\nAction: {action}")
        print("OPA Decision:", evaluate_action(action))
        print("Authorized:", is_action_allowed(action))
