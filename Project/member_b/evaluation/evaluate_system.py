
import time
import json
import requests
from pathlib import Path
from datetime import datetime, timezone

API_URL = "http://127.0.0.1:8000/analyze"

# Expected labels are our test assumptions.
TEST_CASES = [
    {
        "name": "Benign activity",
        "input": "User: john logged into workstation: OFFICE-PC-01 successfully.",
        "expected": "LOW"
    },
    {
        "name": "Phishing activity",
        "input": "A phishing email contains a malicious attachment sent to an employee.",
        "expected": "MEDIUM"
    },
    {
        "name": "Confirmed ransomware",
        "input": "Confirmed ransomware execution detected on server. Files are being encrypted.",
        "expected": "HIGH"
    },
    {
        "name": "Normal login",
        "input": "User: alice accessed server: WEB-01 from IP address 192.168.1.20.",
        "expected": "LOW"
    }
]


def run_evaluation():
    results = []

    for test in TEST_CASES:
        print(f"\nTesting: {test['name']}")

        start_time = time.perf_counter()

        try:
            response = requests.post(
                API_URL,
                json={"content": test["input"]},
                timeout=180
            )

            elapsed = time.perf_counter() - start_time
            response.raise_for_status()

            data = response.json()
            incident = data.get("incident", {})
            actual = incident.get("risk_level", "UNKNOWN")

            result = {
                "test_name": test["name"],
                "expected_risk": test["expected"],
                "actual_risk": actual,
                "correct": actual == test["expected"],
                "detection_time_seconds": round(elapsed, 3),
                "workflow_paused": data.get("workflow_paused", False)
            }

            results.append(result)

            print("Expected:", test["expected"])
            print("Actual:", actual)
            print("Time:", round(elapsed, 3), "seconds")
            print("Correct:", result["correct"])

        except requests.RequestException as error:
            print("API error:", error)

            results.append({
                "test_name": test["name"],
                "error": str(error)
            })

    valid_results = [
        item for item in results if "correct" in item
    ]

    total = len(valid_results)
    correct = sum(item["correct"] for item in valid_results)

    # False positives: benign tests incorrectly classified as threats.
    benign_results = [
        item for item in valid_results
        if item["expected_risk"] == "LOW"
    ]

    false_positives = sum(
        item["actual_risk"] != "LOW"
        for item in benign_results
    )

    false_positive_rate = (
        false_positives / len(benign_results) * 100
        if benign_results else 0
    )

    average_time = (
        sum(item["detection_time_seconds"] for item in valid_results)
        / total if total else 0
    )

    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "total_tests": total,
        "correct_predictions": correct,
        "accuracy_percent": round(
            correct / total * 100, 2
        ) if total else 0,
        "false_positive_count": false_positives,
        "benign_test_count": len(benign_results),
        "false_positive_rate_percent": round(
            false_positive_rate, 2
        ),
        "average_end_to_end_time_seconds": round(
            average_time, 3
        ),
        "results": results
    }

    output_file = Path(__file__).with_name(
        "evaluation_report.json"
    )

    output_file.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print("\n========== EVALUATION SUMMARY ==========")
    print("Total tests:", total)
    print("Accuracy:", report["accuracy_percent"], "%")
    print("False positive rate:", false_positive_rate, "%")
    print("Average end-to-end time:", average_time, "seconds")
    print("Report saved:", output_file)


if __name__ == "__main__":
    run_evaluation()
