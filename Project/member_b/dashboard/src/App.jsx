
import { useState, useEffect } from "react";
import "./App.css";

function App() {
  const [input, setInput] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [activeSection, setActiveSection] = useState("Dashboard");

  const [approvals, setApprovals] = useState([]);
  const [approvalLoading, setApprovalLoading] = useState(false);
  const [approvalError, setApprovalError] = useState("");

  const [incidents, setIncidents] = useState([]);
  const [metrics, setMetrics] = useState(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState("");

  const API = "http://127.0.0.1:8000";

  const fetchApprovals = async () => {
    setApprovalLoading(true);
    setApprovalError("");

    try {
      const response = await fetch(`${API}/approvals`);
      if (!response.ok) throw new Error("Could not load approvals.");

      const data = await response.json();
      setApprovals(data.approvals || []);
    } catch (err) {
      setApprovalError(err.message);
    } finally {
      setApprovalLoading(false);
    }
  };

  const fetchHistoryAndMetrics = async () => {
    setHistoryLoading(true);
    setHistoryError("");

    try {
      const [historyResponse, metricsResponse] = await Promise.all([
        fetch(`${API}/incidents`),
        fetch(`${API}/metrics`)
      ]);

      if (!historyResponse.ok || !metricsResponse.ok) {
        throw new Error("Could not load incident history or metrics.");
      }

      const historyData = await historyResponse.json();
      const metricsData = await metricsResponse.json();

      setIncidents(historyData.incidents || []);
      setMetrics(metricsData);
    } catch (err) {
      setHistoryError(err.message);
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    fetchApprovals();
    fetchHistoryAndMetrics();
  }, []);

  const analyzeThreat = async () => {
    if (!input.trim()) {
      setError("Please enter security data to analyze.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch(`${API}/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: input.trim() })
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(errorData.detail || "Backend analysis failed.");
      }

      const data = await response.json();

      setResult(data);
      setActiveSection("Threat Detection");

      await fetchHistoryAndMetrics();

      if (data.approval) {
        await fetchApprovals();
      }
    } catch (err) {
      setError(err.message || "Cannot connect to backend.");
    } finally {
      setLoading(false);
    }
  };

  const reviewApproval = async (approvalId, decision) => {
    const reviewer = window.prompt(
      "Enter reviewer name:",
      "Security Reviewer"
    );

    if (reviewer === null) return;

    if (!reviewer.trim()) {
      setApprovalError("Reviewer name cannot be empty.");
      return;
    }

    setApprovalError("");

    try {
      const response = await fetch(
        `${API}/approvals/${approvalId}/decision`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            decision,
            reviewer: reviewer.trim()
          })
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Review failed.");
      }

      await fetchApprovals();

setResult((previous) =>
  previous
    ? {
        ...previous,
        response: data.response || previous.response,
        workflow_paused: false,
      }
    : previous
);
    } catch (err) {
      setApprovalError(err.message);
    }
  };

  const risk =
    result?.verification?.match(
      /Final Risk Level:\s*\**\s*(HIGH|MEDIUM|LOW)/i
    )?.[1]?.toUpperCase() || "UNKNOWN";

  const decision =
    result?.response?.match(
      /Policy Decision:\s*(BLOCK|HUMAN_REVIEW|ALLOW)/i
    )?.[1]?.toUpperCase() || "REVIEW";

  const navigation = [
    "Dashboard",
    "Threat Detection",
    "AI Agents",
    "Attack Graph",
    "Security Policy",
    "Approval Management",
    "Incident History",
    "Security Metrics"
  ];

  const agentReports = result
    ? [
        { name: "01 - Triage Agent", report: result.triage },
        { name: "02 - Investigator Agent", report: result.investigation },
        { name: "03 - Verifier Agent", report: result.verification },
        { name: "04 - Responder Agent", report: result.response }
      ]
    : [];

  const graph = result?.attack_graph || {};
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];
  const riskClass = risk.toLowerCase();

  const clearResults = () => {
    setResult(null);
    setError("");
    setInput("");
  };

  const formatDate = (value) => {
    if (!value) return "Not available";
    return new Date(value).toLocaleString();
  };

  return (
    <div className="app">
      <aside className="sidebar">
        <h2>🛡️ CyberGuard AI</h2>
        <p className="side-label">SECURITY PLATFORM</p>

        {navigation.map((item) => (
          <button
            key={item}
            className={`nav ${activeSection === item ? "active" : ""}`}
            onClick={() => {
              setActiveSection(item);

              if (item === "Approval Management") {
                fetchApprovals();
              }

              if (
                item === "Incident History" ||
                item === "Security Metrics" ||
                item === "Dashboard"
              ) {
                fetchHistoryAndMetrics();
              }
            }}
          >
            {item}
          </button>
        ))}

        <div className="sidebar-bottom">
          Agentic AI Security System
          <br />
          Member B Dashboard
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <h1>Security Operations Center</h1>
            <p>
              Agentic AI-Based Intelligent Cybersecurity
              Threat Detection and Response
            </p>
          </div>
          <span className="online">● SYSTEM ONLINE</span>
        </header>

        {activeSection === "Dashboard" && (
          <>
            <section className="stats">
              <div className="stat-card">
                <span>AI AGENTS</span>
                <h2>04</h2>
                <small>Configured agents</small>
              </div>

              <div className="stat-card">
                <span>AI ENGINE</span>
                <h2>Ollama</h2>
                <small>Llama 3.2</small>
              </div>

              <div className="stat-card">
                <span>WORKFLOW</span>
                <h2>LangGraph</h2>
                <small>Sequential execution</small>
              </div>

              <div className="stat-card">
                <span>MITRE DATABASE</span>
                <h2>706</h2>
                <small>Active techniques loaded</small>
              </div>
            </section>

            <section className="panel">
              <h2>Welcome to CyberGuard AI</h2>
              <p>
                Intelligent cybersecurity monitoring, investigation,
                verification and response using four AI agents.
              </p>

              <button onClick={() => setActiveSection("Threat Detection")}>
                Start Threat Analysis →
              </button>
            </section>

            <section className="panel">
              <h2>Security Overview</h2>

              {historyError && <p className="error">{historyError}</p>}

              {metrics && (
                <>
                  <div className="stats">
                    <div className="stat-card">
                      <span>TOTAL INCIDENTS</span>
                      <h2>{metrics.total_incidents}</h2>
                    </div>

                    <div className="stat-card">
                      <span>HIGH RISK</span>
                      <h2 className="high">
                        {metrics.risk_counts.HIGH}
                      </h2>
                    </div>

                    <div className="stat-card">
                      <span>MEDIUM RISK</span>
                      <h2 className="medium">
                        {metrics.risk_counts.MEDIUM}
                      </h2>
                    </div>

                    <div className="stat-card">
                      <span>LOW RISK</span>
                      <h2 className="low">
                        {metrics.risk_counts.LOW}
                      </h2>
                    </div>
                  </div>

                  <p>
                    Human reviews: {metrics.decision_counts.HUMAN_REVIEW}
                    {" | "}
                    Blocked by policy: {metrics.decision_counts.BLOCK}
                    {" | "}
                    Allowed: {metrics.decision_counts.ALLOW}
                  </p>
                </>
              )}

              {historyLoading && <p>Loading security overview...</p>}
            </section>

            {result && (
              <section className="panel">
                <h2>Latest Analysis</h2>
                <div className="risk-card">
                  <div>
                    <span>RISK LEVEL</span>
                    <h2 className={riskClass}>{risk}</h2>
                  </div>
                  <div>
                    <span>POLICY DECISION</span>
                    <h2>{decision}</h2>
                  </div>
                </div>
                <p>MITRE techniques identified: {nodes.filter((node) => node.node_type === "MITRE_TECHNIQUE").length}</p>
              </section>
            )}
          </>
        )}

        {activeSection === "Threat Detection" && (
          <section className="panel">
            <h2>🔍 Threat Detection</h2>
            <p>
              Enter suspicious text, logs, or security events for AI analysis.
            </p>

            <textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Example: A phishing email contains a malicious attachment..."
              disabled={loading}
            />

            <button onClick={analyzeThreat} disabled={loading}>
              {loading ? "Analyzing Threat..." : "⚡ Analyze Threat"}
            </button>

            {loading && (
              <p>
                Running Triage → Investigator → Verifier → Responder...
              </p>
            )}

            {error && <p className="error">{error}</p>}

            {result && (
              <>
                <section className="risk-card">
                  <div>
                    <span>FINAL RISK ASSESSMENT</span>
                    <h2 className={riskClass}>{risk}</h2>
                  </div>

                  <div>
                    <span>RESPONSE DECISION</span>
                    <h2>{decision}</h2>
                  </div>
                </section>

                <div className="result-card">
                  <h3>Analyzed Input</h3>
                  <p>{result.input}</p>

                  {result.incident && (
                    <p>
                      Incident ID: {result.incident.id}
                    </p>
                  )}

                  {result.approval && (
                    <p>
                      Approval status: <strong>{result.approval.status}</strong>
                    </p>
                  )}
                </div>

                <button onClick={clearResults}>Clear Analysis</button>
              </>
            )}
          </section>
        )}

        {activeSection === "AI Agents" && (
          <section>
            <h2>AI Agent Reports</h2>
            <p>
              Individual reports generated by the four LangGraph agents.
            </p>

            {!result && <p>Run a threat analysis to view agent reports.</p>}

            <div className="results">
              {agentReports.map((agent) => (
                <div className="result-card" key={agent.name}>
                  <h3>{agent.name}</h3>
                  <pre>{agent.report || "No report available."}</pre>
                </div>
              ))}
            </div>
          </section>
        )}

        
        {activeSection === "Attack Graph" && (
          <section className="panel">
            <h2>◈ Intelligent Attack Graph Visualization</h2>
            <p>
              Visual representation of MITRE ATT&CK techniques, users,
              machines, IP addresses and their extracted relationships.
            </p>

            {!result ? (
              <div className="attack-empty">
                <h3>No Attack Graph Available</h3>
                <p>Run threat analysis to view the attack graph.</p>
              </div>
            ) : (
              <>
                <section className="stats">
                  <div className="stat-card">
                    <span>TOTAL NODES</span>
                    <h2>{graph.total_nodes ?? nodes.length}</h2>
                  </div>

                  <div className="stat-card">
                    <span>TOTAL EDGES</span>
                    <h2>{graph.total_edges ?? edges.length}</h2>
                  </div>

                  <div className="stat-card">
                    <span>MITRE TECHNIQUES</span>
                    <h2>
                      {nodes.filter(
                        (node) => node.node_type === "MITRE_TECHNIQUE"
                      ).length}
                    </h2>
                  </div>

                  <div className="stat-card">
                    <span>ENTITIES</span>
                    <h2>
                      {nodes.filter(
                        (node) => node.node_type !== "MITRE_TECHNIQUE"
                      ).length}
                    </h2>
                  </div>
                </section>

                {nodes.length > 0 ? (
                  <>
                    <h3>Attack Graph Nodes</h3>

                    <div className="attack-graph-container">
                      <div className="attack-graph-flow">
                        {nodes.map((node, index) => (
                          <div className="attack-node" key={node.id}>
                            <span className="attack-node-label">
                              {node.node_type || "UNKNOWN"}
                            </span>

                            <h3>{node.name || node.id}</h3>
                            <p>
                              <strong>ID:</strong> {node.id}
                            </p>

                            {node.node_type === "MITRE_TECHNIQUE" && (
                              <p>
                                <strong>Tactic:</strong>{" "}
                                {node.tactic || "Not specified"}
                              </p>
                            )}

                            <p>
                              <strong>Verified:</strong>{" "}
                              {node.verified ? "Yes" : "Not verified"}
                            </p>

                            <p>
                              <strong>Node:</strong> {index + 1}
                            </p>
                          </div>
                        ))}
                      </div>
                    </div>

                    <h3>Attack Relationships</h3>

                    {edges.length > 0 ? (
                      edges.map((edge, index) => (
                        <div
                          className="attack-relationship"
                          key={`${edge.source}-${edge.target}-${index}`}
                        >
                          <strong>{edge.source}</strong>
                          {" → "}
                          <strong>{edge.target}</strong>
                          <p>
                            {edge.relationship ||
                              "Relationship extracted from incident input"}
                          </p>
                        </div>
                      ))
                    ) : (
                      <div className="result-card">
                        <p>No relationships were identified in this incident.</p>
                      </div>
                    )}
                  </>
                ) : (
                  <div className="attack-empty">
                    <h3>No Graph Nodes Found</h3>
                    <p>
                      No entities or MITRE ATT&CK techniques were identified.
                    </p>
                  </div>
                )}

                <h3>Graph Data</h3>
                <pre>{JSON.stringify(graph, null, 2)}</pre>
              </>
            )}
          </section>
        )}

        {activeSection === "Security Policy" && (
          <section className="panel">
            <h2>⚙ Security Policy</h2>
            <p>
              Policy decisions based on the verifier's risk assessment.
            </p>

            <div className="result-card">
              <h3>Policy Rules</h3>
              <p>HIGH → BLOCK</p>
              <p>MEDIUM → HUMAN_REVIEW</p>
              <p>LOW → ALLOW</p>
            </div>

            {result ? (
              <section className="risk-card">
                <div>
                  <span>ASSESSED RISK</span>
                  <h2 className={riskClass}>{risk}</h2>
                </div>
                <div>
                  <span>POLICY DECISION</span>
                  <h2>{decision}</h2>
                </div>
              </section>
            ) : (
              <p>Run an analysis to see the current policy decision.</p>
            )}
          </section>
        )}

        {activeSection === "Approval Management" && (
          <section className="panel">
            <h2>Human Approval Management</h2>
            <p>Review incidents that require human verification.</p>

            <button onClick={fetchApprovals} disabled={approvalLoading}>
              {approvalLoading ? "Refreshing..." : "Refresh Approvals"}
            </button>

            {approvalError && <p className="error">{approvalError}</p>}

            <div className="stats">
              <div className="stat-card">
                <span>TOTAL APPROVALS</span>
                <h2>{approvals.length}</h2>
              </div>

              <div className="stat-card">
                <span>PENDING</span>
                <h2>{approvals.filter(a => a.status === "PENDING").length}</h2>
              </div>

              <div className="stat-card">
                <span>APPROVED</span>
                <h2>{approvals.filter(a => a.status === "APPROVED").length}</h2>
              </div>

              <div className="stat-card">
                <span>REJECTED</span>
                <h2>{approvals.filter(a => a.status === "REJECTED").length}</h2>
              </div>
            </div>

            {approvals.length === 0 ? (
              <div className="result-card">
                <h3>No approval records</h3>
                <p>New incidents requiring human review will appear here.</p>
              </div>
            ) : (
              <div className="results">
                {approvals.map((approval) => (
                  <div className="result-card" key={approval.id}>
                    <h3>Incident Review</h3>
                    <p><strong>Input:</strong> {approval.input}</p>
                    <p><strong>Risk:</strong> {approval.risk_level}</p>

                    <p>
                      <strong>Status:</strong>{" "}
                      <span className={
                        approval.status === "APPROVED"
                          ? "low"
                          : approval.status === "REJECTED"
                          ? "high"
                          : "medium"
                      }>
                        {approval.status}
                      </span>
                    </p>

                    <p>
                      <strong>Reviewer:</strong>{" "}
                      {approval.reviewer || "Not assigned"}
                    </p>

                    {approval.status === "PENDING" && (
                      <div>
                        <button
                          onClick={() => reviewApproval(approval.id, "APPROVE")}
                        >
                          Approve
                        </button>{" "}
                        <button
                          onClick={() => reviewApproval(approval.id, "REJECT")}
                        >
                          Reject
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {activeSection === "Incident History" && (
          <section className="panel">
            <h2>📋 Incident History</h2>
            <p>Previously analyzed security incidents.</p>

            <button
              onClick={fetchHistoryAndMetrics}
              disabled={historyLoading}
            >
              {historyLoading ? "Refreshing..." : "Refresh History"}
            </button>

            {historyError && <p className="error">{historyError}</p>}

            <div className="stats">
              <div className="stat-card">
                <span>TOTAL INCIDENTS</span>
                <h2>{incidents.length}</h2>
              </div>

              <div className="stat-card">
                <span>HIGH RISK</span>
                <h2 className="high">
                  {metrics?.risk_counts?.HIGH ?? 0}
                </h2>
              </div>

              <div className="stat-card">
                <span>MEDIUM RISK</span>
                <h2 className="medium">
                  {metrics?.risk_counts?.MEDIUM ?? 0}
                </h2>
              </div>

              <div className="stat-card">
                <span>LOW RISK</span>
                <h2 className="low">
                  {metrics?.risk_counts?.LOW ?? 0}
                </h2>
              </div>
            </div>

            {incidents.length === 0 ? (
              <div className="result-card">
                <h3>No incidents recorded</h3>
                <p>Analyze a security event to create an incident record.</p>
              </div>
            ) : (
              <div className="results">
                {[...incidents].reverse().map((incident) => (
                  <div className="result-card" key={incident.id}>
                    <h3>Incident Record</h3>
                    <p><strong>ID:</strong> {incident.id}</p>
                    <p><strong>Input:</strong> {incident.input}</p>
                    <p><strong>Time:</strong> {formatDate(incident.timestamp)}</p>
                    <p>
                      <strong>Risk:</strong>{" "}
                      <span className={incident.risk_level.toLowerCase()}>
                        {incident.risk_level}
                      </span>
                    </p>
                    <p>
                      <strong>Policy Decision:</strong>{" "}
                      {incident.policy_decision}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {activeSection === "Security Metrics" && (
          <section className="panel">
            <h2>📊 Security Metrics</h2>
            <p>Overview of analyzed incidents and policy decisions.</p>

            <button
              onClick={fetchHistoryAndMetrics}
              disabled={historyLoading}
            >
              {historyLoading ? "Refreshing..." : "Refresh Metrics"}
            </button>

            {historyError && <p className="error">{historyError}</p>}

            {metrics && (
              <>
                <div className="stats">
                  <div className="stat-card">
                    <span>TOTAL INCIDENTS</span>
                    <h2>{metrics.total_incidents}</h2>
                  </div>

                  <div className="stat-card">
                    <span>HIGH RISK</span>
                    <h2 className="high">{metrics.risk_counts.HIGH}</h2>
                  </div>

                  <div className="stat-card">
                    <span>MEDIUM RISK</span>
                    <h2 className="medium">{metrics.risk_counts.MEDIUM}</h2>
                  </div>

                  <div className="stat-card">
                    <span>LOW RISK</span>
                    <h2 className="low">{metrics.risk_counts.LOW}</h2>
                  </div>
                </div>

                <h3>Policy Decision Statistics</h3>

                <div className="results">
                  <div className="result-card">
                    <h3>BLOCK</h3>
                    <h2 className="high">
                      {metrics.decision_counts.BLOCK}
                    </h2>
                    <p>High-risk policy decisions.</p>
                  </div>

                  <div className="result-card">
                    <h3>HUMAN REVIEW</h3>
                    <h2 className="medium">
                      {metrics.decision_counts.HUMAN_REVIEW}
                    </h2>
                    <p>Incidents requiring human review.</p>
                  </div>

                  <div className="result-card">
                    <h3>ALLOW</h3>
                    <h2 className="low">
                      {metrics.decision_counts.ALLOW}
                    </h2>
                    <p>Low-risk policy decisions.</p>
                  </div>
                </div>
              </>
            )}

            {!metrics && !historyLoading && (
              <p>Security metrics are not available yet.</p>
            )}
          </section>
        )}
      </main>
    </div>
  );
}

export default App;
