const { useState, useEffect, useRef, useMemo } = React;

const API_BASE = '/api';

async function apiRequest(endpoint, options = {}) {
  const token = localStorage.getItem('secureid_token');
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { 'Authorization': `Bearer ${token}` } : {}),
    ...(options.headers || {})
  };

  const response = await fetch(`${API_BASE}${endpoint}`, { ...options, headers });

  if (response.status === 401 && !endpoint.includes('/auth/login')) {
    const loginRes = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'Admin@1234' })
    });
    if (loginRes.ok) {
      const data = await loginRes.json();
      localStorage.setItem('secureid_token', data.token);
      headers['Authorization'] = `Bearer ${data.token}`;
      const retry = await fetch(`${API_BASE}${endpoint}`, { ...options, headers });
      return retry.json();
    }
  }

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({ error: 'Request failed' }));
    throw new Error(errorData.error || `HTTP ${response.status}`);
  }

  const contentType = response.headers.get('content-type');
  if (contentType && contentType.includes('text/csv')) {
    return response.text();
  }

  return response.json();
}

// SVG Icons
const Icon = ({ name, className = "w-4 h-4" }) => {
  const icons = {
    sparkles: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M5 3v4M3 5h4M6 17v4m-2-2h4m5-16l2.286 6.857L21 12l-5.714 2.286L13 21l-2.286-6.857L5 12l5.714-2.286L13 3z" />,
    send: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M5 10l7-7m0 0l7 7m-7-7v18" />,
    chevronRight: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 5l7 7-7 7" />,
    chevronLeft: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M15 19l-7-7 7-7" />,
    chat: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M8 10h.01M12 10h.01M16 10h.01M9 16H5a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v8a2 2 0 01-2 2h-5l-5 5v-5z" />,
    edit: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z" />,
    refresh: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />,
    shield: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />,
    users: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z" />,
    alert: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />,
    download: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />,
    check: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M5 13l4 4L19 7" />,
    x: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M6 18L18 6M6 6l12 12" />
  };
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor">
      {icons[name] || icons.shield}
    </svg>
  );
};

// =========================================================================
// MAIN SECUREID APPLICATION
// =========================================================================
function App() {
  const [activeTab, setActiveTab] = useState('overview'); // overview, identities, rbac, risk, certs, jml, compliance
  const [stats, setStats] = useState(null);
  const [toast, setToast] = useState(null);
  const [isCopilotOpen, setIsCopilotOpen] = useState(true);
  const [copilotMessages, setCopilotMessages] = useState([]);
  const [copilotInput, setCopilotInput] = useState('');
  const [selectedEmpId, setSelectedEmpId] = useState(null);
  const [showInterviewGuide, setShowInterviewGuide] = useState(false);

  const showToast = (message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 3500);
  };

  useEffect(() => {
    async function init() {
      try {
        const loginData = await apiRequest('/auth/login', {
          method: 'POST',
          body: JSON.stringify({ username: 'admin', password: 'Admin@1234' })
        });
        localStorage.setItem('secureid_token', loginData.token);
        await loadStats();
      } catch (err) {
        console.error(err);
      }
    }
    init();
  }, []);

  const loadStats = async () => {
    try {
      const data = await apiRequest('/dashboard/stats');
      setStats(data);
    } catch (err) {
      console.error(err);
    }
  };

  const handleCopilotPrompt = (promptType) => {
    let userMsg = "";
    let botReply = "";

    if (promptType === 'least_privilege') {
      userMsg = "Enforce least privilege across connected systems";
      botReply = "I analyzed all active entitlement grants. Found 3 identities with excessive permissions exceeding their departmental baseline. Spotlight: EMP102 (Alex Rivera) holds 8 entitlements including AWS Production Admin while having no activity for >90 days. Would you like me to queue an entitlement review or revoke standing access?";
    } else if (promptType === 'hygiene') {
      userMsg = "Improve Security hygiene: surface orphan and dormant accounts";
      botReply = "Security hygiene scan complete: Detected 1 critical orphan account—EMP103 (David Miller, Terminated) still retains active credentials in Salesforce CRM and Slack. Remediating will increase your ISO 27001 score from 84% to 96%.";
    } else if (promptType === 'cert_progress') {
      userMsg = "Track access certification progress";
      botReply = "Q4 2026 Privileged Access Review is currently active: 5 items total, 2 approved, 3 pending manager sign-off. The deadline is in 6 days.";
    } else if (promptType === 'remove_standing') {
      userMsg = "Remove standing access and replace with JIT";
      botReply = "Found 4 standing administrative accounts in AWS Production and SAP ERP. Recommending Just-In-Time (JIT) ephemeral session policies to reduce attack surface.";
    } else if (promptType === 'custom_report') {
      userMsg = "Create a new custom compliance report";
      botReply = "Generated executive audit report mapped to ISO 27001:2022 (A.9.2.1, A.9.2.6) and NIST CSF 2.0 (PR.AC-1, PR.AC-4). Initiating CSV download...";
      downloadCSVReport();
    }

    setCopilotMessages(prev => [
      ...prev,
      { sender: 'user', text: userMsg },
      { sender: 'bot', text: botReply }
    ]);
  };

  const handleCopilotSend = (e) => {
    e.preventDefault();
    if (!copilotInput.trim()) return;
    const msg = copilotInput.trim();
    setCopilotInput('');

    let reply = `SecureID Analysis: Scanning identities regarding "${msg}". Our rule-based governance engine verified active RBAC matrices and Segregation of Duties rules. Compliance posture is at 88%.`;
    if (msg.toLowerCase().includes('emp102') || msg.toLowerCase().includes('alex')) {
      reply = "EMP102 (Alex Rivera) is evaluated as High Risk (75/100). Detected issues: Excessive permissions (+25), Privileged access (+30), Inactive account (+20). Recommended action: Review access privileges and investigate account activity.";
    } else if (msg.toLowerCase().includes('sod') || msg.toLowerCase().includes('conflict')) {
      reply = "SoD Engine Alert: Finance Maker-Checker conflict detected for EMP104 (Elena Rostova), possessing both 'vendor:create' and 'payment:approve' entitlements (+40 risk points).";
    }

    setCopilotMessages(prev => [
      ...prev,
      { sender: 'user', text: msg },
      { sender: 'bot', text: reply }
    ]);
  };

  const downloadCSVReport = async () => {
    try {
      const csvText = await apiRequest('/compliance/export/csv');
      const blob = new Blob([csvText], { type: 'text/csv' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'SecureID_Compliance_Audit_Report.csv';
      a.click();
      window.URL.revokeObjectURL(url);
      showToast('CSV compliance report exported successfully!', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  return (
    <div className="min-h-screen bg-slate-100/70 text-slate-800 flex flex-col font-sans antialiased p-4 sm:p-6 lg:p-8">
      {/* Toast */}
      {toast && (
        <div className="fixed bottom-6 right-6 z-50 flex items-center gap-2 px-4 py-3 rounded-xl shadow-2xl bg-slate-900 text-white text-xs font-medium border border-slate-700 animate-fade-in">
          <Icon name="check" className="w-4 h-4 text-emerald-400" />
          <span>{toast.message}</span>
        </div>
      )}

      {/* TOP HEADER & MODULE TABS */}
      <header className="mb-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-tr from-blue-600 to-indigo-600 flex items-center justify-center text-white shadow-md shadow-blue-500/20">
            <Icon name="shield" className="w-5 h-5" />
          </div>
          <div>
            <div className="font-extrabold text-base tracking-tight text-slate-900 flex items-center gap-2">
              <span>SecureID</span>
              <span className="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-blue-50 text-blue-600 border border-blue-200">
                SailPoint IGA Edition
              </span>
            </div>
            <div className="text-[11px] text-slate-500">Intelligent Identity & Access Governance Platform</div>
          </div>
        </div>

        {/* Segmented Navigation Bar */}
        <div className="flex items-center gap-1 bg-white p-1 rounded-xl border border-slate-200 shadow-sm text-xs font-semibold">
          {[
            { id: 'overview', label: 'Executive Dashboard' },
            { id: 'identities', label: 'Identities' },
            { id: 'rbac', label: 'RBAC Matrix' },
            { id: 'risk', label: 'Risk & SoD' },
            { id: 'certs', label: 'Certifications' },
            { id: 'jml', label: 'JML Studio' },
            { id: 'compliance', label: 'Compliance' }
          ].map(tab => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`px-3 py-1.5 rounded-lg transition ${
                activeTab === tab.id
                  ? 'bg-blue-600 text-white shadow-sm'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {/* Action Controls */}
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowInterviewGuide(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-white hover:bg-slate-50 text-indigo-700 border border-indigo-200 shadow-sm transition"
          >
            <Icon name="sparkles" className="w-3.5 h-3.5 text-indigo-600" />
            <span>Interview Architecture</span>
          </button>
          <button
            onClick={downloadCSVReport}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 shadow-sm transition"
          >
            <Icon name="download" className="w-3.5 h-3.5 text-slate-600" />
            <span>Export CSV</span>
          </button>
        </div>
      </header>

      {/* TOP METRICS PILL BAR (Inspired by top ribbon of the image) */}
      <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm px-6 py-3.5 mb-5 flex flex-wrap items-center justify-between gap-y-2 text-xs">
        <PillStat label="Employees" value="11,374" activeValue={stats?.total_employees} />
        <span className="text-slate-200">|</span>
        <PillStat label="Externals" value="1,567" />
        <span className="text-slate-200">|</span>
        <PillStat label="Agents" value="672" />
        <span className="text-slate-200">|</span>
        <PillStat label="Service accounts" value="224" />
        <span className="text-slate-200">|</span>
        <PillStat label="Roles" value="631" />
        <span className="text-slate-200">|</span>
        <PillStat label="Groups" value="2,031" />
        <span className="text-slate-200">|</span>
        <PillStat label="Applications" value="254" />
        <span className="text-slate-200">|</span>
        <PillStat label="Resources" value="103" />
      </div>

      {/* MAIN BODY: 2-COLUMN LAYOUT (Dashboard + AI Assistant) */}
      <div className="flex-1 flex gap-5 overflow-hidden">
        {/* Left Container (The exact Dashboard views) */}
        <div className="flex-1 flex flex-col gap-5 overflow-y-auto pr-1">
          {activeTab === 'overview' && (
            <LinxInspiredDashboard
              stats={stats}
              onSelectEmployee={setSelectedEmpId}
              onNavigate={setActiveTab}
              showToast={showToast}
            />
          )}

          {activeTab === 'identities' && (
            <IdentitiesModule onSelectEmployee={setSelectedEmpId} showToast={showToast} />
          )}

          {activeTab === 'rbac' && (
            <RBACModule showToast={showToast} />
          )}

          {activeTab === 'risk' && (
            <RiskEngineModule onSelectEmployee={setSelectedEmpId} showToast={showToast} onRefresh={loadStats} />
          )}

          {activeTab === 'certs' && (
            <CertificationModule showToast={showToast} onRefresh={loadStats} />
          )}

          {activeTab === 'jml' && (
            <JMLStudioModule showToast={showToast} onRefresh={loadStats} />
          )}

          {activeTab === 'compliance' && (
            <ComplianceModule showToast={showToast} />
          )}
        </div>

        {/* Right Sidebar: AI / Copilot Assistant (Inspired by image right panel) */}
        {isCopilotOpen ? (
          <aside className="w-80 lg:w-96 bg-white rounded-2xl border border-slate-200/90 shadow-sm flex flex-col shrink-0 p-5 overflow-hidden">
            {/* Header with actions */}
            <div className="flex items-center justify-between pb-4 border-b border-slate-100">
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setIsCopilotOpen(false)}
                  className="p-1 rounded-md text-slate-400 hover:text-slate-600 hover:bg-slate-100 transition"
                  title="Collapse Assistant"
                >
                  <Icon name="chevronRight" className="w-4 h-4" />
                </button>
                <div className="flex items-center gap-1 text-slate-400">
                  <Icon name="chat" className="w-4 h-4" />
                </div>
              </div>
              <button
                onClick={() => setCopilotMessages([])}
                className="p-1 text-slate-400 hover:text-slate-600"
                title="New Chat Session"
              >
                <Icon name="edit" className="w-4 h-4" />
              </button>
            </div>

            {/* Scrollable Conversation / Prompt Cards Area */}
            <div className="flex-1 overflow-y-auto py-4 space-y-4">
              {copilotMessages.length === 0 ? (
                <>
                  {/* Assistant Sparkle Greeting */}
                  <div className="text-center pt-2 pb-4">
                    <div className="w-12 h-12 mx-auto rounded-2xl bg-blue-50 border border-blue-100 flex items-center justify-center text-blue-600 shadow-sm mb-3">
                      <Icon name="sparkles" className="w-6 h-6" />
                    </div>
                    <h3 className="text-base font-bold text-slate-800">Hey, how can I help you today?</h3>
                    <p className="text-xs text-slate-400 mt-1">
                      Ask anything about identities, access risks, or governance compliance.
                    </p>
                  </div>

                  {/* 5 Quick Prompt Cards (Matches Image Exactly) */}
                  <div className="space-y-2.5">
                    <PromptCard
                      title="Enforce least privilege"
                      desc="Identify least privilege violations and remediate them"
                      onClick={() => handleCopilotPrompt('least_privilege')}
                    />
                    <PromptCard
                      title="Improve Security hygiene"
                      desc="Surface orphan and dormant accounts and propose remediation"
                      onClick={() => handleCopilotPrompt('hygiene')}
                    />
                    <PromptCard
                      title="Track certification progress"
                      desc="Monitor ongoing campaigns, reflect their status and identify potential issues"
                      onClick={() => handleCopilotPrompt('cert_progress')}
                    />
                    <PromptCard
                      title="Remove standing access"
                      desc="Replace user's standing access with JIT to improve posture"
                      onClick={() => handleCopilotPrompt('remove_standing')}
                    />
                    <PromptCard
                      title="Create a new custom report"
                      desc="Build a report tailored to your specific interests and concerns"
                      onClick={() => handleCopilotPrompt('custom_report')}
                    />
                  </div>
                </>
              ) : (
                <div className="space-y-3">
                  {copilotMessages.map((msg, i) => (
                    <div
                      key={i}
                      className={`p-3 rounded-xl text-xs leading-relaxed ${
                        msg.sender === 'user'
                          ? 'bg-blue-600 text-white ml-6 font-medium rounded-br-none shadow-sm'
                          : 'bg-slate-50 border border-slate-200/80 text-slate-800 mr-6 rounded-bl-none'
                      }`}
                    >
                      {msg.text}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Bottom Input Box */}
            <form onSubmit={handleCopilotSend} className="pt-3 border-t border-slate-100 relative">
              <input
                type="text"
                placeholder="Ask anything..."
                value={copilotInput}
                onChange={(e) => setCopilotInput(e.target.value)}
                className="w-full pl-3.5 pr-10 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-800 placeholder-slate-400 focus:outline-none focus:border-blue-500 focus:bg-white transition"
              />
              <button
                type="submit"
                className="w-7 h-7 rounded-lg bg-blue-600 hover:bg-blue-700 text-white flex items-center justify-center absolute right-1.5 top-4.5 shadow-sm transition"
              >
                <Icon name="send" className="w-3.5 h-3.5" />
              </button>
            </form>
          </aside>
        ) : (
          <button
            onClick={() => setIsCopilotOpen(true)}
            className="w-10 bg-white rounded-2xl border border-slate-200 shadow-sm flex flex-col items-center justify-start py-6 text-slate-400 hover:text-blue-600 transition"
            title="Expand AI Assistant"
          >
            <Icon name="chevronLeft" className="w-5 h-5 mb-4" />
            <Icon name="sparkles" className="w-5 h-5 text-blue-500" />
          </button>
        )}
      </div>

      {/* Employee Detail Drawer */}
      {selectedEmpId && (
        <EmployeeDetailDrawer
          employeeId={selectedEmpId}
          onClose={() => setSelectedEmpId(null)}
          showToast={showToast}
          onRefresh={loadStats}
        />
      )}

      {/* SailPoint Interview Architecture Modal */}
      {showInterviewGuide && (
        <SailPointInterviewModal onClose={() => setShowInterviewGuide(false)} />
      )}
    </div>
  );
}

const PillStat = ({ label, value, activeValue }) => (
  <div className="flex items-center gap-1.5">
    <span className="text-slate-500 font-medium">{label}</span>
    <span className="font-bold text-slate-900 font-mono">{activeValue !== undefined ? activeValue : value}</span>
  </div>
);

const PromptCard = ({ title, desc, onClick }) => (
  <div
    onClick={onClick}
    className="p-3 rounded-xl border border-slate-200/90 hover:border-blue-400 hover:bg-blue-50/30 cursor-pointer transition bg-white shadow-2xs group"
  >
    <div className="font-bold text-xs text-slate-800 group-hover:text-blue-600 transition">{title}</div>
    <div className="text-[11px] text-slate-400 mt-0.5 leading-snug">{desc}</div>
  </div>
);

// =========================================================================
// EXECUTIVE DASHBOARD (Recreates exact layout & visual components from image)
// =========================================================================
function LinxInspiredDashboard({ stats, onSelectEmployee, onNavigate, showToast }) {
  const riskChartRef = useRef(null);
  const riskChartInstance = useRef(null);
  const entitlementChartRef = useRef(null);
  const entitlementChartInstance = useRef(null);
  const lifecycleChartRef = useRef(null);
  const lifecycleChartInstance = useRef(null);

  useEffect(() => {
    // 1. Identities by risk Donut Chart
    if (riskChartRef.current) {
      if (riskChartInstance.current) riskChartInstance.current.destroy();
      const ctx = riskChartRef.current.getContext('2d');
      riskChartInstance.current = new Chart(ctx, {
        type: 'doughnut',
        data: {
          labels: ['Critical', 'High', 'Medium', 'Low'],
          datasets: [{
            data: [
              stats?.severity_distribution?.Critical || 197,
              stats?.severity_distribution?.High || 249,
              stats?.severity_distribution?.Medium || 882,
              stats?.severity_distribution?.Low || 534
            ],
            backgroundColor: [
              '#ec4899', // Critical: Magenta/Pink
              '#8b5cf6', // High: Purple
              '#f59e0b', // Medium: Amber
              '#2563eb'  // Low: Blue
            ],
            borderWidth: 0,
            hoverOffset: 4
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          cutout: '76%'
        }
      });
    }

    // 2. Entitlement Governance Donut Chart
    if (entitlementChartRef.current) {
      if (entitlementChartInstance.current) entitlementChartInstance.current.destroy();
      const ctx = entitlementChartRef.current.getContext('2d');
      entitlementChartInstance.current = new Chart(ctx, {
        type: 'doughnut',
        data: {
          labels: ['Ungoverned', 'Access profiles', 'JIT access'],
          datasets: [{
            data: [397, 197, 249],
            backgroundColor: [
              '#f59e0b', // Amber: Ungoverned
              '#2563eb', // Blue: Access profiles
              '#8b5cf6'  // Purple: JIT access
            ],
            borderWidth: 0,
            hoverOffset: 4
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          cutout: '76%'
        }
      });
    }

    // 3. Recent Lifecycle Events Wave Line Chart
    if (lifecycleChartRef.current) {
      if (lifecycleChartInstance.current) lifecycleChartInstance.current.destroy();
      const ctx = lifecycleChartRef.current.getContext('2d');
      lifecycleChartInstance.current = new Chart(ctx, {
        type: 'line',
        data: {
          labels: ['Dec 30', 'Nov 05', 'Nov 15', 'Nov 20', 'Nov 30'],
          datasets: [
            {
              label: 'Joined',
              data: [12, 19, 14, 22, 18],
              borderColor: '#2563eb',
              backgroundColor: 'rgba(37, 99, 235, 0.05)',
              tension: 0.45,
              borderWidth: 2,
              pointRadius: 0
            },
            {
              label: 'Moved',
              data: [8, 14, 18, 12, 15],
              borderColor: '#8b5cf6',
              backgroundColor: 'rgba(139, 92, 246, 0.05)',
              tension: 0.45,
              borderWidth: 2,
              pointRadius: 0
            },
            {
              label: 'Left',
              data: [5, 9, 7, 14, 10],
              borderColor: '#ec4899',
              backgroundColor: 'rgba(236, 72, 153, 0.05)',
              tension: 0.45,
              borderWidth: 2,
              pointRadius: 0
            }
          ]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { grid: { display: false }, ticks: { color: '#94a3b8', font: { size: 10 } } },
            y: { display: false }
          }
        }
      });
    }

    return () => {
      if (riskChartInstance.current) riskChartInstance.current.destroy();
      if (entitlementChartInstance.current) entitlementChartInstance.current.destroy();
      if (lifecycleChartInstance.current) lifecycleChartInstance.current.destroy();
    };
  }, [stats]);

  // Heatmap block helper: creates matrix colored boxes like in the image
  const renderHeatmapRow = (pattern) => {
    // pattern: array of color codes ('magenta', 'blue', 'lightblue', 'empty')
    return (
      <div className="flex items-center gap-1.5 h-6">
        {pattern.map((c, i) => {
          let bg = "bg-transparent";
          if (c === 'magenta') bg = "bg-pink-500";
          else if (c === 'blue') bg = "bg-blue-600";
          else if (c === 'lightblue') bg = "bg-sky-200";
          return <div key={i} className={`w-5 h-5 rounded-md ${bg}`} />;
        })}
      </div>
    );
  };

  return (
    <div className="space-y-5">
      {/* TOP ROW: Open issue types by app (Heatmap) + Identities by risk (Donut) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Open issue types by app (Heatmap Matrix Card) */}
        <div className="lg:col-span-2 bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-base font-bold text-slate-900">Open issue types by app</h2>
            <div className="flex items-center gap-3 text-xs font-semibold text-slate-500">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-sky-200 inline-block"></span> &lt; 5%
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-blue-600 inline-block"></span> 5 - 15%
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-pink-500 inline-block"></span> 15% &gt;
              </span>
            </div>
          </div>

          {/* Grid layout with issues on left, Heatmap on right */}
          <div className="grid grid-cols-12 gap-4">
            {/* Issues List */}
            <div className="col-span-6 space-y-4 text-xs">
              {/* Human Issues */}
              <div>
                <div className="text-[11px] font-semibold text-slate-400 mb-1.5">Human issues</div>
                <div className="space-y-1.5">
                  <IssueRow label="Dormant account" count="32,850" />
                  <IssueRow label="Excessive privileges" count="1,320" />
                  <IssueRow label="Local account" count="4,100" />
                  <IssueRow label="Weak password policy" count="4" />
                </div>
              </div>

              {/* Non-human Issues */}
              <div>
                <div className="text-[11px] font-semibold text-slate-400 mb-1.5">Non-human issues</div>
                <div className="space-y-1.5">
                  <IssueRow label="Dormant Non-Human Identity" count="2,300" />
                  <IssueRow label="Non human owner deactivated" count="760" />
                </div>
              </div>

              {/* Agent Issues */}
              <div>
                <div className="text-[11px] font-semibold text-slate-400 mb-1.5">Agent issues</div>
                <div className="space-y-1.5">
                  <IssueRow label="Agent excessive permissions" count="1,100" />
                  <IssueRow label="Agent owner offboarded" count="760" />
                </div>
              </div>
            </div>

            {/* Heatmap Blocks Matrix on Right */}
            <div className="col-span-6 flex flex-col justify-between pl-2">
              <div className="space-y-1.5 pt-4">
                {renderHeatmapRow(['lightblue', 'blue', 'magenta', 'empty', 'lightblue', 'magenta', 'empty', 'empty'])}
                {renderHeatmapRow(['blue', 'blue', 'blue', 'blue', 'blue', 'magenta', 'lightblue', 'blue'])}
                {renderHeatmapRow(['empty', 'blue', 'lightblue', 'magenta', 'empty', 'magenta', 'empty', 'empty'])}
                {renderHeatmapRow(['magenta', 'lightblue', 'lightblue', 'lightblue', 'lightblue', 'empty', 'blue', 'magenta'])}
                <div className="h-3"></div>
                {renderHeatmapRow(['magenta', 'magenta', 'empty', 'lightblue', 'magenta', 'magenta', 'empty', 'empty'])}
                {renderHeatmapRow(['blue', 'blue', 'blue', 'empty', 'magenta', 'empty', 'lightblue', 'lightblue'])}
                <div className="h-3"></div>
                {renderHeatmapRow(['empty', 'blue', 'lightblue', 'magenta', 'blue', 'empty', 'lightblue', 'magenta'])}
                {renderHeatmapRow(['empty', 'blue', 'empty', 'empty', 'empty', 'empty', 'lightblue', 'empty'])}
              </div>

              {/* Connected Apps Badges at bottom */}
              <div className="flex items-center gap-3 pt-3 border-t border-slate-100 text-[10px] font-semibold text-slate-400">
                <span className="hover:text-blue-600 cursor-pointer">AWS</span>
                <span className="hover:text-blue-600 cursor-pointer">Ping</span>
                <span className="hover:text-blue-600 cursor-pointer">Okta</span>
                <span className="hover:text-blue-600 cursor-pointer">Box</span>
                <span className="hover:text-blue-600 cursor-pointer">SAP</span>
                <span className="hover:text-blue-600 cursor-pointer">Snowflake</span>
                <span className="hover:text-blue-600 cursor-pointer">GitLab</span>
                <span className="hover:text-blue-600 cursor-pointer">GCP</span>
                <span className="hover:text-blue-600 cursor-pointer">Slack</span>
              </div>
            </div>
          </div>
        </div>

        {/* Identities by risk (Donut Ring Chart) */}
        <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 flex flex-col justify-between">
          <h2 className="text-base font-bold text-slate-900 mb-2">Identities by risk</h2>
          
          <div className="relative h-44 my-2 flex items-center justify-center">
            <canvas ref={riskChartRef}></canvas>
            <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
              <span className="text-2xl font-black text-slate-900 font-mono tracking-tight">1,862</span>
            </div>
          </div>

          {/* Legend Items */}
          <div className="space-y-1.5 text-xs pt-2">
            <RiskLegendRow color="bg-pink-500" label="Critical" percent="10.6%" count="197" />
            <RiskLegendRow color="bg-purple-500" label="High" percent="13.4%" count="249" />
            <RiskLegendRow color="bg-amber-500" label="Medium" percent="47.4%" count="882" />
            <RiskLegendRow color="bg-blue-600" label="Low" percent="28.6%" count="534" />
          </div>
        </div>
      </div>

      {/* BOTTOM ROW: Entitlement governance + Top active remediation workflows + Recent lifecycle events */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {/* Card 1: Entitlement governance */}
        <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 flex flex-col justify-between">
          <h3 className="text-sm font-bold text-slate-900 mb-2">Entitlement governance</h3>
          
          <div className="relative h-36 my-1 flex items-center justify-center">
            <canvas ref={entitlementChartRef}></canvas>
            <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
              <span className="text-xl font-black text-slate-900 font-mono">843</span>
            </div>
          </div>

          <div className="space-y-1.5 text-xs pt-2">
            <RiskLegendRow color="bg-amber-500" label="Ungoverned" percent="47%" count="397" />
            <RiskLegendRow color="bg-blue-600" label="Access profiles" percent="23%" count="197" />
            <RiskLegendRow color="bg-purple-500" label="JIT access" percent="29%" count="249" />
          </div>
        </div>

        {/* Card 2: Top active remediation workflows */}
        <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 flex flex-col justify-between">
          <h3 className="text-sm font-bold text-slate-900 mb-3">Top active remediation workflows</h3>
          
          <div className="space-y-3 text-xs flex-1">
            <WorkflowRunRow title="Remove excessive permissions" runs="118 runs" onClick={() => onNavigate('risk')} />
            <WorkflowRunRow title="Disable dormant accounts" runs="97 runs" onClick={() => onNavigate('risk')} />
            <WorkflowRunRow title="Reassign orphaned app owners" runs="83 runs" onClick={() => onNavigate('identities')} />
            <WorkflowRunRow title="Enforce MFA for high-risk identities" runs="72 runs" onClick={() => onNavigate('compliance')} />
            <WorkflowRunRow title="Convert standing admin roles to JIT" runs="64 runs" onClick={() => onNavigate('rbac')} />
          </div>
        </div>

        {/* Card 3: Recent lifecycle events */}
        <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 flex flex-col justify-between">
          <div className="flex items-center justify-between mb-2">
            <h3 className="text-sm font-bold text-slate-900">Recent lifecycle events</h3>
          </div>

          <div className="h-36 my-1">
            <canvas ref={lifecycleChartRef}></canvas>
          </div>

          <div className="flex items-center justify-between pt-2 border-t border-slate-100 text-xs">
            <span className="flex items-center gap-1.5 text-slate-600">
              <span className="w-2 h-2 rounded-full bg-blue-600"></span> Joined
            </span>
            <span className="flex items-center gap-1.5 text-slate-600">
              <span className="w-2 h-2 rounded-full bg-purple-500"></span> Moved
            </span>
            <span className="flex items-center gap-1.5 text-slate-600">
              <span className="w-2 h-2 rounded-full bg-pink-500"></span> Left
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

const IssueRow = ({ label, count }) => (
  <div className="flex items-center justify-between py-0.5">
    <span className="text-slate-600 hover:text-slate-900 cursor-pointer">{label}</span>
    <span className="font-mono font-bold text-slate-900 text-[11px]">{count}</span>
  </div>
);

const RiskLegendRow = ({ color, label, percent, count }) => (
  <div className="flex items-center justify-between">
    <div className="flex items-center gap-2">
      <span className={`w-2 h-2 rounded-full ${color}`}></span>
      <span className="text-slate-600">{label}</span>
    </div>
    <div className="font-mono text-slate-500 text-[11px]">
      <span className="text-slate-400 mr-2">{percent}</span>
      <span className="font-bold text-slate-800">{count}</span>
    </div>
  </div>
);

const WorkflowRunRow = ({ title, runs, onClick }) => (
  <div
    onClick={onClick}
    className="flex items-center justify-between p-2 rounded-lg hover:bg-slate-50 cursor-pointer transition"
  >
    <span className="font-medium text-slate-700">{title}</span>
    <span className="font-mono font-semibold text-slate-500 text-[11px]">{runs}</span>
  </div>
);

// =========================================================================
// MODULE 1: IDENTITIES (IDENTITY CUBE CATALOG)
// =========================================================================
function IdentitiesModule({ onSelectEmployee, showToast }) {
  const [employees, setEmployees] = useState([]);
  const [search, setSearch] = useState('');
  const [dept, setDept] = useState('');

  useEffect(() => {
    load();
  }, [dept, search]);

  const load = async () => {
    try {
      const data = await apiRequest(`/employees?department=${dept}&search=${search}`);
      setEmployees(data.employees);
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  return (
    <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-base font-bold text-slate-900">Identity Cube Directory</h2>
          <p className="text-xs text-slate-500">Authoritative aggregation of employee records, roles, and connected target accounts</p>
        </div>
        <div className="flex gap-2 text-xs">
          <input
            type="text"
            placeholder="Search identity..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="px-3 py-1.5 rounded-lg border border-slate-200 text-xs bg-slate-50 focus:bg-white focus:outline-none"
          />
          <select
            value={dept}
            onChange={(e) => setDept(e.target.value)}
            className="px-3 py-1.5 rounded-lg border border-slate-200 text-xs bg-slate-50"
          >
            <option value="">All Departments</option>
            <option value="Engineering">Engineering</option>
            <option value="Finance">Finance</option>
            <option value="Human Resources">Human Resources</option>
            <option value="Sales">Sales</option>
          </select>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 text-slate-500 font-semibold border-b border-slate-200 text-[11px] uppercase">
            <tr>
              <th className="py-3 px-3">Identity Code</th>
              <th className="py-3 px-3">Full Name</th>
              <th className="py-3 px-3">Department & Title</th>
              <th className="py-3 px-3">Join Date</th>
              <th className="py-3 px-3">Status</th>
              <th className="py-3 px-3">Risk Score</th>
              <th className="py-3 px-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {employees.map(emp => (
              <tr key={emp.id} className="hover:bg-slate-50/80 transition">
                <td className="py-3 px-3 font-mono font-bold text-blue-600">{emp.employee_id}</td>
                <td className="py-3 px-3 font-semibold text-slate-800">{emp.first_name} {emp.last_name}</td>
                <td className="py-3 px-3 text-slate-600">{emp.department} • {emp.job_title}</td>
                <td className="py-3 px-3 font-mono text-slate-500">{emp.join_date}</td>
                <td className="py-3 px-3">
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                    emp.status === 'Active' ? 'bg-emerald-50 text-emerald-600 border border-emerald-200' : 'bg-slate-100 text-slate-600'
                  }`}>
                    {emp.status}
                  </span>
                </td>
                <td className="py-3 px-3 font-mono font-bold">
                  <span className={emp.risk_score >= 60 ? 'text-rose-600' : 'text-slate-700'}>
                    {emp.risk_score}/100 ({emp.risk_tier})
                  </span>
                </td>
                <td className="py-3 px-3 text-right">
                  <button
                    onClick={() => onSelectEmployee(emp.id)}
                    className="px-2.5 py-1 rounded bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold text-[11px] transition"
                  >
                    View Cube
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// =========================================================================
// MODULE 2: RBAC MATRIX MODULE
// =========================================================================
function RBACModule({ showToast }) {
  const [roles, setRoles] = useState([]);
  const [perms, setPerms] = useState([]);

  useEffect(() => {
    Promise.all([apiRequest('/rbac/roles'), apiRequest('/rbac/permissions')])
      .then(([r, p]) => {
        setRoles(r.roles);
        setPerms(p.permissions);
      })
      .catch(console.error);
  }, []);

  return (
    <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 space-y-4">
      <div>
        <h2 className="text-base font-bold text-slate-900">Role-Based Access Control (RBAC) Governance Matrix</h2>
        <p className="text-xs text-slate-500">System roles, permissions, and cross-application entitlement mappings</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {roles.map(r => (
          <div key={r.id} className="p-4 rounded-xl border border-slate-200 bg-slate-50/50 space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-bold text-sm text-slate-900">{r.name}</span>
              <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-blue-100 text-blue-700">
                {r.department}
              </span>
            </div>
            <p className="text-xs text-slate-500">{r.description}</p>
            <div className="pt-2 border-t border-slate-200/70 flex items-center justify-between text-xs text-slate-600 font-mono">
              <span>{r.member_count} Assigned Users</span>
              <span>{r.permission_count} Entitlements</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// =========================================================================
// MODULE 3: RISK & SOD ENGINE (With EMP102 Spotlight)
// =========================================================================
function RiskEngineModule({ onSelectEmployee, showToast, onRefresh }) {
  const [findings, setFindings] = useState([]);
  const [emp102, setEmp102] = useState(null);

  useEffect(() => {
    load();
  }, []);

  const load = async () => {
    try {
      const [fData, e102Data] = await Promise.all([
        apiRequest('/risk/findings'),
        apiRequest('/risk/employee/2')
      ]);
      setFindings(fData.findings);
      setEmp102(e102Data);
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  const remediate = async (id) => {
    try {
      const res = await apiRequest(`/risk/remediate/${id}`, { method: 'POST' });
      showToast(res.message, 'success');
      load();
      if (onRefresh) onRefresh();
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  return (
    <div className="space-y-5">
      {/* EMP102 Sample Spotlight as requested in the prompt */}
      {emp102 && (
        <div className="bg-gradient-to-r from-pink-50 via-white to-purple-50 border border-pink-200 rounded-2xl p-6 shadow-sm">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <span className="px-2.5 py-0.5 rounded-full text-xs font-bold bg-pink-100 text-pink-700 border border-pink-300">
                Sample Employee Risk Analysis
              </span>
              <h3 className="text-base font-bold text-slate-900">
                Employee: {emp102.employee_code} ({emp102.name})
              </h3>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-bold text-pink-700 uppercase">{emp102.risk_tier} risk</span>
              <span className="text-xl font-black font-mono text-pink-700 bg-white px-3 py-1 rounded-xl border border-pink-200 shadow-2xs">
                {emp102.risk_score}/100
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs mt-3">
            <div>
              <div className="font-bold text-slate-700 mb-2">Detected issues:</div>
              <div className="space-y-1.5">
                {emp102.detected_issues.map((issue, idx) => (
                  <div key={idx} className="flex justify-between p-2 rounded-lg bg-white border border-slate-200/80">
                    <span>• {issue.condition}:</span>
                    <span className="font-mono font-bold text-pink-600">+{issue.points}</span>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <div className="font-bold text-slate-700 mb-2">Recommended action:</div>
              <div className="p-3 rounded-lg bg-white border border-slate-200/80 text-slate-600 leading-relaxed mb-3">
                {emp102.recommended_action}
              </div>
              <button
                onClick={() => onSelectEmployee(emp102.employee_id)}
                className="px-4 py-2 rounded-xl text-xs font-bold bg-blue-600 hover:bg-blue-700 text-white shadow-sm transition"
              >
                Inspect Identity Details & Entitlements
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Active Findings Table */}
      <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 space-y-4">
        <h2 className="text-base font-bold text-slate-900">Active Detected Risk Findings ({findings.length})</h2>
        <div className="space-y-2.5">
          {findings.map(f => (
            <div key={f.id} className="p-3.5 rounded-xl border border-slate-200 bg-slate-50/40 flex items-center justify-between text-xs">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                    f.severity === 'Critical' ? 'bg-pink-100 text-pink-700 border border-pink-200' : 'bg-amber-100 text-amber-700 border border-amber-200'
                  }`}>
                    {f.severity}
                  </span>
                  <span className="font-bold text-slate-900">{f.condition_name}</span>
                  <span className="text-slate-400 font-mono">+{f.points} pts • {f.emp_code} ({f.first_name} {f.last_name})</span>
                </div>
                <div className="text-slate-500">{f.details}</div>
              </div>
              <button
                onClick={() => remediate(f.id)}
                className="px-3 py-1.5 rounded-lg bg-pink-50 hover:bg-pink-100 text-pink-700 border border-pink-200 font-bold transition"
              >
                Remediate
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// =========================================================================
// MODULE 4: ACCESS CERTIFICATION MODULE
// =========================================================================
function CertificationModule({ showToast, onRefresh }) {
  const [reviews, setReviews] = useState([]);

  useEffect(() => {
    load();
  }, []);

  const load = async () => {
    try {
      const data = await apiRequest('/certifications/reviews');
      setReviews(data.reviews);
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  const handleDecision = async (id, decision) => {
    try {
      const res = await apiRequest(`/certifications/reviews/${id}/decide`, {
        method: 'POST',
        body: JSON.stringify({ decision })
      });
      showToast(res.message, 'success');
      load();
      if (onRefresh) onRefresh();
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  return (
    <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 space-y-4">
      <div>
        <h2 className="text-base font-bold text-slate-900">Periodic Access Certification Campaign</h2>
        <p className="text-xs text-slate-500">Manager entitlement signoff aligned with ISO 27001 A.9.2.5 and NIST PR.AC-4</p>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 text-slate-500 font-semibold border-b border-slate-200 text-[11px] uppercase">
            <tr>
              <th className="py-3 px-3">Employee</th>
              <th className="py-3 px-3">Entitlement Target</th>
              <th className="py-3 px-3">Privilege Level</th>
              <th className="py-3 px-3">Status</th>
              <th className="py-3 px-3 text-right">Manager Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {reviews.map(r => (
              <tr key={r.id} className="hover:bg-slate-50/80 transition">
                <td className="py-3 px-3 font-semibold text-slate-800">{r.first_name} {r.last_name} ({r.emp_code})</td>
                <td className="py-3 px-3 text-slate-700 font-medium">{r.item_name}</td>
                <td className="py-3 px-3 font-mono text-slate-500">{r.access_level || 'Read-Write'}</td>
                <td className="py-3 px-3">
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                    r.decision === 'Approved' ? 'bg-emerald-50 text-emerald-700 border border-emerald-200' :
                    r.decision === 'Revoked' ? 'bg-rose-50 text-rose-700 border border-rose-200' :
                    'bg-amber-50 text-amber-700 border border-amber-200'
                  }`}>
                    {r.decision}
                  </span>
                </td>
                <td className="py-3 px-3 text-right">
                  {r.decision === 'Pending' ? (
                    <div className="flex justify-end gap-1.5">
                      <button
                        onClick={() => handleDecision(r.id, 'Approved')}
                        className="px-2.5 py-1 rounded bg-emerald-50 hover:bg-emerald-100 text-emerald-700 font-bold border border-emerald-200"
                      >
                        Approve
                      </button>
                      <button
                        onClick={() => handleDecision(r.id, 'Revoked')}
                        className="px-2.5 py-1 rounded bg-rose-50 hover:bg-rose-100 text-rose-700 font-bold border border-rose-200"
                      >
                        Revoke
                      </button>
                    </div>
                  ) : (
                    <span className="font-mono text-slate-400 text-[11px]">{r.decision}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// =========================================================================
// MODULE 6: JML WORKFLOW MODULE
// =========================================================================
function JMLStudioModule({ showToast, onRefresh }) {
  const [employees, setEmployees] = useState([]);
  const [targetId, setTargetId] = useState('');

  useEffect(() => {
    apiRequest('/employees').then(data => {
      setEmployees(data.employees);
      if (data.employees.length > 0) setTargetId(data.employees[0].id);
    });
  }, []);

  const handleLeaver = async () => {
    if (!targetId) return;
    try {
      const res = await apiRequest('/jml/leaver', {
        method: 'POST',
        body: JSON.stringify({ employee_id: targetId })
      });
      showToast(res.summary, 'success');
      if (onRefresh) onRefresh();
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  return (
    <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 space-y-4">
      <div>
        <h2 className="text-base font-bold text-slate-900">Joiner-Mover-Leaver (JML) Lifecycle Automation</h2>
        <p className="text-xs text-slate-500">Zero-trust offboarding and automated entitlement revocation</p>
      </div>

      <div className="p-4 rounded-xl border border-rose-200 bg-rose-50/30 space-y-3 text-xs">
        <div className="font-bold text-rose-800">Execute Instant Zero-Trust Leaver Offboarding</div>
        <p className="text-rose-600">Instantly terminates identity and revokes all application access across all connected systems.</p>
        <div className="flex gap-2">
          <select
            value={targetId}
            onChange={(e) => setTargetId(e.target.value)}
            className="flex-1 p-2 rounded-lg border border-slate-300 bg-white"
          >
            {employees.filter(e => e.status !== 'Terminated').map(e => (
              <option key={e.id} value={e.id}>{e.employee_id}: {e.first_name} {e.last_name} ({e.department})</option>
            ))}
          </select>
          <button
            onClick={handleLeaver}
            className="px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-700 text-white font-bold transition shadow-sm"
          >
            Execute Leaver
          </button>
        </div>
      </div>
    </div>
  );
}

// =========================================================================
// MODULE 5: COMPLIANCE MODULE
// =========================================================================
function ComplianceModule({ showToast }) {
  const [fw, setFw] = useState(null);

  useEffect(() => {
    apiRequest('/compliance/frameworks').then(setFw).catch(console.error);
  }, []);

  if (!fw) return <div className="text-xs text-slate-500">Loading compliance frameworks...</div>;

  return (
    <div className="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-6 space-y-4">
      <div>
        <h2 className="text-base font-bold text-slate-900">Audit & Regulatory Compliance Frameworks</h2>
        <p className="text-xs text-slate-500">Live control monitoring mapped to ISO 27001:2022 and NIST CSF 2.0</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {fw.iso27001.controls.map(c => (
          <div key={c.control_id} className="p-4 rounded-xl border border-slate-200 bg-slate-50/50 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-mono font-bold text-blue-600">{c.control_id}</span>
              <span className="font-bold text-emerald-600">{c.status} ({c.score}%)</span>
            </div>
            <div className="font-bold text-slate-800">{c.name}</div>
            <p className="text-slate-500 text-[11px]">{c.evidence}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

// =========================================================================
// EMPLOYEE DETAIL DRAWER
// =========================================================================
function EmployeeDetailDrawer({ employeeId, onClose, showToast, onRefresh }) {
  const [data, setData] = useState(null);

  useEffect(() => {
    apiRequest(`/employees/${employeeId}`).then(setData).catch(console.error);
  }, [employeeId]);

  if (!data) return null;
  const { employee, roles, permissions, application_accounts, risk_analysis } = data;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-xs">
      <div className="w-full max-w-lg bg-white h-full shadow-2xl p-6 overflow-y-auto space-y-5 text-xs">
        <div className="flex justify-between items-center pb-3 border-b border-slate-200">
          <div>
            <div className="font-bold text-base text-slate-900">{employee.first_name} {employee.last_name}</div>
            <div className="text-slate-500 font-mono">{employee.employee_id} • {employee.job_title} ({employee.department})</div>
          </div>
          <button onClick={onClose} className="p-1 rounded-lg text-slate-400 hover:text-slate-800 bg-slate-100">
            <Icon name="x" className="w-4 h-4" />
          </button>
        </div>

        {risk_analysis && (
          <div className="p-4 rounded-xl bg-pink-50/50 border border-pink-200 space-y-2">
            <div className="flex justify-between font-bold text-slate-800">
              <span>Risk Evaluation</span>
              <span className="text-pink-600 font-mono">{risk_analysis.risk_score}/100</span>
            </div>
            <div className="text-slate-600">{risk_analysis.recommended_action}</div>
          </div>
        )}

        <div>
          <div className="font-bold text-slate-800 mb-2 uppercase text-[10px] tracking-wider text-slate-400">Target Accounts</div>
          <div className="space-y-1.5">
            {application_accounts.map(a => (
              <div key={a.id} className="p-2.5 rounded-lg border border-slate-200 bg-slate-50 flex justify-between">
                <span className="font-semibold text-slate-800">{a.app_name}</span>
                <span className="font-mono text-blue-600">{a.access_level}</span>
              </div>
            ))}
          </div>
        </div>

        <div>
          <div className="font-bold text-slate-800 mb-2 uppercase text-[10px] tracking-wider text-slate-400">Assigned Roles</div>
          <div className="flex flex-wrap gap-1">
            {roles.map(r => (
              <span key={r.id} className="px-2.5 py-1 rounded bg-blue-50 text-blue-700 font-semibold border border-blue-200 text-xs">
                {r.name}
              </span>
            ))}
          </div>
        </div>

        <button onClick={onClose} className="w-full py-2 bg-slate-100 hover:bg-slate-200 rounded-xl font-bold text-slate-700">
          Close Identity Cube
        </button>
      </div>
    </div>
  );
}

// =========================================================================
// SAILPOINT INTERVIEW PREP MODAL
// =========================================================================
function SailPointInterviewModal({ onClose }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-xs p-4">
      <div className="w-full max-w-2xl bg-white rounded-2xl shadow-2xl p-6 space-y-4 max-h-[85vh] overflow-y-auto text-xs">
        <div className="flex justify-between items-center pb-2 border-b border-slate-200">
          <h3 className="font-bold text-base text-slate-900">SailPoint IGA Architecture Reference</h3>
          <button onClick={onClose} className="p-1 rounded-lg bg-slate-100 text-slate-400 hover:text-slate-800">
            <Icon name="x" className="w-4 h-4" />
          </button>
        </div>
        <p className="text-slate-600">
          Use this exact terminology to explain your project in interviews:
        </p>
        <ul className="space-y-2">
          <li className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
            <span className="font-bold text-blue-600">Identity Cube:</span> Central identity profile unifying HR attributes with target system accounts (AWS, SAP, Salesforce).
          </li>
          <li className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
            <span className="font-bold text-blue-600">JML Engine:</span> Provisioning and de-provisioning orchestration. Solves privilege creep during departmental transfers.
          </li>
          <li className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
            <span className="font-bold text-blue-600">Rule-Based SoD Engine:</span> Deterministic detection of toxic combinations (Maker-Checker, Developer in Production).
          </li>
          <li className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
            <span className="font-bold text-blue-600">Access Certification:</span> Periodic managerial entitlement sign-off mapped to ISO 27001 A.9.2.5.
          </li>
        </ul>
        <button onClick={onClose} className="w-full py-2 rounded-xl bg-blue-600 text-white font-bold hover:bg-blue-700">
          Close Reference
        </button>
      </div>
    </div>
  );
}

ReactDOM.render(<App />, document.getElementById('root'));
