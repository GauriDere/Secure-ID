import React, { useState, useEffect, useRef } from 'react';

// API client pointing to proxy or backend
const API_BASE = '/api';

async function apiRequest(endpoint, options = {}) {
  const token = localStorage.getItem('secureid_token');
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { 'Authorization': `Bearer ${token}` } : {}),
    ...(options.headers || {})
  };

  const response = await fetch(`${API_BASE}${endpoint}`, {
    ...options,
    headers
  });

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

const Icon = ({ name, className = "w-5 h-5" }) => {
  const icons = {
    shield: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />,
    users: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z" />,
    key: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" />,
    alert: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />,
    checkCircle: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />,
    clipboard: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-6 9l2 2 4-4" />,
    workflow: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M8 7h12m0 0l-4-4m4 4l-4 4m0 6H4m0 0l4 4m-4-4l4-4" />,
    activity: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M13 10V3L4 14h7v7l9-11h-7z" />,
    fileText: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />,
    book: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 6.253v13m0-13C10.832 5.477 9.246 5 7.5 5S4.168 5.477 3 6.253v13C4.168 18.477 5.754 18 7.5 18s3.332.477 4.5 1.253m0-13C13.168 5.477 14.754 5 16.5 5c1.747 0 3.332.477 4.5 1.253v13C19.832 18.477 18.247 18 16.5 18c-1.746 0-3.332.477-4.5 1.253" />,
    refresh: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />,
    download: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />,
    plus: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 4v16m8-8H4" />,
    search: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />,
    x: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M6 18L18 6M6 6l12 12" />,
    inbox: <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M20 13V6a2 2 0 00-2-2H6a2 2 0 00-2 2v7m16 0v5a2 2 0 01-2 2H6a2 2 0 01-2-2v-5m16 0h-2.586a1 1 0 00-.707.293l-2.414 2.414a1 1 0 01-.707.293h-3.172a1 1 0 01-.707-.293l-2.414-2.414A1 1 0 006.586 13H4" />
  };
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor">
      {icons[name] || icons.shield}
    </svg>
  );
};

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [stats, setStats] = useState(null);
  const [toast, setToast] = useState(null);

  const showToast = (message, type = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  };

  useEffect(() => {
    apiRequest('/dashboard/stats')
      .then(setStats)
      .catch(console.error);
  }, []);

  return (
    <div className="flex h-screen bg-slate-950 text-slate-100">
      {/* Toast Notification */}
      {toast && (
        <div className={`fixed bottom-6 right-6 z-50 flex items-center gap-3 px-4 py-3 rounded-lg shadow-2xl border backdrop-blur-md ${
          toast.type === 'error' ? 'bg-rose-950/90 border-rose-500/50 text-rose-200' : 'bg-slate-900/90 border-sky-500/50 text-sky-200'
        }`}>
          <Icon name="checkCircle" className="w-5 h-5 text-sky-400" />
          <span className="text-sm font-medium">{toast.message}</span>
        </div>
      )}

      {/* Sidebar */}
      <aside className="w-64 bg-slate-900 border-r border-slate-800 flex flex-col p-4">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-sky-600 to-indigo-600 flex items-center justify-center">
            <Icon name="shield" className="w-6 h-6 text-white" />
          </div>
          <div>
            <div className="font-bold text-base">SecureID</div>
            <div className="text-[11px] text-slate-400">Identity Governance (IGA)</div>
          </div>
        </div>

        <nav className="space-y-1 text-sm font-medium">
          <button onClick={() => setActiveTab('dashboard')} className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg ${activeTab === 'dashboard' ? 'bg-sky-500/20 text-sky-400' : 'text-slate-400 hover:text-white'}`}>
            <Icon name="activity" className="w-4 h-4" />
            <span>Dashboard</span>
          </button>
          <button onClick={() => setActiveTab('employees')} className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg ${activeTab === 'employees' ? 'bg-sky-500/20 text-sky-400' : 'text-slate-400 hover:text-white'}`}>
            <Icon name="users" className="w-4 h-4" />
            <span>Employee Identities</span>
          </button>
          <button onClick={() => setActiveTab('rbac')} className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg ${activeTab === 'rbac' ? 'bg-sky-500/20 text-sky-400' : 'text-slate-400 hover:text-white'}`}>
            <Icon name="key" className="w-4 h-4" />
            <span>Roles & RBAC</span>
          </button>
          <button onClick={() => setActiveTab('risk')} className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg ${activeTab === 'risk' ? 'bg-sky-500/20 text-sky-400' : 'text-slate-400 hover:text-white'}`}>
            <Icon name="alert" className="w-4 h-4" />
            <span>Risk Detection</span>
          </button>
          <button onClick={() => setActiveTab('certifications')} className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg ${activeTab === 'certifications' ? 'bg-sky-500/20 text-sky-400' : 'text-slate-400 hover:text-white'}`}>
            <Icon name="clipboard" className="w-4 h-4" />
            <span>Access Certification</span>
          </button>
          <button onClick={() => setActiveTab('jml')} className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg ${activeTab === 'jml' ? 'bg-sky-500/20 text-sky-400' : 'text-slate-400 hover:text-white'}`}>
            <Icon name="workflow" className="w-4 h-4" />
            <span>JML Automation</span>
          </button>
          <button onClick={() => setActiveTab('compliance')} className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg ${activeTab === 'compliance' ? 'bg-sky-500/20 text-sky-400' : 'text-slate-400 hover:text-white'}`}>
            <Icon name="fileText" className="w-4 h-4" />
            <span>Audit & Compliance</span>
          </button>
        </nav>
      </aside>

      {/* Main Container */}
      <main className="flex-1 flex flex-col p-6 overflow-y-auto">
        <header className="flex justify-between items-center mb-6">
          <h1 className="text-xl font-bold">SecureID Governance Console</h1>
          <a href="http://127.0.0.1:5000" target="_blank" rel="noreferrer" className="text-xs bg-sky-500 hover:bg-sky-600 px-3 py-1.5 rounded-lg text-white font-semibold">
            Open Live Flask Portal
          </a>
        </header>

        {stats ? (
          <div className="grid grid-cols-4 gap-4">
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
              <div className="text-xs text-slate-400">Total Identities</div>
              <div className="text-2xl font-bold font-mono mt-1 text-sky-400">{stats.total_employees}</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
              <div className="text-xs text-slate-400">High Risk Accounts</div>
              <div className="text-2xl font-bold font-mono mt-1 text-rose-400">{stats.high_risk_accounts}</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
              <div className="text-xs text-slate-400">Pending Reviews</div>
              <div className="text-2xl font-bold font-mono mt-1 text-amber-400">{stats.pending_access_reviews}</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
              <div className="text-xs text-slate-400">Compliance Score</div>
              <div className="text-2xl font-bold font-mono mt-1 text-emerald-400">{stats.compliance_score}%</div>
            </div>
          </div>
        ) : (
          <div className="text-slate-400">Connecting to SecureID API...</div>
        )}
      </main>
    </div>
  );
}
