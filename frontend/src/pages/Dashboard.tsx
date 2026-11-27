import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { CheckSquare, Square, CheckCircle, AlertTriangle, ShieldAlert } from 'lucide-react';

interface Finding {
  id: string;
  title: string;
  severity: string;
  confidence: string;
  status?: string;
  scanner: string;
  created_at: string;
}

interface Scan {
  id: string;
  target: string;
  status: string;
  profile: string;
  scheduled_at?: string;
}

export default function Dashboard() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState<string>('All');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkStatus, setBulkStatus] = useState<string>('Resolved');
  const [bulkProcessing, setBulkProcessing] = useState(false);
  const [bulkSuccessMsg, setBulkSuccessMsg] = useState('');

  const loadData = () => {
    const token = localStorage.getItem('token');
    if (!token) return;

    const headers = { Authorization: `Bearer ${token}` };

    Promise.all([
      fetch('/api/v1/findings', { headers }).then((res) => res.json()),
      fetch('/api/v1/scans', { headers }).then((res) => res.json()),
    ])
      .then(([findingsData, scansData]) => {
        if (Array.isArray(findingsData)) setFindings(findingsData);
        if (Array.isArray(scansData)) setScans(scansData);
      })
      .catch((err) => console.error(err))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadData();
  }, []);

  const counts = findings.reduce(
    (acc, f) => {
      acc[f.severity] = (acc[f.severity] || 0) + 1;
      return acc;
    },
    { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 } as Record<string, number>
  );

  const filteredFindings = findings.filter(
    (f) => severityFilter === 'All' || f.severity.toLowerCase() === severityFilter.toLowerCase()
  );

  const toggleSelectAll = () => {
    if (selectedIds.length === filteredFindings.length) {
      setSelectedIds([]);
    } else {
      setSelectedIds(filteredFindings.map((f) => f.id));
    }
  };

  const toggleSelectFinding = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleBulkTriage = () => {
    if (selectedIds.length === 0) return;
    setBulkProcessing(true);
    setBulkSuccessMsg('');

    fetch('/api/v1/findings/bulk-triage', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${localStorage.getItem('token')}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        finding_ids: selectedIds,
        status: bulkStatus,
        remediation: `Bulk updated via Security Command Center to ${bulkStatus}`,
      }),
    })
      .then((res) => res.json())
      .then((data) => {
        setBulkSuccessMsg(`Successfully updated ${data.updated_count || selectedIds.length} findings to ${bulkStatus}`);
        setSelectedIds([]);
        loadData();
        setTimeout(() => setBulkSuccessMsg(''), 4000);
      })
      .catch((err) => console.error(err))
      .finally(() => setBulkProcessing(false));
  };

  if (loading) {
    return <div className="text-center py-10 text-gray-400">Loading security intelligence...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Security Command Center</h1>
          <p className="text-gray-400 text-sm">Real-time threat status & scan posture</p>
        </div>

        {/* Severity Filter Pills */}
        <div className="flex flex-wrap gap-1.5 bg-gray-900 p-1 rounded-lg border border-gray-800">
          {['All', 'Critical', 'High', 'Medium', 'Low', 'Info'].map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={`px-3 py-1 rounded-md text-xs font-semibold transition ${
                severityFilter === sev
                  ? 'bg-blue-600 text-white'
                  : 'text-gray-400 hover:text-white hover:bg-gray-800'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
        {[
          { label: 'Critical', count: counts.Critical, color: 'border-red-600/60 bg-red-950/20 text-red-400' },
          { label: 'High', count: counts.High, color: 'border-orange-500/60 bg-orange-950/20 text-orange-400' },
          { label: 'Medium', count: counts.Medium, color: 'border-yellow-500/60 bg-yellow-950/20 text-yellow-300' },
          { label: 'Low', count: counts.Low, color: 'border-blue-500/60 bg-blue-950/20 text-blue-400' },
          { label: 'Info', count: counts.Info, color: 'border-emerald-500/60 bg-emerald-950/20 text-emerald-400' },
        ].map((stat) => (
          <div key={stat.label} className={`p-4 border rounded-xl shadow-sm ${stat.color}`}>
            <p className="text-xs font-medium tracking-wide uppercase opacity-80">{stat.label}</p>
            <p className="text-3xl font-extrabold mt-1">{stat.count}</p>
          </div>
        ))}
      </div>

      {/* Bulk Triage Action Bar */}
      {selectedIds.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-4 p-4 bg-blue-950/40 border border-blue-800/80 rounded-xl">
          <div className="flex items-center space-x-2 text-sm text-blue-200">
            <CheckCircle className="w-5 h-5 text-blue-400" />
            <span className="font-semibold">{selectedIds.length} findings selected</span>
          </div>

          <div className="flex items-center space-x-3">
            <select
              value={bulkStatus}
              onChange={(e) => setBulkStatus(e.target.value)}
              className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-1.5 text-xs text-white"
            >
              <option value="Resolved">Mark Resolved</option>
              <option value="Confirmed">Mark Confirmed</option>
              <option value="False Positive">Mark False Positive</option>
              <option value="Risk Accepted">Risk Accepted</option>
            </select>

            <button
              onClick={handleBulkTriage}
              disabled={bulkProcessing}
              className="px-4 py-1.5 bg-blue-600 hover:bg-blue-500 text-white font-semibold text-xs rounded-lg transition disabled:opacity-50"
            >
              {bulkProcessing ? 'Applying...' : 'Apply Bulk Triage'}
            </button>
          </div>
        </div>
      )}

      {bulkSuccessMsg && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-800 rounded-lg text-emerald-300 text-xs font-medium">
          {bulkSuccessMsg}
        </div>
      )}

      {/* Grid: Scans & Findings */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Scans Status */}
        <div className="bg-gray-900/60 border border-gray-800 rounded-xl p-6">
          <div className="flex justify-between items-center mb-4">
            <h2 className="text-base font-bold text-white">Scan Pipeline Posture</h2>
            <Link to="/scans" className="text-xs text-blue-400 hover:underline">
              View all
            </Link>
          </div>
          {scans.length === 0 ? (
            <p className="text-gray-400 text-sm">No scans configured yet.</p>
          ) : (
            <div className="space-y-3">
              {scans.slice(0, 5).map((scan) => (
                <div key={scan.id} className="flex justify-between items-center p-3 bg-gray-950/80 rounded-lg border border-gray-800">
                  <div>
                    <p className="text-sm font-semibold text-gray-200">{scan.target}</p>
                    <p className="text-xs text-gray-400">{scan.profile.toUpperCase()} Profile</p>
                  </div>
                  <span
                    className={`px-2.5 py-1 text-xs font-semibold rounded-full ${
                      scan.status === 'completed'
                        ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                        : scan.status === 'running'
                        ? 'bg-blue-950 text-blue-400 border border-blue-800'
                        : 'bg-yellow-950 text-yellow-400 border border-yellow-800'
                    }`}
                  >
                    {scan.status}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Findings with Checkbox Selection */}
        <div className="bg-gray-900/60 border border-gray-800 rounded-xl p-6">
          <div className="flex justify-between items-center mb-4">
            <div className="flex items-center space-x-2">
              <button
                onClick={toggleSelectAll}
                className="text-gray-400 hover:text-white"
                title="Select all filtered findings"
              >
                {selectedIds.length === filteredFindings.length && filteredFindings.length > 0 ? (
                  <CheckSquare className="w-4 h-4 text-blue-400" />
                ) : (
                  <Square className="w-4 h-4" />
                )}
              </button>
              <h2 className="text-base font-bold text-white">
                Findings ({filteredFindings.length})
              </h2>
            </div>
          </div>

          {filteredFindings.length === 0 ? (
            <p className="text-gray-400 text-sm">No findings discovered for selected filter.</p>
          ) : (
            <div className="space-y-3 max-h-[460px] overflow-y-auto pr-1">
              {filteredFindings.map((finding) => (
                <div
                  key={finding.id}
                  className={`flex items-start gap-3 p-3 rounded-lg border transition ${
                    selectedIds.includes(finding.id)
                      ? 'bg-blue-950/30 border-blue-800'
                      : 'bg-gray-950/80 hover:bg-gray-900 border-gray-800'
                  }`}
                >
                  <button
                    onClick={() => toggleSelectFinding(finding.id)}
                    className="mt-1 text-gray-400 hover:text-white"
                  >
                    {selectedIds.includes(finding.id) ? (
                      <CheckSquare className="w-4 h-4 text-blue-400" />
                    ) : (
                      <Square className="w-4 h-4" />
                    )}
                  </button>

                  <Link to={`/findings/${finding.id}`} className="flex-1 min-w-0">
                    <div className="flex justify-between items-start gap-2">
                      <p className="text-sm font-semibold text-gray-200 truncate hover:text-blue-400 transition">
                        {finding.title}
                      </p>
                      <span
                        className={`px-2 py-0.5 text-xs font-semibold rounded shrink-0 ${
                          finding.severity === 'Critical'
                            ? 'bg-red-950 text-red-400 border border-red-800'
                            : finding.severity === 'High'
                            ? 'bg-orange-950 text-orange-400 border border-orange-800'
                            : finding.severity === 'Medium'
                            ? 'bg-yellow-950 text-yellow-400 border border-yellow-800'
                            : 'bg-gray-800 text-gray-400'
                        }`}
                      >
                        {finding.severity}
                      </span>
                    </div>
                    <div className="flex items-center gap-3 text-xs text-gray-500 mt-1">
                      <span>Scanner: {finding.scanner}</span>
                      {finding.status && (
                        <span className="text-gray-400">&bull; Status: {finding.status}</span>
                      )}
                    </div>
                  </Link>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
