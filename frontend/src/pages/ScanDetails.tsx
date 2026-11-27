import React, { useState, useEffect } from 'react';
import { RefreshCw, Clock, CheckCircle2, AlertCircle, PlayCircle, Calendar, ChevronDown, ChevronRight, ShieldCheck } from 'lucide-react';

interface Scan {
  id: string;
  engagement_id: string;
  target: string;
  profile: string;
  status: string;
  scheduled_at?: string;
  cron_expression?: string;
  created_at: string;
  updated_at?: string;
}

export default function ScanDetails() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const fetchScans = (showIndicator = false) => {
    if (showIndicator) setRefreshing(true);
    const headers = {
      Authorization: `Bearer ${localStorage.getItem('token')}`,
    };
    fetch('/api/v1/scans', { headers })
      .then((res) => res.json())
      .then((data) => {
        if (Array.isArray(data)) setScans(data);
      })
      .catch((err) => console.error(err))
      .finally(() => {
        setLoading(false);
        if (showIndicator) setTimeout(() => setRefreshing(false), 500);
      });
  };

  useEffect(() => {
    fetchScans();
    const interval = setInterval(() => fetchScans(false), 5000);
    return () => clearInterval(interval);
  }, []);

  const runningCount = scans.filter((s) => s.status === 'running').length;
  const completedCount = scans.filter((s) => s.status === 'completed').length;
  const scheduledCount = scans.filter((s) => s.status === 'scheduled').length;

  if (loading) {
    return <div className="text-center py-10 text-gray-400">Loading scan pipeline...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Security Scan Pipeline</h1>
          <p className="text-gray-400 text-sm">Real-time worker execution timeline and scheduled jobs</p>
        </div>
        <button
          onClick={() => fetchScans(true)}
          disabled={refreshing}
          className="flex items-center space-x-2 bg-gray-900 hover:bg-gray-800 text-gray-300 font-semibold py-2 px-4 border border-gray-700 rounded-lg text-xs transition"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-blue-400' : ''}`} />
          <span>{refreshing ? 'Refreshing...' : 'Refresh Pipeline'}</span>
        </button>
      </div>

      {/* Progress Metric Badges */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-gray-900/60 border border-gray-800 p-4 rounded-xl flex items-center justify-between">
          <div>
            <p className="text-xs font-semibold text-gray-400 uppercase">Active Running</p>
            <p className="text-2xl font-bold text-blue-400 mt-1">{runningCount}</p>
          </div>
          <PlayCircle className="w-8 h-8 text-blue-500/60" />
        </div>
        <div className="bg-gray-900/60 border border-gray-800 p-4 rounded-xl flex items-center justify-between">
          <div>
            <p className="text-xs font-semibold text-gray-400 uppercase">Completed Scans</p>
            <p className="text-2xl font-bold text-emerald-400 mt-1">{completedCount}</p>
          </div>
          <CheckCircle2 className="w-8 h-8 text-emerald-500/60" />
        </div>
        <div className="bg-gray-900/60 border border-gray-800 p-4 rounded-xl flex items-center justify-between">
          <div>
            <p className="text-xs font-semibold text-gray-400 uppercase">Scheduled Cron</p>
            <p className="text-2xl font-bold text-purple-400 mt-1">{scheduledCount}</p>
          </div>
          <Calendar className="w-8 h-8 text-purple-500/60" />
        </div>
      </div>

      {/* Scans List */}
      <div className="bg-gray-900/60 border border-gray-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-gray-800 flex justify-between items-center">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider">All Dispatched Jobs</h2>
          <span className="text-xs text-gray-500">Auto-refresh: 5s polling active</span>
        </div>

        {scans.length === 0 ? (
          <div className="px-6 py-12 text-center text-sm text-gray-500">
            No scan jobs found. Create an engagement and trigger a scan to begin.
          </div>
        ) : (
          <div className="divide-y divide-gray-800/80">
            {scans.map((scan) => {
              const isExpanded = expandedId === scan.id;
              return (
                <div key={scan.id} className="hover:bg-gray-950/40 transition">
                  <div
                    onClick={() => setExpandedId(isExpanded ? null : scan.id)}
                    className="px-6 py-4 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 cursor-pointer"
                  >
                    <div className="flex items-center space-x-3">
                      {isExpanded ? (
                        <ChevronDown className="w-4 h-4 text-blue-400 shrink-0" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-gray-500 shrink-0" />
                      )}
                      <div>
                        <p className="text-sm font-semibold text-white">{scan.target}</p>
                        <div className="flex items-center gap-2 text-xs text-gray-400 mt-0.5">
                          <span className="font-mono text-gray-500">{scan.id.slice(0, 8)}...</span>
                          <span>&bull; Profile: {scan.profile.toUpperCase()}</span>
                          {scan.cron_expression && (
                            <span className="text-purple-400">&bull; Cron: {scan.cron_expression}</span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center space-x-4">
                      <span className="text-xs text-gray-400">
                        {new Date(scan.created_at).toLocaleTimeString()}
                      </span>
                      <span
                        className={`px-2.5 py-1 text-xs font-bold rounded-full ${
                          scan.status === 'completed'
                            ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                            : scan.status === 'running'
                            ? 'bg-blue-950 text-blue-400 border border-blue-800 animate-pulse'
                            : scan.status === 'scheduled'
                            ? 'bg-purple-950 text-purple-400 border border-purple-800'
                            : 'bg-red-950 text-red-400 border border-red-800'
                        }`}
                      >
                        {scan.status.toUpperCase()}
                      </span>
                    </div>
                  </div>

                  {/* Expanded Execution Timeline Accordion */}
                  {isExpanded && (
                    <div className="px-10 py-4 bg-gray-950/60 border-t border-gray-800/80 text-xs text-gray-300 space-y-3">
                      <p className="font-semibold text-gray-400 uppercase text-[11px] tracking-wider">
                        Scan Execution Stages
                      </p>
                      <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                        <div className="p-3 bg-gray-900 border border-gray-800 rounded-lg">
                          <div className="flex items-center space-x-2 text-emerald-400 font-semibold mb-1">
                            <ShieldCheck className="w-3.5 h-3.5" />
                            <span>1. Scope Check</span>
                          </div>
                          <p className="text-[11px] text-gray-400">Anti-SSRF & Bogon Guard Passed</p>
                        </div>
                        <div className="p-3 bg-gray-900 border border-gray-800 rounded-lg">
                          <div className="flex items-center space-x-2 text-emerald-400 font-semibold mb-1">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            <span>2. Passive Recon</span>
                          </div>
                          <p className="text-[11px] text-gray-400">Subdomains & DNS SPF/DMARC</p>
                        </div>
                        <div className="p-3 bg-gray-900 border border-gray-800 rounded-lg">
                          <div className="flex items-center space-x-2 text-emerald-400 font-semibold mb-1">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            <span>3. Inspection</span>
                          </div>
                          <p className="text-[11px] text-gray-400">HTTP, TLS & Security Headers</p>
                        </div>
                        <div className="p-3 bg-gray-900 border border-gray-800 rounded-lg">
                          <div className="flex items-center space-x-2 text-emerald-400 font-semibold mb-1">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            <span>4. Normalization</span>
                          </div>
                          <p className="text-[11px] text-gray-400">Deduplication & DB Commit</p>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
