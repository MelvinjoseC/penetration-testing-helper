import React, { useState } from 'react';
import { HashRouter, Routes, Route, Link } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { ThemeProvider } from './context/ThemeContext';
import { Navigation } from './components/Navigation';

import Dashboard from './pages/Dashboard';
import Engagements from './pages/Engagements';
import ScanDetails from './pages/ScanDetails';
import FindingDetails from './pages/FindingDetails';
import AuditLogs from './pages/AuditLogs';
import TeamSettings from './pages/TeamSettings';

export default function App() {
  const [token, setToken] = useState<string | null>(localStorage.getItem('token'));
  
  // Auth Form State
  const [isRegister, setIsRegister] = useState(false);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [orgName, setOrgName] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const handleLogin = (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    
    const params = new URLSearchParams();
    params.append('username', email);
    params.append('password', password);

    fetch('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params,
    })
      .then(async (res) => {
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || 'Authentication failed.');
        }
        localStorage.setItem('token', data.access_token);
        setToken(data.access_token);
      })
      .catch((err) => setErrorMsg(err.message));
  };

  const handleRegister = (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');

    fetch('/api/v1/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        password,
        organization_name: orgName,
      }),
    })
      .then(async (res) => {
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || 'Registration failed.');
        }
        // Auto login on success
        const params = new URLSearchParams();
        params.append('username', email);
        params.append('password', password);
        return fetch('/api/v1/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: params,
        });
      })
      .then((res) => res?.json())
      .then((data) => {
        if (data && data.access_token) {
          localStorage.setItem('token', data.access_token);
          setToken(data.access_token);
        }
      })
      .catch((err) => setErrorMsg(err.message));
  };

  const handleLogout = () => {
    localStorage.removeItem('token');
    setToken(null);
  };

  const handleDevAutofill = () => {
    setIsRegister(false);
    setEmail('admin@local.test');
    setPassword('Password123!');
  };

  // Auth Gate
  if (!token) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-gray-950 p-4">
        <div className="w-full max-w-md bg-gray-900 border border-gray-800 rounded-lg p-8 shadow-2xl">
          <div className="flex flex-col items-center mb-6">
            <Shield className="w-12 h-12 text-blue-500 mb-2" />
            <h1 className="text-xl font-bold tracking-tight text-white">AI Penetration Testing</h1>
            <p className="text-gray-400 text-xs mt-1">Authorized internal compliance testing platform</p>
          </div>

          <form onSubmit={isRegister ? handleRegister : handleLogin} className="space-y-4">
            {isRegister && (
              <div>
                <label className="block text-xs font-semibold text-gray-400 mb-1">Organization Name</label>
                <input
                  type="text"
                  required
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  className="w-full bg-gray-950 border border-gray-800 rounded p-2 text-sm focus:outline-none focus:border-blue-500"
                  placeholder="Acme Corporation"
                />
              </div>
            )}
            <div>
              <label className="block text-xs font-semibold text-gray-400 mb-1">Operator Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full bg-gray-950 border border-gray-800 rounded p-2 text-sm focus:outline-none focus:border-blue-500"
                placeholder="operator@company.com"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-gray-400 mb-1">Secret Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full bg-gray-950 border border-gray-800 rounded p-2 text-sm focus:outline-none focus:border-blue-500"
                placeholder="••••••••"
              />
            </div>

            <div className="flex gap-2">
              <button
                type="submit"
                className="flex-grow bg-blue-600 hover:bg-blue-500 font-bold py-2 rounded text-sm transition"
              >
                {isRegister ? 'Register Administrative Tenant' : 'Authenticate Operator'}
              </button>
              
              {!isRegister && (
                <button
                  type="button"
                  onClick={handleDevAutofill}
                  className="bg-gray-800 hover:bg-gray-700 text-gray-300 font-semibold py-2 px-3 rounded text-xs border border-gray-700 transition"
                  title="Autofill default developer credentials"
                >
                  Quick Dev Autofill
                </button>
              )}
            </div>
          </form>

          {errorMsg && <p className="text-xs text-red-500 text-center mt-4 font-semibold">{errorMsg}</p>}

          <div className="text-center mt-6">
            <button
              onClick={() => {
                setIsRegister(!isRegister);
                setErrorMsg('');
              }}
              className="text-xs text-gray-400 hover:text-white underline transition"
            >
              {isRegister ? 'Already registered? Authenticate' : 'Register new security tenant'}
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <ThemeProvider>
      <HashRouter>
        <div className="min-h-screen bg-gray-950 text-gray-100 flex flex-col md:flex-row">
          <Navigation onLogout={handleLogout} />

          {/* Content Panel */}
          <main className="flex-1 p-6 md:p-8 overflow-y-auto">
            <Routes>
              <Route path="/" element={<Dashboard />} />
              <Route path="/engagements" element={<Engagements />} />
              <Route path="/scans" element={<ScanDetails />} />
              <Route path="/findings/:id" element={<FindingDetails />} />
              <Route path="/audit-logs" element={<AuditLogs />} />
              <Route path="/team" element={<TeamSettings />} />
            </Routes>
          </main>
        </div>
      </HashRouter>
    </ThemeProvider>
  );
}
