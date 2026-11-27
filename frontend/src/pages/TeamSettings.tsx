import React, { useState, useEffect } from 'react';
import { Users, UserPlus, ShieldCheck, Trash2, Mail, Key } from 'lucide-react';

interface Member {
  id: string;
  email: string;
  role: string;
  is_active: boolean;
  created_at: string;
}

export default function TeamSettings() {
  const [members, setMembers] = useState<Member[]>([]);
  const [loading, setLoading] = useState(true);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('tester');
  const [inviting, setInviting] = useState(false);
  const [msg, setMsg] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const fetchMembers = () => {
    const headers = { Authorization: `Bearer ${localStorage.getItem('token')}` };
    fetch('/api/v1/organizations/members', { headers })
      .then((res) => res.json())
      .then((data) => {
        if (Array.isArray(data)) setMembers(data);
      })
      .catch((err) => console.error(err))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    fetchMembers();
  }, []);

  const handleInvite = (e: React.FormEvent) => {
    e.preventDefault();
    setInviting(true);
    setMsg('');
    setErrorMsg('');

    fetch('/api/v1/organizations/members', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${localStorage.getItem('token')}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ email, password, role }),
    })
      .then(async (res) => {
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Failed to add team member');
        setMsg(`Added ${data.email} as ${data.role}`);
        setEmail('');
        setPassword('');
        fetchMembers();
        setTimeout(() => setMsg(''), 4000);
      })
      .catch((err) => setErrorMsg(err.message))
      .finally(() => setInviting(false));
  };

  const handleRoleChange = (userId: string, newRole: string) => {
    fetch(`/api/v1/organizations/members/${userId}`, {
      method: 'PATCH',
      headers: {
        Authorization: `Bearer ${localStorage.getItem('token')}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ role: newRole }),
    })
      .then((res) => {
        if (!res.ok) throw new Error('Role update failed');
        fetchMembers();
      })
      .catch((err) => alert(err.message));
  };

  const handleRemove = (userId: string) => {
    if (!window.confirm('Are you sure you want to remove this member?')) return;

    fetch(`/api/v1/organizations/members/${userId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${localStorage.getItem('token')}` },
    })
      .then((res) => {
        if (!res.ok) throw new Error('Failed to remove member');
        fetchMembers();
      })
      .catch((err) => alert(err.message));
  };

  if (loading) {
    return <div className="text-center py-10 text-gray-400">Loading team members...</div>;
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">Team & Organization Settings</h1>
        <p className="text-gray-400 text-sm">Manage team access permissions and invite security analysts</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Member Roster */}
        <div className="lg:col-span-2 bg-gray-900/60 border border-gray-800 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-gray-800 flex justify-between items-center">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider">Active Team Roster</h2>
            <span className="text-xs text-gray-400">{members.length} members</span>
          </div>

          <div className="divide-y divide-gray-800/80">
            {members.map((member) => (
              <div key={member.id} className="px-6 py-4 flex items-center justify-between gap-4">
                <div className="flex items-center space-x-3">
                  <div className="w-9 h-9 rounded-full bg-blue-950/80 border border-blue-800/80 flex items-center justify-center text-blue-400 font-bold text-xs uppercase">
                    {member.email.slice(0, 2)}
                  </div>
                  <div>
                    <p className="text-sm font-semibold text-white">{member.email}</p>
                    <p className="text-xs text-gray-500">
                      Joined {new Date(member.created_at).toLocaleDateString()}
                    </p>
                  </div>
                </div>

                <div className="flex items-center space-x-3">
                  <select
                    value={member.role}
                    onChange={(e) => handleRoleChange(member.id, e.target.value)}
                    className="bg-gray-950 border border-gray-700 rounded-lg px-2.5 py-1 text-xs text-gray-200"
                  >
                    <option value="admin">Admin</option>
                    <option value="tester">Tester</option>
                    <option value="viewer">Viewer</option>
                  </select>

                  <button
                    onClick={() => handleRemove(member.id)}
                    className="p-1.5 text-gray-500 hover:text-red-400 transition"
                    title="Remove member"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right Col: Invite Form */}
        <div className="bg-gray-900/60 border border-gray-800 rounded-xl p-6 h-fit space-y-4">
          <div className="flex items-center space-x-2 text-white font-bold text-sm">
            <UserPlus className="w-4 h-4 text-blue-400" />
            <span>Invite New Analyst</span>
          </div>

          <form onSubmit={handleInvite} className="space-y-4">
            <div>
              <label className="block text-xs font-semibold text-gray-400 mb-1">Email Address</label>
              <div className="relative">
                <Mail className="w-4 h-4 absolute left-3 top-2.5 text-gray-500" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@security.org"
                  className="w-full bg-gray-950 border border-gray-800 rounded-lg pl-9 pr-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-gray-400 mb-1">Initial Password</label>
              <div className="relative">
                <Key className="w-4 h-4 absolute left-3 top-2.5 text-gray-500" />
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Minimum 8 characters with digit"
                  className="w-full bg-gray-950 border border-gray-800 rounded-lg pl-9 pr-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-gray-400 mb-1">Access Role</label>
              <select
                value={role}
                onChange={(e) => setRole(e.target.value)}
                className="w-full bg-gray-950 border border-gray-800 rounded-lg p-2 text-xs text-white focus:outline-none focus:border-blue-500"
              >
                <option value="tester">Tester (Create scans, view & triage findings)</option>
                <option value="admin">Admin (Manage team, webhooks & delete)</option>
                <option value="viewer">Viewer (Read-only reports & findings)</option>
              </select>
            </div>

            <button
              type="submit"
              disabled={inviting}
              className="w-full bg-blue-600 hover:bg-blue-500 text-white font-semibold py-2 rounded-lg text-xs transition disabled:opacity-50"
            >
              {inviting ? 'Adding Member...' : 'Add Team Member'}
            </button>
          </form>

          {msg && (
            <div className="p-3 bg-emerald-950/40 border border-emerald-800 rounded-lg text-emerald-300 text-xs">
              {msg}
            </div>
          )}
          {errorMsg && (
            <div className="p-3 bg-red-950/40 border border-red-800 rounded-lg text-red-300 text-xs">
              {errorMsg}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
