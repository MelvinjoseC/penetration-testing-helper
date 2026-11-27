import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Shield, LayoutDashboard, Target, ListCollapse, FileText, Users, LogOut } from 'lucide-react';
import { ThemeToggle } from './ThemeToggle';

interface NavigationProps {
  onLogout: () => void;
}

export const Navigation: React.FC<NavigationProps> = ({ onLogout }) => {
  const location = useLocation();

  const navItems = [
    { name: 'Dashboard', path: '/', icon: LayoutDashboard },
    { name: 'Engagements', path: '/engagements', icon: Target },
    { name: 'Scan Pipeline', path: '/scans', icon: ListCollapse },
    { name: 'Audit Logs', path: '/audit-logs', icon: FileText },
    { name: 'Team & Settings', path: '/team', icon: Users },
  ];

  return (
    <aside className="w-full md:w-64 bg-gray-900 border-r border-gray-800 p-6 flex flex-col justify-between">
      <div className="space-y-6">
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center space-x-3">
            <Shield className="w-8 h-8 text-blue-500" />
            <div>
              <p className="font-bold text-sm tracking-tight text-white">ORCHESTRATOR</p>
              <span className="text-[10px] bg-blue-950 text-blue-400 font-bold px-1.5 py-0.5 rounded border border-blue-900">
                ENTERPRISE
              </span>
            </div>
          </div>
          <ThemeToggle />
        </div>

        <nav className="space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = location.pathname === item.path || (item.path !== '/' && location.pathname.startsWith(item.path));
            return (
              <Link
                key={item.path}
                to={item.path}
                className={`flex items-center space-x-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                  isActive
                    ? 'bg-blue-600/20 text-blue-400 border border-blue-500/30'
                    : 'text-gray-400 hover:text-white hover:bg-gray-800/60'
                }`}
              >
                <Icon className={`w-4 h-4 ${isActive ? 'text-blue-400' : 'text-gray-400'}`} />
                <span>{item.name}</span>
              </Link>
            );
          })}
        </nav>
      </div>

      <div className="pt-6 border-t border-gray-800/80">
        <button
          onClick={onLogout}
          className="w-full flex items-center space-x-3 px-3 py-2 text-gray-400 hover:text-red-400 rounded-lg text-sm font-medium hover:bg-red-950/20 transition"
        >
          <LogOut className="w-4 h-4" />
          <span>Sign Out</span>
        </button>
      </div>
    </aside>
  );
};
