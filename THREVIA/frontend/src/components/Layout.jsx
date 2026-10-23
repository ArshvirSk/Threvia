import React from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { LayoutDashboard, Search, Network, Bell, BrainCircuit, ShieldHalf, BookOpen, BarChart3, TrendingUp } from 'lucide-react';

const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/investigate', label: 'Investigate', icon: Search },
  { to: '/network', label: 'Network', icon: Network },
  { to: '/alerts', label: 'Alerts', icon: Bell },
  { to: '/model', label: 'Model Insights', icon: BrainCircuit },
  { to: '/forecast', label: 'Forecast', icon: TrendingUp },
  { to: '/benchmarks', label: 'Benchmarks', icon: BarChart3 },
  { to: '/how-it-works', label: 'How It Works', icon: BookOpen },
];

const Layout = () => (
  <div className="app-shell">
    <aside className="sidebar">
      <div className="sidebar-brand">
        <ShieldHalf size={26} color="var(--accent-primary)" />
        <div>
          <h1>THREVIA</h1>
          <p>Threat Intelligence</p>
        </div>
      </div>

      <nav className="sidebar-nav">
        {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            className={({ isActive }) => `nav-link ${isActive ? 'nav-link-active' : ''}`}
          >
            <Icon size={18} />
            <span>{label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-footer">
        <span className="live-dot" /> Live
      </div>
    </aside>

    <div className="app-content">
      <Outlet />
    </div>
  </div>
);

export default Layout;
