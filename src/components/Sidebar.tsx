import React, { useState } from 'react';
import { AuthSession, NavSection, SystemStatus } from '../types/soc';
import { TENANTS } from '../data/mockSocData';

interface SidebarProps {
  activeSection: NavSection;
  onNavigate: (section: NavSection) => void;
  activeTenantId: string;
  onSelectTenant: (id: string) => void;
  systemStatus: SystemStatus;
  authSession?: AuthSession | null;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_GROUPS: Array<{
  heading: string;
  items: Array<{ id: NavSection; label: string; icon: string }>;
}> = [
  {
    heading: 'OVERVIEW',
    items: [
      { id: 'dashboard', label: 'Dashboard', icon: 'grid_view' },
      { id: 'threat-detection', label: 'Threat detection', icon: 'security' },
      { id: 'incidents', label: 'Incidents', icon: 'notifications_active' },
      { id: 'ai-investigation', label: 'AI investigation', icon: 'auto_awesome' },
    ],
  },
  {
    heading: 'OPERATIONS',
    items: [
      { id: 'simulation-lab', label: 'Simulation lab', icon: 'science' },
      { id: 'response-queue', label: 'Response queue', icon: 'inbox' },
      { id: 'log-management', label: 'Log management', icon: 'database' },
      { id: 'performance', label: 'Performance', icon: 'pulse_alert' },
      { id: 'audit-trail', label: 'Audit trail', icon: 'fingerprint' },
    ],
  },
  {
    heading: 'SYSTEM',
    items: [{ id: 'settings', label: 'Settings', icon: 'tune' }],
  },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activeSection,
  onNavigate,
  activeTenantId,
  onSelectTenant,
  systemStatus,
  authSession,
  mobileOpen,
  onCloseMobile,
}) => {
  const [tenantMenuOpen, setTenantMenuOpen] = useState(false);
  const currentTenant = TENANTS.find((t) => t.id === activeTenantId) ?? TENANTS[0];

  const handleNavClick = (section: NavSection) => {
    onNavigate(section);
    onCloseMobile();
  };

  const isConnected = systemStatus.connectionState === 'connected';
  const dotClass = isConnected ? 'bg-status-operational' : 'bg-severity-medium';
  const statusLabel = isConnected ? 'FastAPI Backend Connected' : 'Disconnected · Demo Data';

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-xs lg:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}
      <aside
        className={`fixed left-0 top-0 h-full w-64 bg-surface-card z-50 flex flex-col justify-between select-none border-r border-border-subtle/60 transition-transform duration-200 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="flex flex-col min-h-0">
          {/* Brand Lockup */}
          <div className="px-5 pt-5 pb-3">
            <div className="flex items-center justify-between">
              <button
                type="button"
                onClick={() => handleNavClick('dashboard')}
                className="flex items-center gap-2 text-left focus-visible:outline-2 focus-visible:outline-primary rounded-lg"
              >
                <span className="material-symbols-outlined text-primary text-[24px]">shield</span>
                <div className="flex flex-col">
                  <span className="text-[16px] tracking-tight font-bold text-text-primary lowercase leading-none">
                    trailguard
                  </span>
                  <span className="font-mono text-[10px] font-semibold tracking-widest text-text-muted mt-1">
                    SECURITY OPERATIONS
                  </span>
                </div>
              </button>
              <button
                type="button"
                onClick={onCloseMobile}
                className="lg:hidden p-1 text-text-muted hover:text-text-primary rounded"
                aria-label="Close navigation menu"
              >
                <span className="material-symbols-outlined text-[20px]">close</span>
              </button>
            </div>

            {/* Tenant Switcher */}
            <div className="mt-5 relative">
              <button
                type="button"
                aria-expanded={tenantMenuOpen}
                onClick={() => setTenantMenuOpen((prev) => !prev)}
                className="w-full flex items-center justify-between px-3 py-2 bg-surface-container-low rounded-lg hover:bg-surface-hover transition-colors border border-border-subtle/50"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span className="material-symbols-outlined text-secondary text-[16px]">
                    corporate_fare
                  </span>
                  <span className="font-mono text-[11px] font-medium text-text-secondary truncate">
                    {currentTenant.name}
                  </span>
                </div>
                <span className="material-symbols-outlined text-text-muted text-[16px]">
                  unfold_more
                </span>
              </button>

              {tenantMenuOpen && (
                <div className="absolute left-0 right-0 mt-1.5 rounded-lg bg-surface-container-high border border-border-active shadow-xl py-1 z-50">
                  {TENANTS.map((tenant) => (
                    <button
                      key={tenant.id}
                      type="button"
                      onClick={() => {
                        onSelectTenant(tenant.id);
                        setTenantMenuOpen(false);
                      }}
                      className={`w-full px-3 py-2 text-left flex items-center justify-between hover:bg-surface-hover transition-colors ${
                        tenant.id === activeTenantId ? 'text-primary' : 'text-text-secondary'
                      }`}
                    >
                      <div className="flex flex-col min-w-0">
                        <span className="font-mono text-[11px] font-medium truncate">
                          {tenant.name}
                        </span>
                        <span className="font-mono text-[10px] text-text-muted">
                          {tenant.region} · {tenant.env}
                        </span>
                      </div>
                      {tenant.id === activeTenantId && (
                        <span className="material-symbols-outlined text-[16px] text-primary">
                          check
                        </span>
                      )}
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Navigation Groups */}
          <nav
            aria-label="Primary Sidebar Navigation"
            className="px-3 flex flex-col gap-1 overflow-y-auto flex-1 pb-4"
          >
            {NAV_GROUPS.map((group) => (
              <div key={group.heading} className="flex flex-col gap-1">
                <div className="px-2 pt-3 pb-1 font-mono text-[10px] font-semibold tracking-[0.08em] text-text-muted uppercase">
                  {group.heading}
                </div>
                {group.items.map((item) => {
                  const isActive = activeSection === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      aria-current={isActive ? 'page' : undefined}
                      onClick={() => handleNavClick(item.id)}
                      className={`flex items-center gap-3 px-3 py-2 rounded-lg text-left transition-all whitespace-nowrap ${
                        isActive
                          ? 'bg-surface-hover text-primary font-semibold shadow-[inset_2px_0_0_0_var(--tg-primary)]'
                          : 'text-text-secondary hover:bg-surface-hover hover:text-text-primary'
                      }`}
                    >
                      <span className="material-symbols-outlined text-[18px] shrink-0">
                        {item.icon}
                      </span>
                      <span className="text-[12px] leading-4">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>
        </div>

        {/* Footer System Health & Profile */}
        <div className="p-3 flex flex-col gap-2 bg-surface-card border-t border-border-subtle/40">
          <button
            type="button"
            onClick={() => handleNavClick('performance')}
            className="flex items-center gap-2 px-2 py-1 rounded hover:bg-surface-hover transition-colors text-left"
          >
            <span className="relative flex h-2 w-2 shrink-0">
              {isConnected && (
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 bg-status-operational" />
              )}
              <span className={`relative inline-flex rounded-full h-2 w-2 ${dotClass}`} />
            </span>
            <span className="font-mono text-[11px] font-medium text-text-secondary truncate">
              {statusLabel}
            </span>
          </button>

          <button
            type="button"
            onClick={() => handleNavClick('settings')}
            className="flex items-center justify-between p-2 rounded-lg bg-surface-container-low hover:bg-surface-hover transition-colors text-left"
          >
            <div className="flex items-center gap-2 min-w-0">
              <div className="w-8 h-8 rounded-full bg-primary flex items-center justify-center shrink-0">
                <span className="material-symbols-outlined text-on-primary text-[18px]">
                  person
                </span>
              </div>
              <div className="flex flex-col min-w-0">
                <span className="text-[12px] font-semibold text-text-primary leading-tight truncate">
                  {authSession?.user.display_name || 'SOC Analyst'}
                </span>
                <span className="font-mono text-[11px] text-text-muted leading-tight truncate">
                  {authSession
                    ? `${authSession.user.role.toUpperCase()} · ${isConnected ? 'Backend Live' : 'Offline'}`
                    : isConnected
                      ? 'Tier 1 · Backend Live'
                      : 'Tier 1 · Sample Mode'}
                </span>
              </div>
            </div>
            <span className="material-symbols-outlined text-text-muted text-[18px]">
              more_vert
            </span>
          </button>
        </div>
      </aside>
    </>
  );
};
