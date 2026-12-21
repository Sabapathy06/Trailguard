import React from 'react';
import { AuthSession, NavSection, SystemStatus } from '../types/soc';

interface SidebarProps {
  activeSection: NavSection;
  onNavigate: (section: NavSection) => void;
  systemStatus: SystemStatus;
  authSession?: AuthSession | null;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onOpenGuide?: () => void;
}

const NAV_GROUPS: Array<{
  heading: string;
  items: Array<{ id: NavSection; label: string; hint: string; icon: string }>;
}> = [
  {
    heading: 'Overview',
    items: [
      { id: 'dashboard', label: 'Dashboard', hint: 'Summary & priorities', icon: 'grid_view' },
      { id: 'threat-detection', label: 'Alerts', hint: 'Detected threats', icon: 'security' },
      { id: 'incidents', label: 'Incidents', hint: 'Cases & timelines', icon: 'notifications_active' },
      { id: 'ai-investigation', label: 'AI Investigation', hint: 'Evidence & analysis', icon: 'psychology' },
    ],
  },
  {
    heading: 'Operations',
    items: [
      { id: 'response-queue', label: 'Response Queue', hint: 'Approvals & actions', icon: 'inbox' },
      { id: 'log-management', label: 'Log Management', hint: 'Event records', icon: 'database' },
      { id: 'performance', label: 'Performance', hint: 'Health & benchmarks', icon: 'monitoring' },
      { id: 'audit-trail', label: 'Audit Trail', hint: 'Activity history', icon: 'fingerprint' },
      { id: 'restricted-folders', label: 'Restricted folders', hint: 'Password-locked folders & phone alerts', icon: 'folder_lock' },
    ],
  },
  {
    heading: 'System',
    items: [{ id: 'settings', label: 'Settings', hint: 'Account & setup', icon: 'tune' }],
  },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activeSection,
  onNavigate,
  systemStatus,
  authSession,
  mobileOpen,
  onCloseMobile,
  onOpenGuide,
}) => {
  const handleNavClick = (section: NavSection) => {
    onNavigate(section);
    onCloseMobile();
  };

  const isConnected = systemStatus.connectionState === 'connected';
  const dotClass = isConnected ? 'bg-status-operational' : 'bg-severity-medium';
  const statusLabel = isConnected ? 'Backend connected' : 'Backend disconnected';

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}
      <aside
        className={`fixed left-0 top-0 h-full w-64 bg-surface-card z-50 flex flex-col justify-between select-none border-r border-border-subtle transition-transform duration-200 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="flex flex-col min-h-0 flex-1">
          <div className="px-5 pt-5 pb-4 border-b border-border-subtle/70">
            <div className="flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => handleNavClick('dashboard')}
                className="flex items-center gap-2.5 text-left rounded-lg"
              >
                <span className="material-symbols-outlined text-primary text-[24px]">shield</span>
                <div className="flex flex-col">
                  <span className="text-[17px] tracking-tight font-bold text-text-primary leading-none">
                    TrailGuard
                  </span>
                  <span className="text-[11px] text-text-muted mt-1 leading-none">
                    Security operations
                  </span>
                </div>
              </button>
              <button
                type="button"
                onClick={onCloseMobile}
                className="lg:hidden p-2 text-text-muted hover:text-text-primary hover:bg-surface-hover rounded-lg"
                aria-label="Close navigation menu"
              >
                <span className="material-symbols-outlined text-[20px]">close</span>
              </button>
            </div>
          </div>

          <nav
            aria-label="Primary Sidebar Navigation"
            className="px-3 py-3 flex flex-col gap-3 overflow-y-auto flex-1"
          >
            {NAV_GROUPS.map((group) => (
              <div key={group.heading} className="flex flex-col gap-0.5">
                <div className="px-3 pb-1 text-[11px] font-semibold text-text-muted">
                  {group.heading}
                </div>
                {group.items.map((item) => {
                  const isActive = activeSection === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      aria-current={isActive ? 'page' : undefined}
                      title={item.hint}
                      onClick={() => handleNavClick(item.id)}
                      className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-left transition-colors min-h-[40px] ${
                        isActive
                          ? 'bg-surface-hover text-primary font-semibold'
                          : 'text-text-secondary hover:bg-surface-hover hover:text-text-primary'
                      }`}
                    >
                      <span className="material-symbols-outlined text-[19px] shrink-0">
                        {item.icon}
                      </span>
                      <span className="text-[13px] leading-tight whitespace-nowrap truncate">
                        {item.label}
                      </span>
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>
        </div>

        <div className="p-3 flex flex-col gap-2 bg-surface-card border-t border-border-subtle">
          {onOpenGuide && (
            <button
              type="button"
              onClick={() => {
                onOpenGuide();
                onCloseMobile();
              }}
              className="flex items-center gap-2.5 px-3 py-2 rounded-lg text-text-secondary hover:text-text-primary hover:bg-surface-hover transition-colors text-left text-[13px]"
            >
              <span className="material-symbols-outlined text-[18px] text-primary">help</span>
              <span>Getting started guide</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => handleNavClick('performance')}
            className="flex items-center gap-2.5 px-3 py-2 rounded-lg hover:bg-surface-hover transition-colors text-left"
          >
            <span className={`inline-flex rounded-full h-2 w-2 shrink-0 ${dotClass}`} />
            <span className="text-[12px] font-medium text-text-secondary truncate">
              {statusLabel}
            </span>
          </button>

          <button
            type="button"
            onClick={() => handleNavClick('settings')}
            className="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-surface-container-low hover:bg-surface-hover transition-colors text-left"
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-full bg-primary flex items-center justify-center shrink-0">
                <span className="material-symbols-outlined text-on-primary text-[18px]">
                  person
                </span>
              </div>
              <div className="flex flex-col min-w-0">
                <span className="text-[13px] font-semibold text-text-primary leading-tight truncate">
                  {authSession?.user.display_name || authSession?.user.username || 'Guest viewer'}
                </span>
                <span className="text-[11px] text-text-muted leading-tight truncate mt-0.5">
                  {authSession
                    ? `${authSession.user.role.charAt(0).toUpperCase() + authSession.user.role.slice(1)} role`
                    : 'Not signed in'}
                </span>
              </div>
            </div>
            <span className="material-symbols-outlined text-text-muted text-[18px] shrink-0">
              chevron_right
            </span>
          </button>
        </div>
      </aside>
    </>
  );
};

