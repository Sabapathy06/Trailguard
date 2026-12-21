import { NavSection, ResponseQueueItem, Severity } from '../types/soc';

export interface SeverityGuide {
  severity: Severity;
  label: string;
  actionSummary: string;
  plainDescription: string;
  toneClass: string;
  bgClass: string;
  dotClass: string;
}

export const SEVERITY_GUIDES: SeverityGuide[] = [
  {
    severity: 'critical',
    label: 'Critical',
    actionSummary: 'Requires immediate attention',
    plainDescription:
      'Active or high-impact security threat that may expose data, compromise an account, or disrupt systems.',
    toneClass: 'text-severity-critical',
    bgClass: 'bg-severity-critical/10',
    dotClass: 'bg-severity-critical',
  },
  {
    severity: 'high',
    label: 'High',
    actionSummary: 'Requires prompt investigation',
    plainDescription:
      'Strongly suspicious activity that needs analyst review soon to confirm whether action is required.',
    toneClass: 'text-severity-high',
    bgClass: 'bg-severity-high/10',
    dotClass: 'bg-severity-high',
  },
  {
    severity: 'medium',
    label: 'Medium',
    actionSummary: 'Requires review',
    plainDescription:
      'Unusual behavior or policy violation that warrants checking context when higher-priority alerts are handled.',
    toneClass: 'text-severity-medium',
    bgClass: 'bg-severity-medium/10',
    dotClass: 'bg-severity-medium',
  },
  {
    severity: 'low',
    label: 'Low',
    actionSummary: 'Routine monitoring',
    plainDescription:
      'Minor or informational event recorded for visibility and correlation with future activity.',
    toneClass: 'text-severity-low',
    bgClass: 'bg-severity-low/10',
    dotClass: 'bg-severity-low',
  },
];

export function getSeverityGuide(severity: Severity): SeverityGuide {
  return (
    SEVERITY_GUIDES.find((g) => g.severity === severity) ??
    SEVERITY_GUIDES[2]
  );
}

export interface OnboardingStep {
  id: string;
  stepNumber: number;
  title: string;
  section: NavSection;
  sectionLabel: string;
  description: string;
  tip: string;
}

export const ONBOARDING_STEPS: OnboardingStep[] = [
  {
    id: 'dashboard',
    stepNumber: 1,
    title: 'Understand the Dashboard',
    section: 'dashboard',
    sectionLabel: 'Dashboard',
    description:
      'Start here for a quick security snapshot: open alerts, critical priorities, active incidents, and whether live backend services are healthy.',
    tip: 'Click any metric card to jump straight to the matching alerts or incidents.',
  },
  {
    id: 'alerts',
    stepNumber: 2,
    title: 'Find and review Alerts',
    section: 'threat-detection',
    sectionLabel: 'Alerts',
    description:
      'Filter, sort, and search security alerts detected from normalized events. Expand any row for a plain-language breakdown of what happened and why it mattered.',
    tip: 'Use Critical and High filters first when starting a shift.',
  },
  {
    id: 'investigate-alert',
    stepNumber: 3,
    title: 'Investigate a threat',
    section: 'threat-detection',
    sectionLabel: 'Alerts',
    description:
      'Inside an alert detail panel, check the involved host, evidence reference, associated MITRE ATT&CK tactic, and suggested next steps before deciding to escalate or dismiss.',
    tip: 'Technical JSON stays tucked away so you can read the summary first.',
  },
  {
    id: 'incidents',
    stepNumber: 4,
    title: 'Create and manage Incidents',
    section: 'incidents',
    sectionLabel: 'Incidents',
    description:
      'Group related alerts into an incident case to track status, review the event timeline, add analyst notes, and coordinate response steps.',
    tip: 'Use the 4-step guided form to open a manual incident and attach related alerts.',
  },
  {
    id: 'ai-investigation',
    stepNumber: 5,
    title: 'Understand AI Investigation',
    section: 'ai-investigation',
    sectionLabel: 'AI Investigation',
    description:
      'See an organized breakdown separating verified event evidence from AI-generated explanations, uncertain findings, and recommended next steps.',
    tip: 'Always verify AI explanations against the supporting evidence table.',
  },
  {
    id: 'response-queue',
    stepNumber: 6,
    title: 'Review Response Queue actions',
    section: 'response-queue',
    sectionLabel: 'Response Queue',
    description:
      'See automatic low-risk actions (Tier 1) separately from approval-gated containment proposals (Tier 2). Admins confirm live or high-risk changes before execution.',
    tip: 'Dry-run mode records decisions without changing live hosts.',
  },
  {
    id: 'performance',
    stepNumber: 7,
    title: 'Monitor performance & system health',
    section: 'performance',
    sectionLabel: 'Performance',
    description:
      'Check backend connectivity, database status, real-time streaming state, scenario replays, and benchmark comparisons between rule-only and hybrid detection.',
    tip: 'Visit Settings to manage your session, backend URL, and role permissions.',
  },
];

export interface ResponseQueueBuckets {
  pendingApproval: ResponseQueueItem[];
  highImpactTier2: ResponseQueueItem[];
  actionHistory: ResponseQueueItem[];
}

export function partitionResponseQueue(queue: ResponseQueueItem[]): ResponseQueueBuckets {
  const pendingApproval: ResponseQueueItem[] = [];
  const highImpactTier2: ResponseQueueItem[] = [];
  const actionHistory: ResponseQueueItem[] = [];

  for (const item of queue) {
    if (item.status === 'PENDING BACKEND SOAR') {
      pendingApproval.push(item);
      if (item.risk === 'HIGH') {
        highImpactTier2.push(item);
      }
    } else {
      actionHistory.push(item);
    }
  }

  return { pendingApproval, highImpactTier2, actionHistory };
}

export function getOnboardingStorageKey(userId?: string | null): string {
  return userId ? `trailguard-onboarding-done:${userId}` : 'trailguard-onboarding-done:default';
}

export function loadOnboardingCompleted(userId?: string | null): boolean {
  try {
    return localStorage.getItem(getOnboardingStorageKey(userId)) === '1';
  } catch {
    return false;
  }
}

export function saveOnboardingCompleted(completed: boolean, userId?: string | null): void {
  try {
    const key = getOnboardingStorageKey(userId);
    if (completed) {
      localStorage.setItem(key, '1');
    } else {
      localStorage.removeItem(key);
    }
  } catch {
    // ignore storage quota / privacy errors
  }
}
