import { describe, it, expect, vi, beforeEach } from 'vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  createMemoryHistory,
  createRouter,
  createRoute,
  createRootRoute,
  RouterProvider,
  Outlet,
} from '@tanstack/react-router';
import { i18n, setLanguage } from '$/i18n/i18n';
import { AlertsPage } from './AlertsPage';
import type { AlertRule, AlertChannel, AlertChannelTypeSpec, AlertSilence, AlertAcknowledgement } from '$/api/alerts';
import type { ServiceCommand } from '$/api/service-config';
import type { UserMeResponse } from '$/api/types';

const mockGetMe = vi.fn<() => Promise<UserMeResponse>>();
vi.mock('$/api/users', () => ({ getMe: () => mockGetMe() }));
function makeMe(overrides: Partial<UserMeResponse> = {}): UserMeResponse {
  return {
    username: 'u', email: '', fullname: 'u', admin: false, user_admin: false, env_manager: false,
    read_only_admin: false, alert_admin: false, service: false, uuid: 'aaaa',
    token_expire: new Date(Date.now() + 86_400_000).toISOString(),
    last_access: new Date().toISOString(), permissions: {}, preferred_language: '',
    ...overrides,
  };
}


const mockListRules = vi.fn<(opts?: { env?: number }) => Promise<AlertRule[]>>();
const mockCreateRule = vi.fn();
const mockUpdateRule = vi.fn();
const mockDeleteRule = vi.fn<(id: number) => Promise<void>>();
const mockListChannels = vi.fn<
  (opts?: { env?: number; reveal?: boolean }) => Promise<AlertChannel[]>
>();
const mockChannelTypes = vi.fn<() => Promise<AlertChannelTypeSpec[]>>();
const mockCreateChannel = vi.fn();
const mockUpdateChannel = vi.fn();
const mockDeleteChannel = vi.fn<(id: number) => Promise<void>>();
const mockHistory = vi.fn<(limit?: number) => Promise<unknown[]>>();
const mockApply = vi.fn();
const mockTestChannel = vi.fn();
const mockGetCommand = vi.fn<(commandID: string) => Promise<ServiceCommand>>();
const mockListSilences = vi.fn<(opts?: { env?: number }) => Promise<AlertSilence[]>>();
const mockCreateSilence = vi.fn();
const mockDeleteSilence = vi.fn<(id: number) => Promise<{ message: string }>>();
const mockListAcknowledgements = vi.fn<(opts?: { env?: number }) => Promise<AlertAcknowledgement[]>>();
const mockCreateAcknowledgement = vi.fn();
const mockDeleteAcknowledgement = vi.fn<(id: number) => Promise<{ message: string }>>();

vi.mock('$/api/alerts', () => ({
  listAlertRules: (opts?: { env?: number }) => mockListRules(opts),
  createAlertRule: (...args: unknown[]) => mockCreateRule(...args),
  updateAlertRule: (...args: unknown[]) => mockUpdateRule(...args),
  deleteAlertRule: (id: number) => mockDeleteRule(id),
  listAlertChannels: (opts?: { env?: number; reveal?: boolean }) => mockListChannels(opts),
  listAlertChannelTypes: () => mockChannelTypes(),
  createAlertChannel: (...args: unknown[]) => mockCreateChannel(...args),
  updateAlertChannel: (...args: unknown[]) => mockUpdateChannel(...args),
  deleteAlertChannel: (id: number) => mockDeleteChannel(id),
  listAlertHistory: (limit?: number) => mockHistory(limit),
  testAlertChannel: (...args: unknown[]) => mockTestChannel(...args),
  applyAlerts: () => mockApply(),
  listAlertSilences: (opts?: { env?: number }) => mockListSilences(opts),
  createAlertSilence: (...args: unknown[]) => mockCreateSilence(...args),
  deleteAlertSilence: (id: number) => mockDeleteSilence(id),
  listAlertAcknowledgements: (opts?: { env?: number }) => mockListAcknowledgements(opts),
  createAlertAcknowledgement: (...args: unknown[]) => mockCreateAcknowledgement(...args),
  deleteAlertAcknowledgement: (id: number) => mockDeleteAcknowledgement(id),
  ALERT_OUTCOME_DISPATCHED: 'dispatched',
  ALERT_OUTCOME_ACKNOWLEDGED: 'acknowledged',
  ALERT_OUTCOME_SILENCED: 'silenced',
}));

const mockGetFeatures = vi.fn();
vi.mock('$/api/features', () => ({
  getFeatures: () => mockGetFeatures(),
}));

const mockListEnvs = vi.fn();
vi.mock('$/api/baselines', () => ({
  listBaselines: () => Promise.resolve([{ id: 1, name: 'gpu-drivers' }]),
}));
vi.mock('$/api/environments', () => ({
  listEnvironments: () => mockListEnvs(),
}));

const mockListAllTags = vi.fn();
vi.mock('$/api/tags', () => ({
  listAllTags: () => mockListAllTags(),
}));

vi.mock('$/api/service-config', () => ({
  getServiceCommand: (commandID: string) => mockGetCommand(commandID),
}));

vi.mock('$/api/client', () => ({
  isAuthenticated: () => true,
  setCsrfToken: vi.fn(),
  AuthError: class AuthError extends Error {
    readonly status = 401;
    constructor() {
      super('Unauthorized');
    }
  },
  ApiError: class ApiError extends Error {
    constructor(msg: string, public status: number, public code?: string) {
      super(msg);
    }
  },
}));

function makeRule(overrides: Partial<AlertRule> = {}): AlertRule {
  return {
    id: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    name: 'sudoers-write',
    environment_id: 0,
    source: 'result_log',
    node_uuid: '',
    match_type: 'substring',
    match_field: 'path',
    match_value: '/etc/sudoers',
    status_severity: 'any',
    cooldown_minutes: 30,
    group_by: 'detail',
    digest_minutes: 0,
    channel_ids: [1],
    enabled: true,
    info: '',
    ...overrides,
  };
}

function makeChannel(overrides: Partial<AlertChannel> = {}): AlertChannel {
  return {
    id: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    name: 'soc-webhook',
    environment_id: 0,
    type: 'webhook',
    enabled: true,
    config: { url: '***', secret: '***' },
    info: '',
    ...overrides,
  };
}

const webhookType: AlertChannelTypeSpec = {
  type: 'webhook',
  description: 'HTTP POST to a URL with the alert as JSON',
  has_secret: true,
  secret_fields: ['url', 'secret'],
  fields: [
    { name: 'url', label: 'URL', type: 'secret', required: true, placeholder: 'https://example.com/hook' },
    { name: 'secret', label: 'HMAC secret', type: 'secret', required: false },
    { name: 'timeoutSeconds', label: 'Timeout (seconds)', type: 'integer', required: false, default: 10 },
    { name: 'insecureSkipVerify', label: 'Skip TLS verify', type: 'boolean', required: false, default: false },
  ],
};

/** ISO helpers for suppression fixtures: fixed offsets from "now" so the
 * status column (active / scheduled / expired) is deterministic. */
const inHours = (h: number) => new Date(Date.now() + h * 3_600_000).toISOString();

function makeSilence(overrides: Partial<AlertSilence> = {}): AlertSilence {
  return {
    id: 1,
    created_at: new Date().toISOString(),
    environment_id: 5,
    rule_id: 0,
    tag_id: 0,
    owner: 'alice',
    reason: 'Disk encryption rollout',
    starts_at: new Date(Date.now() - 3_600_000).toISOString(),
    ends_at: inHours(2),
    active: true,
    ...overrides,
  };
}

function makeAcknowledgement(overrides: Partial<AlertAcknowledgement> = {}): AlertAcknowledgement {
  return {
    id: 1,
    created_at: new Date().toISOString(),
    environment_id: 5,
    rule_id: 1,
    node_uuid: 'U-1',
    owner: 'bob',
    note: 'Investigating; INC-4711',
    expires_at: inHours(20),
    active: true,
    ...overrides,
  };
}

function renderPage() {
  const rootRoute = createRootRoute({ component: () => <Outlet /> });
  const pageRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: '/',
    component: AlertsPage,
  });
  const history = createMemoryHistory({ initialEntries: ['/'] });
  const router = createRouter({
    routeTree: rootRoute.addChildren([pageRoute]),
    history,
  });
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  mockGetMe.mockResolvedValue(makeMe({ admin: true }));
  mockGetFeatures.mockResolvedValue({
    posture: false,
    service_config: true,
    log_sinks: true,
    alerts: true,
    accelerated: false,
    file_explorer: false,
  });
  mockListEnvs.mockResolvedValue([{ id: 5, name: 'prod', uuid: 'p', environment_id: 5 }]);
  mockChannelTypes.mockResolvedValue([webhookType]);
  mockListRules.mockResolvedValue([]);
  mockListChannels.mockResolvedValue([]);
  mockHistory.mockResolvedValue([]);
  mockListSilences.mockResolvedValue([]);
  mockListAcknowledgements.mockResolvedValue([]);
  mockDeleteSilence.mockResolvedValue({ message: 'Silence revoked' });
  mockDeleteAcknowledgement.mockResolvedValue({ message: 'Acknowledgement cleared' });
  mockListAllTags.mockResolvedValue([]);
});

describe('AlertsPage', () => {
  it('offers the vulnerability source only when vulnerability monitoring is on', async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    expect(screen.queryByRole('option', { name: 'New vulnerability findings' })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'Santa events' })).not.toBeInTheDocument();
  });

  it('creates a Santa event rule with a field and pattern', async () => {
    const user = userEvent.setup();
    mockGetFeatures.mockResolvedValue({
      posture: false, service_config: true, log_sinks: true, alerts: true,
      accelerated: false, file_explorer: false, vulnerabilities: false, santa: true,
    });
    mockCreateRule.mockResolvedValue(makeRule({ source: 'santa_event' }));
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    await user.type(screen.getByLabelText('Name'), 'santa-blocks');
    await user.selectOptions(screen.getByLabelText('Source'), 'santa_event');
    await user.type(screen.getByLabelText(/^Field/), 'decision');
    await user.type(screen.getByLabelText(/^Pattern/), 'BLOCK');
    await user.click(screen.getByRole('button', { name: 'Create rule' }));
    await waitFor(() => {
      expect(mockCreateRule).toHaveBeenCalledWith(
        expect.objectContaining({ source: 'santa_event', match_field: 'decision', match_value: 'BLOCK' }),
      );
    });
  });

  it('creates a Santa file access rule on the accessed path', async () => {
    const user = userEvent.setup();
    mockGetFeatures.mockResolvedValue({
      posture: false, service_config: true, log_sinks: true, alerts: true,
      accelerated: false, file_explorer: false, vulnerabilities: false, santa: true,
    });
    mockCreateRule.mockResolvedValue(makeRule({ source: 'santa_file_access' }));
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    await user.type(screen.getByLabelText('Name'), 'ssh-keys');
    await user.selectOptions(screen.getByLabelText('Source'), 'santa_file_access');
    await user.type(screen.getByLabelText(/^Field/), 'target');
    await user.type(screen.getByLabelText(/^Pattern/), '/.ssh/');
    await user.click(screen.getByRole('button', { name: 'Create rule' }));
    await waitFor(() => {
      expect(mockCreateRule).toHaveBeenCalledWith(
        expect.objectContaining({ source: 'santa_file_access', match_field: 'target', match_value: '/.ssh/' }),
      );
    });
  });

  it('shows the rule sources in the UI language, with field names as written', async () => {
    const user = userEvent.setup();
    mockGetFeatures.mockResolvedValue({
      posture: false, service_config: true, log_sinks: true, alerts: true,
      accelerated: false, file_explorer: false, vulnerabilities: false, santa: true,
    });
    await setLanguage('de', false);
    try {
      renderPage();
      await user.click(await screen.findByRole('button', { name: i18n.t('alertsPage.newRule') }));
      const source = screen.getByLabelText('Quelle');
      expect(within(source).getByRole('option', { name: 'Santa-Dateizugriff' })).toBeInTheDocument();
      await user.selectOptions(source, 'santa_file_access');
      expect(screen.getByText(/Verstöße gegen per MDM verteilte Dateizugriffsregeln/)).toBeInTheDocument();
      expect(screen.getByText(/process_signing_id/)).toHaveClass('font-mono');
    } finally {
      await setLanguage('en', false);
    }
  });

  it('offers no Santa source when Santa is off', async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    const sources = Array.from((screen.getByLabelText('Source') as HTMLSelectElement).options).map((o) => o.value);
    expect(sources).not.toContain('santa_event');
    expect(sources).not.toContain('santa_file_access');
  });

  it('creates a vulnerability rule without a pattern', async () => {
    const user = userEvent.setup();
    mockGetFeatures.mockResolvedValue({
      posture: false, service_config: true, log_sinks: true, alerts: true,
      accelerated: false, file_explorer: false, vulnerabilities: true,
    });
    mockCreateRule.mockResolvedValue(makeRule({ source: 'vuln_finding', vuln_min_severity: 'kev' }));
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    await user.type(screen.getByLabelText('Name'), 'exploited-in-the-wild');
    await user.selectOptions(screen.getByLabelText('Source'), 'vuln_finding');
    expect(screen.queryByLabelText('Pattern')).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText('Minimum vulnerability severity'), 'kev');
    await user.click(screen.getByRole('button', { name: 'Create rule' }));
    await waitFor(() => {
      expect(mockCreateRule).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'exploited-in-the-wild',
          source: 'vuln_finding',
          vuln_min_severity: 'kev',
          match_value: '',
        }),
      );
    });
  });

  it('lists a vulnerability rule with its threshold', async () => {
    mockListRules.mockResolvedValue([
      makeRule({ id: 3, name: 'kev-only', source: 'vuln_finding', vuln_min_severity: 'kev', match_value: '' }),
    ]);
    renderPage();
    expect(await screen.findByText('kev-only')).toBeInTheDocument();
    expect(screen.getByText('New vulnerability findings')).toBeInTheDocument();
    expect(screen.getByText('Known exploited only')).toBeInTheDocument();
  });

  it('renders the empty rules state when there are no rules', async () => {
    renderPage();
    expect(await screen.findByText('No alert rules')).toBeInTheDocument();
    // The empty state can render before features resolve (query still
    // disabled); wait for the actual fetch to confirm the wiring. The
    // default filter is no filter — every environment's rules, so one
    // created from a node page is visible without changing the selector.
    await waitFor(() => expect(mockListRules).toHaveBeenCalledWith(undefined));
  });

  it('filters by environment only when the operator picks one', async () => {
    const user = userEvent.setup();
    renderPage();
    await waitFor(() => expect(mockListRules).toHaveBeenCalledWith(undefined));

    const select = screen.getByLabelText('Select environment whose alerts to show');
    await user.selectOptions(select, '5');
    await waitFor(() => expect(mockListRules).toHaveBeenCalledWith({ env: 5 }));

    await user.selectOptions(select, '0');
    await waitFor(() => expect(mockListRules).toHaveBeenCalledWith({ env: 0 }));
  });

  it('shows the disabled shell when the alerts feature is off', async () => {
    mockGetFeatures.mockResolvedValue({
      posture: false,
      service_config: true,
      log_sinks: true,
      alerts: false,
      accelerated: false,
      file_explorer: false,
    });
    renderPage();
    expect(await screen.findByText('Alerting is disabled')).toBeInTheDocument();
    // Disabled deployments must not hit the alerts endpoints at all.
    expect(mockListRules).not.toHaveBeenCalled();
  });

  it('lists rules with source, pattern and channels', async () => {
    mockListRules.mockResolvedValue([
      makeRule({ group_by: 'entity', digest_minutes: 45 }),
      makeRule({ id: 2, name: 'node-offline', source: 'node_inactive', match_value: '', channel_ids: [] }),
    ]);
    mockListChannels.mockResolvedValue([makeChannel()]);
    renderPage();
    expect(await screen.findByText('sudoers-write')).toBeInTheDocument();
    expect(screen.getByText('Result logs')).toBeInTheDocument();
    expect(screen.getByText('Node inactive')).toBeInTheDocument();
    expect(screen.getByText('soc-webhook')).toBeInTheDocument();
    // The grouping dimension and digest window are visible in the row.
    expect(screen.getByText('group: entity')).toBeInTheDocument();
    expect(screen.getByText('· digest 45m')).toBeInTheDocument();
    // node-state rule shows an em dash instead of a pattern
    expect(screen.getAllByText('—').length).toBeGreaterThanOrEqual(2);
    // column titles above the rows
    for (const title of ['Rule', 'Source', 'Match', 'Pattern', 'Cooldown', 'Channels', 'Status']) {
      // The localized "Channels" tab also matches by text, so at least
      // one element (the column header) must exist.
      expect(screen.getAllByText(title).length).toBeGreaterThanOrEqual(1);
    }
  });

  it('switches to the channels tab and lists channels', async () => {
    const user = userEvent.setup();
    mockListChannels.mockResolvedValue([makeChannel()]);
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'Channels' }));
    expect(await screen.findByText('soc-webhook')).toBeInTheDocument();
    expect(screen.getByText('HTTP POST to a URL with the alert as JSON')).toBeInTheDocument();
    for (const title of ['Channel', 'Type', 'Description', 'Status']) {
      expect(screen.getByText(title)).toBeInTheDocument();
    }
  });

  it('switches to the history tab and lists dispatched alerts', async () => {
    const user = userEvent.setup();
    mockHistory.mockResolvedValue([
      {
        id: 1,
        created_at: new Date().toISOString(),
        rule_id: 1,
        rule_name: 'sudoers-write',
        channel_id: 1,
        channel_name: 'soc-webhook',
        environment: 'prod',
        node_uuid: 'U-1',
        entity: 'U-1:file_events',
        detail: '/etc/sudoers',
        digest_count: 4,
        digest_minutes: 30,
      },
    ]);
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'History' }));
    expect(await screen.findByText('sudoers-write')).toBeInTheDocument();
    expect(screen.getByText('soc-webhook')).toBeInTheDocument();
    expect(screen.getByText('digest ×4')).toBeInTheDocument();
    expect(mockHistory).toHaveBeenCalled();
  });

  // A source this form does not offer yet (added by a newer API) must survive
  // an edit: falling back to the first offered source would silently turn the
  // rule into another one.
  it('keeps a source the form does not know, with its match value, on edit', async () => {
    const user = userEvent.setup();
    mockListRules.mockResolvedValue([
      makeRule({ name: 'gpu-drift', source: 'future_source', match_field: '', match_value: 'gpu' }),
    ]);
    mockListChannels.mockResolvedValue([makeChannel()]);
    mockUpdateRule.mockResolvedValue(makeRule());
    renderPage();
    await screen.findByText('gpu-drift');
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    await user.click(screen.getByRole('button', { name: 'Save changes' }));

    await waitFor(() => {
      expect(mockUpdateRule).toHaveBeenCalledWith(
        1,
        expect.objectContaining({ source: 'future_source', match_value: 'gpu' }),
      );
    });
  });

  it('keeps edge spaces in a pattern rule on save', async () => {
    const user = userEvent.setup();
    mockListRules.mockResolvedValue([makeRule({ name: 'spaced', match_value: ' ERROR ' })]);
    mockListChannels.mockResolvedValue([makeChannel()]);
    mockUpdateRule.mockResolvedValue(makeRule());
    renderPage();
    await screen.findByText('spaced');
    await user.click(screen.getByRole('button', { name: 'Edit' }));
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(mockUpdateRule).toHaveBeenCalledWith(1, expect.objectContaining({ match_value: ' ERROR ' })));
  });

  it('creates a rule through the editor modal', async () => {
    const user = userEvent.setup();
    mockListChannels.mockResolvedValue([makeChannel()]);
    mockCreateRule.mockResolvedValue(makeRule());
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));

    await user.type(screen.getByLabelText('Name'), 'sudoers-write');
    await user.type(screen.getByLabelText('Pattern'), '/etc/sudoers');
    await user.click(screen.getByRole('button', { name: 'Create rule' }));

    await waitFor(() => {
      expect(mockCreateRule).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'sudoers-write',
          source: 'result_log',
          match_value: '/etc/sudoers',
          enabled: true,
        }),
      );
    });
  });

  it('sends the grouping and digest settings from the rule editor', async () => {
    const user = userEvent.setup();
    mockListChannels.mockResolvedValue([makeChannel()]);
    mockCreateRule.mockResolvedValue(makeRule());
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));

    await user.type(screen.getByLabelText('Name'), 'noisy');
    await user.type(screen.getByLabelText('Pattern'), 'x');
    await user.selectOptions(screen.getByLabelText('Group by'), 'rule');
    const digest = screen.getByLabelText('Digest (minutes)');
    await user.clear(digest);
    await user.type(digest, '60');
    await user.click(screen.getByRole('button', { name: 'Create rule' }));

    await waitFor(() => {
      expect(mockCreateRule).toHaveBeenCalledWith(
        expect.objectContaining({ group_by: 'rule', digest_minutes: 60 }),
      );
    });
  });

  it('fills the form from the errors-reported preset and saves it without a pattern', async () => {
    const user = userEvent.setup();
    mockCreateRule.mockResolvedValue(makeRule());
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    await user.click(screen.getByRole('button', { name: 'Errors reported' }));

    // Preset picks the source and severity, and names the rule.
    expect(screen.getByLabelText('Name')).toHaveValue('errors-reported');
    expect(screen.getByLabelText('Source')).toHaveValue('status_log');
    expect(screen.getByLabelText('Minimum severity')).toHaveValue('error');

    await user.click(screen.getByRole('button', { name: 'Create rule' }));
    await waitFor(() => {
      expect(mockCreateRule).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'errors-reported',
          source: 'status_log',
          status_severity: 'error',
          match_value: '',
        }),
      );
    });
  });

  it('requires a pattern for pattern sources and validates', async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    await user.type(screen.getByLabelText('Name'), 'no-pattern');
    await user.click(screen.getByRole('button', { name: 'Create rule' }));
    expect(
      await screen.findByText('Match value is required for pattern sources'),
    ).toBeInTheDocument();
    expect(mockCreateRule).not.toHaveBeenCalled();
  });

  it('hides pattern inputs for node-state sources', async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    await user.selectOptions(screen.getByLabelText('Source'), 'node_inactive');
    expect(screen.queryByLabelText('Pattern')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Match type')).not.toBeInTheDocument();
  });

  it('creates a channel with registry-driven defaults', async () => {
    const user = userEvent.setup();
    mockCreateChannel.mockResolvedValue(makeChannel());
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'Channels' }));
    await user.click(await screen.findByRole('button', { name: 'New channel' }));

    await user.type(screen.getByLabelText('Name'), 'soc-webhook');
    // Registry defaults (timeoutSeconds=10) prefill the form.
    expect(screen.getByLabelText('Timeout (seconds)')).toHaveValue(10);
    await user.type(screen.getByLabelText('URL'), 'https://hooks.example.com/x');
    await user.click(screen.getByRole('button', { name: 'Create channel' }));

    await waitFor(() => {
      expect(mockCreateChannel).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'soc-webhook',
          type: 'webhook',
          config: expect.objectContaining({
            url: 'https://hooks.example.com/x',
            timeoutSeconds: 10,
          }),
        }),
      );
    });
  });

  it('sends a test notification from the channel editor', async () => {
    const user = userEvent.setup();
    mockTestChannel.mockResolvedValue({ message: 'Test notification sent through the webhook channel' });
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'Channels' }));
    await user.click(await screen.findByRole('button', { name: 'New channel' }));
    await user.type(screen.getByLabelText('URL'), 'https://hooks.example.com/x');
    await user.click(screen.getByRole('button', { name: 'Send test' }));

    await waitFor(() =>
      expect(mockTestChannel).toHaveBeenCalledWith({
        id: undefined,
        type: 'webhook',
        config: expect.objectContaining({ url: 'https://hooks.example.com/x' }),
      }),
    );
    expect(
      await screen.findByText('Test notification sent through the webhook channel'),
    ).toBeInTheDocument();
    // Testing must not save anything.
    expect(mockCreateChannel).not.toHaveBeenCalled();
  });

  it('shows why a channel test failed', async () => {
    const user = userEvent.setup();
    mockTestChannel.mockRejectedValue(new Error('webhook delivery failed after 3 attempts'));
    mockListChannels.mockResolvedValue([makeChannel()]);
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'Channels' }));
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    await user.click(screen.getByRole('button', { name: 'Send test' }));

    expect(await screen.findByText('webhook delivery failed after 3 attempts')).toBeInTheDocument();
    // Editing a saved channel sends its id so stored secrets are merged.
    expect(mockTestChannel).toHaveBeenCalledWith(expect.objectContaining({ id: 1 }));
  });

  it('edits a channel with the URL masked and keeps the placeholder on save', async () => {
    const user = userEvent.setup();
    mockUpdateChannel.mockResolvedValue(makeChannel());
    mockListChannels.mockResolvedValue([makeChannel()]);
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'Channels' }));
    await user.click(await screen.findByRole('button', { name: 'Edit' }));

    const url = screen.getByLabelText('URL');
    expect(url).toHaveAttribute('type', 'password');
    expect(url).toHaveValue('***');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));

    await waitFor(() =>
      expect(mockUpdateChannel).toHaveBeenCalledWith(
        1,
        expect.objectContaining({ config: expect.objectContaining({ url: '***', secret: '***' }) }),
      ),
    );
  });

  it('deletes a rule from the table', async () => {
    const user = userEvent.setup();
    mockListRules.mockResolvedValue([makeRule()]);
    mockDeleteRule.mockResolvedValue(undefined);
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(mockDeleteRule).toHaveBeenCalledWith(1));
  });

  it('apply triggers the reload command', async () => {
    const user = userEvent.setup();
    mockApply.mockResolvedValue({
      message: 'Reload requested',
      command: {
        command_id: 'cmd-1',
        status: 'consumed',
        service: 'osctrl-tls',
        action: 'reload-alerts',
      },
    });
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Apply changes' }));
    await waitFor(() => expect(mockApply).toHaveBeenCalled());
  });

  it('shows an access message to users who cannot see alerts', async () => {
    mockGetMe.mockResolvedValue(makeMe());
    renderPage();
    expect(await screen.findByText("You don't have access to this page.")).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New rule' })).not.toBeInTheDocument();
  });

  it('hides write controls from a read-only admin', async () => {
    mockGetMe.mockResolvedValue(makeMe({ read_only_admin: true }));
    mockListRules.mockResolvedValue([makeRule()]);
    renderPage();
    expect(await screen.findByText('sudoers-write')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New rule' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Apply changes' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
  });

  const fullTier = { p: { user: true, query: true, carve: false, query_tier: 'full' as const, admin: false } };

  it('offers an alert admin only allowed sources and creates with one of them', async () => {
    const user = userEvent.setup();
    mockGetMe.mockResolvedValue(makeMe({ alert_admin: true }));
    mockCreateRule.mockResolvedValue(makeRule());
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    expect(screen.queryByRole('option', { name: 'Result logs' })).not.toBeInTheDocument();
    expect(screen.getByLabelText('Source')).toHaveValue('node_inactive');
    expect(screen.queryByRole('button', { name: 'Errors reported' })).not.toBeInTheDocument();
    await user.type(screen.getByLabelText('Name'), 'inactive-nodes');
    await user.click(screen.getByRole('button', { name: 'Create rule' }));
    await waitFor(() =>
      expect(mockCreateRule).toHaveBeenCalledWith(expect.objectContaining({ source: 'node_inactive' })),
    );
  });

  it('offers log sources once the rule environment grants full query tier', async () => {
    const user = userEvent.setup();
    mockGetMe.mockResolvedValue(makeMe({ alert_admin: true, permissions: fullTier }));
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    expect(screen.queryByRole('option', { name: 'Result logs' })).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText('Environment', { selector: '#rule-env' }), '5');
    expect(screen.getByRole('option', { name: 'Result logs' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Errors reported' })).toBeInTheDocument();
  });

  it('offers the drift source only when baselines are enabled', async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    expect(screen.queryByRole('option', { name: 'Baseline drift' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));

    mockGetFeatures.mockResolvedValue({ posture: false, service_config: true, log_sinks: true, alerts: true, accelerated: false, file_explorer: false, baselines: true });
    cleanup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    expect(await screen.findByRole('option', { name: 'Baseline drift' })).toBeInTheDocument();
  });

  it('creates a drift rule with a baseline name', async () => {
    const user = userEvent.setup();
    mockGetFeatures.mockResolvedValue({ posture: false, service_config: true, log_sinks: true, alerts: true, accelerated: false, file_explorer: false, baselines: true });
    mockCreateRule.mockResolvedValue(makeRule());
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New rule' }));
    await user.type(screen.getByLabelText('Name'), 'gpu-drift');
    await user.selectOptions(screen.getByLabelText('Source'), 'baseline_drift');
    await user.type(screen.getByLabelText('Baseline name'), 'gpu-drivers');
    await user.click(screen.getByRole('button', { name: 'Create rule' }));
    await waitFor(() =>
      expect(mockCreateRule).toHaveBeenCalledWith(
        expect.objectContaining({ source: 'baseline_drift', match_value: 'gpu-drivers', match_type: 'substring', match_field: '' }),
      ),
    );
  });

  it('treats drift rules as log content', async () => {
    mockGetFeatures.mockResolvedValue({ posture: false, service_config: true, log_sinks: true, alerts: true, accelerated: false, file_explorer: false, baselines: true });
    mockGetMe.mockResolvedValue(makeMe({ alert_admin: true, permissions: fullTier }));
    mockListEnvs.mockResolvedValue([
      { id: 5, name: 'prod', uuid: 'p', environment_id: 5 },
      { id: 6, name: 'dev', uuid: 'd', environment_id: 6 },
    ]);
    mockListRules.mockResolvedValue([
      makeRule({ id: 1, name: 'dev-drift', source: 'baseline_drift', match_field: '', match_value: '', environment_id: 6, channel_ids: [1] }),
      makeRule({ id: 2, name: 'inactive', source: 'node_inactive', environment_id: 6, channel_ids: [2] }),
    ]);
    mockListChannels.mockResolvedValue([
      makeChannel({ id: 1, name: 'drift-channel' }),
      makeChannel({ id: 2, name: 'plain-channel' }),
    ]);
    const user = userEvent.setup();
    renderPage();
    await screen.findByText('dev-drift');
    expect(screen.getByText('Every baseline')).toBeInTheDocument();
    // Only the inactive rule is editable: dev-drift needs full tier in dev.
    expect(screen.getAllByRole('button', { name: 'Edit' })).toHaveLength(1);
    await user.click(screen.getByRole('tab', { name: 'Channels' }));
    await screen.findByText('plain-channel');
    expect(screen.getAllByRole('button', { name: 'Edit' })).toHaveLength(1);
  });

  it('limits rule and channel row actions to what the server allows an alert admin', async () => {
    mockGetMe.mockResolvedValue(makeMe({ alert_admin: true, permissions: fullTier }));
    mockListEnvs.mockResolvedValue([
      { id: 5, name: 'prod', uuid: 'p', environment_id: 5 },
      { id: 6, name: 'dev', uuid: 'd', environment_id: 6 },
    ]);
    mockListRules.mockResolvedValue([
      makeRule({ id: 1, name: 'prod-log', environment_id: 5, channel_ids: [1] }),
      makeRule({ id: 2, name: 'dev-log', environment_id: 6, channel_ids: [1] }),
      makeRule({ id: 3, name: 'inactive', source: 'node_inactive', environment_id: 6, channel_ids: [2] }),
    ]);
    mockListChannels.mockResolvedValue([
      makeChannel({ id: 1, name: 'log-channel' }),
      makeChannel({ id: 2, name: 'plain-channel' }),
    ]);
    const user = userEvent.setup();
    renderPage();
    await screen.findByText('prod-log');
    // prod-log (full tier) and inactive are editable; dev-log is not.
    expect(screen.getAllByRole('button', { name: 'Edit' })).toHaveLength(2);
    await user.click(screen.getByRole('tab', { name: 'Channels' }));
    await screen.findByText('plain-channel');
    // Channel 1 feeds log-content rules, so only channel 2 can be edited.
    expect(screen.getAllByRole('button', { name: 'Edit' })).toHaveLength(1);
  });

  it('hides rule actions from a read-only admin even with full tier in the rule env', async () => {
    mockGetMe.mockResolvedValue(
      makeMe({
        read_only_admin: true,
        permissions: { p: { user: true, query: true, carve: true, query_tier: 'full', admin: true } },
      }),
    );
    mockListRules.mockResolvedValue([makeRule({ name: 'prod-log', environment_id: 5 })]);
    renderPage();
    expect(await screen.findByText('prod-log')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
  });

  it('keeps a channel used by a log rule in another env locked while an env filter is active', async () => {
    mockGetMe.mockResolvedValue(makeMe({ alert_admin: true }));
    mockListEnvs.mockResolvedValue([
      { id: 5, name: 'prod', uuid: 'p', environment_id: 5 },
      { id: 6, name: 'dev', uuid: 'd', environment_id: 6 },
    ]);
    const devLog = makeRule({ id: 2, name: 'dev-log', environment_id: 6, channel_ids: [1] });
    const prodInactive = makeRule({
      id: 3, name: 'prod-inactive', source: 'node_inactive', environment_id: 5, channel_ids: [2],
    });
    mockListRules.mockImplementation(async (opts) =>
      opts?.env === 5 ? [prodInactive] : [devLog, prodInactive],
    );
    mockListChannels.mockResolvedValue([
      makeChannel({ id: 1, name: 'log-channel' }),
      makeChannel({ id: 2, name: 'plain-channel' }),
    ]);
    const user = userEvent.setup();
    renderPage();
    await screen.findByText('dev-log');
    await user.selectOptions(screen.getByLabelText('Select environment whose alerts to show'), '5');
    await waitFor(() => expect(screen.queryByText('dev-log')).not.toBeInTheDocument());
    await user.click(screen.getByRole('tab', { name: 'Channels' }));
    await screen.findByText('log-channel');
    expect(screen.getAllByRole('button', { name: 'Edit' })).toHaveLength(1);
  });

  it('shows the history tab to an alert admin', async () => {
    mockGetMe.mockResolvedValue(makeMe({ alert_admin: true }));
    renderPage();
    expect(await screen.findByRole('tab', { name: /history/i })).toBeInTheDocument();
  });

  it('lists silences and acknowledgements on the suppressions tab, live ones first', async () => {
    const user = userEvent.setup();
    mockListRules.mockResolvedValue([makeRule({ id: 1, name: 'sudoers-write', environment_id: 5 })]);
    mockListSilences.mockResolvedValue([
      makeSilence({ id: 1, rule_id: 1, tag_id: 9, tag_name: 'patching', node_uuid: 'U-1', entity: 'U-1:file_events' }),
      makeSilence({ id: 2, environment_id: 0, owner: 'carol', reason: 'Upgrade weekend', starts_at: inHours(48), ends_at: inHours(72), active: false }),
      makeSilence({ id: 3, owner: 'dave', reason: 'Old outage', tag_id: 10, starts_at: inHours(-10), ends_at: inHours(-5), active: false }),
    ]);
    mockListAcknowledgements.mockResolvedValue([makeAcknowledgement()]);
    renderPage();

    // Nothing is fetched until the tab is opened.
    expect(mockListSilences).not.toHaveBeenCalled();
    await user.click(await screen.findByRole('tab', { name: 'Suppressions' }));
    expect(await screen.findByText('Disk encryption rollout')).toBeInTheDocument();
    expect(mockListSilences).toHaveBeenCalledWith(undefined);
    expect(mockListAcknowledgements).toHaveBeenCalledWith(undefined);

    // Silences render first (live, then scheduled, then expired), then acknowledgements.
    const rows = screen.getAllByText(/^(Active|Scheduled|Expired)$/).map((el) => el.textContent);
    expect(rows).toEqual(['Active', 'Scheduled', 'Expired', 'Active']);

    const silences = within(screen.getByRole('region', { name: 'Silences & maintenance windows' }));
    // A rule-scoped silence names the rule; an unscoped one says so
    // (fixtures 2 and 3 both cover every rule).
    expect(silences.getByText('sudoers-write')).toBeInTheDocument();
    expect(silences.getAllByText('All rules')).toHaveLength(2);
    // The tag scope is shown by name; a tag deleted since is shown by ID.
    expect(silences.getByText('prod · patching · U-1 · U-1:file_events')).toBeInTheDocument();
    expect(silences.getByText('prod · #10')).toBeInTheDocument();
    expect(silences.getByText('Global')).toBeInTheDocument();
    // Only live rows can be revoked.
    expect(silences.getAllByRole('button', { name: 'Revoke' })).toHaveLength(2);
    const acknowledgements = within(screen.getByRole('region', { name: 'Acknowledgements' }));
    expect(acknowledgements.getByText('sudoers-write')).toBeInTheDocument();
    expect(acknowledgements.getByText('Investigating; INC-4711')).toBeInTheDocument();

    await user.click(silences.getAllByRole('button', { name: 'Revoke' })[0]);
    await waitFor(() => expect(mockDeleteSilence).toHaveBeenCalledWith(1));
    await user.click(acknowledgements.getByRole('button', { name: 'Clear' }));
    await waitFor(() => expect(mockDeleteAcknowledgement).toHaveBeenCalledWith(1));
  });

  it('scopes the suppressions lists to the selected environment', async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'Suppressions' }));
    await waitFor(() => expect(mockListSilences).toHaveBeenCalledWith(undefined));
    await user.selectOptions(screen.getByLabelText('Select environment whose alerts to show'), '5');
    await waitFor(() => {
      expect(mockListSilences).toHaveBeenCalledWith({ env: 5 });
      expect(mockListAcknowledgements).toHaveBeenCalledWith({ env: 5 });
    });
  });

  it('scopes a new silence by a tag picked in the editor', async () => {
    const user = userEvent.setup();
    mockListAllTags.mockResolvedValue([{ id: 3, name: 'dr-drill', environment_id: 5 }]);
    mockCreateSilence.mockResolvedValue(makeSilence({ tag_id: 3, tag_name: 'dr-drill' }));
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'Suppressions' }));
    // The tags are read only once the editor opens, not for every visitor.
    expect(mockListAllTags).not.toHaveBeenCalled();
    await user.click(await screen.findByRole('button', { name: 'New silence' }));
    await user.type(screen.getByLabelText('Reason'), 'disaster recovery drill');
    await user.selectOptions(await screen.findByLabelText(/^Tag/), '3');
    await user.click(screen.getByRole('button', { name: 'Create silence' }));
    await waitFor(() => expect(mockCreateSilence).toHaveBeenCalledTimes(1));
    expect(mockCreateSilence.mock.calls[0][0]).toMatchObject({ tag_id: 3, reason: 'disaster recovery drill' });
  });

  it('hides suppression write controls from a read-only admin', async () => {
    mockGetMe.mockResolvedValue(makeMe({ read_only_admin: true }));
    mockListSilences.mockResolvedValue([makeSilence()]);
    mockListAcknowledgements.mockResolvedValue([makeAcknowledgement()]);
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'Suppressions' }));
    await screen.findByText('Disk encryption rollout');
    expect(screen.queryByRole('button', { name: 'New silence' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New acknowledgement' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Revoke' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Clear' })).not.toBeInTheDocument();
  });

  it('marks muted history rows with the outcome and the owner instead of a channel', async () => {
    const user = userEvent.setup();
    mockHistory.mockResolvedValue([
      { id: 1, created_at: new Date().toISOString(), rule_id: 1, rule_name: 'sudoers-write', channel_id: 0, channel_name: '', environment: 'prod', node_uuid: 'U-1', entity: 'U-1:file_events', detail: '/etc/sudoers', outcome: 'acknowledged', suppressed_by: 'bob' },
      { id: 2, created_at: new Date().toISOString(), rule_id: 1, rule_name: 'sudoers-write', channel_id: 0, channel_name: '', environment: 'prod', node_uuid: 'U-2', entity: 'U-2:file_events', detail: '/etc/sudoers', outcome: 'silenced', suppressed_by: 'alice' },
    ]);
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'History' }));
    expect(await screen.findByText('Acknowledged')).toBeInTheDocument();
    expect(screen.getByText('· bob')).toBeInTheDocument();
    expect(screen.getByText('Silenced')).toBeInTheDocument();
    expect(screen.getByText('· alice')).toBeInTheDocument();
    expect(screen.queryByText('—')).not.toBeInTheDocument();
  });

  it('acknowledges an alert from a history row with the row scope prefilled', async () => {
    const user = userEvent.setup();
    mockListRules.mockResolvedValue([makeRule({ id: 1, name: 'sudoers-write', environment_id: 5 })]);
    mockHistory.mockResolvedValue([
      { id: 1, created_at: new Date().toISOString(), rule_id: 1, rule_name: 'sudoers-write', channel_id: 1, channel_name: 'soc-webhook', environment: 'prod', node_uuid: 'U-1', entity: 'U-1:file_events', detail: '/etc/sudoers' },
    ]);
    mockCreateAcknowledgement.mockResolvedValue(makeAcknowledgement());
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'History' }));
    await user.click(await screen.findByRole('button', { name: 'Acknowledge' }));

    const rule = screen.getByLabelText('Rule') as HTMLSelectElement;
    expect(rule.value).toBe('1');
    expect((screen.getByLabelText('Environment') as HTMLSelectElement).value).toBe('5');
    expect(screen.getByLabelText(/^Node UUID/)).toHaveValue('U-1');
    expect(screen.getByLabelText(/^Entity/)).toHaveValue('U-1:file_events');
    await user.type(screen.getByLabelText(/^Note/), 'On it');
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Acknowledge' }));

    await waitFor(() => {
      expect(mockCreateAcknowledgement).toHaveBeenCalledTimes(1);
      const body = mockCreateAcknowledgement.mock.calls[0][0] as { rule_id: number; environment_id: number; node_uuid: string; entity: string; note: string; expires_at: string };
      expect(body).toMatchObject({
        rule_id: 1,
        environment_id: 5,
        node_uuid: 'U-1',
        entity: 'U-1:file_events',
        note: 'On it',
      });
      // Default expiry is 24h from now, sent as RFC3339 UTC.
      const delta = new Date(body.expires_at).getTime() - Date.now();
      expect(delta).toBeGreaterThan(23 * 3_600_000);
      expect(delta).toBeLessThan(25 * 3_600_000);
    });
  });

  it('shows the API rejection in the acknowledgement editor', async () => {
    const user = userEvent.setup();
    mockListRules.mockResolvedValue([makeRule({ id: 1 })]);
    mockHistory.mockResolvedValue([
      { id: 1, created_at: new Date().toISOString(), rule_id: 1, rule_name: 'sudoers-write', channel_id: 1, channel_name: 'soc-webhook', environment: 'prod', node_uuid: 'U-1', entity: '', detail: '/etc/sudoers' },
    ]);
    mockCreateAcknowledgement.mockRejectedValue(new Error('invalid alert acknowledgement: expiry must be in the future'));
    renderPage();
    await user.click(await screen.findByRole('tab', { name: 'History' }));
    await user.click(await screen.findByRole('button', { name: 'Acknowledge' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Acknowledge' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('expiry must be in the future');
  });
});
